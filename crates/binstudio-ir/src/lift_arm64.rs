//! ARM64 (`exarmo-aarch64`) to `LowIR` lifter with canonical 64-bit subregisters,
//! explicit NZCV flags, 128-bit NEON vector lane ops, indirect jump capture,
//! and frame-invariant tail-call detection.

use binstudio_loader::{BinaryArch, BinaryIndex};
use exarmo_aarch64::{
    BranchKind, Cond, ElementWidth, Mnemonic, ModifierKind, Offset, Operand, Reg, RegOperand,
    Writeback, decode_word,
};
use rustc_hash::FxHashSet;

use crate::abi::is_known_noreturn_symbol;
use crate::low::{LowCond, LowExpr, LowFlagOp, LowFunc, LowInsn, LowInsnKind};
use crate::types::{
    ARM64_SP, BinKind, CallTarget, CmpPred, REG_CALL_TARGET, REG_FLAGS, REG_VEC_BASE, UnKind, Width,
};

/// Lifts an ARM64 function byte slice `[start_va, end_va)` into `LowFunc`.
pub fn lift_arm64_function(
    index: &BinaryIndex,
    name: &str,
    start_va: u64,
    end_va: u64,
    bytes: &[u8],
) -> LowFunc {
    let mut insns = Vec::with_capacity(bytes.len() / 4 + 4);
    let mut adrp_pages = [None::<u64>; 32];
    let mut frame = Arm64FrameTracker::default();

    let mut branch_targets = FxHashSet::default();
    for (idx, w) in bytes.chunks_exact(4).enumerate() {
        let va = start_va + (idx * 4) as u64;
        let word = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        if let Ok(insn) = decode_word(word) {
            let br = insn.at(va).branch();
            if let Some(t) = br.target
                && t >= start_va
                && t < end_va
            {
                branch_targets.insert(t);
            }
        }
    }

    for (idx, w) in bytes.chunks_exact(4).enumerate() {
        let va = start_va + (idx * 4) as u64;
        if branch_targets.contains(&va) {
            adrp_pages = [None; 32];
        }
        let word = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        let Ok(insn) = decode_word(word) else {
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Intrinsic(format!("unallocated({word:#010x})")),
            });
            continue;
        };

        lift_one_arm64(
            index,
            name,
            va,
            start_va,
            end_va,
            &insn,
            &mut adrp_pages,
            &mut frame,
            &mut insns,
        );
    }

    LowFunc {
        arch: BinaryArch::Arm64,
        format: index.format,
        name: name.to_string(),
        start_va,
        end_va,
        insns,
    }
}

#[derive(Default)]
struct Arm64FrameTracker {
    sp_delta: i64,
    saw_alloc: bool,
}

impl Arm64FrameTracker {
    fn adjust_sp(&mut self, delta: i64) {
        self.sp_delta += delta;
        if delta < 0 {
            self.saw_alloc = true;
        }
    }

    fn at_entry_state(&self) -> bool {
        self.saw_alloc && self.sp_delta == 0
    }
}

fn reg_to_id_width(reg: Reg) -> Option<(u16, Width, bool)> {
    match reg {
        Reg::W(r) => Some((r.num() as u16, Width::B32, r.is_zr())),
        Reg::X(r) => Some((r.num() as u16, Width::B64, r.is_zr())),
        Reg::WSp(r) => Some((
            if r.is_sp() { ARM64_SP } else { r.num() as u16 },
            Width::B32,
            false,
        )),
        Reg::XSp(r) => Some((
            if r.is_sp() { ARM64_SP } else { r.num() as u16 },
            Width::B64,
            false,
        )),
        Reg::WX(r) => Some((
            r.num() as u16,
            if r.is_64() { Width::B64 } else { Width::B32 },
            r.is_zr(),
        )),
        Reg::WXSp(r) => Some((
            if r.is_sp() { ARM64_SP } else { r.num() as u16 },
            if r.is_64() { Width::B64 } else { Width::B32 },
            false,
        )),
        Reg::B(r) => Some((REG_VEC_BASE + r.num() as u16, Width::B8, false)),
        Reg::H(r) => Some((REG_VEC_BASE + r.num() as u16, Width::B16, false)),
        Reg::S(r) => Some((REG_VEC_BASE + r.num() as u16, Width::B32, false)),
        Reg::D(r) => Some((REG_VEC_BASE + r.num() as u16, Width::B64, false)),
        Reg::Q(r) => Some((REG_VEC_BASE + r.num() as u16, Width::B128, false)),
        Reg::V(r) => Some((REG_VEC_BASE + r.num() as u16, Width::B128, false)),
        _ => None,
    }
}

fn elem_width_to_width(ew: ElementWidth) -> Width {
    match ew {
        ElementWidth::B => Width::B8,
        ElementWidth::H => Width::B16,
        ElementWidth::S => Width::B32,
        ElementWidth::D => Width::B64,
        ElementWidth::Q => Width::B128,
    }
}

fn vec_arrangement(rop: &RegOperand) -> Option<(Width, u8)> {
    let arr = rop.arrangement?;
    let elem = elem_width_to_width(arr.element_width());
    let lanes = arr.lanes()?;
    Some((elem, lanes))
}

fn read_gp_slice(id: u16, rw: Width, target_w: Width) -> LowExpr {
    if id >= REG_VEC_BASE {
        return LowExpr::Reg(id, target_w);
    }
    let raw = if rw == Width::B64 {
        LowExpr::Reg(id, Width::B64)
    } else {
        LowExpr::BitSlice {
            base: Box::new(LowExpr::Reg(id, Width::B64)),
            lsb: 0,
            width: rw,
        }
    };
    if target_w == rw {
        raw
    } else if target_w.bits() < rw.bits() {
        LowExpr::BitSlice {
            base: Box::new(raw),
            lsb: 0,
            width: target_w,
        }
    } else {
        LowExpr::UnaryOp(UnKind::Zext, Box::new(raw), target_w)
    }
}

fn read_reg_expr(rop: &RegOperand, forced_width: Option<Width>) -> LowExpr {
    let Some((id, rw, is_zr)) = reg_to_id_width(rop.reg) else {
        return LowExpr::Intrinsic(format!("reg({:?})", rop.reg));
    };
    let w = forced_width.unwrap_or(rw);
    if is_zr {
        return LowExpr::Const(0, w);
    }
    if let Some(m) = rop.modifier {
        let amt = m.amount.unwrap_or(0) as u64;
        let ext_slice = |src_w: Width| -> LowExpr { read_gp_slice(id, rw, src_w) };
        return match m.kind {
            ModifierKind::Lsl => {
                let base = read_gp_slice(id, rw, w);
                if amt > 0 {
                    LowExpr::BinOp(
                        BinKind::Shl,
                        Box::new(base),
                        Box::new(LowExpr::Const(amt, w)),
                        w,
                    )
                } else {
                    base
                }
            }
            ModifierKind::Lsr => {
                let base = read_gp_slice(id, rw, w);
                if amt > 0 {
                    LowExpr::BinOp(
                        BinKind::Lshr,
                        Box::new(base),
                        Box::new(LowExpr::Const(amt, w)),
                        w,
                    )
                } else {
                    base
                }
            }
            ModifierKind::Asr => {
                let base = read_gp_slice(id, rw, w);
                if amt > 0 {
                    LowExpr::BinOp(
                        BinKind::Ashr,
                        Box::new(base),
                        Box::new(LowExpr::Const(amt, w)),
                        w,
                    )
                } else {
                    base
                }
            }
            ModifierKind::Sxtb | ModifierKind::Sxth | ModifierKind::Sxtw | ModifierKind::Sxtx => {
                let sw = match m.kind {
                    ModifierKind::Sxtb => Width::B8,
                    ModifierKind::Sxth => Width::B16,
                    ModifierKind::Sxtw => Width::B32,
                    _ => Width::B64,
                };
                let se = if sw == w {
                    ext_slice(sw)
                } else {
                    LowExpr::UnaryOp(UnKind::Sext, Box::new(ext_slice(sw)), w)
                };
                if amt > 0 {
                    LowExpr::BinOp(
                        BinKind::Shl,
                        Box::new(se),
                        Box::new(LowExpr::Const(amt, w)),
                        w,
                    )
                } else {
                    se
                }
            }
            ModifierKind::Uxtb | ModifierKind::Uxth | ModifierKind::Uxtw | ModifierKind::Uxtx => {
                let sw = match m.kind {
                    ModifierKind::Uxtb => Width::B8,
                    ModifierKind::Uxth => Width::B16,
                    ModifierKind::Uxtw => Width::B32,
                    _ => Width::B64,
                };
                let ze = if sw == w {
                    ext_slice(sw)
                } else {
                    LowExpr::UnaryOp(UnKind::Zext, Box::new(ext_slice(sw)), w)
                };
                if amt > 0 {
                    LowExpr::BinOp(
                        BinKind::Shl,
                        Box::new(ze),
                        Box::new(LowExpr::Const(amt, w)),
                        w,
                    )
                } else {
                    ze
                }
            }
            _ => read_gp_slice(id, rw, w),
        };
    }
    read_gp_slice(id, rw, w)
}

fn read_op_expr(op: &Operand, width: Width) -> LowExpr {
    match op {
        Operand::Reg(r) => read_reg_expr(r, Some(width)),
        Operand::Imm { value, modifier } => {
            let mut v = *value;
            if let Some(m) = modifier {
                let amt = m.amount.unwrap_or(0);
                match m.kind {
                    ModifierKind::Lsl => v = v.wrapping_shl(amt),
                    ModifierKind::Msl if amt > 0 => {
                        v = v.wrapping_shl(amt) | ((1i64 << amt) - 1);
                    }
                    _ => {}
                }
            }
            LowExpr::Const((v as u64) & width.mask(), width)
        }
        Operand::FpImm {
            value,
            width: fp_w,
            bits,
        } => {
            let raw = if width == Width::B32 {
                if *fp_w == 32 && *bits != 0 {
                    *bits & 0xffff_ffff
                } else {
                    (*value as f32).to_bits() as u64
                }
            } else if *fp_w == 64 && *bits != 0 {
                *bits
            } else {
                value.to_bits()
            };
            LowExpr::Const(raw, width)
        }
        Operand::Label { .. } => LowExpr::Const(0, width),
        other => LowExpr::Intrinsic(format!("{other:?}")),
    }
}

fn cond_to_pred(c: Cond) -> CmpPred {
    match c {
        Cond::Eq => CmpPred::Eq,
        Cond::Ne => CmpPred::Ne,
        Cond::Cs => CmpPred::Uge,
        Cond::Cc => CmpPred::Ult,
        Cond::Hi => CmpPred::Ugt,
        Cond::Ls => CmpPred::Ule,
        Cond::Ge => CmpPred::Sge,
        Cond::Lt => CmpPred::Slt,
        Cond::Gt => CmpPred::Sgt,
        Cond::Le => CmpPred::Sle,
        Cond::Mi => CmpPred::Negative,
        Cond::Pl => CmpPred::NonNegative,
        Cond::Vs => CmpPred::Overflow,
        Cond::Vc => CmpPred::NoOverflow,
        Cond::Al | Cond::Nv => CmpPred::Ne,
    }
}

/// The value of a signed bitfield move (`sbfx`, `sbfiz`, `sbfm`): the `field` bits of `src`
/// from bit `pos` (`sbfx`) or from bit 0 (`sbfiz`), sign-extended, at bit 0 (`sbfx`) or at bit
/// `pos` (`sbfiz`). Shifting the field's top bit up to the sign bit and back down with an
/// arithmetic shift sign-extends a field of any width. A single bit extracted (`sbfx #pos, #1`,
/// how compilers turn a condition into a mask of all ones) is its negation, which reads the same
/// at any width.
fn signed_bitfield(src: LowExpr, pos: i64, field: i64, insert: bool, w: Width) -> LowExpr {
    let w_bits = w.bits() as i64;
    if field == 1 && !insert {
        let at_bit0 = if pos > 0 {
            LowExpr::BinOp(
                BinKind::Lshr,
                Box::new(src),
                Box::new(LowExpr::Const(pos as u64, w)),
                w,
            )
        } else {
            src
        };
        let bit = LowExpr::BinOp(
            BinKind::And,
            Box::new(at_bit0),
            Box::new(LowExpr::Const(1, w)),
            w,
        );
        return LowExpr::UnaryOp(UnKind::Neg, Box::new(bit), w);
    }
    let (up, down) = if insert {
        (w_bits - field, w_bits - field - pos)
    } else {
        (w_bits - pos - field, w_bits - field)
    };
    let shifted_up = if up > 0 {
        LowExpr::BinOp(
            BinKind::Shl,
            Box::new(src),
            Box::new(LowExpr::Const(up as u64, w)),
            w,
        )
    } else {
        src
    };
    if down > 0 {
        LowExpr::BinOp(
            BinKind::Ashr,
            Box::new(shifted_up),
            Box::new(LowExpr::Const(down as u64, w)),
            w,
        )
    } else {
        shifted_up
    }
}

fn emit_assign(
    dst_op: Option<&Operand>,
    expr: LowExpr,
    va: u64,
    adrp_pages: &mut [Option<u64>; 32],
    insns: &mut Vec<LowInsn>,
) -> Option<u16> {
    if let Some(Operand::Reg(rd)) = dst_op
        && let Some((id, rw, is_zr)) = reg_to_id_width(rd.reg)
    {
        if is_zr {
            return None;
        }
        if id < 31 {
            adrp_pages[id as usize] = None;
        }
        let final_expr = if id < REG_VEC_BASE && rw == Width::B32 {
            LowExpr::UnaryOp(UnKind::Zext, Box::new(expr), Width::B64)
        } else {
            expr
        };
        insns.push(LowInsn {
            addr: va,
            kind: LowInsnKind::Assign {
                dst: id,
                expr: final_expr,
            },
        });
        return Some(id);
    }
    None
}

fn lift_mem_addr(
    mem: &exarmo_aarch64::Mem,
    adrp_pages: &[Option<u64>; 32],
) -> (LowExpr, Option<u64>, Option<(u16, i64)>) {
    let base_info = reg_to_id_width(mem.base);
    let base_id = base_info.map(|(id, _, _)| id).unwrap_or(ARM64_SP);
    let adrp_base = if (base_id as usize) < 31 {
        adrp_pages[base_id as usize]
    } else {
        None
    };

    let base_expr = LowExpr::Reg(base_id, Width::B64);
    match mem.offset {
        Offset::None => {
            let ga = adrp_base;
            let addr = ga.map(LowExpr::GlobalAddr).unwrap_or(base_expr);
            (addr, ga, None)
        }
        Offset::Imm { value, .. } => {
            let ga = adrp_base.map(|p| p.wrapping_add_signed(value));
            let addr = if let Some(g) = ga {
                LowExpr::GlobalAddr(g)
            } else if value == 0 {
                base_expr
            } else {
                LowExpr::BinOp(
                    BinKind::Add,
                    Box::new(base_expr),
                    Box::new(LowExpr::Const(value as u64, Width::B64)),
                    Width::B64,
                )
            };
            (addr, ga, Some((base_id, value)))
        }
        Offset::Reg { reg, modifier } => {
            let idx_rop = RegOperand {
                reg,
                arrangement: None,
                index: None,
                index_reg: None,
                predication: None,
                modifier,
            };
            let idx_expr = read_reg_expr(&idx_rop, Some(Width::B64));
            let addr = LowExpr::BinOp(
                BinKind::Add,
                Box::new(base_expr),
                Box::new(idx_expr),
                Width::B64,
            );
            (addr, None, None)
        }
        Offset::Vector { .. } => (LowExpr::Intrinsic("vec_mem".to_string()), None, None),
    }
}

fn is_cold_split_of(index: &BinaryIndex, parent_name: &str, target: u64) -> bool {
    if let Some((fid, _)) = index.function_by_va(target) {
        let tname = index.raw_function_name(fid);
        let p_raw = parent_name.strip_prefix("[swift] ").unwrap_or(parent_name);
        let p_clean = p_raw.strip_prefix('_').unwrap_or(p_raw);
        let t_clean = tname.strip_prefix('_').unwrap_or(tname);
        return t_clean.contains(".cold")
            || t_clean.contains(".unlikely")
            || (t_clean.starts_with(p_clean) && t_clean.len() > p_clean.len());
    }
    false
}

fn arm64_target_looks_like_prologue(index: &BinaryIndex, target: u64) -> bool {
    let Some(bytes) = index.read_bytes_at_va(target, 8) else {
        return false;
    };
    let word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let Ok(insn) = decode_word(word) else {
        return false;
    };
    if matches!(
        insn.mnemonic(),
        Mnemonic::Pacibsp | Mnemonic::Bti | Mnemonic::Stp
    ) {
        return true;
    }
    if insn.mnemonic() == Mnemonic::Sub
        && let Some(Operand::Reg(rd)) = insn.operands().first()
        && reg_to_id_width(rd.reg).is_some_and(|(id, _, _)| id == ARM64_SP)
    {
        return true;
    }
    false
}

fn classify_arm64_tail_call(
    index: &BinaryIndex,
    func_name: &str,
    start_va: u64,
    end_va: u64,
    target: u64,
    frame: &Arm64FrameTracker,
) -> bool {
    if index.import_stubs.contains_key(&target) || index.imports_by_got_va.contains_key(&target) {
        return true;
    }
    if is_cold_split_of(index, func_name, target) {
        return false;
    }
    if target != start_va && index.function_by_va(target).is_some() {
        return true;
    }
    if target == start_va {
        return frame.at_entry_state();
    }
    if target < start_va || target >= end_va {
        return true;
    }
    frame.at_entry_state() && arm64_target_looks_like_prologue(index, target)
}

fn check_noreturn(index: &BinaryIndex, target: u64) -> bool {
    index
        .resolve_symbol(target)
        .map(|s| is_known_noreturn_symbol(&s))
        .unwrap_or(false)
}

/// Whether an access reads its address from the base register itself: after a pre-indexed
/// writeback has added the offset to the base (`ldr x1, [x0, #16]!` reads `x0 + 16`, which is the
/// new `x0`), or before a post-indexed one (`ldr x1, [x0], #16` reads the old `x0`).
fn accesses_base_reg(m: &exarmo_aarch64::Mem, wb: Option<(u16, i64)>) -> bool {
    m.writeback == Writeback::Post || (m.writeback == Writeback::Pre && wb.is_some())
}

fn emit_mem_writeback(
    va: u64,
    base_id: u16,
    off: i64,
    frame: &mut Arm64FrameTracker,
    insns: &mut Vec<LowInsn>,
) {
    if base_id == ARM64_SP {
        frame.adjust_sp(off);
    }
    insns.push(LowInsn {
        addr: va,
        kind: LowInsnKind::Assign {
            dst: base_id,
            expr: LowExpr::BinOp(
                BinKind::Add,
                Box::new(LowExpr::Reg(base_id, Width::B64)),
                Box::new(LowExpr::Const(off as u64, Width::B64)),
                Width::B64,
            ),
        },
    });
}

#[allow(clippy::too_many_arguments)]
fn lift_one_arm64(
    index: &BinaryIndex,
    func_name: &str,
    va: u64,
    start_va: u64,
    end_va: u64,
    insn: &exarmo_aarch64::Instruction,
    adrp_pages: &mut [Option<u64>; 32],
    frame: &mut Arm64FrameTracker,
    insns: &mut Vec<LowInsn>,
) {
    let br = insn.at(va).branch();
    let ops = insn.operands();
    let mn = insn.mnemonic();

    match br.kind {
        BranchKind::DirectCall => {
            let target = br.target.unwrap_or(0);
            let is_nr = check_noreturn(index, target);
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Call {
                    target: CallTarget::Direct(target),
                    is_noreturn: is_nr,
                },
            });
            *adrp_pages = [None; 32];
            return;
        }
        BranchKind::IndirectCall => {
            if let Some(target) = ops.first() {
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Assign {
                        dst: REG_CALL_TARGET,
                        expr: read_op_expr(target, Width::B64),
                    },
                });
            }
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Call {
                    target: CallTarget::Indirect,
                    is_noreturn: false,
                },
            });
            *adrp_pages = [None; 32];
            return;
        }
        BranchKind::Return => {
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Ret,
            });
            *adrp_pages = [None; 32];
            return;
        }
        BranchKind::Indirect => {
            let target_expr = ops
                .first()
                .map(|o| read_op_expr(o, Width::B64))
                .unwrap_or(LowExpr::Intrinsic("br".to_string()));
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::IndirectJump(target_expr),
            });
            *adrp_pages = [None; 32];
            return;
        }
        BranchKind::Direct => {
            let target = br.target.unwrap_or(0);
            if !br.conditional {
                if classify_arm64_tail_call(index, func_name, start_va, end_va, target, frame) {
                    let is_nr = check_noreturn(index, target);
                    insns.push(LowInsn {
                        addr: va,
                        kind: LowInsnKind::TailCall {
                            target: CallTarget::Direct(target),
                            is_noreturn: is_nr,
                        },
                    });
                } else {
                    insns.push(LowInsn {
                        addr: va,
                        kind: LowInsnKind::Jump(target),
                    });
                }
                *adrp_pages = [None; 32];
                return;
            }
            let cond = match mn {
                Mnemonic::Cbz | Mnemonic::Cbnz => {
                    let w = ops
                        .first()
                        .and_then(|o| match o {
                            Operand::Reg(r) => reg_to_id_width(r.reg).map(|x| x.1),
                            _ => None,
                        })
                        .unwrap_or(Width::B64);
                    let val = ops
                        .first()
                        .map(|o| read_op_expr(o, w))
                        .unwrap_or(LowExpr::Const(0, w));
                    LowCond::Zero {
                        val: Box::new(val),
                        width: w,
                        not_zero: mn == Mnemonic::Cbnz,
                    }
                }
                Mnemonic::Tbz | Mnemonic::Tbnz => {
                    let w = ops
                        .first()
                        .and_then(|o| match o {
                            Operand::Reg(r) => reg_to_id_width(r.reg).map(|x| x.1),
                            _ => None,
                        })
                        .unwrap_or(Width::B64);
                    let val = ops
                        .first()
                        .map(|o| read_op_expr(o, w))
                        .unwrap_or(LowExpr::Const(0, w));
                    let bit = match ops.get(1) {
                        Some(Operand::Imm { value, .. }) => *value as u8,
                        _ => 0,
                    };
                    LowCond::Bit {
                        val: Box::new(val),
                        bit,
                        width: w,
                        not_zero: mn == Mnemonic::Tbnz,
                    }
                }
                _ => {
                    let c = match ops.first() {
                        Some(Operand::Cond(c)) => *c,
                        _ => Cond::Ne,
                    };
                    LowCond::Flag(cond_to_pred(c))
                }
            };
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::BranchCond { cond, target },
            });
            return;
        }
        BranchKind::Exception | BranchKind::Halt => {
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Trap,
            });
            return;
        }
        _ => {}
    }

    let dst_w = ops
        .first()
        .and_then(|o| match o {
            Operand::Reg(r) => reg_to_id_width(r.reg).map(|x| x.1),
            _ => None,
        })
        .unwrap_or(Width::B64);

    match mn {
        Mnemonic::Nop | Mnemonic::Pacibsp | Mnemonic::Autibsp | Mnemonic::Bti => {}
        Mnemonic::Adrp => {
            if let (Some(Operand::Reg(rd)), Some(Operand::Label { offset, pc })) =
                (ops.first(), ops.get(1))
            {
                let page = pc.target(va, *offset, 64);
                if let Some((id, _, _)) = reg_to_id_width(rd.reg) {
                    if id < 31 {
                        adrp_pages[id as usize] = Some(page);
                    }
                    insns.push(LowInsn {
                        addr: va,
                        kind: LowInsnKind::Assign {
                            dst: id,
                            expr: LowExpr::GlobalAddr(page),
                        },
                    });
                }
            }
        }
        Mnemonic::Adr => {
            if let (Some(Operand::Reg(_)), Some(Operand::Label { offset, pc })) =
                (ops.first(), ops.get(1))
            {
                let target = pc.target(va, *offset, 64);
                emit_assign(
                    ops.first(),
                    LowExpr::GlobalAddr(target),
                    va,
                    adrp_pages,
                    insns,
                );
            }
        }
        // Core 128-bit NEON vector instructions
        Mnemonic::Movi => {
            if let (Some(Operand::Reg(rd)), Some(imm_op)) = (ops.first(), ops.get(1))
                && let Some((rd_id, rw, _)) = reg_to_id_width(rd.reg)
            {
                let (elem, lanes) = vec_arrangement(rd).unwrap_or_else(|| {
                    if rw == Width::B64 {
                        (Width::B64, 1)
                    } else {
                        (Width::B32, 4)
                    }
                });
                let val_expr = read_op_expr(imm_op, elem);
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Assign {
                        dst: rd_id,
                        expr: LowExpr::VecSplat {
                            val: Box::new(val_expr),
                            elem,
                            lanes,
                        },
                    },
                });
            }
        }
        Mnemonic::Dup => {
            if let (Some(Operand::Reg(rd)), Some(Operand::Reg(rn))) = (ops.first(), ops.get(1))
                && let Some((rd_id, _, _)) = reg_to_id_width(rd.reg)
                && let Some((elem, lanes)) = vec_arrangement(rd)
            {
                let src_expr = if let Some(lane) = rn.index {
                    let rn_id = reg_to_id_width(rn.reg).map(|x| x.0).unwrap_or(REG_VEC_BASE);
                    let src_elem = rn
                        .arrangement
                        .map(|a| elem_width_to_width(a.element_width()))
                        .unwrap_or(elem);
                    LowExpr::VecExtractLane {
                        vec: Box::new(LowExpr::Reg(rn_id, Width::B128)),
                        lane: lane as u8,
                        elem: src_elem,
                    }
                } else {
                    read_reg_expr(rn, Some(elem))
                };
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Assign {
                        dst: rd_id,
                        expr: LowExpr::VecSplat {
                            val: Box::new(src_expr),
                            elem,
                            lanes,
                        },
                    },
                });
            }
        }
        Mnemonic::Addv => {
            if let (Some(Operand::Reg(rd)), Some(Operand::Reg(rn))) = (ops.first(), ops.get(1))
                && let Some((rd_id, _, _)) = reg_to_id_width(rd.reg)
                && let Some((rn_id, _, _)) = reg_to_id_width(rn.reg)
                && let Some((elem, lanes)) = vec_arrangement(rn)
            {
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Assign {
                        dst: rd_id,
                        expr: LowExpr::VecReduceAdd {
                            vec: Box::new(LowExpr::Reg(rn_id, Width::B128)),
                            elem,
                            lanes,
                        },
                    },
                });
            }
        }
        Mnemonic::Uzp1 => {
            if let (Some(Operand::Reg(rd)), Some(Operand::Reg(rn)), Some(Operand::Reg(rm))) =
                (ops.first(), ops.get(1), ops.get(2))
                && let Some((rd_id, _, _)) = reg_to_id_width(rd.reg)
                && let Some((rn_id, _, _)) = reg_to_id_width(rn.reg)
                && let Some((rm_id, _, _)) = reg_to_id_width(rm.reg)
                && let Some((elem, lanes)) = vec_arrangement(rd)
            {
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Assign {
                        dst: rd_id,
                        expr: LowExpr::VecUzp1 {
                            lhs: Box::new(LowExpr::Reg(rn_id, Width::B128)),
                            rhs: Box::new(LowExpr::Reg(rm_id, Width::B128)),
                            elem,
                            lanes,
                        },
                    },
                });
            }
        }
        Mnemonic::Uzp2 => {
            if let (Some(Operand::Reg(rd)), Some(Operand::Reg(rn)), Some(Operand::Reg(rm))) =
                (ops.first(), ops.get(1), ops.get(2))
                && let Some((rd_id, _, _)) = reg_to_id_width(rd.reg)
                && let Some((rn_id, _, _)) = reg_to_id_width(rn.reg)
                && let Some((rm_id, _, _)) = reg_to_id_width(rm.reg)
                && let Some((elem, lanes)) = vec_arrangement(rd)
            {
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Assign {
                        dst: rd_id,
                        expr: LowExpr::VecUzp2 {
                            lhs: Box::new(LowExpr::Reg(rn_id, Width::B128)),
                            rhs: Box::new(LowExpr::Reg(rm_id, Width::B128)),
                            elem,
                            lanes,
                        },
                    },
                });
            }
        }
        Mnemonic::Cnt => {
            if let (Some(Operand::Reg(rd)), Some(Operand::Reg(rn))) = (ops.first(), ops.get(1))
                && let Some((rd_id, _, _)) = reg_to_id_width(rd.reg)
                && let Some((rn_id, _, _)) = reg_to_id_width(rn.reg)
            {
                let ext = LowExpr::VecExtractLane {
                    vec: Box::new(LowExpr::Reg(rn_id, Width::B128)),
                    lane: 0,
                    elem: Width::B64,
                };
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Assign {
                        dst: rd_id,
                        expr: LowExpr::UnaryOp(UnKind::Popcount, Box::new(ext), Width::B64),
                    },
                });
            }
        }
        Mnemonic::Sxtl | Mnemonic::Uxtl => {
            if let (Some(Operand::Reg(rd)), Some(Operand::Reg(rn))) = (ops.first(), ops.get(1))
                && let Some((rd_id, _, _)) = reg_to_id_width(rd.reg)
                && let Some((rn_id, _, _)) = reg_to_id_width(rn.reg)
                && let Some((dst_elem, dst_lanes)) = vec_arrangement(rd)
            {
                let src_elem = vec_arrangement(rn)
                    .map(|(e, _)| e)
                    .unwrap_or(match dst_elem {
                        Width::B64 => Width::B32,
                        Width::B32 => Width::B16,
                        _ => Width::B8,
                    });
                let ext = LowExpr::VecExtractLane {
                    vec: Box::new(LowExpr::Reg(rn_id, Width::B128)),
                    lane: 0,
                    elem: src_elem,
                };
                let uk = if mn == Mnemonic::Sxtl {
                    UnKind::Sext
                } else {
                    UnKind::Zext
                };
                let widened = LowExpr::UnaryOp(uk, Box::new(ext), dst_elem);
                let zvec = LowExpr::VecSplat {
                    val: Box::new(LowExpr::Const(0, dst_elem)),
                    elem: dst_elem,
                    lanes: dst_lanes,
                };
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Assign {
                        dst: rd_id,
                        expr: LowExpr::VecInsertLane {
                            vec: Box::new(zvec),
                            val: Box::new(widened),
                            lane: 0,
                            elem: dst_elem,
                            lanes: dst_lanes,
                        },
                    },
                });
            }
        }
        Mnemonic::Udot | Mnemonic::Sdot => {
            if let (Some(Operand::Reg(rd)), Some(Operand::Reg(rn)), Some(Operand::Reg(rm))) =
                (ops.first(), ops.get(1), ops.get(2))
                && let Some((rd_id, _, _)) = reg_to_id_width(rd.reg)
                && let Some((rn_id, _, _)) = reg_to_id_width(rn.reg)
                && let Some((rm_id, _, _)) = reg_to_id_width(rm.reg)
            {
                let lanes = vec_arrangement(rd).map(|(_, l)| l).unwrap_or(4);
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Assign {
                        dst: rd_id,
                        expr: LowExpr::VecDot {
                            acc: Box::new(LowExpr::Reg(rd_id, Width::B128)),
                            lhs: Box::new(LowExpr::Reg(rn_id, Width::B128)),
                            rhs: Box::new(LowExpr::Reg(rm_id, Width::B128)),
                            signed: mn == Mnemonic::Sdot,
                            lanes,
                        },
                    },
                });
            }
        }
        Mnemonic::Ld2 => {
            if let (Some(Operand::List(list)), Some(Operand::Mem(m))) = (ops.first(), ops.get(1))
                && list.len >= 2
                && let (Some((r1_id, _, _)), Some((r2_id, _, _))) =
                    (reg_to_id_width(list.regs[0]), reg_to_id_width(list.regs[1]))
            {
                let (elem, lanes) = list
                    .arrangement
                    .map(|a| {
                        (
                            elem_width_to_width(a.element_width()),
                            a.lanes().unwrap_or(16),
                        )
                    })
                    .unwrap_or((Width::B8, 16));
                let total_bytes = 2 * elem.bytes() * u32::from(lanes);
                let (addr_expr, _, wb) = lift_mem_addr(m, adrp_pages);
                if m.writeback == Writeback::Pre
                    && let Some((base_id, off)) = wb
                {
                    emit_mem_writeback(va, base_id, off, frame, insns);
                }
                let base1 = if accesses_base_reg(m, wb) {
                    LowExpr::Reg(
                        reg_to_id_width(m.base).map(|x| x.0).unwrap_or(ARM64_SP),
                        Width::B64,
                    )
                } else {
                    addr_expr
                };
                let lo = LowExpr::Load(Box::new(base1.clone()), Width::B128);
                let uzp_lanes = ((128 / elem.bits()).max(1)) as u8;
                let hi = if total_bytes > 16 {
                    let base2 = LowExpr::BinOp(
                        BinKind::Add,
                        Box::new(base1),
                        Box::new(LowExpr::Const(16, Width::B64)),
                        Width::B64,
                    );
                    LowExpr::Load(Box::new(base2), Width::B128)
                } else {
                    LowExpr::VecSplat {
                        val: Box::new(LowExpr::Const(0, elem)),
                        elem,
                        lanes: uzp_lanes,
                    }
                };
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Assign {
                        dst: r1_id,
                        expr: LowExpr::VecUzp1 {
                            lhs: Box::new(lo.clone()),
                            rhs: Box::new(hi.clone()),
                            elem,
                            lanes: uzp_lanes,
                        },
                    },
                });
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Assign {
                        dst: r2_id,
                        expr: LowExpr::VecUzp2 {
                            lhs: Box::new(lo),
                            rhs: Box::new(hi),
                            elem,
                            lanes: uzp_lanes,
                        },
                    },
                });
                if m.writeback == Writeback::Post
                    && let Some((base_id, off)) = wb
                {
                    emit_mem_writeback(va, base_id, off, frame, insns);
                }
            }
        }
        Mnemonic::Fadd | Mnemonic::Fsub | Mnemonic::Fmul | Mnemonic::Fdiv => {
            if let (Some(Operand::Reg(rd)), Some(Operand::Reg(rn)), Some(Operand::Reg(rm))) =
                (ops.first(), ops.get(1), ops.get(2))
                && let Some((elem, lanes)) = vec_arrangement(rd)
                && let (Some((rd_id, _, _)), Some((rn_id, _, _)), Some((rm_id, _, _))) = (
                    reg_to_id_width(rd.reg),
                    reg_to_id_width(rn.reg),
                    reg_to_id_width(rm.reg),
                )
            {
                let kind = match mn {
                    Mnemonic::Fadd => BinKind::FAdd,
                    Mnemonic::Fsub => BinKind::FSub,
                    Mnemonic::Fmul => BinKind::FMul,
                    Mnemonic::Fdiv => BinKind::FDiv,
                    _ => unreachable!(),
                };
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Assign {
                        dst: rd_id,
                        expr: LowExpr::VecBinOp {
                            kind,
                            lhs: Box::new(LowExpr::Reg(rn_id, Width::B128)),
                            rhs: Box::new(LowExpr::Reg(rm_id, Width::B128)),
                            elem,
                            lanes,
                        },
                    },
                });
                return;
            }
            if let (Some(a), Some(b)) = (ops.get(1), ops.get(2)) {
                let kind = match mn {
                    Mnemonic::Fadd => BinKind::FAdd,
                    Mnemonic::Fsub => BinKind::FSub,
                    Mnemonic::Fmul => BinKind::FMul,
                    Mnemonic::Fdiv => BinKind::FDiv,
                    _ => unreachable!(),
                };
                let expr = LowExpr::BinOp(
                    kind,
                    Box::new(read_op_expr(a, dst_w)),
                    Box::new(read_op_expr(b, dst_w)),
                    dst_w,
                );
                emit_assign(ops.first(), expr, va, adrp_pages, insns);
            }
        }
        Mnemonic::Fmadd | Mnemonic::Fmsub | Mnemonic::Fnmadd | Mnemonic::Fnmsub => {
            if let (Some(a), Some(b), Some(c)) = (ops.get(1), ops.get(2), ops.get(3)) {
                let prod = LowExpr::BinOp(
                    BinKind::FMul,
                    Box::new(read_op_expr(a, dst_w)),
                    Box::new(read_op_expr(b, dst_w)),
                    dst_w,
                );
                let c_expr = read_op_expr(c, dst_w);
                let expr = match mn {
                    Mnemonic::Fmadd => {
                        LowExpr::BinOp(BinKind::FAdd, Box::new(c_expr), Box::new(prod), dst_w)
                    }
                    Mnemonic::Fmsub => {
                        LowExpr::BinOp(BinKind::FSub, Box::new(c_expr), Box::new(prod), dst_w)
                    }
                    Mnemonic::Fnmsub => {
                        LowExpr::BinOp(BinKind::FSub, Box::new(prod), Box::new(c_expr), dst_w)
                    }
                    Mnemonic::Fnmadd => LowExpr::UnaryOp(
                        UnKind::FNeg,
                        Box::new(LowExpr::BinOp(
                            BinKind::FAdd,
                            Box::new(c_expr),
                            Box::new(prod),
                            dst_w,
                        )),
                        dst_w,
                    ),
                    _ => unreachable!(),
                };
                emit_assign(ops.first(), expr, va, adrp_pages, insns);
            }
        }
        Mnemonic::Fneg | Mnemonic::Fabs => {
            if let Some(a) = ops.get(1) {
                let uk = if mn == Mnemonic::Fneg {
                    UnKind::FNeg
                } else {
                    UnKind::FAbs
                };
                let expr = LowExpr::UnaryOp(uk, Box::new(read_op_expr(a, dst_w)), dst_w);
                emit_assign(ops.first(), expr, va, adrp_pages, insns);
            }
        }
        Mnemonic::Scvtf | Mnemonic::Ucvtf => {
            if let Some(Operand::Reg(rn)) = ops.get(1)
                && let Some((rn_id, rn_w, _)) = reg_to_id_width(rn.reg)
            {
                let uk = if mn == Mnemonic::Scvtf {
                    UnKind::IntToFloat
                } else {
                    UnKind::UintToFloat
                };
                let src_expr = if rn_id >= REG_VEC_BASE {
                    LowExpr::VecExtractLane {
                        vec: Box::new(LowExpr::Reg(rn_id, Width::B128)),
                        lane: 0,
                        elem: rn_w,
                    }
                } else {
                    read_reg_expr(rn, Some(rn_w))
                };
                let expr = LowExpr::UnaryOp(uk, Box::new(src_expr), dst_w);
                emit_assign(ops.first(), expr, va, adrp_pages, insns);
            }
        }
        Mnemonic::Fcvtzs
        | Mnemonic::Fcvtzu
        | Mnemonic::Fcvtns
        | Mnemonic::Fcvtms
        | Mnemonic::Fcvtps
        | Mnemonic::Fcvtas => {
            if let Some(Operand::Reg(rn)) = ops.get(1)
                && let Some((_, rn_w, _)) = reg_to_id_width(rn.reg)
            {
                let uk = if matches!(mn, Mnemonic::Fcvtzu) {
                    UnKind::FloatToUint
                } else {
                    UnKind::FloatToInt
                };
                let expr = LowExpr::UnaryOp(uk, Box::new(read_reg_expr(rn, Some(rn_w))), dst_w);
                emit_assign(ops.first(), expr, va, adrp_pages, insns);
            }
        }
        Mnemonic::Fcvt => {
            if let Some(Operand::Reg(rn)) = ops.get(1)
                && let Some((_, rn_w, _)) = reg_to_id_width(rn.reg)
            {
                let expr = LowExpr::UnaryOp(
                    UnKind::FloatCast,
                    Box::new(read_reg_expr(rn, Some(rn_w))),
                    dst_w,
                );
                emit_assign(ops.first(), expr, va, adrp_pages, insns);
            }
        }
        Mnemonic::Fcmp | Mnemonic::Fcmpe => {
            if let (Some(a), Some(b)) = (ops.first(), ops.get(1)) {
                let w = match a {
                    Operand::Reg(r) => reg_to_id_width(r.reg).map(|x| x.1).unwrap_or(Width::B64),
                    _ => Width::B64,
                };
                let lhs = read_op_expr(a, w);
                let rhs = read_op_expr(b, w);
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::SetFlags(LowFlagOp::FloatCmp {
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                        width: w,
                    }),
                });
            }
        }
        Mnemonic::Fcsel => {
            if let (Some(a), Some(b), Some(Operand::Cond(c))) = (ops.get(1), ops.get(2), ops.get(3))
            {
                let expr = LowExpr::Select {
                    cond: LowCond::Flag(cond_to_pred(*c)),
                    t_val: Box::new(read_op_expr(a, dst_w)),
                    f_val: Box::new(read_op_expr(b, dst_w)),
                    width: dst_w,
                };
                emit_assign(ops.first(), expr, va, adrp_pages, insns);
            }
        }
        Mnemonic::Ins => {
            if let (Some(Operand::Reg(rd)), Some(src_op)) = (ops.first(), ops.get(1))
                && let Some((rd_id, _, _)) = reg_to_id_width(rd.reg)
                && let Some(lane) = rd.index
            {
                let elem = rd
                    .arrangement
                    .map(|a| elem_width_to_width(a.element_width()))
                    .unwrap_or(Width::B32);
                let lanes = (128 / elem.bits()) as u8;
                let val_expr = match src_op {
                    Operand::Reg(rn) if rn.index.is_some() => {
                        let rn_id = reg_to_id_width(rn.reg).map(|x| x.0).unwrap_or(REG_VEC_BASE);
                        LowExpr::VecExtractLane {
                            vec: Box::new(LowExpr::Reg(rn_id, Width::B128)),
                            lane: rn.index.unwrap_or(0) as u8,
                            elem,
                        }
                    }
                    _ => read_op_expr(src_op, elem),
                };
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Assign {
                        dst: rd_id,
                        expr: LowExpr::VecInsertLane {
                            vec: Box::new(LowExpr::Reg(rd_id, Width::B128)),
                            val: Box::new(val_expr),
                            lane: lane as u8,
                            elem,
                            lanes,
                        },
                    },
                });
            }
        }
        Mnemonic::Umov | Mnemonic::Smov => {
            if let (Some(Operand::Reg(_)), Some(Operand::Reg(rn))) = (ops.first(), ops.get(1))
                && let Some((rn_id, _, _)) = reg_to_id_width(rn.reg)
            {
                let elem = rn
                    .arrangement
                    .map(|a| elem_width_to_width(a.element_width()))
                    .unwrap_or(Width::B32);
                let lane = rn.index.unwrap_or(0) as u8;
                let ext = LowExpr::VecExtractLane {
                    vec: Box::new(LowExpr::Reg(rn_id, Width::B128)),
                    lane,
                    elem,
                };
                let expr = if mn == Mnemonic::Smov && elem != dst_w {
                    LowExpr::UnaryOp(UnKind::Sext, Box::new(ext), dst_w)
                } else {
                    ext
                };
                emit_assign(ops.first(), expr, va, adrp_pages, insns);
            }
        }
        Mnemonic::Fmov => {
            if let (Some(Operand::Reg(rd)), Some(Operand::Reg(rn))) = (ops.first(), ops.get(1))
                && let (Some((rd_id, rw_d, is_zr_d)), Some((rn_id, rw_n, is_zr_n))) =
                    (reg_to_id_width(rd.reg), reg_to_id_width(rn.reg))
            {
                if is_zr_d {
                    return;
                }
                if rd_id < REG_VEC_BASE && rn_id >= REG_VEC_BASE {
                    // Vector/FP scalar -> GP (`fmov w8, s0`, `fmov x8, d0`)
                    let ext = LowExpr::VecExtractLane {
                        vec: Box::new(LowExpr::Reg(rn_id, Width::B128)),
                        lane: 0,
                        elem: rw_n,
                    };
                    let expr = if rw_d == Width::B64 && rw_n != Width::B64 {
                        LowExpr::UnaryOp(UnKind::Zext, Box::new(ext), Width::B64)
                    } else {
                        ext
                    };
                    emit_assign(ops.first(), expr, va, adrp_pages, insns);
                } else if rd_id >= REG_VEC_BASE && rn_id < REG_VEC_BASE {
                    // GP -> Vector/FP scalar (`fmov s0, w8`)
                    let val = if is_zr_n {
                        LowExpr::Const(0, rw_d)
                    } else {
                        read_reg_expr(rn, Some(rw_d))
                    };
                    let lanes = (128 / rw_d.bits().max(8)) as u8;
                    let zero_vec = LowExpr::VecSplat {
                        val: Box::new(LowExpr::Const(0, rw_d)),
                        elem: rw_d,
                        lanes,
                    };
                    insns.push(LowInsn {
                        addr: va,
                        kind: LowInsnKind::Assign {
                            dst: rd_id,
                            expr: LowExpr::VecInsertLane {
                                vec: Box::new(zero_vec),
                                val: Box::new(val),
                                lane: 0,
                                elem: rw_d,
                                lanes,
                            },
                        },
                    });
                } else {
                    emit_assign(
                        ops.first(),
                        LowExpr::Reg(rn_id, rw_d),
                        va,
                        adrp_pages,
                        insns,
                    );
                }
            } else if let Some(src) = ops.get(1) {
                let expr = read_op_expr(src, dst_w);
                emit_assign(ops.first(), expr, va, adrp_pages, insns);
            }
        }
        Mnemonic::Mov | Mnemonic::Movz => {
            // Check NEON vector/lane `mov` variants first.
            if let (Some(Operand::Reg(rd)), Some(src_op)) = (ops.first(), ops.get(1))
                && let Some((rd_id, _, _)) = reg_to_id_width(rd.reg)
            {
                if rd_id >= REG_VEC_BASE && rd.index.is_some() {
                    // e.g. `mov.s v0[0], w8`
                    let elem = rd
                        .arrangement
                        .map(|a| elem_width_to_width(a.element_width()))
                        .unwrap_or(Width::B32);
                    let lanes = (128 / elem.bits()) as u8;
                    let lane = rd.index.unwrap_or(0) as u8;
                    let val_expr = match src_op {
                        Operand::Reg(rn) if rn.index.is_some() => {
                            let rn_id =
                                reg_to_id_width(rn.reg).map(|x| x.0).unwrap_or(REG_VEC_BASE);
                            LowExpr::VecExtractLane {
                                vec: Box::new(LowExpr::Reg(rn_id, Width::B128)),
                                lane: rn.index.unwrap_or(0) as u8,
                                elem,
                            }
                        }
                        _ => read_op_expr(src_op, elem),
                    };
                    insns.push(LowInsn {
                        addr: va,
                        kind: LowInsnKind::Assign {
                            dst: rd_id,
                            expr: LowExpr::VecInsertLane {
                                vec: Box::new(LowExpr::Reg(rd_id, Width::B128)),
                                val: Box::new(val_expr),
                                lane,
                                elem,
                                lanes,
                            },
                        },
                    });
                    return;
                }
                if let Operand::Reg(rn) = src_op
                    && rn.index.is_some()
                    && let Some((rn_id, _, _)) = reg_to_id_width(rn.reg)
                {
                    let elem = rn
                        .arrangement
                        .map(|a| elem_width_to_width(a.element_width()))
                        .unwrap_or(dst_w);
                    let ext = LowExpr::VecExtractLane {
                        vec: Box::new(LowExpr::Reg(rn_id, Width::B128)),
                        lane: rn.index.unwrap_or(0) as u8,
                        elem,
                    };
                    emit_assign(ops.first(), ext, va, adrp_pages, insns);
                    return;
                }
                if rd_id >= REG_VEC_BASE
                    && let Operand::Reg(rn) = src_op
                    && let Some((rn_id, _, _)) = reg_to_id_width(rn.reg)
                {
                    insns.push(LowInsn {
                        addr: va,
                        kind: LowInsnKind::Assign {
                            dst: rd_id,
                            expr: LowExpr::Reg(rn_id, Width::B128),
                        },
                    });
                    return;
                }
            }
            if let Some(src) = ops.get(1) {
                let expr = read_op_expr(src, dst_w);
                emit_assign(ops.first(), expr, va, adrp_pages, insns);
            }
        }
        Mnemonic::Movn => {
            if let Some(src) = ops.get(1) {
                let raw = match read_op_expr(src, dst_w) {
                    LowExpr::Const(v, w) => LowExpr::Const((!v) & w.mask(), w),
                    other => LowExpr::UnaryOp(UnKind::Not, Box::new(other), dst_w),
                };
                emit_assign(ops.first(), raw, va, adrp_pages, insns);
            }
        }
        Mnemonic::Movk => {
            if let (Some(Operand::Reg(rd)), Some(Operand::Imm { value, modifier })) =
                (ops.first(), ops.get(1))
                && let Some((id, _, _)) = reg_to_id_width(rd.reg)
            {
                let shift = modifier.and_then(|m| m.amount).unwrap_or(0);
                let mask = !(0xffffu64 << shift);
                let base_64 = LowExpr::Reg(id, Width::B64);
                let cleared = LowExpr::BinOp(
                    BinKind::And,
                    Box::new(base_64),
                    Box::new(LowExpr::Const(mask, Width::B64)),
                    Width::B64,
                );
                let inserted = LowExpr::Const((*value as u64) << shift, Width::B64);
                let comb = LowExpr::BinOp(
                    BinKind::Or,
                    Box::new(cleared),
                    Box::new(inserted),
                    Width::B64,
                );
                let final_expr = if dst_w == Width::B32 {
                    LowExpr::UnaryOp(
                        UnKind::Zext,
                        Box::new(LowExpr::BitSlice {
                            base: Box::new(comb),
                            lsb: 0,
                            width: Width::B32,
                        }),
                        Width::B64,
                    )
                } else {
                    comb
                };
                if id < 31 {
                    adrp_pages[id as usize] = None;
                }
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Assign {
                        dst: id,
                        expr: final_expr,
                    },
                });
            }
        }
        Mnemonic::Sxtw | Mnemonic::Sxth | Mnemonic::Sxtb => {
            if let Some(src) = ops.get(1) {
                let sw = match mn {
                    Mnemonic::Sxtb => Width::B8,
                    Mnemonic::Sxth => Width::B16,
                    _ => Width::B32,
                };
                let e = LowExpr::UnaryOp(UnKind::Sext, Box::new(read_op_expr(src, sw)), dst_w);
                emit_assign(ops.first(), e, va, adrp_pages, insns);
            }
        }
        Mnemonic::Uxtw | Mnemonic::Uxth | Mnemonic::Uxtb => {
            if let Some(src) = ops.get(1) {
                let sw = match mn {
                    Mnemonic::Uxtb => Width::B8,
                    Mnemonic::Uxth => Width::B16,
                    _ => Width::B32,
                };
                let e = LowExpr::UnaryOp(UnKind::Zext, Box::new(read_op_expr(src, sw)), dst_w);
                emit_assign(ops.first(), e, va, adrp_pages, insns);
            }
        }
        Mnemonic::Ubfiz
        | Mnemonic::Ubfm
        | Mnemonic::Ubfx
        | Mnemonic::Sbfiz
        | Mnemonic::Sbfm
        | Mnemonic::Sbfx => {
            if let (
                Some(src),
                Some(Operand::Imm { value: imm1, .. }),
                Some(Operand::Imm { value: imm2, .. }),
            ) = (ops.get(1), ops.get(2), ops.get(3))
            {
                let is_signed = matches!(mn, Mnemonic::Sbfiz | Mnemonic::Sbfm | Mnemonic::Sbfx);
                let src_base = read_op_expr(src, dst_w);
                let w_bits = dst_w.bits() as i64;
                // The signed forms: where the field lands in the result, its width, and whether
                // it is inserted there (`sbfiz`) or extracted to bit 0 (`sbfx`).
                let signed_field = match mn {
                    Mnemonic::Sbfiz => Some((*imm1, *imm2, true)),
                    Mnemonic::Sbfx => Some((*imm1, *imm2, false)),
                    Mnemonic::Sbfm if *imm2 >= *imm1 => Some((*imm1, *imm2 - *imm1 + 1, false)),
                    Mnemonic::Sbfm => Some((w_bits - *imm1, *imm2 + 1, true)),
                    _ => None,
                }
                .filter(|&(pos, field, _)| field > 0 && pos >= 0 && pos + field <= w_bits);
                if let Some((pos, field, insert)) = signed_field {
                    let expr = signed_bitfield(src_base, pos, field, insert, dst_w);
                    emit_assign(ops.first(), expr, va, adrp_pages, insns);
                    return;
                }
                let expr = match mn {
                    Mnemonic::Ubfiz | Mnemonic::Sbfiz => {
                        let lsb = *imm1 as u64;
                        let width_bits = *imm2;
                        let mask = if width_bits >= 64 {
                            u64::MAX
                        } else {
                            (1u64 << width_bits) - 1
                        };
                        let masked = if width_bits < w_bits {
                            LowExpr::BinOp(
                                BinKind::And,
                                Box::new(src_base),
                                Box::new(LowExpr::Const(mask, dst_w)),
                                dst_w,
                            )
                        } else {
                            src_base
                        };
                        if lsb > 0 {
                            LowExpr::BinOp(
                                BinKind::Shl,
                                Box::new(masked),
                                Box::new(LowExpr::Const(lsb, dst_w)),
                                dst_w,
                            )
                        } else {
                            masked
                        }
                    }
                    Mnemonic::Ubfx | Mnemonic::Sbfx => {
                        let lsb = *imm1 as u64;
                        let width_bits = *imm2;
                        let shifted = if lsb > 0 {
                            LowExpr::BinOp(
                                BinKind::Lshr,
                                Box::new(src_base),
                                Box::new(LowExpr::Const(lsb, dst_w)),
                                dst_w,
                            )
                        } else {
                            src_base
                        };
                        if width_bits < w_bits {
                            let mask = (1u64 << width_bits) - 1;
                            let masked = LowExpr::BinOp(
                                BinKind::And,
                                Box::new(shifted),
                                Box::new(LowExpr::Const(mask, dst_w)),
                                dst_w,
                            );
                            if is_signed {
                                LowExpr::UnaryOp(UnKind::Sext, Box::new(masked), dst_w)
                            } else {
                                masked
                            }
                        } else {
                            shifted
                        }
                    }
                    _ => {
                        let immr = *imm1;
                        let imms = *imm2;
                        if imms >= immr {
                            let width_bits = imms - immr + 1;
                            let shifted = if immr > 0 {
                                LowExpr::BinOp(
                                    BinKind::Lshr,
                                    Box::new(src_base),
                                    Box::new(LowExpr::Const(immr as u64, dst_w)),
                                    dst_w,
                                )
                            } else {
                                src_base
                            };
                            if width_bits < w_bits {
                                LowExpr::BinOp(
                                    BinKind::And,
                                    Box::new(shifted),
                                    Box::new(LowExpr::Const((1u64 << width_bits) - 1, dst_w)),
                                    dst_w,
                                )
                            } else {
                                shifted
                            }
                        } else {
                            let shift = (w_bits - immr) as u64;
                            LowExpr::BinOp(
                                BinKind::Shl,
                                Box::new(src_base),
                                Box::new(LowExpr::Const(shift, dst_w)),
                                dst_w,
                            )
                        }
                    }
                };
                emit_assign(ops.first(), expr, va, adrp_pages, insns);
            }
        }
        Mnemonic::Add | Mnemonic::Adds => {
            // Vector ADD (`add.4s v0, v4, v0`, `add.2d v0, v0, v6`, `add.2s v0, v0, v1`)
            if let (Some(Operand::Reg(rd)), Some(Operand::Reg(rn)), Some(Operand::Reg(rm))) =
                (ops.first(), ops.get(1), ops.get(2))
                && let Some((elem, lanes)) = vec_arrangement(rd)
                && let (Some((rd_id, _, _)), Some((rn_id, _, _)), Some((rm_id, _, _))) = (
                    reg_to_id_width(rd.reg),
                    reg_to_id_width(rn.reg),
                    reg_to_id_width(rm.reg),
                )
            {
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Assign {
                        dst: rd_id,
                        expr: LowExpr::VecBinOp {
                            kind: BinKind::Add,
                            lhs: Box::new(LowExpr::Reg(rn_id, Width::B128)),
                            rhs: Box::new(LowExpr::Reg(rm_id, Width::B128)),
                            elem,
                            lanes,
                        },
                    },
                });
                return;
            }

            if mn == Mnemonic::Add
                && let (
                    Some(Operand::Reg(rd)),
                    Some(Operand::Reg(rn)),
                    Some(Operand::Imm { value, modifier }),
                ) = (ops.first(), ops.get(1), ops.get(2))
            {
                if reg_to_id_width(rd.reg).is_some_and(|(id, _, _)| id == ARM64_SP)
                    && reg_to_id_width(rn.reg).is_some_and(|(id, _, _)| id == ARM64_SP)
                {
                    let shift = modifier.and_then(|m| m.amount).unwrap_or(0);
                    frame.adjust_sp(value.wrapping_shl(shift));
                }
                let rni = rn.reg.num() as usize;
                if rni < 31
                    && let Some(page) = adrp_pages[rni]
                {
                    let shift = modifier.and_then(|m| m.amount).unwrap_or(0);
                    let target = page.wrapping_add_signed(value.wrapping_shl(shift));
                    if let Some((rdi, _, _)) = reg_to_id_width(rd.reg) {
                        if rdi < 31 {
                            adrp_pages[rdi as usize] = None;
                        }
                        insns.push(LowInsn {
                            addr: va,
                            kind: LowInsnKind::Assign {
                                dst: rdi,
                                expr: LowExpr::GlobalAddr(target),
                            },
                        });
                        return;
                    }
                }
            }

            if let (Some(a), Some(b)) = (ops.get(1), ops.get(2)) {
                let lhs = read_op_expr(a, dst_w);
                let rhs = read_op_expr(b, dst_w);
                let expr = match (a, b) {
                    (Operand::Reg(ra), Operand::Reg(rb))
                        if ra.reg.num() == rb.reg.num()
                            && rb.modifier.is_some_and(|m| m.kind == ModifierKind::Lsl) =>
                    {
                        let shift = rb.modifier.and_then(|m| m.amount).unwrap_or(0);
                        let mul_k = 1u64 + (1u64 << shift);
                        LowExpr::BinOp(
                            BinKind::Mul,
                            Box::new(read_reg_expr(ra, Some(dst_w))),
                            Box::new(LowExpr::Const(mul_k, dst_w)),
                            dst_w,
                        )
                    }
                    _ => LowExpr::BinOp(
                        BinKind::Add,
                        Box::new(lhs.clone()),
                        Box::new(rhs.clone()),
                        dst_w,
                    ),
                };
                let res_reg = emit_assign(ops.first(), expr, va, adrp_pages, insns);
                if mn == Mnemonic::Adds {
                    insns.push(LowInsn {
                        addr: va,
                        kind: LowInsnKind::SetFlags(LowFlagOp::Add {
                            lhs: Box::new(lhs),
                            rhs: Box::new(rhs),
                            width: dst_w,
                            res_reg,
                        }),
                    });
                }
            }
        }
        Mnemonic::Sub | Mnemonic::Subs => {
            if let (Some(Operand::Reg(rd)), Some(Operand::Reg(rn)), Some(Operand::Reg(rm))) =
                (ops.first(), ops.get(1), ops.get(2))
                && let Some((elem, lanes)) = vec_arrangement(rd)
                && let (Some((rd_id, _, _)), Some((rn_id, _, _)), Some((rm_id, _, _))) = (
                    reg_to_id_width(rd.reg),
                    reg_to_id_width(rn.reg),
                    reg_to_id_width(rm.reg),
                )
            {
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Assign {
                        dst: rd_id,
                        expr: LowExpr::VecBinOp {
                            kind: BinKind::Sub,
                            lhs: Box::new(LowExpr::Reg(rn_id, Width::B128)),
                            rhs: Box::new(LowExpr::Reg(rm_id, Width::B128)),
                            elem,
                            lanes,
                        },
                    },
                });
                return;
            }
            if mn == Mnemonic::Sub
                && let (
                    Some(Operand::Reg(rd)),
                    Some(Operand::Reg(rn)),
                    Some(Operand::Imm { value, modifier }),
                ) = (ops.first(), ops.get(1), ops.get(2))
                && reg_to_id_width(rd.reg).is_some_and(|(id, _, _)| id == ARM64_SP)
                && reg_to_id_width(rn.reg).is_some_and(|(id, _, _)| id == ARM64_SP)
            {
                let shift = modifier.and_then(|m| m.amount).unwrap_or(0);
                frame.adjust_sp(-value.wrapping_shl(shift));
            }

            if let (Some(a), Some(b)) = (ops.get(1), ops.get(2)) {
                let lhs = read_op_expr(a, dst_w);
                let rhs = read_op_expr(b, dst_w);
                let expr = LowExpr::BinOp(
                    BinKind::Sub,
                    Box::new(lhs.clone()),
                    Box::new(rhs.clone()),
                    dst_w,
                );
                let res_reg = emit_assign(ops.first(), expr, va, adrp_pages, insns);
                if mn == Mnemonic::Subs {
                    insns.push(LowInsn {
                        addr: va,
                        kind: LowInsnKind::SetFlags(LowFlagOp::Sub {
                            lhs: Box::new(lhs),
                            rhs: Box::new(rhs),
                            width: dst_w,
                            res_reg,
                        }),
                    });
                }
            }
        }
        Mnemonic::Neg | Mnemonic::Negs => {
            if let Some(a) = ops.get(1) {
                let rhs = read_op_expr(a, dst_w);
                let res_reg = emit_assign(
                    ops.first(),
                    LowExpr::UnaryOp(UnKind::Neg, Box::new(rhs.clone()), dst_w),
                    va,
                    adrp_pages,
                    insns,
                );
                if mn == Mnemonic::Negs {
                    insns.push(LowInsn {
                        addr: va,
                        kind: LowInsnKind::SetFlags(LowFlagOp::Sub {
                            lhs: Box::new(LowExpr::Const(0, dst_w)),
                            rhs: Box::new(rhs),
                            width: dst_w,
                            res_reg,
                        }),
                    });
                }
            }
        }
        Mnemonic::Mul => {
            if let (Some(Operand::Reg(rd)), Some(Operand::Reg(rn)), Some(Operand::Reg(rm))) =
                (ops.first(), ops.get(1), ops.get(2))
                && let Some((elem, lanes)) = vec_arrangement(rd)
                && let (Some((rd_id, _, _)), Some((rn_id, _, _)), Some((rm_id, _, _))) = (
                    reg_to_id_width(rd.reg),
                    reg_to_id_width(rn.reg),
                    reg_to_id_width(rm.reg),
                )
            {
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Assign {
                        dst: rd_id,
                        expr: LowExpr::VecBinOp {
                            kind: BinKind::Mul,
                            lhs: Box::new(LowExpr::Reg(rn_id, Width::B128)),
                            rhs: Box::new(LowExpr::Reg(rm_id, Width::B128)),
                            elem,
                            lanes,
                        },
                    },
                });
                return;
            }
            if let (Some(a), Some(b)) = (ops.get(1), ops.get(2)) {
                let expr = LowExpr::BinOp(
                    BinKind::Mul,
                    Box::new(read_op_expr(a, dst_w)),
                    Box::new(read_op_expr(b, dst_w)),
                    dst_w,
                );
                emit_assign(ops.first(), expr, va, adrp_pages, insns);
            }
        }
        Mnemonic::Smull | Mnemonic::Umull => {
            if let (Some(a), Some(b)) = (ops.get(1), ops.get(2)) {
                let uk = if mn == Mnemonic::Smull {
                    UnKind::Sext
                } else {
                    UnKind::Zext
                };
                let lhs = LowExpr::UnaryOp(uk, Box::new(read_op_expr(a, Width::B32)), Width::B64);
                let rhs = LowExpr::UnaryOp(uk, Box::new(read_op_expr(b, Width::B32)), Width::B64);
                let expr = LowExpr::BinOp(BinKind::Mul, Box::new(lhs), Box::new(rhs), Width::B64);
                emit_assign(ops.first(), expr, va, adrp_pages, insns);
            }
        }
        Mnemonic::Umulh | Mnemonic::Smulh => {
            if let (Some(a), Some(b)) = (ops.get(1), ops.get(2)) {
                let kind = if mn == Mnemonic::Smulh {
                    BinKind::SMulHi
                } else {
                    BinKind::UMulHi
                };
                let expr = LowExpr::BinOp(
                    kind,
                    Box::new(read_op_expr(a, Width::B64)),
                    Box::new(read_op_expr(b, Width::B64)),
                    Width::B64,
                );
                emit_assign(ops.first(), expr, va, adrp_pages, insns);
            }
        }
        Mnemonic::Madd => {
            if let (Some(a), Some(b), Some(c)) = (ops.get(1), ops.get(2), ops.get(3)) {
                let prod = LowExpr::BinOp(
                    BinKind::Mul,
                    Box::new(read_op_expr(a, dst_w)),
                    Box::new(read_op_expr(b, dst_w)),
                    dst_w,
                );
                let expr = LowExpr::BinOp(
                    BinKind::Add,
                    Box::new(read_op_expr(c, dst_w)),
                    Box::new(prod),
                    dst_w,
                );
                emit_assign(ops.first(), expr, va, adrp_pages, insns);
            }
        }
        Mnemonic::Msub => {
            if let (Some(a), Some(b), Some(c)) = (ops.get(1), ops.get(2), ops.get(3)) {
                let prod = LowExpr::BinOp(
                    BinKind::Mul,
                    Box::new(read_op_expr(a, dst_w)),
                    Box::new(read_op_expr(b, dst_w)),
                    dst_w,
                );
                let expr = LowExpr::BinOp(
                    BinKind::Sub,
                    Box::new(read_op_expr(c, dst_w)),
                    Box::new(prod),
                    dst_w,
                );
                emit_assign(ops.first(), expr, va, adrp_pages, insns);
            }
        }
        Mnemonic::Sdiv | Mnemonic::Udiv => {
            if let (Some(a), Some(b)) = (ops.get(1), ops.get(2)) {
                let kind = if mn == Mnemonic::Sdiv {
                    BinKind::SDiv
                } else {
                    BinKind::UDiv
                };
                let expr = LowExpr::BinOp(
                    kind,
                    Box::new(read_op_expr(a, dst_w)),
                    Box::new(read_op_expr(b, dst_w)),
                    dst_w,
                );
                emit_assign(ops.first(), expr, va, adrp_pages, insns);
            }
        }
        Mnemonic::And
        | Mnemonic::Ands
        | Mnemonic::Orr
        | Mnemonic::Eor
        | Mnemonic::Bic
        | Mnemonic::Bics
        | Mnemonic::Orn
        | Mnemonic::Eon
        | Mnemonic::Lsl
        | Mnemonic::Lsr
        | Mnemonic::Asr => {
            if let (Some(Operand::Reg(rd)), Some(Operand::Reg(rn)), Some(Operand::Reg(rm))) =
                (ops.first(), ops.get(1), ops.get(2))
                && matches!(mn, Mnemonic::And | Mnemonic::Orr | Mnemonic::Eor)
                && let Some((elem, lanes)) = vec_arrangement(rd)
                && let (Some((rd_id, _, _)), Some((rn_id, _, _)), Some((rm_id, _, _))) = (
                    reg_to_id_width(rd.reg),
                    reg_to_id_width(rn.reg),
                    reg_to_id_width(rm.reg),
                )
            {
                let kind = match mn {
                    Mnemonic::And => BinKind::And,
                    Mnemonic::Orr => BinKind::Or,
                    Mnemonic::Eor => BinKind::Xor,
                    _ => unreachable!(),
                };
                let expr = if mn == Mnemonic::Orr && rn_id == rm_id {
                    LowExpr::Reg(rn_id, Width::B128)
                } else {
                    LowExpr::VecBinOp {
                        kind,
                        lhs: Box::new(LowExpr::Reg(rn_id, Width::B128)),
                        rhs: Box::new(LowExpr::Reg(rm_id, Width::B128)),
                        elem,
                        lanes,
                    }
                };
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Assign { dst: rd_id, expr },
                });
                return;
            }
            if let (Some(a), Some(b)) = (ops.get(1), ops.get(2)) {
                let kind = match mn {
                    Mnemonic::And | Mnemonic::Ands | Mnemonic::Bic | Mnemonic::Bics => BinKind::And,
                    Mnemonic::Orr | Mnemonic::Orn => BinKind::Or,
                    Mnemonic::Eor | Mnemonic::Eon => BinKind::Xor,
                    Mnemonic::Lsl => BinKind::Shl,
                    Mnemonic::Lsr => BinKind::Lshr,
                    Mnemonic::Asr => BinKind::Ashr,
                    _ => unreachable!(),
                };
                let lhs = read_op_expr(a, dst_w);
                let raw_rhs = read_op_expr(b, dst_w);
                let rhs = if matches!(
                    mn,
                    Mnemonic::Bic | Mnemonic::Bics | Mnemonic::Orn | Mnemonic::Eon
                ) {
                    LowExpr::UnaryOp(UnKind::Not, Box::new(raw_rhs), dst_w)
                } else {
                    raw_rhs
                };
                let expr =
                    LowExpr::BinOp(kind, Box::new(lhs.clone()), Box::new(rhs.clone()), dst_w);
                let res_reg = emit_assign(ops.first(), expr, va, adrp_pages, insns);
                if matches!(mn, Mnemonic::Ands | Mnemonic::Bics) {
                    insns.push(LowInsn {
                        addr: va,
                        kind: LowInsnKind::SetFlags(LowFlagOp::And {
                            lhs: Box::new(lhs),
                            rhs: Box::new(rhs),
                            width: dst_w,
                            res_reg,
                        }),
                    });
                }
            }
        }
        Mnemonic::Mvn => {
            if let Some(a) = ops.get(1) {
                emit_assign(
                    ops.first(),
                    LowExpr::UnaryOp(UnKind::Not, Box::new(read_op_expr(a, dst_w)), dst_w),
                    va,
                    adrp_pages,
                    insns,
                );
            }
        }
        Mnemonic::Cmp | Mnemonic::Cmn | Mnemonic::Tst => {
            if let (Some(a), Some(b)) = (ops.first(), ops.get(1)) {
                let w = match a {
                    Operand::Reg(r) => reg_to_id_width(r.reg).map(|x| x.1).unwrap_or(Width::B64),
                    _ => Width::B64,
                };
                let lhs = read_op_expr(a, w);
                let rhs = read_op_expr(b, w);
                let fop = match mn {
                    Mnemonic::Cmp => LowFlagOp::Sub {
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                        width: w,
                        res_reg: None,
                    },
                    Mnemonic::Cmn => LowFlagOp::Add {
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                        width: w,
                        res_reg: None,
                    },
                    Mnemonic::Tst => LowFlagOp::And {
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                        width: w,
                        res_reg: None,
                    },
                    _ => unreachable!(),
                };
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::SetFlags(fop),
                });
            }
        }
        Mnemonic::Ccmp | Mnemonic::Ccmn => {
            if let (
                Some(a),
                Some(b),
                Some(Operand::Imm { value: nzcv, .. }),
                Some(Operand::Cond(c)),
            ) = (ops.first(), ops.get(1), ops.get(2), ops.get(3))
            {
                let w = match a {
                    Operand::Reg(r) => reg_to_id_width(r.reg).map(|x| x.1).unwrap_or(Width::B64),
                    _ => Width::B64,
                };
                let lhs = read_op_expr(a, w);
                let rhs = read_op_expr(b, w);
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::SetFlags(LowFlagOp::Ccmp {
                        cond: cond_to_pred(*c),
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                        nzcv: (*nzcv as u8) & 0xf,
                        width: w,
                        is_add: mn == Mnemonic::Ccmn,
                    }),
                });
            }
        }
        Mnemonic::Cset | Mnemonic::Csetm => {
            if let Some(Operand::Cond(c)) = ops.get(1) {
                let t_val = if mn == Mnemonic::Cset {
                    LowExpr::Const(1, dst_w)
                } else {
                    LowExpr::Const(dst_w.mask(), dst_w)
                };
                let expr = LowExpr::Select {
                    cond: LowCond::Flag(cond_to_pred(*c)),
                    t_val: Box::new(t_val),
                    f_val: Box::new(LowExpr::Const(0, dst_w)),
                    width: dst_w,
                };
                emit_assign(ops.first(), expr, va, adrp_pages, insns);
            }
        }
        Mnemonic::Csel | Mnemonic::Csinc | Mnemonic::Csinv | Mnemonic::Csneg => {
            if let (Some(a), Some(b), Some(Operand::Cond(c))) = (ops.get(1), ops.get(2), ops.get(3))
            {
                let t_val = read_op_expr(a, dst_w);
                let f_raw = read_op_expr(b, dst_w);
                let f_val = match mn {
                    Mnemonic::Csel => f_raw,
                    Mnemonic::Csinc => LowExpr::BinOp(
                        BinKind::Add,
                        Box::new(f_raw),
                        Box::new(LowExpr::Const(1, dst_w)),
                        dst_w,
                    ),
                    Mnemonic::Csinv => LowExpr::UnaryOp(UnKind::Not, Box::new(f_raw), dst_w),
                    Mnemonic::Csneg => LowExpr::UnaryOp(UnKind::Neg, Box::new(f_raw), dst_w),
                    _ => unreachable!(),
                };
                let expr = LowExpr::Select {
                    cond: LowCond::Flag(cond_to_pred(*c)),
                    t_val: Box::new(t_val),
                    f_val: Box::new(f_val),
                    width: dst_w,
                };
                emit_assign(ops.first(), expr, va, adrp_pages, insns);
            }
        }
        // `cinc`, `cinv` and `cneg` are `csinc`, `csinv` and `csneg` with one source and the
        // condition inverted: the result is the changed source when the condition holds.
        Mnemonic::Cinc | Mnemonic::Cinv | Mnemonic::Cneg => {
            if let (Some(a), Some(Operand::Cond(c))) = (ops.get(1), ops.get(2)) {
                let src = read_op_expr(a, dst_w);
                let changed = match mn {
                    Mnemonic::Cinc => LowExpr::BinOp(
                        BinKind::Add,
                        Box::new(src.clone()),
                        Box::new(LowExpr::Const(1, dst_w)),
                        dst_w,
                    ),
                    Mnemonic::Cinv => LowExpr::UnaryOp(UnKind::Not, Box::new(src.clone()), dst_w),
                    _ => LowExpr::UnaryOp(UnKind::Neg, Box::new(src.clone()), dst_w),
                };
                let expr = LowExpr::Select {
                    cond: LowCond::Flag(cond_to_pred(*c)),
                    t_val: Box::new(changed),
                    f_val: Box::new(src),
                    width: dst_w,
                };
                emit_assign(ops.first(), expr, va, adrp_pages, insns);
            }
        }
        // Rotate right, with the shifts C has: `(x >> (n & m)) | (x << (-n & m))`, `m` = bits - 1.
        Mnemonic::Ror | Mnemonic::Rorv => {
            if let (Some(a), Some(n)) = (ops.get(1), ops.get(2)) {
                let x = read_op_expr(a, dst_w);
                let amount = read_op_expr(n, dst_w);
                let masked = |e: LowExpr| {
                    LowExpr::BinOp(
                        BinKind::And,
                        Box::new(e),
                        Box::new(LowExpr::Const(u64::from(dst_w.bits()) - 1, dst_w)),
                        dst_w,
                    )
                };
                let right = LowExpr::BinOp(
                    BinKind::Lshr,
                    Box::new(x.clone()),
                    Box::new(masked(amount.clone())),
                    dst_w,
                );
                let left = LowExpr::BinOp(
                    BinKind::Shl,
                    Box::new(x),
                    Box::new(masked(LowExpr::UnaryOp(
                        UnKind::Neg,
                        Box::new(amount),
                        dst_w,
                    ))),
                    dst_w,
                );
                let expr = LowExpr::BinOp(BinKind::Or, Box::new(right), Box::new(left), dst_w);
                emit_assign(ops.first(), expr, va, adrp_pages, insns);
            }
        }
        // Unscaled (`ldur*`) and acquire (`ldar*`, `ldapr*`, `ldapur*`) forms load the same way.
        Mnemonic::Ldr
        | Mnemonic::Ldrb
        | Mnemonic::Ldrh
        | Mnemonic::Ldrsb
        | Mnemonic::Ldrsh
        | Mnemonic::Ldrsw
        | Mnemonic::Ldur
        | Mnemonic::Ldurb
        | Mnemonic::Ldurh
        | Mnemonic::Ldursb
        | Mnemonic::Ldursh
        | Mnemonic::Ldursw
        | Mnemonic::Ldar
        | Mnemonic::Ldarb
        | Mnemonic::Ldarh
        | Mnemonic::Ldapr
        | Mnemonic::Ldaprb
        | Mnemonic::Ldaprh
        | Mnemonic::Ldapur
        | Mnemonic::Ldapurb
        | Mnemonic::Ldapurh
        | Mnemonic::Ldapursb
        | Mnemonic::Ldapursh
        | Mnemonic::Ldapursw => {
            let load_w = match mn {
                Mnemonic::Ldrb
                | Mnemonic::Ldrsb
                | Mnemonic::Ldurb
                | Mnemonic::Ldursb
                | Mnemonic::Ldarb
                | Mnemonic::Ldaprb
                | Mnemonic::Ldapurb
                | Mnemonic::Ldapursb => Width::B8,
                Mnemonic::Ldrh
                | Mnemonic::Ldrsh
                | Mnemonic::Ldurh
                | Mnemonic::Ldursh
                | Mnemonic::Ldarh
                | Mnemonic::Ldaprh
                | Mnemonic::Ldapurh
                | Mnemonic::Ldapursh => Width::B16,
                Mnemonic::Ldrsw | Mnemonic::Ldursw | Mnemonic::Ldapursw => Width::B32,
                _ => dst_w,
            };
            match ops.get(1) {
                Some(Operand::Mem(m)) => {
                    let (addr_expr, _, wb) = lift_mem_addr(m, adrp_pages);
                    if m.writeback == Writeback::Pre
                        && let Some((base_id, off)) = wb
                    {
                        emit_mem_writeback(va, base_id, off, frame, insns);
                    }
                    let access_addr = if accesses_base_reg(m, wb) {
                        LowExpr::Reg(
                            reg_to_id_width(m.base).map(|x| x.0).unwrap_or(ARM64_SP),
                            Width::B64,
                        )
                    } else {
                        addr_expr
                    };
                    let mut load_expr = LowExpr::Load(Box::new(access_addr), load_w);
                    if matches!(
                        mn,
                        Mnemonic::Ldrsw
                            | Mnemonic::Ldrsb
                            | Mnemonic::Ldrsh
                            | Mnemonic::Ldursw
                            | Mnemonic::Ldursb
                            | Mnemonic::Ldursh
                            | Mnemonic::Ldapursw
                            | Mnemonic::Ldapursb
                            | Mnemonic::Ldapursh
                    ) && dst_w != load_w
                    {
                        load_expr = LowExpr::UnaryOp(UnKind::Sext, Box::new(load_expr), dst_w);
                    }
                    emit_assign(ops.first(), load_expr, va, adrp_pages, insns);
                    if m.writeback == Writeback::Post
                        && let Some((base_id, off)) = wb
                    {
                        emit_mem_writeback(va, base_id, off, frame, insns);
                    }
                }
                Some(Operand::Label { offset, pc }) => {
                    let target = pc.target(va, *offset, 64);
                    let expr = LowExpr::Load(Box::new(LowExpr::GlobalAddr(target)), load_w);
                    emit_assign(ops.first(), expr, va, adrp_pages, insns);
                }
                _ => {}
            }
        }
        Mnemonic::Ldp | Mnemonic::Ldpsw => {
            if let (Some(r1), Some(r2), Some(Operand::Mem(m))) =
                (ops.first(), ops.get(1), ops.get(2))
            {
                let load_w = if mn == Mnemonic::Ldpsw {
                    Width::B32
                } else {
                    dst_w
                };
                let step = load_w.bytes() as i64;
                let (addr_expr, _, wb) = lift_mem_addr(m, adrp_pages);
                if m.writeback == Writeback::Pre
                    && let Some((base_id, off)) = wb
                {
                    emit_mem_writeback(va, base_id, off, frame, insns);
                }
                let base1 = if accesses_base_reg(m, wb) {
                    LowExpr::Reg(
                        reg_to_id_width(m.base).map(|x| x.0).unwrap_or(ARM64_SP),
                        Width::B64,
                    )
                } else {
                    addr_expr
                };
                let base2 = LowExpr::BinOp(
                    BinKind::Add,
                    Box::new(base1.clone()),
                    Box::new(LowExpr::Const(step as u64, Width::B64)),
                    Width::B64,
                );
                let mut l1 = LowExpr::Load(Box::new(base1), load_w);
                let mut l2 = LowExpr::Load(Box::new(base2), load_w);
                if mn == Mnemonic::Ldpsw {
                    l1 = LowExpr::UnaryOp(UnKind::Sext, Box::new(l1), Width::B64);
                    l2 = LowExpr::UnaryOp(UnKind::Sext, Box::new(l2), Width::B64);
                }
                emit_assign(Some(r1), l1, va, adrp_pages, insns);
                emit_assign(Some(r2), l2, va, adrp_pages, insns);
                if m.writeback == Writeback::Post
                    && let Some((base_id, off)) = wb
                {
                    emit_mem_writeback(va, base_id, off, frame, insns);
                }
            }
        }
        // Unscaled (`stur*`) and release (`stlr*`, `stlur*`) forms store the same way.
        Mnemonic::Str
        | Mnemonic::Strb
        | Mnemonic::Strh
        | Mnemonic::Stur
        | Mnemonic::Sturb
        | Mnemonic::Sturh
        | Mnemonic::Stlr
        | Mnemonic::Stlrb
        | Mnemonic::Stlrh
        | Mnemonic::Stlur
        | Mnemonic::Stlurb
        | Mnemonic::Stlurh => {
            let store_w = match mn {
                Mnemonic::Strb | Mnemonic::Sturb | Mnemonic::Stlrb | Mnemonic::Stlurb => Width::B8,
                Mnemonic::Strh | Mnemonic::Sturh | Mnemonic::Stlrh | Mnemonic::Stlurh => Width::B16,
                _ => dst_w,
            };
            if let (Some(src), Some(Operand::Mem(m))) = (ops.first(), ops.get(1)) {
                let (addr_expr, _, wb) = lift_mem_addr(m, adrp_pages);
                if m.writeback == Writeback::Pre
                    && let Some((base_id, off)) = wb
                {
                    emit_mem_writeback(va, base_id, off, frame, insns);
                }
                let access_addr = if accesses_base_reg(m, wb) {
                    LowExpr::Reg(
                        reg_to_id_width(m.base).map(|x| x.0).unwrap_or(ARM64_SP),
                        Width::B64,
                    )
                } else {
                    addr_expr
                };
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Store {
                        addr: access_addr,
                        val: read_op_expr(src, store_w),
                        width: store_w,
                    },
                });
                if m.writeback == Writeback::Post
                    && let Some((base_id, off)) = wb
                {
                    emit_mem_writeback(va, base_id, off, frame, insns);
                }
            }
        }
        Mnemonic::Stp => {
            if let (Some(r1), Some(r2), Some(Operand::Mem(m))) =
                (ops.first(), ops.get(1), ops.get(2))
            {
                let step = dst_w.bytes() as i64;
                let (addr_expr, _, wb) = lift_mem_addr(m, adrp_pages);
                if m.writeback == Writeback::Pre
                    && let Some((base_id, off)) = wb
                {
                    emit_mem_writeback(va, base_id, off, frame, insns);
                }
                let base1 = if accesses_base_reg(m, wb) {
                    LowExpr::Reg(
                        reg_to_id_width(m.base).map(|x| x.0).unwrap_or(ARM64_SP),
                        Width::B64,
                    )
                } else {
                    addr_expr
                };
                let base2 = LowExpr::BinOp(
                    BinKind::Add,
                    Box::new(base1.clone()),
                    Box::new(LowExpr::Const(step as u64, Width::B64)),
                    Width::B64,
                );
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Store {
                        addr: base1,
                        val: read_op_expr(r1, dst_w),
                        width: dst_w,
                    },
                });
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Store {
                        addr: base2,
                        val: read_op_expr(r2, dst_w),
                        width: dst_w,
                    },
                });
                if m.writeback == Writeback::Post
                    && let Some((base_id, off)) = wb
                {
                    emit_mem_writeback(va, base_id, off, frame, insns);
                }
            }
        }
        _ => {
            let text = insn.at(va).to_string().replace('\t', " ");
            // An instruction that sets the flags without a flag model leaves them unknown, so that
            // a condition read after it is marked. `fccmp` writes nothing else.
            let sets_flags = matches!(
                mn,
                Mnemonic::Adcs
                    | Mnemonic::Sbcs
                    | Mnemonic::Ngcs
                    | Mnemonic::Fccmp
                    | Mnemonic::Fccmpe
                    | Mnemonic::Setf8
                    | Mnemonic::Setf16
                    | Mnemonic::Rmif
                    | Mnemonic::Cfinv
                    | Mnemonic::Axflag
                    | Mnemonic::Xaflag
            );
            if sets_flags {
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Assign {
                        dst: REG_FLAGS,
                        expr: LowExpr::Intrinsic(text.clone()),
                    },
                });
                if matches!(mn, Mnemonic::Fccmp | Mnemonic::Fccmpe) {
                    return;
                }
            }
            if let Some(Operand::Reg(rd)) = ops.first()
                && let Some((id, _, is_zr)) = reg_to_id_width(rd.reg)
            {
                if !is_zr && id < 31 {
                    adrp_pages[id as usize] = None;
                }
                if !is_zr {
                    insns.push(LowInsn {
                        addr: va,
                        kind: LowInsnKind::Assign {
                            dst: id,
                            expr: LowExpr::Intrinsic(text),
                        },
                    });
                    return;
                }
            }
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Intrinsic(text),
            });
        }
    }
}
