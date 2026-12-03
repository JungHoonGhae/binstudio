//! ARM64 (`exarmo-aarch64`) to `LowIR` lifter.

use exarmo_aarch64::{
    BranchKind, Cond, Mnemonic, ModifierKind, Offset, Operand, Reg, RegOperand, Writeback,
    decode_word,
};
use hexveil_loader::{BinaryArch, BinaryIndex};
use rustc_hash::FxHashSet;

use crate::low::{LowCond, LowExpr, LowFlagOp, LowFunc, LowInsn, LowInsnKind};
use crate::types::{ARM64_SP, BinKind, CallTarget, CmpPred, REG_VEC_BASE, UnKind, Width};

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
            va,
            start_va,
            end_va,
            &insn,
            &mut adrp_pages,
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

fn read_reg_expr(rop: &RegOperand, forced_width: Option<Width>) -> LowExpr {
    let Some((id, rw, is_zr)) = reg_to_id_width(rop.reg) else {
        return LowExpr::Intrinsic(format!("reg({:?})", rop.reg));
    };
    let w = forced_width.unwrap_or(rw);
    let mut base = if is_zr {
        LowExpr::Const(0, w)
    } else {
        LowExpr::Reg(id, w)
    };
    if let Some(m) = rop.modifier {
        let amt = m.amount.unwrap_or(0) as u64;
        base = match m.kind {
            ModifierKind::Lsl => {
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
            ModifierKind::Sxtw | ModifierKind::Sxtb | ModifierKind::Sxth | ModifierKind::Sxtx => {
                let se = LowExpr::UnaryOp(UnKind::Sext, Box::new(base), w);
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
            ModifierKind::Uxtw | ModifierKind::Uxtb | ModifierKind::Uxth | ModifierKind::Uxtx => {
                let ze = LowExpr::UnaryOp(UnKind::Zext, Box::new(base), w);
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
            _ => base,
        };
    }
    base
}

fn read_op_expr(op: &Operand, width: Width) -> LowExpr {
    match op {
        Operand::Reg(r) => read_reg_expr(r, Some(width)),
        Operand::Imm { value, modifier } => {
            let mut v = *value;
            if let Some(m) = modifier
                && m.kind == ModifierKind::Lsl
                && let Some(amt) = m.amount
            {
                v = v.wrapping_shl(amt);
            }
            LowExpr::Const((v as u64) & width.mask(), width)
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
        Cond::Mi => CmpPred::Slt,
        Cond::Pl => CmpPred::Sge,
        Cond::Vs | Cond::Vc | Cond::Al | Cond::Nv => CmpPred::Ne,
    }
}

fn is_noreturn_name(name: &str) -> bool {
    let s = name.strip_prefix('_').unwrap_or(name);
    matches!(
        s,
        "abort"
            | "_exit"
            | "exit"
            | "__stack_chk_fail"
            | "__assert_rtn"
            | "__assert_fail"
            | "longjmp"
    )
}

fn emit_assign(
    dst_op: Option<&Operand>,
    expr: LowExpr,
    va: u64,
    adrp_pages: &mut [Option<u64>; 32],
    insns: &mut Vec<LowInsn>,
) {
    if let Some(Operand::Reg(rd)) = dst_op
        && let Some((id, _, is_zr)) = reg_to_id_width(rd.reg)
    {
        if is_zr {
            return;
        }
        if id < 31 {
            adrp_pages[id as usize] = None;
        }
        insns.push(LowInsn {
            addr: va,
            kind: LowInsnKind::Assign { dst: id, expr },
        });
    }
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

#[allow(clippy::too_many_arguments)]
fn lift_one_arm64(
    index: &BinaryIndex,
    va: u64,
    start_va: u64,
    end_va: u64,
    insn: &exarmo_aarch64::Instruction,
    adrp_pages: &mut [Option<u64>; 32],
    insns: &mut Vec<LowInsn>,
) {
    let br = insn.at(va).branch();
    let ops = insn.operands();
    let mn = insn.mnemonic();

    match br.kind {
        BranchKind::DirectCall => {
            let target = br.target.unwrap_or(0);
            let is_nr = index
                .resolve_symbol(target)
                .map(|s| is_noreturn_name(&s))
                .unwrap_or(false);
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
        BranchKind::Direct => {
            let target = br.target.unwrap_or(0);
            if !br.conditional {
                if index.import_stubs.contains_key(&target) || target < start_va || target >= end_va
                {
                    let is_nr = index
                        .resolve_symbol(target)
                        .map(|s| is_noreturn_name(&s))
                        .unwrap_or(false);
                    insns.push(LowInsn {
                        addr: va,
                        kind: LowInsnKind::Call {
                            target: CallTarget::Direct(target),
                            is_noreturn: is_nr,
                        },
                    });
                    insns.push(LowInsn {
                        addr: va,
                        kind: LowInsnKind::Ret,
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
        Mnemonic::Mov | Mnemonic::Movz => {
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
            {
                let shift = modifier.and_then(|m| m.amount).unwrap_or(0);
                let mask = !(0xffffu64 << shift);
                let cur = read_reg_expr(rd, Some(dst_w));
                let cleared = LowExpr::BinOp(
                    BinKind::And,
                    Box::new(cur),
                    Box::new(LowExpr::Const(mask, dst_w)),
                    dst_w,
                );
                let inserted = LowExpr::Const((*value as u64) << shift, dst_w);
                let comb =
                    LowExpr::BinOp(BinKind::Or, Box::new(cleared), Box::new(inserted), dst_w);
                emit_assign(ops.first(), comb, va, adrp_pages, insns);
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
        Mnemonic::Ubfiz | Mnemonic::Ubfm => {
            if let (
                Some(src),
                Some(Operand::Imm { value: lsb, .. }),
                Some(Operand::Imm {
                    value: width_bits, ..
                }),
            ) = (ops.get(1), ops.get(2), ops.get(3))
            {
                let base =
                    LowExpr::UnaryOp(UnKind::Zext, Box::new(read_op_expr(src, Width::B32)), dst_w);
                let expr = if mn == Mnemonic::Ubfiz {
                    let masked = if *width_bits < 64 {
                        LowExpr::BinOp(
                            BinKind::And,
                            Box::new(base),
                            Box::new(LowExpr::Const((1u64 << *width_bits) - 1, dst_w)),
                            dst_w,
                        )
                    } else {
                        base
                    };
                    if *lsb > 0 {
                        LowExpr::BinOp(
                            BinKind::Shl,
                            Box::new(masked),
                            Box::new(LowExpr::Const(*lsb as u64, dst_w)),
                            dst_w,
                        )
                    } else {
                        masked
                    }
                } else {
                    LowExpr::BinOp(
                        BinKind::Lshr,
                        Box::new(base),
                        Box::new(LowExpr::Const(*lsb as u64, dst_w)),
                        dst_w,
                    )
                };
                emit_assign(ops.first(), expr, va, adrp_pages, insns);
            }
        }
        Mnemonic::Add | Mnemonic::Adds => {
            if mn == Mnemonic::Add
                && let (
                    Some(Operand::Reg(rd)),
                    Some(Operand::Reg(rn)),
                    Some(Operand::Imm { value, modifier }),
                ) = (ops.first(), ops.get(1), ops.get(2))
            {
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
                if mn == Mnemonic::Adds {
                    insns.push(LowInsn {
                        addr: va,
                        kind: LowInsnKind::SetFlags(LowFlagOp::Add {
                            lhs: Box::new(lhs),
                            rhs: Box::new(rhs),
                            width: dst_w,
                        }),
                    });
                }
                emit_assign(ops.first(), expr, va, adrp_pages, insns);
            }
        }
        Mnemonic::Sub | Mnemonic::Subs => {
            if let (Some(a), Some(b)) = (ops.get(1), ops.get(2)) {
                let lhs = read_op_expr(a, dst_w);
                let rhs = read_op_expr(b, dst_w);
                if mn == Mnemonic::Subs {
                    insns.push(LowInsn {
                        addr: va,
                        kind: LowInsnKind::SetFlags(LowFlagOp::Sub {
                            lhs: Box::new(lhs.clone()),
                            rhs: Box::new(rhs.clone()),
                            width: dst_w,
                        }),
                    });
                }
                let expr = LowExpr::BinOp(BinKind::Sub, Box::new(lhs), Box::new(rhs), dst_w);
                emit_assign(ops.first(), expr, va, adrp_pages, insns);
            }
        }
        Mnemonic::Neg | Mnemonic::Negs => {
            if let Some(a) = ops.get(1) {
                let rhs = read_op_expr(a, dst_w);
                if mn == Mnemonic::Negs {
                    insns.push(LowInsn {
                        addr: va,
                        kind: LowInsnKind::SetFlags(LowFlagOp::Sub {
                            lhs: Box::new(LowExpr::Const(0, dst_w)),
                            rhs: Box::new(rhs.clone()),
                            width: dst_w,
                        }),
                    });
                }
                emit_assign(
                    ops.first(),
                    LowExpr::UnaryOp(UnKind::Neg, Box::new(rhs), dst_w),
                    va,
                    adrp_pages,
                    insns,
                );
            }
        }
        Mnemonic::Mul => {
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
        | Mnemonic::Lsl
        | Mnemonic::Lsr
        | Mnemonic::Asr => {
            if let (Some(a), Some(b)) = (ops.get(1), ops.get(2)) {
                let kind = match mn {
                    Mnemonic::And | Mnemonic::Ands => BinKind::And,
                    Mnemonic::Orr => BinKind::Or,
                    Mnemonic::Eor => BinKind::Xor,
                    Mnemonic::Lsl => BinKind::Shl,
                    Mnemonic::Lsr => BinKind::Lshr,
                    Mnemonic::Asr => BinKind::Ashr,
                    _ => unreachable!(),
                };
                let lhs = read_op_expr(a, dst_w);
                let rhs = read_op_expr(b, dst_w);
                if mn == Mnemonic::Ands {
                    insns.push(LowInsn {
                        addr: va,
                        kind: LowInsnKind::SetFlags(LowFlagOp::And {
                            lhs: Box::new(lhs.clone()),
                            rhs: Box::new(rhs.clone()),
                            width: dst_w,
                        }),
                    });
                }
                emit_assign(
                    ops.first(),
                    LowExpr::BinOp(kind, Box::new(lhs), Box::new(rhs), dst_w),
                    va,
                    adrp_pages,
                    insns,
                );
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
                    },
                    Mnemonic::Cmn => LowFlagOp::Add {
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                        width: w,
                    },
                    Mnemonic::Tst => LowFlagOp::And {
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                        width: w,
                    },
                    _ => unreachable!(),
                };
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::SetFlags(fop),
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
        Mnemonic::Ldr | Mnemonic::Ldrb | Mnemonic::Ldrh | Mnemonic::Ldrsw | Mnemonic::Ldur => {
            let load_w = match mn {
                Mnemonic::Ldrb => Width::B8,
                Mnemonic::Ldrh => Width::B16,
                Mnemonic::Ldrsw => Width::B32,
                _ => dst_w,
            };
            match ops.get(1) {
                Some(Operand::Mem(m)) => {
                    let (addr_expr, _, wb) = lift_mem_addr(m, adrp_pages);
                    if m.writeback == Writeback::Pre
                        && let Some((base_id, off)) = wb
                    {
                        let upd = LowExpr::BinOp(
                            BinKind::Add,
                            Box::new(LowExpr::Reg(base_id, Width::B64)),
                            Box::new(LowExpr::Const(off as u64, Width::B64)),
                            Width::B64,
                        );
                        insns.push(LowInsn {
                            addr: va,
                            kind: LowInsnKind::Assign {
                                dst: base_id,
                                expr: upd,
                            },
                        });
                    }
                    let access_addr = if m.writeback == Writeback::Post {
                        LowExpr::Reg(
                            reg_to_id_width(m.base).map(|x| x.0).unwrap_or(ARM64_SP),
                            Width::B64,
                        )
                    } else {
                        addr_expr
                    };
                    let mut load_expr = LowExpr::Load(Box::new(access_addr), load_w);
                    if mn == Mnemonic::Ldrsw && dst_w == Width::B64 {
                        load_expr = LowExpr::UnaryOp(UnKind::Sext, Box::new(load_expr), Width::B64);
                    }
                    emit_assign(ops.first(), load_expr, va, adrp_pages, insns);
                    if m.writeback == Writeback::Post
                        && let Some((base_id, off)) = wb
                    {
                        let upd = LowExpr::BinOp(
                            BinKind::Add,
                            Box::new(LowExpr::Reg(base_id, Width::B64)),
                            Box::new(LowExpr::Const(off as u64, Width::B64)),
                            Width::B64,
                        );
                        insns.push(LowInsn {
                            addr: va,
                            kind: LowInsnKind::Assign {
                                dst: base_id,
                                expr: upd,
                            },
                        });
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
        Mnemonic::Ldp => {
            if let (Some(r1), Some(r2), Some(Operand::Mem(m))) =
                (ops.first(), ops.get(1), ops.get(2))
            {
                let step = dst_w.bits() as i64 / 8;
                let (addr_expr, _, wb) = lift_mem_addr(m, adrp_pages);
                if m.writeback == Writeback::Pre
                    && let Some((base_id, off)) = wb
                {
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
                let base1 = if m.writeback == Writeback::Post {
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
                emit_assign(
                    Some(r1),
                    LowExpr::Load(Box::new(base1), dst_w),
                    va,
                    adrp_pages,
                    insns,
                );
                emit_assign(
                    Some(r2),
                    LowExpr::Load(Box::new(base2), dst_w),
                    va,
                    adrp_pages,
                    insns,
                );
                if m.writeback == Writeback::Post
                    && let Some((base_id, off)) = wb
                {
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
            }
        }
        Mnemonic::Str | Mnemonic::Strb | Mnemonic::Strh | Mnemonic::Stur => {
            let store_w = match mn {
                Mnemonic::Strb => Width::B8,
                Mnemonic::Strh => Width::B16,
                _ => dst_w,
            };
            if let (Some(src), Some(Operand::Mem(m))) = (ops.first(), ops.get(1)) {
                let (addr_expr, _, wb) = lift_mem_addr(m, adrp_pages);
                if m.writeback == Writeback::Pre
                    && let Some((base_id, off)) = wb
                {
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
                let access_addr = if m.writeback == Writeback::Post {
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
            }
        }
        Mnemonic::Stp => {
            if let (Some(r1), Some(r2), Some(Operand::Mem(m))) =
                (ops.first(), ops.get(1), ops.get(2))
            {
                let step = dst_w.bits() as i64 / 8;
                let (addr_expr, _, wb) = lift_mem_addr(m, adrp_pages);
                if m.writeback == Writeback::Pre
                    && let Some((base_id, off)) = wb
                {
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
                let base1 = if m.writeback == Writeback::Post {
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
            }
        }
        _ => {
            let text = insn.at(va).to_string().replace('\t', " ");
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
