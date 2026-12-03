//! x86_64 (`iced-x86`) to `LowIR` lifter with subregister bit-slices, explicit RFLAGS,
//! indirect jump capture, and frame-invariant tail-call detection.

use hexveil_loader::{BinaryArch, BinaryIndex};
use iced_x86::{
    ConditionCode, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register,
};
use rustc_hash::FxHashSet;

use crate::abi::is_known_noreturn_symbol;
use crate::low::{LowCond, LowExpr, LowFlagOp, LowFunc, LowInsn, LowInsnKind};
use crate::types::{
    BinKind, CallTarget, CmpPred, REG_VEC_BASE, UnKind, Width, X64_RAX, X64_RBP, X64_RCX, X64_RDI,
    X64_RDX, X64_RSI, X64_RSP,
};

/// Lifts an x86_64 function byte slice `[start_va, end_va)` into `LowFunc`.
pub fn lift_x86_64_function(
    index: &BinaryIndex,
    name: &str,
    start_va: u64,
    end_va: u64,
    bytes: &[u8],
) -> LowFunc {
    let mut insns = Vec::with_capacity(bytes.len() / 3 + 4);
    let mut dec = Decoder::with_ip(64, bytes, start_va, DecoderOptions::NONE);
    let mut frame = FrameTracker::default();

    while dec.can_decode() {
        let insn = dec.decode();
        if insn.is_invalid() {
            break;
        }
        lift_one_x64(index, name, start_va, end_va, &insn, &mut frame, &mut insns);
    }

    LowFunc {
        arch: BinaryArch::X86_64,
        format: index.format,
        name: name.to_string(),
        start_va,
        end_va,
        insns,
    }
}

/// Decodes and lifts missing basic blocks starting at `target_va` inside `[start_va, end_va)`
/// (used when jump-table targets uncover code past inline embedded data).
pub fn decode_x86_64_tail(
    index: &BinaryIndex,
    func_name: &str,
    start_va: u64,
    end_va: u64,
    target_va: u64,
    existing_vas: &FxHashSet<u64>,
) -> Vec<LowInsn> {
    if target_va < start_va || target_va >= end_va || existing_vas.contains(&target_va) {
        return Vec::new();
    }
    let len = (end_va - target_va) as usize;
    let Some(bytes) = index.read_bytes_at_va(target_va, len) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut dec = Decoder::with_ip(64, bytes, target_va, DecoderOptions::NONE);
    let mut frame = FrameTracker::default();

    while dec.can_decode() {
        let insn = dec.decode();
        if insn.is_invalid() {
            break;
        }
        let va = insn.ip();
        if existing_vas.contains(&va) {
            break;
        }
        lift_one_x64(
            index, func_name, start_va, end_va, &insn, &mut frame, &mut out,
        );
        if matches!(
            insn.flow_control(),
            FlowControl::Return
                | FlowControl::UnconditionalBranch
                | FlowControl::IndirectBranch
                | FlowControl::Interrupt
                | FlowControl::Exception
        ) {
            break;
        }
    }
    out
}

#[derive(Default)]
struct FrameTracker {
    sp_delta: i64,
    saw_alloc: bool,
}

impl FrameTracker {
    fn at_entry_state(&self) -> bool {
        self.saw_alloc && self.sp_delta == 0
    }
}

/// Maps an x86_64 register to `(canonical_id, access_width, bit_offset_lsb)`.
fn reg_to_id_width(reg: Register) -> Option<(u16, Width, u8)> {
    let full = reg.full_register();
    let w = match reg.size() {
        1 => Width::B8,
        2 => Width::B16,
        4 => Width::B32,
        8 => Width::B64,
        _ => Width::B128,
    };
    let lsb = match reg {
        Register::AH | Register::BH | Register::CH | Register::DH => 8,
        _ => 0,
    };
    let id = match full {
        Register::RAX => X64_RAX,
        Register::RCX => X64_RCX,
        Register::RDX => X64_RDX,
        Register::RBX => 3,
        Register::RSP => X64_RSP,
        Register::RBP => X64_RBP,
        Register::RSI => X64_RSI,
        Register::RDI => X64_RDI,
        Register::R8 => 8,
        Register::R9 => 9,
        Register::R10 => 10,
        Register::R11 => 11,
        Register::R12 => 12,
        Register::R13 => 13,
        Register::R14 => 14,
        Register::R15 => 15,
        _ if (Register::XMM0..=Register::XMM15).contains(&full) => {
            REG_VEC_BASE + (full as u16 - Register::XMM0 as u16)
        }
        _ => return None,
    };
    Some((id, w, lsb))
}

fn read_reg_expr(reg: Register) -> LowExpr {
    let Some((id, w, lsb)) = reg_to_id_width(reg) else {
        return LowExpr::Intrinsic(format!("{reg:?}"));
    };
    if id >= REG_VEC_BASE || w == Width::B64 {
        LowExpr::Reg(id, w)
    } else {
        LowExpr::BitSlice {
            base: Box::new(LowExpr::Reg(id, Width::B64)),
            lsb,
            width: w,
        }
    }
}

fn read_reg_as_width(reg: Register, target_w: Width) -> LowExpr {
    let Some((id, rw, lsb)) = reg_to_id_width(reg) else {
        return LowExpr::Intrinsic(format!("{reg:?}"));
    };
    if id >= REG_VEC_BASE {
        return LowExpr::Reg(id, rw);
    }
    let raw = if rw == Width::B64 {
        LowExpr::Reg(id, Width::B64)
    } else {
        LowExpr::BitSlice {
            base: Box::new(LowExpr::Reg(id, Width::B64)),
            lsb,
            width: rw,
        }
    };
    if rw == target_w {
        raw
    } else if target_w.bits() > rw.bits() {
        LowExpr::UnaryOp(UnKind::Zext, Box::new(raw), target_w)
    } else {
        LowExpr::BitSlice {
            base: Box::new(raw),
            lsb: 0,
            width: target_w,
        }
    }
}

fn mem_width(insn: &Instruction) -> Width {
    match insn.memory_size().size() {
        1 => Width::B8,
        2 => Width::B16,
        4 => Width::B32,
        8 => Width::B64,
        16 => Width::B128,
        _ => Width::B64,
    }
}

fn mem_addr_expr(insn: &Instruction) -> LowExpr {
    if insn.is_ip_rel_memory_operand() {
        return LowExpr::GlobalAddr(insn.ip_rel_memory_address());
    }
    let mut parts: Vec<LowExpr> = Vec::new();
    let base_reg = insn.memory_base();
    let idx_reg = insn.memory_index();
    let base_expr = (base_reg != Register::None).then(|| read_reg_as_width(base_reg, Width::B64));
    let idx_expr = (idx_reg != Register::None).then(|| read_reg_as_width(idx_reg, Width::B64));
    let scale = insn.memory_index_scale() as u64;

    if let (Some(b), Some(_i)) = (&base_expr, &idx_expr)
        && base_reg.full_register() == idx_reg.full_register()
        && base_reg == idx_reg
    {
        parts.push(LowExpr::BinOp(
            BinKind::Mul,
            Box::new(b.clone()),
            Box::new(LowExpr::Const(1 + scale, Width::B64)),
            Width::B64,
        ));
    } else {
        if let Some(b) = base_expr {
            parts.push(b);
        }
        if let Some(i) = idx_expr {
            let scaled = if scale > 1 {
                LowExpr::BinOp(
                    BinKind::Mul,
                    Box::new(i),
                    Box::new(LowExpr::Const(scale, Width::B64)),
                    Width::B64,
                )
            } else {
                i
            };
            parts.push(scaled);
        }
    }
    let disp = insn.memory_displacement64() as i64;
    if disp != 0 || parts.is_empty() {
        parts.push(LowExpr::Const(disp as u64, Width::B64));
    }
    let mut acc = parts.remove(0);
    for p in parts {
        acc = LowExpr::BinOp(BinKind::Add, Box::new(acc), Box::new(p), Width::B64);
    }
    acc
}

fn read_op(insn: &Instruction, op_idx: u32, w: Width) -> LowExpr {
    match insn.op_kind(op_idx) {
        OpKind::Register => read_reg_as_width(insn.op_register(op_idx), w),
        OpKind::Immediate8 => LowExpr::Const(insn.immediate8() as u64, w),
        OpKind::Immediate8to16 => {
            LowExpr::Const((insn.immediate8to16() as i64 as u64) & w.mask(), w)
        }
        OpKind::Immediate8to32 => {
            LowExpr::Const((insn.immediate8to32() as i64 as u64) & w.mask(), w)
        }
        OpKind::Immediate8to64 => LowExpr::Const((insn.immediate8to64() as u64) & w.mask(), w),
        OpKind::Immediate16 => LowExpr::Const(insn.immediate16() as u64, w),
        OpKind::Immediate32 => LowExpr::Const(insn.immediate32() as u64, w),
        OpKind::Immediate32to64 => LowExpr::Const((insn.immediate32to64() as u64) & w.mask(), w),
        OpKind::Immediate64 => LowExpr::Const(insn.immediate64() & w.mask(), w),
        OpKind::Memory => {
            let mw = mem_width(insn);
            LowExpr::Load(Box::new(mem_addr_expr(insn)), mw)
        }
        other => LowExpr::Intrinsic(format!("{other:?}")),
    }
}

fn cc_to_pred(cc: ConditionCode) -> CmpPred {
    match cc {
        ConditionCode::e => CmpPred::Eq,
        ConditionCode::ne => CmpPred::Ne,
        ConditionCode::b => CmpPred::Ult,
        ConditionCode::be => CmpPred::Ule,
        ConditionCode::a => CmpPred::Ugt,
        ConditionCode::ae => CmpPred::Uge,
        ConditionCode::l => CmpPred::Slt,
        ConditionCode::le => CmpPred::Sle,
        ConditionCode::g => CmpPred::Sgt,
        ConditionCode::ge => CmpPred::Sge,
        ConditionCode::s => CmpPred::Slt,
        ConditionCode::ns => CmpPred::Sge,
        _ => CmpPred::Ne,
    }
}

/// Writes `val` to operand `op_idx` using architectural x86_64 subregister semantics:
/// - 64-bit GP / vector writes replace the canonical register.
/// - 32-bit GP writes zero-extend to the canonical 64-bit register.
/// - 8-bit / 16-bit GP writes perform a masked `BitInsert` preserving the upper bits.
fn write_op(
    insn: &Instruction,
    op_idx: u32,
    val: LowExpr,
    va: u64,
    insns: &mut Vec<LowInsn>,
) -> Option<u16> {
    match insn.op_kind(op_idx) {
        OpKind::Register => {
            if let Some((id, rw, lsb)) = reg_to_id_width(insn.op_register(op_idx)) {
                let expr = if id >= REG_VEC_BASE || rw == Width::B64 {
                    val
                } else if rw == Width::B32 {
                    LowExpr::UnaryOp(UnKind::Zext, Box::new(val), Width::B64)
                } else {
                    LowExpr::BitInsert {
                        base: Box::new(LowExpr::Reg(id, Width::B64)),
                        val: Box::new(val),
                        lsb,
                        width: rw,
                    }
                };
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Assign { dst: id, expr },
                });
                return Some(id);
            }
            None
        }
        OpKind::Memory => {
            let mw = mem_width(insn);
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Store {
                    addr: mem_addr_expr(insn),
                    val,
                    width: mw,
                },
            });
            None
        }
        _ => None,
    }
}

fn is_cold_split_of(index: &BinaryIndex, parent_name: &str, target: u64) -> bool {
    if let Some((fid, _)) = index.function_by_va(target) {
        let tname = index.raw_function_name(fid);
        let p_clean = parent_name.strip_prefix('_').unwrap_or(parent_name);
        let t_clean = tname.strip_prefix('_').unwrap_or(tname);
        return t_clean.contains(".cold")
            || t_clean.contains(".unlikely")
            || (t_clean.starts_with(p_clean) && t_clean.len() > p_clean.len());
    }
    false
}

fn x64_target_looks_like_prologue(index: &BinaryIndex, target: u64) -> bool {
    let Some(bytes) = index.read_bytes_at_va(target, 16) else {
        return false;
    };
    let mut dec = Decoder::with_ip(64, bytes, target, DecoderOptions::NONE);
    if !dec.can_decode() {
        return false;
    }
    let insn = dec.decode();
    matches!(insn.mnemonic(), Mnemonic::Endbr64 | Mnemonic::Push)
        || (insn.mnemonic() == Mnemonic::Sub
            && insn.op0_kind() == OpKind::Register
            && insn.op0_register() == Register::RSP)
}

fn classify_x64_tail_call(
    index: &BinaryIndex,
    func_name: &str,
    start_va: u64,
    end_va: u64,
    target: u64,
    frame: &FrameTracker,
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
    frame.at_entry_state() && x64_target_looks_like_prologue(index, target)
}

fn check_noreturn(index: &BinaryIndex, target: u64) -> bool {
    index
        .resolve_symbol(target)
        .map(|s| is_known_noreturn_symbol(&s))
        .unwrap_or(false)
}

fn lift_one_x64(
    index: &BinaryIndex,
    func_name: &str,
    start_va: u64,
    end_va: u64,
    insn: &Instruction,
    frame: &mut FrameTracker,
    insns: &mut Vec<LowInsn>,
) {
    let va = insn.ip();
    let mn = insn.mnemonic();

    match insn.flow_control() {
        FlowControl::Call => {
            let target = insn.near_branch_target();
            let is_nr = check_noreturn(index, target);
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Call {
                    target: CallTarget::Direct(target),
                    is_noreturn: is_nr,
                },
            });
            return;
        }
        FlowControl::IndirectCall => {
            let (target, is_nr) = if insn.is_ip_rel_memory_operand() {
                let got_va = insn.ip_rel_memory_address();
                (CallTarget::Direct(got_va), check_noreturn(index, got_va))
            } else {
                (CallTarget::Indirect, false)
            };
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Call {
                    target,
                    is_noreturn: is_nr,
                },
            });
            return;
        }
        FlowControl::Return => {
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Ret,
            });
            return;
        }
        FlowControl::UnconditionalBranch => {
            let target = insn.near_branch_target();
            if target != 0 {
                if classify_x64_tail_call(index, func_name, start_va, end_va, target, frame) {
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
            } else {
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Trap,
                });
            }
            return;
        }
        FlowControl::IndirectBranch => {
            if insn.op0_kind() == OpKind::Memory && insn.is_ip_rel_memory_operand() {
                let got_va = insn.ip_rel_memory_address();
                if index.imports_by_got_va.contains_key(&got_va)
                    || index.import_stubs.contains_key(&got_va)
                {
                    let is_nr = check_noreturn(index, got_va);
                    insns.push(LowInsn {
                        addr: va,
                        kind: LowInsnKind::TailCall {
                            target: CallTarget::Direct(got_va),
                            is_noreturn: is_nr,
                        },
                    });
                    return;
                }
            }
            let target_expr = read_op(insn, 0, Width::B64);
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::IndirectJump(target_expr),
            });
            return;
        }
        FlowControl::ConditionalBranch => {
            let target = insn.near_branch_target();
            let pred = cc_to_pred(insn.condition_code());
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::BranchCond {
                    cond: LowCond::Flag(pred),
                    target,
                },
            });
            return;
        }
        FlowControl::Interrupt | FlowControl::Exception => {
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Trap,
            });
            return;
        }
        _ => {}
    }

    let op0_w = match insn.op0_kind() {
        OpKind::Register => reg_to_id_width(insn.op0_register())
            .map(|x| x.1)
            .unwrap_or(Width::B64),
        OpKind::Memory => mem_width(insn),
        _ => Width::B64,
    };

    match mn {
        Mnemonic::Nop | Mnemonic::Endbr64 => {}
        Mnemonic::Leave => {
            frame.sp_delta = 0;
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Assign {
                    dst: X64_RSP,
                    expr: LowExpr::Reg(X64_RBP, Width::B64),
                },
            });
            let loaded_bp = LowExpr::Load(Box::new(LowExpr::Reg(X64_RSP, Width::B64)), Width::B64);
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Assign {
                    dst: X64_RBP,
                    expr: loaded_bp,
                },
            });
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Assign {
                    dst: X64_RSP,
                    expr: LowExpr::BinOp(
                        BinKind::Add,
                        Box::new(LowExpr::Reg(X64_RSP, Width::B64)),
                        Box::new(LowExpr::Const(8, Width::B64)),
                        Width::B64,
                    ),
                },
            });
        }
        Mnemonic::Push => {
            frame.sp_delta -= 8;
            frame.saw_alloc = true;
            let new_rsp = LowExpr::BinOp(
                BinKind::Sub,
                Box::new(LowExpr::Reg(X64_RSP, Width::B64)),
                Box::new(LowExpr::Const(8, Width::B64)),
                Width::B64,
            );
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Assign {
                    dst: X64_RSP,
                    expr: new_rsp,
                },
            });
            let val = read_op(insn, 0, Width::B64);
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Store {
                    addr: LowExpr::Reg(X64_RSP, Width::B64),
                    val,
                    width: Width::B64,
                },
            });
        }
        Mnemonic::Pop => {
            frame.sp_delta += 8;
            let loaded_v = LowExpr::Load(Box::new(LowExpr::Reg(X64_RSP, Width::B64)), Width::B64);
            write_op(insn, 0, loaded_v, va, insns);
            let new_rsp = LowExpr::BinOp(
                BinKind::Add,
                Box::new(LowExpr::Reg(X64_RSP, Width::B64)),
                Box::new(LowExpr::Const(8, Width::B64)),
                Width::B64,
            );
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Assign {
                    dst: X64_RSP,
                    expr: new_rsp,
                },
            });
        }
        Mnemonic::Mov => {
            let rhs = read_op(insn, 1, op0_w);
            write_op(insn, 0, rhs, va, insns);
        }
        Mnemonic::Movzx => {
            let src_w = match insn.op1_kind() {
                OpKind::Register => reg_to_id_width(insn.op1_register())
                    .map(|x| x.1)
                    .unwrap_or(Width::B8),
                OpKind::Memory => mem_width(insn),
                _ => Width::B8,
            };
            let rhs = LowExpr::UnaryOp(UnKind::Zext, Box::new(read_op(insn, 1, src_w)), op0_w);
            write_op(insn, 0, rhs, va, insns);
        }
        Mnemonic::Movsx | Mnemonic::Movsxd => {
            let src_w = match insn.op1_kind() {
                OpKind::Register => reg_to_id_width(insn.op1_register())
                    .map(|x| x.1)
                    .unwrap_or(Width::B32),
                OpKind::Memory => mem_width(insn),
                _ => Width::B32,
            };
            let rhs = LowExpr::UnaryOp(UnKind::Sext, Box::new(read_op(insn, 1, src_w)), op0_w);
            write_op(insn, 0, rhs, va, insns);
        }
        Mnemonic::Cbw => {
            let rhs = LowExpr::UnaryOp(
                UnKind::Sext,
                Box::new(read_reg_expr(Register::AL)),
                Width::B16,
            );
            let ins = LowExpr::BitInsert {
                base: Box::new(LowExpr::Reg(X64_RAX, Width::B64)),
                val: Box::new(rhs),
                lsb: 0,
                width: Width::B16,
            };
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Assign {
                    dst: X64_RAX,
                    expr: ins,
                },
            });
        }
        Mnemonic::Cwde => {
            let rhs = LowExpr::UnaryOp(
                UnKind::Sext,
                Box::new(read_reg_expr(Register::AX)),
                Width::B32,
            );
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Assign {
                    dst: X64_RAX,
                    expr: LowExpr::UnaryOp(UnKind::Zext, Box::new(rhs), Width::B64),
                },
            });
        }
        Mnemonic::Cdqe => {
            let rhs = LowExpr::UnaryOp(
                UnKind::Sext,
                Box::new(read_reg_expr(Register::EAX)),
                Width::B64,
            );
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Assign {
                    dst: X64_RAX,
                    expr: rhs,
                },
            });
        }
        Mnemonic::Cdq | Mnemonic::Cqo => {
            let w = if mn == Mnemonic::Cdq {
                Width::B32
            } else {
                Width::B64
            };
            let shift = (w.bits() - 1) as u64;
            let rax = read_reg_as_width(
                if w == Width::B32 {
                    Register::EAX
                } else {
                    Register::RAX
                },
                w,
            );
            let sign = LowExpr::BinOp(
                BinKind::Ashr,
                Box::new(rax),
                Box::new(LowExpr::Const(shift, w)),
                w,
            );
            let expr = if w == Width::B32 {
                LowExpr::UnaryOp(UnKind::Zext, Box::new(sign), Width::B64)
            } else {
                sign
            };
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Assign { dst: X64_RDX, expr },
            });
        }
        Mnemonic::Lea => {
            let mut addr = mem_addr_expr(insn);
            if op0_w == Width::B32 {
                addr = LowExpr::UnaryOp(UnKind::Trunc, Box::new(addr), Width::B32);
            }
            write_op(insn, 0, addr, va, insns);
        }
        Mnemonic::Xchg => {
            let a = read_op(insn, 0, op0_w);
            let b = read_op(insn, 1, op0_w);
            write_op(insn, 0, b, va, insns);
            write_op(insn, 1, a, va, insns);
        }
        Mnemonic::Bswap => {
            let v = read_op(insn, 0, op0_w);
            write_op(
                insn,
                0,
                LowExpr::Intrinsic(format!("bswap({})", op0_w.bits())),
                va,
                insns,
            );
            let _ = v;
        }
        Mnemonic::Add
        | Mnemonic::Sub
        | Mnemonic::And
        | Mnemonic::Or
        | Mnemonic::Xor
        | Mnemonic::Shl
        | Mnemonic::Sal
        | Mnemonic::Shr
        | Mnemonic::Sar => {
            if matches!(mn, Mnemonic::Add | Mnemonic::Sub)
                && insn.op0_kind() == OpKind::Register
                && insn.op0_register() == Register::RSP
                && matches!(
                    insn.op1_kind(),
                    OpKind::Immediate8to64 | OpKind::Immediate32to64 | OpKind::Immediate8
                )
                && let LowExpr::Const(imm, _) = read_op(insn, 1, Width::B64)
            {
                let d = imm as i64;
                if mn == Mnemonic::Sub {
                    frame.sp_delta -= d;
                    frame.saw_alloc = true;
                } else {
                    frame.sp_delta += d;
                }
            }

            let kind = match mn {
                Mnemonic::Add => BinKind::Add,
                Mnemonic::Sub => BinKind::Sub,
                Mnemonic::And => BinKind::And,
                Mnemonic::Or => BinKind::Or,
                Mnemonic::Xor => BinKind::Xor,
                Mnemonic::Shl | Mnemonic::Sal => BinKind::Shl,
                Mnemonic::Shr => BinKind::Lshr,
                Mnemonic::Sar => BinKind::Ashr,
                _ => unreachable!(),
            };
            if mn == Mnemonic::Xor
                && insn.op0_kind() == OpKind::Register
                && insn.op1_kind() == OpKind::Register
                && insn.op0_register() == insn.op1_register()
            {
                let z = LowExpr::Const(0, op0_w);
                let dst = write_op(insn, 0, z.clone(), va, insns);
                let _ = dst;
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::SetFlags(LowFlagOp::Result {
                        val: Box::new(LowExpr::Const(0, op0_w)),
                        width: op0_w,
                    }),
                });
                return;
            }
            let lhs = read_op(insn, 0, op0_w);
            let rhs = read_op(insn, 1, op0_w);
            let expr = LowExpr::BinOp(kind, Box::new(lhs.clone()), Box::new(rhs.clone()), op0_w);
            let res_reg = write_op(insn, 0, expr, va, insns);
            match mn {
                Mnemonic::Add => insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::SetFlags(LowFlagOp::Add {
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                        width: op0_w,
                        res_reg,
                    }),
                }),
                Mnemonic::Sub => insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::SetFlags(LowFlagOp::Sub {
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                        width: op0_w,
                        res_reg,
                    }),
                }),
                Mnemonic::And => insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::SetFlags(LowFlagOp::And {
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                        width: op0_w,
                        res_reg,
                    }),
                }),
                Mnemonic::Or
                | Mnemonic::Xor
                | Mnemonic::Shl
                | Mnemonic::Sal
                | Mnemonic::Shr
                | Mnemonic::Sar => {
                    if let Some(id) = res_reg {
                        let res_val = if id >= REG_VEC_BASE || op0_w == Width::B64 {
                            LowExpr::Reg(id, op0_w)
                        } else {
                            LowExpr::BitSlice {
                                base: Box::new(LowExpr::Reg(id, Width::B64)),
                                lsb: 0,
                                width: op0_w,
                            }
                        };
                        insns.push(LowInsn {
                            addr: va,
                            kind: LowInsnKind::SetFlags(LowFlagOp::Result {
                                val: Box::new(res_val),
                                width: op0_w,
                            }),
                        });
                    }
                }
                _ => {}
            }
        }
        Mnemonic::Imul => {
            if insn.op_count() == 1 {
                let lhs = read_reg_as_width(
                    if op0_w == Width::B32 {
                        Register::EAX
                    } else {
                        Register::RAX
                    },
                    Width::B64,
                );
                let rhs = read_op(insn, 0, op0_w);
                let rhs_ext = if op0_w == Width::B32 {
                    LowExpr::UnaryOp(UnKind::Sext, Box::new(rhs), Width::B64)
                } else {
                    rhs
                };
                let lhs_ext = if op0_w == Width::B32 {
                    LowExpr::UnaryOp(
                        UnKind::Sext,
                        Box::new(read_reg_expr(Register::EAX)),
                        Width::B64,
                    )
                } else {
                    lhs
                };
                let prod = LowExpr::BinOp(
                    BinKind::Mul,
                    Box::new(lhs_ext),
                    Box::new(rhs_ext),
                    Width::B64,
                );
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Assign {
                        dst: X64_RAX,
                        expr: prod.clone(),
                    },
                });
                if op0_w == Width::B32 {
                    let hi = LowExpr::BinOp(
                        BinKind::Lshr,
                        Box::new(prod),
                        Box::new(LowExpr::Const(32, Width::B64)),
                        Width::B64,
                    );
                    insns.push(LowInsn {
                        addr: va,
                        kind: LowInsnKind::Assign {
                            dst: X64_RDX,
                            expr: LowExpr::UnaryOp(
                                UnKind::Zext,
                                Box::new(LowExpr::BitSlice {
                                    base: Box::new(hi),
                                    lsb: 0,
                                    width: Width::B32,
                                }),
                                Width::B64,
                            ),
                        },
                    });
                }
            } else if insn.op_count() == 2 {
                let lhs = read_op(insn, 0, op0_w);
                let rhs = read_op(insn, 1, op0_w);
                write_op(
                    insn,
                    0,
                    LowExpr::BinOp(BinKind::Mul, Box::new(lhs), Box::new(rhs), op0_w),
                    va,
                    insns,
                );
            } else if insn.op_count() == 3 {
                let lhs = read_op(insn, 1, op0_w);
                let rhs = read_op(insn, 2, op0_w);
                write_op(
                    insn,
                    0,
                    LowExpr::BinOp(BinKind::Mul, Box::new(lhs), Box::new(rhs), op0_w),
                    va,
                    insns,
                );
            }
        }
        Mnemonic::Mul => {
            if insn.op_count() == 1 {
                let rhs = read_op(insn, 0, op0_w);
                let rhs_ext = if op0_w == Width::B32 {
                    LowExpr::UnaryOp(UnKind::Zext, Box::new(rhs), Width::B64)
                } else {
                    rhs
                };
                let lhs_ext = if op0_w == Width::B32 {
                    LowExpr::UnaryOp(
                        UnKind::Zext,
                        Box::new(read_reg_expr(Register::EAX)),
                        Width::B64,
                    )
                } else {
                    read_reg_expr(Register::RAX)
                };
                let prod = LowExpr::BinOp(
                    BinKind::Mul,
                    Box::new(lhs_ext),
                    Box::new(rhs_ext),
                    Width::B64,
                );
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Assign {
                        dst: X64_RAX,
                        expr: prod,
                    },
                });
            }
        }
        Mnemonic::Div | Mnemonic::Idiv => {
            let (dkind, rkind) = if mn == Mnemonic::Idiv {
                (BinKind::SDiv, BinKind::SRem)
            } else {
                (BinKind::UDiv, BinKind::URem)
            };
            let lhs = read_reg_as_width(
                if op0_w == Width::B32 {
                    Register::EAX
                } else {
                    Register::RAX
                },
                op0_w,
            );
            let rhs = read_op(insn, 0, op0_w);
            let q = LowExpr::BinOp(dkind, Box::new(lhs.clone()), Box::new(rhs.clone()), op0_w);
            let r = LowExpr::BinOp(rkind, Box::new(lhs), Box::new(rhs), op0_w);
            let q_ext = if op0_w == Width::B32 {
                LowExpr::UnaryOp(UnKind::Zext, Box::new(q), Width::B64)
            } else {
                q
            };
            let r_ext = if op0_w == Width::B32 {
                LowExpr::UnaryOp(UnKind::Zext, Box::new(r), Width::B64)
            } else {
                r
            };
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Assign {
                    dst: X64_RAX,
                    expr: q_ext,
                },
            });
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Assign {
                    dst: X64_RDX,
                    expr: r_ext,
                },
            });
        }
        Mnemonic::Neg | Mnemonic::Not => {
            let uk = if mn == Mnemonic::Neg {
                UnKind::Neg
            } else {
                UnKind::Not
            };
            let lhs = read_op(insn, 0, op0_w);
            let expr = LowExpr::UnaryOp(uk, Box::new(lhs.clone()), op0_w);
            let res_reg = write_op(insn, 0, expr, va, insns);
            if mn == Mnemonic::Neg {
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::SetFlags(LowFlagOp::Sub {
                        lhs: Box::new(LowExpr::Const(0, op0_w)),
                        rhs: Box::new(lhs),
                        width: op0_w,
                        res_reg,
                    }),
                });
            }
        }
        Mnemonic::Inc | Mnemonic::Dec => {
            let bk = if mn == Mnemonic::Inc {
                BinKind::Add
            } else {
                BinKind::Sub
            };
            let lhs = read_op(insn, 0, op0_w);
            let one = LowExpr::Const(1, op0_w);
            let expr = LowExpr::BinOp(bk, Box::new(lhs.clone()), Box::new(one.clone()), op0_w);
            let res_reg = write_op(insn, 0, expr, va, insns);
            let fop = if mn == Mnemonic::Inc {
                LowFlagOp::Add {
                    lhs: Box::new(lhs),
                    rhs: Box::new(one),
                    width: op0_w,
                    res_reg,
                }
            } else {
                LowFlagOp::Sub {
                    lhs: Box::new(lhs),
                    rhs: Box::new(one),
                    width: op0_w,
                    res_reg,
                }
            };
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::SetFlags(fop),
            });
        }
        Mnemonic::Cmp => {
            let lhs = read_op(insn, 0, op0_w);
            let rhs = read_op(insn, 1, op0_w);
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::SetFlags(LowFlagOp::Sub {
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                    width: op0_w,
                    res_reg: None,
                }),
            });
        }
        Mnemonic::Test => {
            let lhs = read_op(insn, 0, op0_w);
            let rhs = read_op(insn, 1, op0_w);
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::SetFlags(LowFlagOp::And {
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                    width: op0_w,
                    res_reg: None,
                }),
            });
        }
        Mnemonic::Bt => {
            let val = read_op(insn, 0, op0_w);
            let bit = match insn.op1_kind() {
                OpKind::Immediate8 => insn.immediate8(),
                _ => 0,
            };
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::SetFlags(LowFlagOp::BitTest {
                    val: Box::new(val),
                    bit,
                    width: op0_w,
                }),
            });
        }
        _ if insn.condition_code() != ConditionCode::None => {
            let pred = cc_to_pred(insn.condition_code());
            if insn.op_count() == 1 {
                let expr = LowExpr::Select {
                    cond: LowCond::Flag(pred),
                    t_val: Box::new(LowExpr::Const(1, op0_w)),
                    f_val: Box::new(LowExpr::Const(0, op0_w)),
                    width: op0_w,
                };
                write_op(insn, 0, expr, va, insns);
            } else if insn.op_count() == 2 {
                let t_val = read_op(insn, 1, op0_w);
                let f_val = read_op(insn, 0, op0_w);
                let expr = LowExpr::Select {
                    cond: LowCond::Flag(pred),
                    t_val: Box::new(t_val),
                    f_val: Box::new(f_val),
                    width: op0_w,
                };
                write_op(insn, 0, expr, va, insns);
            }
        }
        _ => {
            let text = format!("{mn:?}");
            if insn.op0_kind() == OpKind::Register
                && let Some((id, _, _)) = reg_to_id_width(insn.op0_register())
            {
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Assign {
                        dst: id,
                        expr: LowExpr::Intrinsic(text),
                    },
                });
                return;
            }
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Intrinsic(text),
            });
        }
    }
}
