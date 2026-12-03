//! x86_64 (`iced-x86`) to `LowIR` lifter.

use hexveil_loader::{BinaryArch, BinaryIndex};
use iced_x86::{
    ConditionCode, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register,
};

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

    while dec.can_decode() {
        let insn = dec.decode();
        if insn.is_invalid() {
            break;
        }
        lift_one_x64(index, start_va, end_va, &insn, &mut insns);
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

fn reg_to_id_width(reg: Register) -> Option<(u16, Width)> {
    let full = reg.full_register();
    let w = match reg.size() {
        1 => Width::B8,
        2 => Width::B16,
        4 => Width::B32,
        8 => Width::B64,
        _ => Width::B128,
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
    Some((id, w))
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
    let base_id = if insn.memory_base() != Register::None {
        reg_to_id_width(insn.memory_base()).map(|(id, _)| id)
    } else {
        None
    };
    let idx_id = if insn.memory_index() != Register::None {
        reg_to_id_width(insn.memory_index()).map(|(id, _)| id)
    } else {
        None
    };
    let scale = insn.memory_index_scale() as u64;
    if let (Some(bid), Some(iid)) = (base_id, idx_id) {
        if bid == iid {
            let factor = 1 + scale;
            parts.push(LowExpr::BinOp(
                BinKind::Mul,
                Box::new(LowExpr::Reg(bid, Width::B64)),
                Box::new(LowExpr::Const(factor, Width::B64)),
                Width::B64,
            ));
        } else {
            parts.push(LowExpr::Reg(bid, Width::B64));
            let idx = LowExpr::Reg(iid, Width::B64);
            let scaled = if scale > 1 {
                LowExpr::BinOp(
                    BinKind::Mul,
                    Box::new(idx),
                    Box::new(LowExpr::Const(scale, Width::B64)),
                    Width::B64,
                )
            } else {
                idx
            };
            parts.push(scaled);
        }
    } else {
        if let Some(bid) = base_id {
            parts.push(LowExpr::Reg(bid, Width::B64));
        }
        if let Some(iid) = idx_id {
            let idx = LowExpr::Reg(iid, Width::B64);
            let scaled = if scale > 1 {
                LowExpr::BinOp(
                    BinKind::Mul,
                    Box::new(idx),
                    Box::new(LowExpr::Const(scale, Width::B64)),
                    Width::B64,
                )
            } else {
                idx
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
        OpKind::Register => {
            let r = insn.op_register(op_idx);
            if let Some((id, rw)) = reg_to_id_width(r) {
                LowExpr::Reg(id, rw.bits().min(w.bits()).pipe_width(w))
            } else {
                LowExpr::Intrinsic(format!("{r:?}"))
            }
        }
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

trait WidthExt {
    fn pipe_width(self, target: Width) -> Width;
}

impl WidthExt for u32 {
    fn pipe_width(self, target: Width) -> Width {
        match self {
            8 => Width::B8,
            16 => Width::B16,
            32 => Width::B32,
            64 => Width::B64,
            _ => target,
        }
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

fn write_op(
    insn: &Instruction,
    op_idx: u32,
    val: LowExpr,
    _w: Width,
    va: u64,
    insns: &mut Vec<LowInsn>,
) {
    match insn.op_kind(op_idx) {
        OpKind::Register => {
            if let Some((id, _)) = reg_to_id_width(insn.op_register(op_idx)) {
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Assign { dst: id, expr: val },
                });
            }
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
        }
        _ => {}
    }
}

fn is_noreturn_name(name: &str) -> bool {
    let s = name.strip_prefix('_').unwrap_or(name);
    matches!(
        s,
        "abort" | "_exit" | "exit" | "__stack_chk_fail" | "__assert_fail" | "longjmp"
    )
}

fn lift_one_x64(
    index: &BinaryIndex,
    start_va: u64,
    end_va: u64,
    insn: &Instruction,
    insns: &mut Vec<LowInsn>,
) {
    let va = insn.ip();
    let mn = insn.mnemonic();

    match insn.flow_control() {
        FlowControl::Call => {
            let target = insn.near_branch_target();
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
            return;
        }
        FlowControl::IndirectCall => {
            let target = if insn.is_ip_rel_memory_operand() {
                CallTarget::Direct(insn.ip_rel_memory_address())
            } else {
                CallTarget::Indirect
            };
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Call {
                    target,
                    is_noreturn: false,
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
            } else {
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Trap,
                });
            }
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
            let loaded_v = LowExpr::Load(Box::new(LowExpr::Reg(X64_RSP, Width::B64)), Width::B64);
            write_op(insn, 0, loaded_v, Width::B64, va, insns);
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
            write_op(insn, 0, rhs, op0_w, va, insns);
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
            write_op(insn, 0, rhs, op0_w, va, insns);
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
            write_op(insn, 0, rhs, op0_w, va, insns);
        }
        Mnemonic::Cdqe => {
            let rhs = LowExpr::UnaryOp(
                UnKind::Sext,
                Box::new(LowExpr::Reg(X64_RAX, Width::B32)),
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
        Mnemonic::Lea => {
            let mut addr = mem_addr_expr(insn);
            if op0_w == Width::B32 {
                addr = LowExpr::UnaryOp(UnKind::Trunc, Box::new(addr), Width::B32);
            }
            write_op(insn, 0, addr, op0_w, va, insns);
        }
        Mnemonic::Add
        | Mnemonic::Sub
        | Mnemonic::And
        | Mnemonic::Or
        | Mnemonic::Xor
        | Mnemonic::Shl
        | Mnemonic::Shr
        | Mnemonic::Sar => {
            let kind = match mn {
                Mnemonic::Add => BinKind::Add,
                Mnemonic::Sub => BinKind::Sub,
                Mnemonic::And => BinKind::And,
                Mnemonic::Or => BinKind::Or,
                Mnemonic::Xor => BinKind::Xor,
                Mnemonic::Shl => BinKind::Shl,
                Mnemonic::Shr => BinKind::Lshr,
                Mnemonic::Sar => BinKind::Ashr,
                _ => unreachable!(),
            };
            if mn == Mnemonic::Xor
                && insn.op0_kind() == OpKind::Register
                && insn.op1_kind() == OpKind::Register
                && insn.op0_register() == insn.op1_register()
            {
                write_op(insn, 0, LowExpr::Const(0, op0_w), op0_w, va, insns);
                return;
            }
            let lhs = read_op(insn, 0, op0_w);
            let rhs = read_op(insn, 1, op0_w);
            let expr = LowExpr::BinOp(kind, Box::new(lhs.clone()), Box::new(rhs.clone()), op0_w);
            if mn == Mnemonic::Add {
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::SetFlags(LowFlagOp::Add {
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                        width: op0_w,
                    }),
                });
            } else if mn == Mnemonic::Sub {
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::SetFlags(LowFlagOp::Sub {
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                        width: op0_w,
                    }),
                });
            } else if mn == Mnemonic::And {
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::SetFlags(LowFlagOp::And {
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                        width: op0_w,
                    }),
                });
            }
            write_op(insn, 0, expr, op0_w, va, insns);
        }
        Mnemonic::Imul => {
            if insn.op_count() == 2 {
                let lhs = read_op(insn, 0, op0_w);
                let rhs = read_op(insn, 1, op0_w);
                write_op(
                    insn,
                    0,
                    LowExpr::BinOp(BinKind::Mul, Box::new(lhs), Box::new(rhs), op0_w),
                    op0_w,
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
                    op0_w,
                    va,
                    insns,
                );
            }
        }
        Mnemonic::Neg | Mnemonic::Not => {
            let uk = if mn == Mnemonic::Neg {
                UnKind::Neg
            } else {
                UnKind::Not
            };
            let lhs = read_op(insn, 0, op0_w);
            write_op(
                insn,
                0,
                LowExpr::UnaryOp(uk, Box::new(lhs), op0_w),
                op0_w,
                va,
                insns,
            );
        }
        Mnemonic::Inc | Mnemonic::Dec => {
            let bk = if mn == Mnemonic::Inc {
                BinKind::Add
            } else {
                BinKind::Sub
            };
            let lhs = read_op(insn, 0, op0_w);
            write_op(
                insn,
                0,
                LowExpr::BinOp(bk, Box::new(lhs), Box::new(LowExpr::Const(1, op0_w)), op0_w),
                op0_w,
                va,
                insns,
            );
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
                }),
            });
        }
        _ if insn.condition_code() != ConditionCode::None => {
            let pred = cc_to_pred(insn.condition_code());
            if insn.op_count() == 1 {
                let expr = LowExpr::Select {
                    cond: LowCond::Flag(pred),
                    t_val: Box::new(LowExpr::Const(1, Width::B32)),
                    f_val: Box::new(LowExpr::Const(0, Width::B32)),
                    width: Width::B32,
                };
                write_op(insn, 0, expr, Width::B32, va, insns);
            } else if insn.op_count() == 2 {
                let t_val = read_op(insn, 1, op0_w);
                let f_val = read_op(insn, 0, op0_w);
                let expr = LowExpr::Select {
                    cond: LowCond::Flag(pred),
                    t_val: Box::new(t_val),
                    f_val: Box::new(f_val),
                    width: op0_w,
                };
                write_op(insn, 0, expr, op0_w, va, insns);
            }
        }
        _ => {
            let text = format!("{mn:?}");
            if insn.op0_kind() == OpKind::Register
                && let Some((id, _)) = reg_to_id_width(insn.op0_register())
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
