//! Pre-CFG / pre-SSA register-level IR (`LowIR`) emitted by ISA lifters.

use hexveil_loader::{BinaryArch, BinaryFormat};

use crate::types::{BinKind, CallTarget, CmpPred, UnKind, Width};

#[derive(Clone, Debug)]
pub enum LowCond {
    Flag(CmpPred),
    Zero {
        val: Box<LowExpr>,
        width: Width,
        not_zero: bool,
    },
    Bit {
        val: Box<LowExpr>,
        bit: u8,
        width: Width,
        not_zero: bool,
    },
}

#[derive(Clone, Debug)]
pub enum LowFlagOp {
    Sub {
        lhs: Box<LowExpr>,
        rhs: Box<LowExpr>,
        width: Width,
    },
    Add {
        lhs: Box<LowExpr>,
        rhs: Box<LowExpr>,
        width: Width,
    },
    And {
        lhs: Box<LowExpr>,
        rhs: Box<LowExpr>,
        width: Width,
    },
    BitTest {
        val: Box<LowExpr>,
        bit: u8,
        width: Width,
    },
}

#[derive(Clone, Debug)]
pub enum LowExpr {
    Const(u64, Width),
    Reg(u16, Width),
    GlobalAddr(u64),
    BinOp(BinKind, Box<LowExpr>, Box<LowExpr>, Width),
    UnaryOp(UnKind, Box<LowExpr>, Width),
    Load(Box<LowExpr>, Width),
    Select {
        cond: LowCond,
        t_val: Box<LowExpr>,
        f_val: Box<LowExpr>,
        width: Width,
    },
    Intrinsic(String),
}

#[derive(Clone, Debug)]
pub enum LowInsnKind {
    Assign {
        dst: u16,
        expr: LowExpr,
    },
    SetFlags(LowFlagOp),
    Store {
        addr: LowExpr,
        val: LowExpr,
        width: Width,
    },
    Call {
        target: CallTarget,
        is_noreturn: bool,
    },
    Jump(u64),
    BranchCond {
        cond: LowCond,
        target: u64,
    },
    Ret,
    Trap,
    Nop,
    Intrinsic(String),
}

#[derive(Clone, Debug)]
pub struct LowInsn {
    pub addr: u64,
    pub kind: LowInsnKind,
}

#[derive(Clone, Debug)]
pub struct LowFunc {
    pub arch: BinaryArch,
    pub format: BinaryFormat,
    pub name: String,
    pub start_va: u64,
    pub end_va: u64,
    pub insns: Vec<LowInsn>,
}
