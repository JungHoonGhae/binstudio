//! Pre-CFG / pre-SSA register-level IR (`LowIR`) emitted by ISA lifters.

use binstudio_loader::{BinaryArch, BinaryFormat};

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
        res_reg: Option<u16>,
    },
    Add {
        lhs: Box<LowExpr>,
        rhs: Box<LowExpr>,
        width: Width,
        res_reg: Option<u16>,
    },
    And {
        lhs: Box<LowExpr>,
        rhs: Box<LowExpr>,
        width: Width,
        res_reg: Option<u16>,
    },
    Result {
        val: Box<LowExpr>,
        width: Width,
    },
    BitTest {
        val: Box<LowExpr>,
        bit: u8,
        width: Width,
    },
    Ccmp {
        cond: CmpPred,
        lhs: Box<LowExpr>,
        rhs: Box<LowExpr>,
        nzcv: u8,
        width: Width,
        is_add: bool,
    },
    FloatCmp {
        lhs: Box<LowExpr>,
        rhs: Box<LowExpr>,
        width: Width,
    },
    /// The flags of a multiply: set when `lhs` (the high half of the product) is not `rhs` (what
    /// the high half is when the low half holds the whole product).
    MulOverflow {
        lhs: Box<LowExpr>,
        rhs: Box<LowExpr>,
        width: Width,
    },
}

#[derive(Clone, Debug)]
pub enum LowExpr {
    Const(u64, Width),
    Reg(u16, Width),
    BitSlice {
        base: Box<LowExpr>,
        lsb: u8,
        width: Width,
    },
    BitInsert {
        base: Box<LowExpr>,
        val: Box<LowExpr>,
        lsb: u8,
        width: Width,
    },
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
    VecSplat {
        val: Box<LowExpr>,
        elem: Width,
        lanes: u8,
    },
    VecBinOp {
        kind: BinKind,
        lhs: Box<LowExpr>,
        rhs: Box<LowExpr>,
        elem: Width,
        lanes: u8,
    },
    VecReduceAdd {
        vec: Box<LowExpr>,
        elem: Width,
        lanes: u8,
    },
    VecUzp1 {
        lhs: Box<LowExpr>,
        rhs: Box<LowExpr>,
        elem: Width,
        lanes: u8,
    },
    VecUzp2 {
        lhs: Box<LowExpr>,
        rhs: Box<LowExpr>,
        elem: Width,
        lanes: u8,
    },
    VecDot {
        acc: Box<LowExpr>,
        lhs: Box<LowExpr>,
        rhs: Box<LowExpr>,
        signed: bool,
        lanes: u8,
    },
    VecShuffle {
        lhs: Box<LowExpr>,
        rhs: Option<Box<LowExpr>>,
        elem: Width,
        perm: [u8; 8],
        lanes: u8,
    },
    VecInsertLane {
        vec: Box<LowExpr>,
        val: Box<LowExpr>,
        lane: u8,
        elem: Width,
        lanes: u8,
    },
    VecExtractLane {
        vec: Box<LowExpr>,
        lane: u8,
        elem: Width,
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
    TailCall {
        target: CallTarget,
        is_noreturn: bool,
    },
    Jump(u64),
    IndirectJump(LowExpr),
    Switch {
        scrutinee: LowExpr,
        cases: Vec<(i64, u64)>,
        default: Option<u64>,
    },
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
