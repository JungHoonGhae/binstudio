//! Two-tier SSA-ready intermediate representation (`LowIR` -> `SsaIR`) and ISA lifters.

pub mod abi;
pub mod callgraph;
pub mod cfg_pass;
pub mod jump_table;
pub mod lift_arm64;
pub mod lift_x86_64;
pub mod low;
pub mod simplify;
pub mod ssa;
pub mod types;

use binstudio_loader::{BinaryArch, BinaryIndex, FuncId};

pub use abi::{StdlibSig, StdlibTypeHint, is_known_noreturn_symbol, lookup_stdlib_sig};
pub use callgraph::{
    CalleeSummary, compute_noreturn_set, compute_noreturn_set_from_va, summarize_callee,
};
pub use lift_arm64::lift_arm64_function;
pub use lift_x86_64::lift_x86_64_function;
pub use low::{LowCond, LowExpr, LowFlagOp, LowFunc, LowInsn, LowInsnKind};
pub use ssa::{BasicBlock, SsaFunc, SsaOp, Terminator, ValueDef, lower_to_ssa, swift_error_reg};
pub use types::{
    ARM64_ARG_REGS, ARM64_CALLEE_SAVED, ARM64_CALLEE_SAVED_VEC, ARM64_FP, ARM64_FP_ARG_REGS,
    ARM64_LR, ARM64_RESERVED_DARWIN, ARM64_SP, AbiKind, AbiProfile, BinKind, BlockId, CallTarget,
    CmpPred, FlagOpKind, REG_CALL_TARGET, REG_FLAGS, REG_SWITCH_INDEX, REG_TMP0, REG_TMP1,
    REG_VEC_BASE, UnKind, ValueId, VarId, Width, X64_R8, X64_R9, X64_R10, X64_R11, X64_R12,
    X64_R13, X64_R14, X64_R15, X64_RAX, X64_RBP, X64_RBX, X64_RCX, X64_RDI, X64_RDX, X64_RSI,
    X64_RSP, X64_SYSV_ARG_REGS, X64_SYSV_CALLEE_SAVED, X64_SYSV_FP_ARG_REGS, X64_WIN64_ARG_REGS,
    X64_WIN64_CALLEE_SAVED, X64_WIN64_CALLEE_SAVED_VEC, X64_WIN64_FP_ARG_REGS,
};

/// Lifts a single indexed function into pre-SSA `LowFunc`.
pub fn lift_function(index: &BinaryIndex, func_id: FuncId) -> Option<LowFunc> {
    let rec = index.function_by_id(func_id)?;
    let len = rec.size() as usize;
    let bytes = index.read_bytes_at_va(rec.start_va, len)?;
    let name = index.display_function_name(func_id);
    Some(match index.arch {
        BinaryArch::Arm64 => lift_arm64_function(index, &name, rec.start_va, rec.end_va, bytes),
        BinaryArch::X86_64 => lift_x86_64_function(index, &name, rec.start_va, rec.end_va, bytes),
    })
}

/// Lifts and lowers a single indexed function to simplified `SsaFunc`.
pub fn build_ssa_function(index: &BinaryIndex, func_id: FuncId) -> Option<SsaFunc> {
    let low = lift_function(index, func_id)?;
    Some(lower_to_ssa(low, index))
}
