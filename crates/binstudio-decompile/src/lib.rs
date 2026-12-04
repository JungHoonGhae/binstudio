//! Clean-room 6-stage C pseudocode decompiler and CFG recovery crate.

mod c_ast;
pub mod cfg;
pub mod structure;
mod types_infer;

use binstudio_ir::build_ssa_function;
use binstudio_loader::{BinaryIndex, DecodedInsn, FuncId};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Annotation lookup seam consulted during C emission without coupling to `BinDb`.
pub trait SymbolOverlay {
    fn function_name(&self, rva: u64) -> Option<&str> {
        let _ = rva;
        None
    }

    fn variable_name(&self, func_rva: u64, var_id: &str) -> Option<&str> {
        let _ = (func_rva, var_id);
        None
    }

    fn variable_type(&self, func_rva: u64, var_id: &str) -> Option<&str> {
        let _ = (func_rva, var_id);
        None
    }

    fn comment(&self, rva: u64) -> Option<&str> {
        let _ = rva;
        None
    }
}

/// Default no-op overlay used when decompiling directly from `BinaryIndex`.
#[derive(Clone, Copy, Debug, Default)]
pub struct EmptyOverlay;

impl SymbolOverlay for EmptyOverlay {}

/// Single line of decompiled C pseudocode paired with originating address provenance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecompiledLine {
    pub text: String,
    pub rva: Option<u64>,
}

/// Recovered parameter or local variable metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveredVar {
    pub id: String,
    pub name: String,
    pub c_type: String,
}

/// Complete output of decompiling one function.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecompiledFunction {
    pub func_id: FuncId,
    pub rva: u64,
    pub name: String,
    pub signature: String,
    pub vars: Vec<RecoveredVar>,
    pub lines: Vec<DecompiledLine>,
    pub line_to_rva: Vec<Option<u64>>,
    pub c_code: String,
    pub warnings: Vec<String>,
}

/// Control-flow edge classification for recovered function CFGs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CfgBranchKind {
    Unconditional,
    True,
    False,
}

/// Directed control-flow edge between basic blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CfgEdge {
    pub from: u32,
    pub to: u32,
    pub kind: CfgBranchKind,
}

/// Basic block in a recovered function CFG.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CfgBlock {
    pub id: u32,
    pub start_va: u64,
    pub end_va: u64,
    pub insns: Vec<DecodedInsn>,
}

/// Complete function CFG ready for layout and UI/CLI rendering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionCfg {
    pub func_id: FuncId,
    pub entry_block: u32,
    pub blocks: Vec<CfgBlock>,
    pub edges: Vec<CfgEdge>,
}

/// Errors returned by baseline decompilation or CFG recovery.
#[derive(Debug, Error)]
pub enum DecompileError {
    #[error("function id {0} not found in binary index")]
    FunctionNotFound(FuncId),

    #[error("missing executable code bytes at {0:#x}")]
    MissingCodeBytes(u64),
}

/// Pluggable decompiler trait so Slice 2 upgrades internals without changing `BinDb` or callers.
pub trait Decompiler: Send + Sync {
    fn decompile(
        &self,
        index: &BinaryIndex,
        func_id: FuncId,
        overlay: &dyn SymbolOverlay,
    ) -> Result<DecompiledFunction, DecompileError>;

    fn recover_cfg(
        &self,
        index: &BinaryIndex,
        func_id: FuncId,
    ) -> Result<FunctionCfg, DecompileError>;
}

/// Baseline Slice 1 decompiler built on `binstudio-ir` + `structure`.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultDecompiler;

impl Decompiler for DefaultDecompiler {
    fn decompile(
        &self,
        index: &BinaryIndex,
        func_id: FuncId,
        overlay: &dyn SymbolOverlay,
    ) -> Result<DecompiledFunction, DecompileError> {
        decompile_function_with_overlay(index, func_id, overlay)
    }

    fn recover_cfg(
        &self,
        index: &BinaryIndex,
        func_id: FuncId,
    ) -> Result<FunctionCfg, DecompileError> {
        recover_function_cfg(index, func_id)
    }
}

/// Decompiles a function without overlay overrides.
pub fn decompile_function(
    index: &BinaryIndex,
    func_id: FuncId,
) -> Result<DecompiledFunction, DecompileError> {
    decompile_function_with_overlay(index, func_id, &EmptyOverlay)
}

/// Decompiles a function while consulting `overlay` for names, types, and comments.
pub fn decompile_function_with_overlay(
    index: &BinaryIndex,
    func_id: FuncId,
    overlay: &dyn SymbolOverlay,
) -> Result<DecompiledFunction, DecompileError> {
    let rec = index
        .function_by_id(func_id)
        .ok_or(DecompileError::FunctionNotFound(func_id))?;
    let ssa =
        build_ssa_function(index, func_id).ok_or(DecompileError::MissingCodeBytes(rec.start_va))?;
    Ok(structure::decompile_ssa_to_c(func_id, &ssa, index, overlay))
}

/// Recovers basic blocks and control-flow edges for a function.
pub fn recover_function_cfg(
    index: &BinaryIndex,
    func_id: FuncId,
) -> Result<FunctionCfg, DecompileError> {
    let rec = index
        .function_by_id(func_id)
        .ok_or(DecompileError::FunctionNotFound(func_id))?;
    let ssa =
        build_ssa_function(index, func_id).ok_or(DecompileError::MissingCodeBytes(rec.start_va))?;
    Ok(cfg::build_function_cfg(func_id, &ssa, index))
}
