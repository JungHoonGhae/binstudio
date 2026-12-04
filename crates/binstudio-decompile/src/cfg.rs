//! Function CFG recovery from lowered `SsaFunc` blocks.

use binstudio_ir::{SsaFunc, Terminator};
use binstudio_loader::{BinaryIndex, FuncId};
use rustc_hash::FxHashSet;

use crate::{CfgBlock, CfgBranchKind, CfgEdge, FunctionCfg};

/// Builds a `FunctionCfg` containing reachable blocks, decoded instructions, and branch edges.
pub fn build_function_cfg(func_id: FuncId, ssa: &SsaFunc, index: &BinaryIndex) -> FunctionCfg {
    let reachable: FxHashSet<u32> = ssa.rpo.iter().map(|b| b.0).collect();
    let mut blocks = Vec::new();
    let mut edges = Vec::new();

    for bb in &ssa.blocks {
        if !reachable.is_empty() && !reachable.contains(&bb.id.0) {
            continue;
        }
        let insns = index.disassemble_range(bb.start_va, bb.end_va, 4096);
        blocks.push(CfgBlock {
            id: bb.id.0,
            start_va: bb.start_va,
            end_va: bb.end_va,
            insns,
        });

        match &bb.term {
            Terminator::Jump(t) => {
                edges.push(CfgEdge {
                    from: bb.id.0,
                    to: t.0,
                    kind: CfgBranchKind::Unconditional,
                });
            }
            Terminator::Branch { t_bb, f_bb, .. } => {
                edges.push(CfgEdge {
                    from: bb.id.0,
                    to: t_bb.0,
                    kind: CfgBranchKind::True,
                });
                edges.push(CfgEdge {
                    from: bb.id.0,
                    to: f_bb.0,
                    kind: CfgBranchKind::False,
                });
            }
            Terminator::Switch { cases, default, .. } => {
                let mut seen = FxHashSet::default();
                for &(_, t) in cases {
                    if seen.insert(t.0) {
                        edges.push(CfgEdge {
                            from: bb.id.0,
                            to: t.0,
                            kind: CfgBranchKind::Unconditional,
                        });
                    }
                }
                if let Some(d) = default
                    && seen.insert(d.0)
                {
                    edges.push(CfgEdge {
                        from: bb.id.0,
                        to: d.0,
                        kind: CfgBranchKind::Unconditional,
                    });
                }
            }
            Terminator::Ret(_) | Terminator::Trap | Terminator::IndirectJump { .. } => {}
        }
    }

    if blocks.is_empty()
        && let Some(rec) = index.function_by_id(func_id)
    {
        blocks.push(CfgBlock {
            id: 0,
            start_va: rec.start_va,
            end_va: rec.end_va,
            insns: index.disassemble_function(func_id, 4096),
        });
    }

    FunctionCfg {
        func_id,
        entry_block: blocks.first().map(|b| b.id).unwrap_or(0),
        blocks,
        edges,
    }
}
