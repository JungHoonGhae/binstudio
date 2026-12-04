//! Whole-function callgraph SCC `noreturn` propagation and ABI callee summarization.

use binstudio_loader::index::EXTERNAL_TARGET_BIT;
use binstudio_loader::{BinaryArch, BinaryIndex, FuncId};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::abi::{StdlibTypeHint, is_known_noreturn_symbol, lookup_stdlib_sig};
use crate::lift_arm64::lift_arm64_function;
use crate::lift_x86_64::lift_x86_64_function;
use crate::low::{LowExpr, LowFunc, LowInsnKind};
use crate::types::{AbiProfile, BinKind, CallTarget, REG_VEC_BASE, UnKind, Width};

/// Recovered calling-convention summary for an internal or external callee.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalleeSummary {
    pub arg_count: usize,
    pub fp_arg_count: usize,
    pub fp_arg_slots: Vec<usize>,
    pub ptr_args: Vec<usize>,
    pub returns_value: bool,
    pub returns_fp: bool,
    pub returns_ptr: bool,
    pub is_noreturn: bool,
    pub is_variadic: bool,
    pub fmt_arg_idx: Option<usize>,
}

/// Computes the set of function/stub virtual addresses confirmed `noreturn`
/// across the entire binary callgraph via Tarjan SCC reverse topological order.
pub fn compute_noreturn_set(index: &BinaryIndex) -> FxHashSet<u64> {
    let all: Vec<FuncId> = (0..index.functions.len() as u32).collect();
    compute_noreturn_over(index, &all)
}

use std::collections::VecDeque;

/// Computes `noreturn` status over the callgraph subgraph reachable from `root_va`.
pub fn compute_noreturn_set_from_va(index: &BinaryIndex, root_va: u64) -> FxHashSet<u64> {
    const MAX_NORETURN_SUBGRAPH: usize = 256;
    const MAX_TRANSITIVE_CALLEE_BYTES: u64 = 16_384;

    let Some((root_id, _)) = index.function_by_va(root_va) else {
        return FxHashSet::default();
    };
    let mut visited = FxHashSet::default();
    let mut queue = VecDeque::new();
    let mut nodes = Vec::new();
    visited.insert(root_id);
    queue.push_back((root_id, 0usize));

    while let Some((fid, depth)) = queue.pop_front() {
        nodes.push(fid);
        if nodes.len() >= MAX_NORETURN_SUBGRAPH {
            break;
        }
        for &target in index.callees_of(fid) {
            if (target & EXTERNAL_TARGET_BIT) != 0 || visited.contains(&target) {
                continue;
            }
            let enqueue = if depth == 0 {
                true
            } else {
                index
                    .function_by_id(target)
                    .is_some_and(|r| r.size() <= MAX_TRANSITIVE_CALLEE_BYTES)
            };
            if enqueue && visited.insert(target) {
                queue.push_back((target, depth + 1));
            }
        }
    }
    compute_noreturn_over(index, &nodes)
}

fn compute_noreturn_over(index: &BinaryIndex, nodes: &[FuncId]) -> FxHashSet<u64> {
    let mut noreturn_vas = FxHashSet::default();
    for (&stub_va, stub) in &index.import_stubs {
        if is_known_noreturn_symbol(&stub.symbol_name) {
            noreturn_vas.insert(stub_va);
        }
    }
    for (&got_va, sym) in &index.imports_by_got_va {
        if is_known_noreturn_symbol(sym) {
            noreturn_vas.insert(got_va);
        }
    }

    // Tarjan's strongly connected components over `nodes` yields SCCs in reverse
    // topological order (callees before callers).
    let node_set: FxHashSet<FuncId> = nodes.iter().copied().collect();
    let mut sccs: Vec<Vec<FuncId>> = Vec::new();
    let mut tarjan = TarjanState::default();
    for &fid in nodes {
        if !tarjan.indices.contains_key(&fid) {
            tarjan.strongconnect(fid, index, &node_set, &mut sccs);
        }
    }

    for scc in sccs {
        let scc_vas: FxHashSet<u64> = scc
            .iter()
            .filter_map(|&id| index.function_by_id(id).map(|f| f.start_va))
            .collect();

        // Check whether every function in this SCC provably cannot return.
        let mut scc_may_return = false;
        for &fid in &scc {
            let Some(rec) = index.function_by_id(fid) else {
                scc_may_return = true;
                break;
            };
            if is_known_noreturn_symbol(index.raw_function_name(fid)) {
                continue;
            }
            if function_may_return(
                index,
                fid,
                rec.start_va,
                rec.end_va,
                &noreturn_vas,
                &scc_vas,
            ) {
                scc_may_return = true;
                break;
            }
        }

        if !scc_may_return {
            for va in scc_vas {
                noreturn_vas.insert(va);
            }
        }
    }

    noreturn_vas
}

#[derive(Default)]
struct TarjanState {
    next_index: u32,
    indices: FxHashMap<FuncId, u32>,
    lowlink: FxHashMap<FuncId, u32>,
    on_stack: FxHashSet<FuncId>,
    stack: Vec<FuncId>,
}

impl TarjanState {
    fn strongconnect(
        &mut self,
        start: FuncId,
        index: &BinaryIndex,
        allowed: &FxHashSet<FuncId>,
        out_sccs: &mut Vec<Vec<FuncId>>,
    ) {
        let mut frames: Vec<(FuncId, usize)> = Vec::new();
        let idx = self.next_index;
        self.next_index += 1;
        self.indices.insert(start, idx);
        self.lowlink.insert(start, idx);
        self.stack.push(start);
        self.on_stack.insert(start);
        frames.push((start, 0));

        while let Some(&(v, ci)) = frames.last() {
            let callees = index.callees_of(v);
            if ci < callees.len() {
                if let Some(top) = frames.last_mut() {
                    top.1 = ci + 1;
                }
                let w = callees[ci];
                if (w & EXTERNAL_TARGET_BIT) != 0 || !allowed.contains(&w) {
                    continue;
                }
                if !self.indices.contains_key(&w) {
                    let w_idx = self.next_index;
                    self.next_index += 1;
                    self.indices.insert(w, w_idx);
                    self.lowlink.insert(w, w_idx);
                    self.stack.push(w);
                    self.on_stack.insert(w);
                    frames.push((w, 0));
                } else if self.on_stack.contains(&w) {
                    let iw = self.indices[&w];
                    let lv = self.lowlink[&v];
                    self.lowlink.insert(v, lv.min(iw));
                }
            } else {
                frames.pop();
                if self.lowlink[&v] == self.indices[&v] {
                    let mut comp = Vec::new();
                    while let Some(w) = self.stack.pop() {
                        self.on_stack.remove(&w);
                        comp.push(w);
                        if w == v {
                            break;
                        }
                    }
                    out_sccs.push(comp);
                }
                if let Some(&(parent, _)) = frames.last() {
                    let lv = self.lowlink[&v];
                    let lp = self.lowlink[&parent];
                    self.lowlink.insert(parent, lp.min(lv));
                }
            }
        }
    }
}

fn lift_for_summary_capped(index: &BinaryIndex, fid: FuncId, max_bytes: usize) -> Option<LowFunc> {
    let rec = index.function_by_id(fid)?;
    let raw_sz = rec.size() as usize;
    let sz = if raw_sz > max_bytes {
        2_048.min(raw_sz)
    } else {
        raw_sz
    };
    let end_va = rec.start_va.saturating_add(sz as u64);
    let bytes = index.read_bytes_at_va(rec.start_va, sz)?;
    let name = index.raw_function_name(fid);
    Some(match index.arch {
        BinaryArch::Arm64 => lift_arm64_function(index, name, rec.start_va, end_va, bytes),
        BinaryArch::X86_64 => lift_x86_64_function(index, name, rec.start_va, end_va, bytes),
    })
}

fn lift_for_summary(index: &BinaryIndex, fid: FuncId) -> Option<LowFunc> {
    lift_for_summary_capped(index, fid, usize::MAX)
}

fn target_is_noreturn(
    index: &BinaryIndex,
    target: &CallTarget,
    known_noreturn: &FxHashSet<u64>,
    scc_vas: &FxHashSet<u64>,
) -> bool {
    match target {
        CallTarget::Direct(va) => {
            known_noreturn.contains(va)
                || scc_vas.contains(va)
                || index
                    .resolve_symbol(*va)
                    .is_some_and(|s| is_known_noreturn_symbol(&s))
        }
        CallTarget::Named(n) => is_known_noreturn_symbol(n),
        CallTarget::Indirect => false,
    }
}

fn function_may_return(
    index: &BinaryIndex,
    fid: FuncId,
    start_va: u64,
    end_va: u64,
    known_noreturn: &FxHashSet<u64>,
    scc_vas: &FxHashSet<u64>,
) -> bool {
    if end_va.saturating_sub(start_va) > 16_384 {
        return true;
    }
    let Some(low) = lift_for_summary(index, fid) else {
        return true;
    };
    if low.insns.is_empty() {
        return true;
    }

    // Build basic-block leader map and check reachability to any Ret/Indirect/may-return TailCall.
    let va_to_idx: FxHashMap<u64, usize> = low
        .insns
        .iter()
        .enumerate()
        .map(|(i, insn)| (insn.addr, i))
        .collect();
    // Code the walk cannot see may return: a target inside the range that is not an
    // instruction, or control that leaves the range (a function whose recorded end is too
    // early, or a jump to a part of it placed elsewhere), unless it enters a function known
    // not to return.
    let leaves_to_may_return = |va: u64| {
        (start_va..end_va).contains(&va)
            || !target_is_noreturn(index, &CallTarget::Direct(va), known_noreturn, scc_vas)
    };
    let mut visited = vec![false; low.insns.len()];
    let mut wl = vec![0usize];

    while let Some(pos) = wl.pop() {
        if pos >= low.insns.len() || visited[pos] {
            continue;
        }
        visited[pos] = true;
        match &low.insns[pos].kind {
            LowInsnKind::Ret | LowInsnKind::IndirectJump(_) => return true,
            LowInsnKind::Trap => {}
            LowInsnKind::Jump(t) => {
                if let Some(&ti) = va_to_idx.get(t) {
                    wl.push(ti);
                } else if leaves_to_may_return(*t) {
                    return true;
                }
            }
            LowInsnKind::BranchCond { target, .. } => {
                if let Some(&ti) = va_to_idx.get(target) {
                    wl.push(ti);
                } else if leaves_to_may_return(*target) {
                    return true;
                }
                if pos + 1 < low.insns.len() {
                    wl.push(pos + 1);
                } else if leaves_to_may_return(end_va) {
                    return true;
                }
            }
            LowInsnKind::TailCall {
                target,
                is_noreturn,
            } => {
                if !*is_noreturn && !target_is_noreturn(index, target, known_noreturn, scc_vas) {
                    return true;
                }
            }
            LowInsnKind::Call {
                target,
                is_noreturn,
            } => {
                if !*is_noreturn && !target_is_noreturn(index, target, known_noreturn, scc_vas) {
                    if pos + 1 < low.insns.len() {
                        wl.push(pos + 1);
                    } else {
                        return true;
                    }
                }
            }
            _ => {
                if pos + 1 < low.insns.len() {
                    wl.push(pos + 1);
                } else if leaves_to_may_return(end_va) {
                    return true;
                }
            }
        }
    }

    false
}

/// Summarizes a callee's ABI arity, pointer parameters, return value presence, and `noreturn` flag.
pub fn summarize_callee(
    index: &BinaryIndex,
    target_va: u64,
    abi: &AbiProfile,
    noreturn_set: &FxHashSet<u64>,
) -> Option<CalleeSummary> {
    if let Some(sym) = index.resolve_symbol(target_va)
        && let Some(sig) = lookup_stdlib_sig(&sym)
    {
        let mut ptr_args = Vec::new();
        for (idx, ty) in sig.arg_types.iter().enumerate() {
            if matches!(
                ty,
                StdlibTypeHint::PtrVoid
                    | StdlibTypeHint::CStr
                    | StdlibTypeHint::PtrChar
                    | StdlibTypeHint::PtrInt32
            ) {
                ptr_args.push(idx);
            }
        }
        let returns_fp = matches!(
            sym.as_ref(),
            "atof" | "strtod" | "strtof" | "sin" | "cos" | "sqrt"
        );
        let returns_ptr = matches!(
            sig.ret_type,
            StdlibTypeHint::PtrVoid
                | StdlibTypeHint::CStr
                | StdlibTypeHint::PtrChar
                | StdlibTypeHint::PtrInt32
        );
        return Some(CalleeSummary {
            arg_count: sig.fixed_arity,
            fp_arg_count: 0,
            fp_arg_slots: Vec::new(),
            ptr_args,
            returns_value: sig.ret_type != StdlibTypeHint::Void && !sig.is_noreturn,
            returns_fp,
            returns_ptr,
            is_noreturn: sig.is_noreturn,
            is_variadic: sig.is_variadic,
            fmt_arg_idx: sig.fmt_arg_idx,
        });
    }

    let (fid, _) = index.function_by_va(target_va)?;
    let low = lift_for_summary_capped(index, fid, 8_192)?;
    let blocks = crate::cfg_pass::build_low_cfg(&low, noreturn_set);
    if blocks.is_empty() {
        return None;
    }

    // Track definite bit-level writes (`written_bits`) per block so 8/16-bit subregister
    // writes like `setae %cl` do not create false read-before-write edges on the enclosing register.
    let n_bbs = blocks.len();
    let mut out_written_bits = vec![[u64::MAX; 32]; n_bbs];
    let mut out_written_fp = vec![[true; 8]; n_bbs];
    let mut out_reg_is_ptr = vec![[false; 32]; n_bbs];
    let mut out_stack_is_ptr: Vec<FxHashMap<(u16, i64), bool>> = vec![FxHashMap::default(); n_bbs];

    let mut read_before_write_args = FxHashSet::default();
    let mut read_before_write_fp_args = FxHashSet::default();
    let mut ptr_reg_ids = FxHashSet::default();
    let mut writes_ret_reg = false;
    let mut writes_fp_ret_reg = false;
    let mut ret_looks_like_ptr = false;
    let mut has_ret = false;

    for _ in 0..8 {
        let mut changed = false;
        read_before_write_args.clear();
        read_before_write_fp_args.clear();
        ret_looks_like_ptr = false;
        for (bi, blk) in blocks.iter().enumerate() {
            let mut written_bits = if bi == 0 || blk.preds.is_empty() {
                [0u64; 32]
            } else {
                let mut acc = [u64::MAX; 32];
                for &p in &blk.preds {
                    for (r, slot) in acc.iter_mut().enumerate() {
                        *slot &= out_written_bits[p][r];
                    }
                }
                acc
            };
            let mut written_fp = if bi == 0 || blk.preds.is_empty() {
                [false; 8]
            } else {
                let mut acc = [true; 8];
                for &p in &blk.preds {
                    for (r, slot) in acc.iter_mut().enumerate() {
                        *slot &= out_written_fp[p][r];
                    }
                }
                acc
            };
            let mut reg_is_ptr = if bi == 0 || blk.preds.is_empty() {
                [false; 32]
            } else {
                let mut acc = [false; 32];
                for &p in &blk.preds {
                    for (r, slot) in acc.iter_mut().enumerate() {
                        *slot |= out_reg_is_ptr[p][r];
                    }
                }
                acc
            };
            let mut stack_is_ptr: FxHashMap<(u16, i64), bool> = FxHashMap::default();
            if bi != 0 && !blk.preds.is_empty() {
                for &p in &blk.preds {
                    for (&k, &v) in &out_stack_is_ptr[p] {
                        if v {
                            stack_is_ptr.insert(k, true);
                        } else {
                            stack_is_ptr.entry(k).or_insert(false);
                        }
                    }
                }
            }

            let visit_insn = |kind: &LowInsnKind,
                              written_bits: &mut [u64; 32],
                              written_fp: &mut [bool; 8],
                              reg_is_ptr: &mut [bool; 32],
                              stack_is_ptr: &mut FxHashMap<(u16, i64), bool>,
                              read_before_write_args: &mut FxHashSet<u16>,
                              read_before_write_fp_args: &mut FxHashSet<u16>,
                              ptr_reg_ids: &mut FxHashSet<u16>,
                              writes_ret_reg: &mut bool,
                              writes_fp_ret_reg: &mut bool,
                              ret_looks_like_ptr: &mut bool,
                              has_ret: &mut bool| {
                match kind {
                    LowInsnKind::Assign { dst, expr } => {
                        let is_bit_insert = if let LowExpr::BitInsert {
                            base,
                            val,
                            lsb,
                            width,
                        } = expr
                            && matches!(base.as_ref(), LowExpr::Reg(b, _) if b == dst)
                        {
                            collect_expr_reads(
                                val,
                                written_bits,
                                written_fp,
                                read_before_write_args,
                                read_before_write_fp_args,
                            );
                            collect_ptr_bases(val, ptr_reg_ids);
                            if (*dst as usize) < 32 {
                                let mask = width.mask().wrapping_shl((*lsb as u32).min(63));
                                written_bits[*dst as usize] |= mask;
                            } else if *dst >= REG_VEC_BASE && (*dst - REG_VEC_BASE) < 8 {
                                written_fp[(*dst - REG_VEC_BASE) as usize] = true;
                            }
                            true
                        } else {
                            collect_expr_reads(
                                expr,
                                written_bits,
                                written_fp,
                                read_before_write_args,
                                read_before_write_fp_args,
                            );
                            collect_ptr_bases(expr, ptr_reg_ids);
                            if (*dst as usize) < 32 {
                                written_bits[*dst as usize] = u64::MAX;
                            } else if *dst >= REG_VEC_BASE && (*dst - REG_VEC_BASE) < 8 {
                                written_fp[(*dst - REG_VEC_BASE) as usize] = true;
                            }
                            false
                        };
                        let rhs_is_ptr = !is_bit_insert
                            && eval_expr_is_ptr(expr, reg_is_ptr, stack_is_ptr, abi, index);
                        if (*dst as usize) < 32 {
                            reg_is_ptr[*dst as usize] = rhs_is_ptr;
                        }
                        if *dst == abi.ret_reg {
                            *writes_ret_reg = true;
                        } else if *dst == abi.fp_ret_reg {
                            *writes_fp_ret_reg = true;
                        }
                    }
                    LowInsnKind::SetFlags(fop) => match fop {
                        crate::low::LowFlagOp::Sub { lhs, rhs, .. }
                        | crate::low::LowFlagOp::Add { lhs, rhs, .. }
                        | crate::low::LowFlagOp::And { lhs, rhs, .. }
                        | crate::low::LowFlagOp::Ccmp { lhs, rhs, .. }
                        | crate::low::LowFlagOp::FloatCmp { lhs, rhs, .. }
                        | crate::low::LowFlagOp::MulOverflow { lhs, rhs, .. } => {
                            collect_expr_reads(
                                lhs,
                                written_bits,
                                written_fp,
                                read_before_write_args,
                                read_before_write_fp_args,
                            );
                            collect_expr_reads(
                                rhs,
                                written_bits,
                                written_fp,
                                read_before_write_args,
                                read_before_write_fp_args,
                            );
                        }
                        crate::low::LowFlagOp::Result { val, .. }
                        | crate::low::LowFlagOp::BitTest { val, .. } => {
                            collect_expr_reads(
                                val,
                                written_bits,
                                written_fp,
                                read_before_write_args,
                                read_before_write_fp_args,
                            );
                        }
                    },
                    LowInsnKind::Store { addr, val, width } => {
                        collect_expr_reads(
                            addr,
                            written_bits,
                            written_fp,
                            read_before_write_args,
                            read_before_write_fp_args,
                        );
                        collect_expr_reads(
                            val,
                            written_bits,
                            written_fp,
                            read_before_write_args,
                            read_before_write_fp_args,
                        );
                        collect_ptr_base_expr(addr, ptr_reg_ids);
                        if let Some(slot_key) = stack_slot_key(addr, abi) {
                            let val_is_ptr = *width == Width::B64
                                && eval_expr_is_ptr(val, reg_is_ptr, stack_is_ptr, abi, index);
                            stack_is_ptr.insert(slot_key, val_is_ptr);
                        }
                    }
                    LowInsnKind::BranchCond { cond, .. } => match cond {
                        crate::low::LowCond::Zero { val, .. }
                        | crate::low::LowCond::Bit { val, .. } => {
                            collect_expr_reads(
                                val,
                                written_bits,
                                written_fp,
                                read_before_write_args,
                                read_before_write_fp_args,
                            );
                        }
                        crate::low::LowCond::Flag(_) => {}
                    },
                    LowInsnKind::IndirectJump(e) => {
                        collect_expr_reads(
                            e,
                            written_bits,
                            written_fp,
                            read_before_write_args,
                            read_before_write_fp_args,
                        );
                    }
                    LowInsnKind::Switch { scrutinee, .. } => {
                        collect_expr_reads(
                            scrutinee,
                            written_bits,
                            written_fp,
                            read_before_write_args,
                            read_before_write_fp_args,
                        );
                    }
                    LowInsnKind::Call { target, .. } => {
                        for &areg in abi.arg_regs {
                            if (areg as usize) < 32 {
                                written_bits[areg as usize] = u64::MAX;
                                reg_is_ptr[areg as usize] = false;
                            }
                        }
                        for &freg in abi.fp_arg_regs {
                            if freg >= REG_VEC_BASE && (freg - REG_VEC_BASE) < 8 {
                                written_fp[(freg - REG_VEC_BASE) as usize] = true;
                            }
                        }
                        let callee_sig = match target {
                            CallTarget::Named(n) => lookup_stdlib_sig(n),
                            CallTarget::Direct(va) => index
                                .resolve_symbol(*va)
                                .and_then(|s| lookup_stdlib_sig(&s)),
                            CallTarget::Indirect => None,
                        };
                        let callee_returns_ptr = callee_sig.is_some_and(|s| {
                            matches!(
                                s.ret_type,
                                StdlibTypeHint::PtrVoid
                                    | StdlibTypeHint::CStr
                                    | StdlibTypeHint::PtrChar
                                    | StdlibTypeHint::PtrInt32
                            )
                        });
                        if (abi.ret_reg as usize) < 32 {
                            written_bits[abi.ret_reg as usize] = u64::MAX;
                            reg_is_ptr[abi.ret_reg as usize] = callee_returns_ptr;
                        }
                        if abi.fp_ret_reg >= REG_VEC_BASE && (abi.fp_ret_reg - REG_VEC_BASE) < 8 {
                            written_fp[(abi.fp_ret_reg - REG_VEC_BASE) as usize] = true;
                        }
                        let callee_void =
                            callee_sig.is_some_and(|s| s.ret_type == StdlibTypeHint::Void);
                        if !callee_void {
                            *writes_ret_reg = true;
                        }
                    }
                    LowInsnKind::TailCall { target, .. } => {
                        *has_ret = true;
                        let callee_void = match target {
                            CallTarget::Named(n) => lookup_stdlib_sig(n)
                                .is_some_and(|s| s.ret_type == StdlibTypeHint::Void),
                            CallTarget::Direct(va) => index
                                .resolve_symbol(*va)
                                .and_then(|s| lookup_stdlib_sig(&s))
                                .is_some_and(|s| s.ret_type == StdlibTypeHint::Void),
                            CallTarget::Indirect => false,
                        };
                        if !callee_void {
                            *writes_ret_reg = true;
                        }
                    }
                    LowInsnKind::Ret => {
                        *has_ret = true;
                        if (abi.ret_reg as usize) < 32 && reg_is_ptr[abi.ret_reg as usize] {
                            *ret_looks_like_ptr = true;
                        }
                    }
                    _ => {}
                }
            };

            for insn in &blk.insns {
                visit_insn(
                    &insn.kind,
                    &mut written_bits,
                    &mut written_fp,
                    &mut reg_is_ptr,
                    &mut stack_is_ptr,
                    &mut read_before_write_args,
                    &mut read_before_write_fp_args,
                    &mut ptr_reg_ids,
                    &mut writes_ret_reg,
                    &mut writes_fp_ret_reg,
                    &mut ret_looks_like_ptr,
                    &mut has_ret,
                );
            }
            if let Some(term) = &blk.term_insn {
                visit_insn(
                    &term.kind,
                    &mut written_bits,
                    &mut written_fp,
                    &mut reg_is_ptr,
                    &mut stack_is_ptr,
                    &mut read_before_write_args,
                    &mut read_before_write_fp_args,
                    &mut ptr_reg_ids,
                    &mut writes_ret_reg,
                    &mut writes_fp_ret_reg,
                    &mut ret_looks_like_ptr,
                    &mut has_ret,
                );
            }

            if written_bits != out_written_bits[bi]
                || written_fp != out_written_fp[bi]
                || reg_is_ptr != out_reg_is_ptr[bi]
                || stack_is_ptr != out_stack_is_ptr[bi]
            {
                out_written_bits[bi] = written_bits;
                out_written_fp[bi] = written_fp;
                out_reg_is_ptr[bi] = reg_is_ptr;
                out_stack_is_ptr[bi] = stack_is_ptr;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let mut max_gp_idx: Option<usize> = None;
    let mut ptr_args = Vec::new();
    let mut gp_live = Vec::new();
    for (idx, &areg) in abi.arg_regs.iter().enumerate() {
        if abi.is_reserved(areg) {
            continue;
        }
        if read_before_write_args.contains(&areg) {
            max_gp_idx = Some(max_gp_idx.map_or(idx, |m| m.max(idx)));
            gp_live.push(idx);
            if ptr_reg_ids.contains(&areg) {
                ptr_args.push(idx);
            }
        }
    }

    let mut max_fp_idx: Option<usize> = None;
    let mut fp_arg_slots = Vec::new();
    for (idx, &freg) in abi.fp_arg_regs.iter().enumerate() {
        if read_before_write_fp_args.contains(&freg) {
            if abi.positional_fp_slots && gp_live.contains(&idx) {
                continue;
            }
            max_fp_idx = Some(max_fp_idx.map_or(idx, |m| m.max(idx)));
            fp_arg_slots.push(idx);
        }
    }

    let arg_count = max_gp_idx.map_or(0, |m| m + 1);
    let fp_arg_count = max_fp_idx.map_or(0, |m| m + 1);
    let returns_fp = writes_fp_ret_reg && !writes_ret_reg;
    let is_noreturn = noreturn_set.contains(&target_va) || !has_ret;
    let (gp_caller_ok, fp_caller_ok) = any_caller_reads_gp_fp_return(index, fid, abi);
    let caller_ret_used = if returns_fp {
        fp_caller_ok
    } else {
        gp_caller_ok
    };
    let returns_value =
        !is_noreturn && (writes_ret_reg || writes_fp_ret_reg) && caller_ret_used != Some(false);

    Some(CalleeSummary {
        arg_count,
        fp_arg_count,
        fp_arg_slots,
        ptr_args,
        returns_value,
        returns_fp,
        returns_ptr: ret_looks_like_ptr,
        is_noreturn,
        is_variadic: false,
        fmt_arg_idx: None,
    })
}

fn stack_slot_key(addr: &LowExpr, abi: &AbiProfile) -> Option<(u16, i64)> {
    match addr {
        LowExpr::Reg(r, _) if *r == abi.sp_reg || *r == abi.fp_reg => Some((*r, 0)),
        LowExpr::BinOp(BinKind::Add, l, c, _) => {
            if let (LowExpr::Reg(r, _), LowExpr::Const(off, _)) = (l.as_ref(), c.as_ref())
                && (*r == abi.sp_reg || *r == abi.fp_reg)
            {
                Some((*r, *off as i64))
            } else {
                None
            }
        }
        LowExpr::BinOp(BinKind::Sub, l, c, _) => {
            if let (LowExpr::Reg(r, _), LowExpr::Const(off, _)) = (l.as_ref(), c.as_ref())
                && (*r == abi.sp_reg || *r == abi.fp_reg)
            {
                Some((*r, -(*off as i64)))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn eval_expr_is_ptr(
    expr: &LowExpr,
    reg_is_ptr: &[bool; 32],
    stack_is_ptr: &FxHashMap<(u16, i64), bool>,
    abi: &AbiProfile,
    index: &BinaryIndex,
) -> bool {
    match expr {
        LowExpr::GlobalAddr(_) => true,
        LowExpr::Const(c, _) => *c > 0x1000 && index.read_cstring_at_va(*c).is_some(),
        LowExpr::Reg(r, w) => *w == Width::B64 && (*r as usize) < 32 && reg_is_ptr[*r as usize],
        LowExpr::BitSlice {
            base,
            lsb: 0,
            width: Width::B64,
        }
        | LowExpr::UnaryOp(UnKind::Zext | UnKind::Trunc, base, _) => {
            eval_expr_is_ptr(base, reg_is_ptr, stack_is_ptr, abi, index)
        }
        LowExpr::Load(addr, Width::B64) => stack_slot_key(addr, abi)
            .and_then(|k| stack_is_ptr.get(&k).copied())
            .unwrap_or(false),
        LowExpr::Select { t_val, f_val, .. } => {
            eval_expr_is_ptr(t_val, reg_is_ptr, stack_is_ptr, abi, index)
                || eval_expr_is_ptr(f_val, reg_is_ptr, stack_is_ptr, abi, index)
        }
        _ => false,
    }
}

/// Checks independently whether any direct non-self caller of `callee_fid` reads `abi.ret_reg`
/// (GP) or `abi.fp_ret_reg` (FP) after calling `callee_fid` before overwriting or discarding it.
pub fn any_caller_reads_gp_fp_return(
    index: &BinaryIndex,
    callee_fid: FuncId,
    abi: &AbiProfile,
) -> (Option<bool>, Option<bool>) {
    let mut visited = FxHashSet::default();
    any_caller_reads_gp_fp_return_rec(index, callee_fid, abi, 0, &mut visited)
}

pub fn any_caller_reads_return(
    index: &BinaryIndex,
    callee_fid: FuncId,
    abi: &AbiProfile,
) -> Option<bool> {
    let (gp, fp) = any_caller_reads_gp_fp_return(index, callee_fid, abi);
    match (gp, fp) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), _) | (_, Some(false)) => Some(false),
        (None, None) => None,
    }
}

fn direct_callee_reads_reg_before_write(
    index: &BinaryIndex,
    target: &CallTarget,
    reg: u16,
) -> bool {
    let target_va = match target {
        CallTarget::Direct(va) => *va,
        CallTarget::Named(n) => {
            return lookup_stdlib_sig(n).is_some_and(|s| s.fixed_arity >= 1);
        }
        CallTarget::Indirect => return false,
    };
    if let Some(sym) = index.resolve_symbol(target_va)
        && let Some(sig) = lookup_stdlib_sig(&sym)
    {
        return sig.fixed_arity >= 1 || sig.is_variadic;
    }
    let Some((fid, _)) = index.function_by_va(target_va) else {
        return false;
    };
    let Some(low) = lift_for_summary(index, fid) else {
        return false;
    };
    for insn in low.insns.iter().take(48) {
        if insn_reads_reg(&insn.kind, reg) {
            return true;
        }
        match &insn.kind {
            LowInsnKind::Assign { dst, .. } if *dst == reg => return false,
            LowInsnKind::Call { .. } => return false,
            LowInsnKind::Ret | LowInsnKind::TailCall { .. } | LowInsnKind::Trap => return false,
            _ => {}
        }
    }
    false
}

fn any_caller_reads_gp_fp_return_rec(
    index: &BinaryIndex,
    callee_fid: FuncId,
    abi: &AbiProfile,
    depth: usize,
    visited: &mut FxHashSet<FuncId>,
) -> (Option<bool>, Option<bool>) {
    if depth >= 4 || !visited.insert(callee_fid) {
        return (None, None);
    }
    let Some(callee_rec) = index.function_by_id(callee_fid) else {
        return (None, None);
    };
    let callee_va = callee_rec.start_va;
    let mut callers: Vec<FuncId> = index
        .callers_of(callee_fid)
        .iter()
        .copied()
        .filter(|&c| (c & EXTERNAL_TARGET_BIT) == 0 && c != callee_fid)
        .collect();
    if callers.is_empty() {
        return (None, None);
    }
    callers.sort_by_key(|&fid| index.function_by_id(fid).map_or(u64::MAX, |r| r.size()));
    let has_small = callers.iter().any(|&fid| {
        index
            .function_by_id(fid)
            .is_some_and(|r| r.size() <= 16_384)
    });
    if has_small {
        callers.retain(|&fid| {
            index
                .function_by_id(fid)
                .is_some_and(|r| r.size() <= 16_384)
        });
        callers.truncate(8);
    } else {
        callers.truncate(2);
    }

    let empty_nr = FxHashSet::default();
    let mut saw_caller = false;
    let mut gp_read = false;
    let mut fp_read = false;

    for caller_fid in callers {
        if gp_read && fp_read {
            break;
        }
        let Some(low) = lift_for_summary_capped(index, caller_fid, 16_384) else {
            continue;
        };
        let blocks = crate::cfg_pass::build_low_cfg(&low, &empty_nr);
        if blocks.is_empty() {
            continue;
        }
        saw_caller = true;
        for (bi, blk) in blocks.iter().enumerate() {
            for (pos, insn) in blk.insns.iter().enumerate() {
                if let LowInsnKind::Call {
                    target: CallTarget::Direct(tva),
                    ..
                } = insn.kind
                    && tva == callee_va
                {
                    let mut seen_bbs = FxHashSet::default();
                    let mut wl = vec![(bi, pos + 1, true, true)];
                    while let Some((cbi, start_idx, mut gp_live, mut fp_live)) = wl.pop() {
                        if !seen_bbs.insert((cbi, start_idx, gp_live, fp_live)) {
                            continue;
                        }
                        let cblk = &blocks[cbi];
                        for ci in cblk.insns.iter().skip(start_idx) {
                            if gp_live && insn_reads_reg(&ci.kind, abi.ret_reg) {
                                gp_read = true;
                                gp_live = false;
                            }
                            if fp_live && insn_reads_reg(&ci.kind, abi.fp_ret_reg) {
                                fp_read = true;
                                fp_live = false;
                            }
                            match &ci.kind {
                                LowInsnKind::Assign { dst, .. } => {
                                    if *dst == abi.ret_reg {
                                        gp_live = false;
                                    }
                                    if *dst == abi.fp_ret_reg {
                                        fp_live = false;
                                    }
                                }
                                LowInsnKind::Call { target, .. } => {
                                    if gp_live
                                        && abi.arg_regs.first() == Some(&abi.ret_reg)
                                        && direct_callee_reads_reg_before_write(
                                            index,
                                            target,
                                            abi.ret_reg,
                                        )
                                    {
                                        gp_read = true;
                                    }
                                    if fp_live
                                        && abi.fp_arg_regs.first() == Some(&abi.fp_ret_reg)
                                        && direct_callee_reads_reg_before_write(
                                            index,
                                            target,
                                            abi.fp_ret_reg,
                                        )
                                    {
                                        fp_read = true;
                                    }
                                    gp_live = false;
                                    fp_live = false;
                                }
                                _ => {}
                            }
                            if !gp_live && !fp_live {
                                break;
                            }
                        }
                        if !gp_live && !fp_live {
                            continue;
                        }
                        if let Some(term) = &cblk.term_insn {
                            if gp_live && insn_reads_reg(&term.kind, abi.ret_reg) {
                                gp_read = true;
                                gp_live = false;
                            }
                            if fp_live && insn_reads_reg(&term.kind, abi.fp_ret_reg) {
                                fp_read = true;
                                fp_live = false;
                            }
                            if matches!(term.kind, LowInsnKind::Ret) {
                                let (sub_gp, sub_fp) = any_caller_reads_gp_fp_return_rec(
                                    index,
                                    caller_fid,
                                    abi,
                                    depth + 1,
                                    visited,
                                );
                                if gp_live && sub_gp == Some(true) {
                                    gp_read = true;
                                }
                                if fp_live && sub_fp == Some(true) {
                                    fp_read = true;
                                }
                                continue;
                            }
                            if matches!(term.kind, LowInsnKind::TailCall { .. } | LowInsnKind::Trap)
                            {
                                continue;
                            }
                        }
                        for &succ in &cblk.succs {
                            wl.push((succ, 0, gp_live, fp_live));
                        }
                    }
                }
            }
            if let Some(term) = &blk.term_insn
                && let LowInsnKind::TailCall {
                    target: CallTarget::Direct(tva),
                    ..
                } = term.kind
                && tva == callee_va
            {
                let (sub_gp, sub_fp) =
                    any_caller_reads_gp_fp_return_rec(index, caller_fid, abi, depth + 1, visited);
                if sub_gp != Some(false) {
                    gp_read = true;
                }
                if sub_fp != Some(false) {
                    fp_read = true;
                }
            }
        }
    }

    if saw_caller {
        (Some(gp_read), Some(fp_read))
    } else {
        (None, None)
    }
}

fn expr_reads_reg(expr: &LowExpr, reg: u16) -> bool {
    match expr {
        LowExpr::Reg(id, _) => *id == reg,
        LowExpr::BitSlice { base, .. }
        | LowExpr::UnaryOp(_, base, _)
        | LowExpr::Load(base, _)
        | LowExpr::VecSplat { val: base, .. }
        | LowExpr::VecReduceAdd { vec: base, .. }
        | LowExpr::VecExtractLane { vec: base, .. } => expr_reads_reg(base, reg),
        LowExpr::BitInsert { base, val, .. }
        | LowExpr::BinOp(_, base, val, _)
        | LowExpr::VecBinOp {
            lhs: base,
            rhs: val,
            ..
        }
        | LowExpr::VecUzp1 {
            lhs: base,
            rhs: val,
            ..
        }
        | LowExpr::VecUzp2 {
            lhs: base,
            rhs: val,
            ..
        }
        | LowExpr::VecInsertLane { vec: base, val, .. } => {
            expr_reads_reg(base, reg) || expr_reads_reg(val, reg)
        }
        LowExpr::VecDot { acc, lhs, rhs, .. } => {
            expr_reads_reg(acc, reg) || expr_reads_reg(lhs, reg) || expr_reads_reg(rhs, reg)
        }
        LowExpr::VecShuffle { lhs, rhs, .. } => {
            expr_reads_reg(lhs, reg) || rhs.as_ref().is_some_and(|r| expr_reads_reg(r, reg))
        }
        LowExpr::Select {
            cond, t_val, f_val, ..
        } => {
            let c_read = match cond {
                crate::low::LowCond::Zero { val, .. } | crate::low::LowCond::Bit { val, .. } => {
                    expr_reads_reg(val, reg)
                }
                crate::low::LowCond::Flag(_) => false,
            };
            c_read || expr_reads_reg(t_val, reg) || expr_reads_reg(f_val, reg)
        }
        LowExpr::Const(_, _) | LowExpr::GlobalAddr(_) | LowExpr::Intrinsic(_) => false,
    }
}

fn insn_reads_reg(kind: &LowInsnKind, reg: u16) -> bool {
    match kind {
        LowInsnKind::Assign { expr, .. } => expr_reads_reg(expr, reg),
        LowInsnKind::SetFlags(fop) => match fop {
            crate::low::LowFlagOp::Sub { lhs, rhs, .. }
            | crate::low::LowFlagOp::Add { lhs, rhs, .. }
            | crate::low::LowFlagOp::And { lhs, rhs, .. }
            | crate::low::LowFlagOp::Ccmp { lhs, rhs, .. }
            | crate::low::LowFlagOp::FloatCmp { lhs, rhs, .. }
            | crate::low::LowFlagOp::MulOverflow { lhs, rhs, .. } => {
                expr_reads_reg(lhs, reg) || expr_reads_reg(rhs, reg)
            }
            crate::low::LowFlagOp::Result { val, .. }
            | crate::low::LowFlagOp::BitTest { val, .. } => expr_reads_reg(val, reg),
        },
        LowInsnKind::Store { addr, val, .. } => {
            expr_reads_reg(addr, reg) || expr_reads_reg(val, reg)
        }
        LowInsnKind::BranchCond { cond, .. } => match cond {
            crate::low::LowCond::Zero { val, .. } | crate::low::LowCond::Bit { val, .. } => {
                expr_reads_reg(val, reg)
            }
            crate::low::LowCond::Flag(_) => false,
        },
        LowInsnKind::IndirectJump(e) | LowInsnKind::Switch { scrutinee: e, .. } => {
            expr_reads_reg(e, reg)
        }
        _ => false,
    }
}

fn collect_expr_reads(
    expr: &LowExpr,
    written_bits: &[u64; 32],
    written_fp: &[bool; 8],
    reads: &mut FxHashSet<u16>,
    fp_reads: &mut FxHashSet<u16>,
) {
    match expr {
        LowExpr::Reg(id, w) => {
            if (*id as usize) < 32 && (w.mask() & !written_bits[*id as usize]) != 0 {
                reads.insert(*id);
            } else if *id >= REG_VEC_BASE
                && (*id - REG_VEC_BASE) < 8
                && !written_fp[(*id - REG_VEC_BASE) as usize]
            {
                fp_reads.insert(*id);
            }
        }
        LowExpr::BitSlice { base, lsb, width } => {
            if let LowExpr::Reg(id, _) = base.as_ref() {
                if (*id as usize) < 32 {
                    let req = width.mask().wrapping_shl((*lsb as u32).min(63));
                    if (req & !written_bits[*id as usize]) != 0 {
                        reads.insert(*id);
                    }
                } else if *id >= REG_VEC_BASE
                    && (*id - REG_VEC_BASE) < 8
                    && !written_fp[(*id - REG_VEC_BASE) as usize]
                {
                    fp_reads.insert(*id);
                }
            } else {
                collect_expr_reads(base, written_bits, written_fp, reads, fp_reads);
            }
        }
        LowExpr::UnaryOp(_, base, _)
        | LowExpr::Load(base, _)
        | LowExpr::VecSplat { val: base, .. }
        | LowExpr::VecReduceAdd { vec: base, .. }
        | LowExpr::VecExtractLane { vec: base, .. } => {
            collect_expr_reads(base, written_bits, written_fp, reads, fp_reads);
        }
        LowExpr::BitInsert { base, val, .. }
        | LowExpr::BinOp(_, base, val, _)
        | LowExpr::VecBinOp {
            lhs: base,
            rhs: val,
            ..
        }
        | LowExpr::VecUzp1 {
            lhs: base,
            rhs: val,
            ..
        }
        | LowExpr::VecUzp2 {
            lhs: base,
            rhs: val,
            ..
        }
        | LowExpr::VecInsertLane { vec: base, val, .. } => {
            collect_expr_reads(base, written_bits, written_fp, reads, fp_reads);
            collect_expr_reads(val, written_bits, written_fp, reads, fp_reads);
        }
        LowExpr::VecDot { acc, lhs, rhs, .. } => {
            collect_expr_reads(acc, written_bits, written_fp, reads, fp_reads);
            collect_expr_reads(lhs, written_bits, written_fp, reads, fp_reads);
            collect_expr_reads(rhs, written_bits, written_fp, reads, fp_reads);
        }
        LowExpr::VecShuffle { lhs, rhs, .. } => {
            collect_expr_reads(lhs, written_bits, written_fp, reads, fp_reads);
            if let Some(r) = rhs {
                collect_expr_reads(r, written_bits, written_fp, reads, fp_reads);
            }
        }
        LowExpr::Select {
            cond, t_val, f_val, ..
        } => {
            match cond {
                crate::low::LowCond::Zero { val, .. } | crate::low::LowCond::Bit { val, .. } => {
                    collect_expr_reads(val, written_bits, written_fp, reads, fp_reads);
                }
                crate::low::LowCond::Flag(_) => {}
            }
            collect_expr_reads(t_val, written_bits, written_fp, reads, fp_reads);
            collect_expr_reads(f_val, written_bits, written_fp, reads, fp_reads);
        }
        LowExpr::Const(_, _) | LowExpr::GlobalAddr(_) | LowExpr::Intrinsic(_) => {}
    }
}

fn collect_ptr_bases(expr: &LowExpr, ptr_regs: &mut FxHashSet<u16>) {
    match expr {
        LowExpr::Load(addr, _) => collect_ptr_base_expr(addr, ptr_regs),
        LowExpr::BinOp(_, l, r, _)
        | LowExpr::BitInsert {
            base: l, val: r, ..
        } => {
            collect_ptr_bases(l, ptr_regs);
            collect_ptr_bases(r, ptr_regs);
        }
        LowExpr::UnaryOp(_, inner, _) | LowExpr::BitSlice { base: inner, .. } => {
            collect_ptr_bases(inner, ptr_regs);
        }
        _ => {}
    }
}

fn collect_ptr_base_expr(addr: &LowExpr, ptr_regs: &mut FxHashSet<u16>) {
    match addr {
        LowExpr::Reg(id, _) => {
            ptr_regs.insert(*id);
        }
        LowExpr::BitSlice { base, .. } => collect_ptr_base_expr(base, ptr_regs),
        LowExpr::BinOp(BinKind::Add | BinKind::Sub, l, _, _) => {
            collect_ptr_base_expr(l, ptr_regs);
        }
        _ => {}
    }
}
