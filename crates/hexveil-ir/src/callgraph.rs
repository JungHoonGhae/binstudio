//! Whole-function callgraph SCC `noreturn` propagation and ABI callee summarization.

use hexveil_loader::index::EXTERNAL_TARGET_BIT;
use hexveil_loader::{BinaryArch, BinaryIndex, FuncId};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::abi::{StdlibTypeHint, is_known_noreturn_symbol, lookup_stdlib_sig};
use crate::lift_arm64::lift_arm64_function;
use crate::lift_x86_64::lift_x86_64_function;
use crate::low::{LowExpr, LowFunc, LowInsnKind};
use crate::types::{AbiProfile, CallTarget};

/// Recovered calling-convention summary for an internal or external callee.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalleeSummary {
    pub arg_count: usize,
    pub ptr_args: Vec<usize>,
    pub returns_value: bool,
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

/// Computes `noreturn` status over the callgraph subgraph reachable from `root_va`.
pub fn compute_noreturn_set_from_va(index: &BinaryIndex, root_va: u64) -> FxHashSet<u64> {
    let Some((root_id, _)) = index.function_by_va(root_va) else {
        return FxHashSet::default();
    };
    let mut visited = FxHashSet::default();
    let mut stack = vec![root_id];
    let mut nodes = Vec::new();
    while let Some(fid) = stack.pop() {
        if !visited.insert(fid) {
            continue;
        }
        nodes.push(fid);
        for &target in index.callees_of(fid) {
            if (target & EXTERNAL_TARGET_BIT) == 0 && !visited.contains(&target) {
                stack.push(target);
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
        v: FuncId,
        index: &BinaryIndex,
        allowed: &FxHashSet<FuncId>,
        out_sccs: &mut Vec<Vec<FuncId>>,
    ) {
        let idx = self.next_index;
        self.next_index += 1;
        self.indices.insert(v, idx);
        self.lowlink.insert(v, idx);
        self.stack.push(v);
        self.on_stack.insert(v);

        for &w in index.callees_of(v) {
            if (w & EXTERNAL_TARGET_BIT) != 0 || !allowed.contains(&w) {
                continue;
            }
            if !self.indices.contains_key(&w) {
                self.strongconnect(w, index, allowed, out_sccs);
                let lw = self.lowlink[&w];
                let lv = self.lowlink[&v];
                self.lowlink.insert(v, lv.min(lw));
            } else if self.on_stack.contains(&w) {
                let iw = self.indices[&w];
                let lv = self.lowlink[&v];
                self.lowlink.insert(v, lv.min(iw));
            }
        }

        if self.lowlink[&v] == idx {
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
    }
}

fn lift_for_summary(index: &BinaryIndex, fid: FuncId) -> Option<LowFunc> {
    let rec = index.function_by_id(fid)?;
    let bytes = index.read_bytes_at_va(rec.start_va, rec.size() as usize)?;
    let name = index.raw_function_name(fid);
    Some(match index.arch {
        BinaryArch::Arm64 => lift_arm64_function(index, name, rec.start_va, rec.end_va, bytes),
        BinaryArch::X86_64 => lift_x86_64_function(index, name, rec.start_va, rec.end_va, bytes),
    })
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
    _start_va: u64,
    _end_va: u64,
    known_noreturn: &FxHashSet<u64>,
    scc_vas: &FxHashSet<u64>,
) -> bool {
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
                } else {
                    return true;
                }
            }
            LowInsnKind::BranchCond { target, .. } => {
                if let Some(&ti) = va_to_idx.get(target) {
                    wl.push(ti);
                }
                if pos + 1 < low.insns.len() {
                    wl.push(pos + 1);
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
        return Some(CalleeSummary {
            arg_count: sig.fixed_arity,
            ptr_args,
            returns_value: sig.ret_type != StdlibTypeHint::Void && !sig.is_noreturn,
            is_noreturn: sig.is_noreturn,
            is_variadic: sig.is_variadic,
            fmt_arg_idx: sig.fmt_arg_idx,
        });
    }

    let (fid, _) = index.function_by_va(target_va)?;
    let low = lift_for_summary(index, fid)?;
    let blocks = crate::cfg_pass::build_low_cfg(&low, noreturn_set);
    if blocks.is_empty() {
        return None;
    }

    // Track definite bit-level writes (`written_bits`) per block so 8/16-bit subregister
    // writes like `setae %cl` do not create false read-before-write edges on the enclosing register.
    let n_bbs = blocks.len();
    let mut out_written_bits = vec![[u64::MAX; 32]; n_bbs];

    let mut read_before_write_args = FxHashSet::default();
    let mut ptr_reg_ids = FxHashSet::default();
    let mut writes_ret_reg = false;
    let mut has_ret = false;

    for _ in 0..8 {
        let mut changed = false;
        read_before_write_args.clear();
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

            let visit_insn = |kind: &LowInsnKind,
                              written_bits: &mut [u64; 32],
                              read_before_write_args: &mut FxHashSet<u16>,
                              ptr_reg_ids: &mut FxHashSet<u16>,
                              writes_ret_reg: &mut bool,
                              has_ret: &mut bool| {
                match kind {
                    LowInsnKind::Assign { dst, expr } => {
                        if let LowExpr::BitInsert {
                            base,
                            val,
                            lsb,
                            width,
                        } = expr
                            && matches!(base.as_ref(), LowExpr::Reg(b, _) if b == dst)
                        {
                            collect_expr_reads(val, written_bits, read_before_write_args);
                            collect_ptr_bases(val, ptr_reg_ids);
                            if (*dst as usize) < 32 {
                                let mask = width.mask().wrapping_shl((*lsb as u32).min(63));
                                written_bits[*dst as usize] |= mask;
                            }
                        } else {
                            collect_expr_reads(expr, written_bits, read_before_write_args);
                            collect_ptr_bases(expr, ptr_reg_ids);
                            if (*dst as usize) < 32 {
                                written_bits[*dst as usize] = u64::MAX;
                            }
                        }
                        if *dst == abi.ret_reg {
                            *writes_ret_reg = true;
                        }
                    }
                    LowInsnKind::SetFlags(fop) => match fop {
                        crate::low::LowFlagOp::Sub { lhs, rhs, .. }
                        | crate::low::LowFlagOp::Add { lhs, rhs, .. }
                        | crate::low::LowFlagOp::And { lhs, rhs, .. }
                        | crate::low::LowFlagOp::Ccmp { lhs, rhs, .. } => {
                            collect_expr_reads(lhs, written_bits, read_before_write_args);
                            collect_expr_reads(rhs, written_bits, read_before_write_args);
                        }
                        crate::low::LowFlagOp::Result { val, .. }
                        | crate::low::LowFlagOp::BitTest { val, .. } => {
                            collect_expr_reads(val, written_bits, read_before_write_args);
                        }
                    },
                    LowInsnKind::Store { addr, val, .. } => {
                        collect_expr_reads(addr, written_bits, read_before_write_args);
                        collect_expr_reads(val, written_bits, read_before_write_args);
                        collect_ptr_base_expr(addr, ptr_reg_ids);
                    }
                    LowInsnKind::BranchCond { cond, .. } => match cond {
                        crate::low::LowCond::Zero { val, .. }
                        | crate::low::LowCond::Bit { val, .. } => {
                            collect_expr_reads(val, written_bits, read_before_write_args);
                        }
                        crate::low::LowCond::Flag(_) => {}
                    },
                    LowInsnKind::IndirectJump(e) => {
                        collect_expr_reads(e, written_bits, read_before_write_args);
                    }
                    LowInsnKind::Switch { scrutinee, .. } => {
                        collect_expr_reads(scrutinee, written_bits, read_before_write_args);
                    }
                    LowInsnKind::Call { target, .. } => {
                        for &areg in abi.arg_regs {
                            if (areg as usize) < 32 {
                                written_bits[areg as usize] = u64::MAX;
                            }
                        }
                        if (abi.ret_reg as usize) < 32 {
                            written_bits[abi.ret_reg as usize] = u64::MAX;
                        }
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
                    }
                    _ => {}
                }
            };

            for insn in &blk.insns {
                visit_insn(
                    &insn.kind,
                    &mut written_bits,
                    &mut read_before_write_args,
                    &mut ptr_reg_ids,
                    &mut writes_ret_reg,
                    &mut has_ret,
                );
            }
            if let Some(term) = &blk.term_insn {
                visit_insn(
                    &term.kind,
                    &mut written_bits,
                    &mut read_before_write_args,
                    &mut ptr_reg_ids,
                    &mut writes_ret_reg,
                    &mut has_ret,
                );
            }

            if written_bits != out_written_bits[bi] {
                out_written_bits[bi] = written_bits;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let mut max_arg_idx: Option<usize> = None;
    let mut ptr_args = Vec::new();
    for (idx, &areg) in abi.arg_regs.iter().enumerate() {
        if abi.is_reserved(areg) {
            continue;
        }
        if read_before_write_args.contains(&areg) {
            max_arg_idx = Some(max_arg_idx.map_or(idx, |m| m.max(idx)));
            if ptr_reg_ids.contains(&areg) {
                ptr_args.push(idx);
            }
        }
    }

    let is_noreturn = noreturn_set.contains(&target_va) || !has_ret;
    Some(CalleeSummary {
        arg_count: max_arg_idx.map_or(0, |m| m + 1),
        ptr_args,
        returns_value: writes_ret_reg && !is_noreturn,
        is_noreturn,
        is_variadic: false,
        fmt_arg_idx: None,
    })
}

fn collect_expr_reads(expr: &LowExpr, written_bits: &[u64; 32], reads: &mut FxHashSet<u16>) {
    match expr {
        LowExpr::Reg(id, w) => {
            if (*id as usize) < 32 && (w.mask() & !written_bits[*id as usize]) != 0 {
                reads.insert(*id);
            }
        }
        LowExpr::BitSlice { base, lsb, width } => {
            if let LowExpr::Reg(id, _) = base.as_ref()
                && (*id as usize) < 32
            {
                let req = width.mask().wrapping_shl((*lsb as u32).min(63));
                if (req & !written_bits[*id as usize]) != 0 {
                    reads.insert(*id);
                }
            } else {
                collect_expr_reads(base, written_bits, reads);
            }
        }
        LowExpr::UnaryOp(_, base, _)
        | LowExpr::Load(base, _)
        | LowExpr::VecSplat { val: base, .. }
        | LowExpr::VecReduceAdd { vec: base, .. }
        | LowExpr::VecExtractLane { vec: base, .. } => {
            collect_expr_reads(base, written_bits, reads);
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
        | LowExpr::VecInsertLane { vec: base, val, .. } => {
            collect_expr_reads(base, written_bits, reads);
            collect_expr_reads(val, written_bits, reads);
        }
        LowExpr::VecShuffle { lhs, rhs, .. } => {
            collect_expr_reads(lhs, written_bits, reads);
            if let Some(r) = rhs {
                collect_expr_reads(r, written_bits, reads);
            }
        }
        LowExpr::Select {
            cond, t_val, f_val, ..
        } => {
            match cond {
                crate::low::LowCond::Zero { val, .. } | crate::low::LowCond::Bit { val, .. } => {
                    collect_expr_reads(val, written_bits, reads);
                }
                crate::low::LowCond::Flag(_) => {}
            }
            collect_expr_reads(t_val, written_bits, reads);
            collect_expr_reads(f_val, written_bits, reads);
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
        LowExpr::BinOp(crate::types::BinKind::Add | crate::types::BinKind::Sub, l, _, _) => {
            collect_ptr_base_expr(l, ptr_regs);
        }
        _ => {}
    }
}
