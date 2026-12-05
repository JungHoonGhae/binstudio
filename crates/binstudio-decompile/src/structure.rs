//! Phoenix + SAILR-Lite control-flow structuring over `SsaFunc` and `TypeEnv`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use binstudio_ir::{
    BinKind, BlockId, CallTarget, CmpPred, REG_VEC_BASE, SsaFunc, SsaOp, Terminator, UnKind,
    ValueId, Width, X64_RDX, swift_error_reg,
};
use binstudio_loader::{BinaryArch, BinaryFormat, BinaryIndex, FuncId};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::c_ast::{
    CBinOp, CExpr, CStmt, CUnOp, LocalDecl, SwitchArm, collect_referenced_labels,
    collect_referenced_vars, emit_parallel_phi_copies, enforce_complexity_budgets_with_types,
    render_stmts,
};
use crate::types_infer::{
    Pointee, SignHint, TypeEnv, TypeLat, int_c_str, is_likely_cstring, type_lat_to_c,
};
use crate::{DecompiledFunction, DecompiledLine, RecoveredVar, SymbolOverlay};

#[derive(Clone, Debug)]
struct NaturalLoop {
    header: BlockId,
    latches: Vec<BlockId>,
    nodes: FxHashSet<BlockId>,
    exit: Option<BlockId>,
}

#[derive(Clone, Copy, Debug)]
struct LoopCtx {
    header: BlockId,
    exit: Option<BlockId>,
    inside_switch: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SailrChoice {
    TrueEdge,
    FalseEdge,
}

/// A tree of compares on one value read as a `switch`: the scrutinee, the cases, the default,
/// the tree blocks under the root, and the tree block each target is entered from.
type CmpSwitchTree = (
    CExpr,
    Vec<(i64, BlockId)>,
    Option<BlockId>,
    Vec<BlockId>,
    FxHashMap<BlockId, BlockId>,
);

#[derive(Clone, Copy, Debug)]
struct EdgeScore {
    is_already_emitted: u8,
    is_simple_return: u8,
    postdom_gain: usize,
    neg_in_degree: isize,
    src_va: u64,
    dst_va: u64,
}

struct StructCtx<'a> {
    ssa: &'a SsaFunc,
    index: &'a BinaryIndex,
    overlay: &'a dyn SymbolOverlay,
    types: TypeEnv,
    var_names: FxHashMap<ValueId, String>,
    phi_names: FxHashMap<ValueId, String>,
    array_names: FxHashMap<i64, String>,
    unpromoted_stack_names: FxHashMap<i64, String>,
    /// The values the back edge copies of a `do { } while (cond)` loop write into its header
    /// phis, each with the phi's name and the loop header: after the copies, the phi's variable
    /// holds the value.
    post_phi_alias: FxHashMap<ValueId, (String, BlockId)>,
    loops: FxHashMap<BlockId, NaturalLoop>,
    emitted_blocks: FxHashSet<BlockId>,
    dup_budget: FxHashMap<BlockId, usize>,
    dom_tin: Vec<u32>,
    dom_tout: Vec<u32>,
    phi_edge_cache: FxHashMap<BlockId, FxHashMap<BlockId, Vec<(ValueId, ValueId)>>>,
    struct_depth: usize,
    temp_decls: Vec<LocalDecl>,
    next_temp: usize,
}

/// Decompiles an `SsaFunc` into C pseudocode with line-to-RVA provenance and `SymbolOverlay`.
pub fn decompile_ssa_to_c(
    func_id: FuncId,
    ssa: &SsaFunc,
    index: &BinaryIndex,
    overlay: &dyn SymbolOverlay,
) -> DecompiledFunction {
    let mut ctx = StructCtx::new(ssa, index, overlay);
    ctx.analyze();
    ctx.emit_function(func_id)
}

impl<'a> StructCtx<'a> {
    fn new(ssa: &'a SsaFunc, index: &'a BinaryIndex, overlay: &'a dyn SymbolOverlay) -> Self {
        let types = TypeEnv::infer(ssa, index);

        let n_bbs = ssa.blocks.len();
        let mut children = vec![Vec::<usize>::new(); n_bbs];
        for (b, idom) in ssa.idom.iter().enumerate() {
            if let Some(d) = idom {
                let p = d.0 as usize;
                if p != b && p < n_bbs {
                    children[p].push(b);
                }
            }
        }
        let mut dom_tin = vec![u32::MAX; n_bbs];
        let mut dom_tout = vec![0u32; n_bbs];
        if n_bbs > 0 {
            let mut timer = 0u32;
            let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
            while let Some(&(u, ci)) = stack.last() {
                if ci == 0 {
                    dom_tin[u] = timer;
                    timer += 1;
                }
                if ci < children[u].len() {
                    if let Some(top) = stack.last_mut() {
                        top.1 = ci + 1;
                    }
                    stack.push((children[u][ci], 0));
                } else {
                    dom_tout[u] = timer;
                    stack.pop();
                }
            }
        }

        Self {
            ssa,
            index,
            overlay,
            types,
            var_names: FxHashMap::default(),
            phi_names: FxHashMap::default(),
            array_names: FxHashMap::default(),
            unpromoted_stack_names: FxHashMap::default(),
            post_phi_alias: FxHashMap::default(),
            loops: FxHashMap::default(),
            emitted_blocks: FxHashSet::default(),
            dup_budget: FxHashMap::default(),
            dom_tin,
            dom_tout,
            phi_edge_cache: FxHashMap::default(),
            struct_depth: 0,
            temp_decls: Vec::new(),
            next_temp: 0,
        }
    }

    #[inline]
    fn fast_dominates(&self, a: BlockId, b: BlockId) -> bool {
        let (ai, bi) = (a.0 as usize, b.0 as usize);
        if ai >= self.dom_tin.len() || bi >= self.dom_tin.len() {
            return false;
        }
        self.dom_tin[ai] != u32::MAX
            && self.dom_tin[bi] != u32::MAX
            && self.dom_tin[ai] <= self.dom_tin[bi]
            && self.dom_tout[bi] <= self.dom_tout[ai]
    }

    fn analyze(&mut self) {
        self.assign_names();

        self.detect_natural_loops();
        for bb in &self.ssa.blocks {
            if bb.phis.len().saturating_mul(bb.preds.len()) > 256 {
                let mut edge_map: FxHashMap<BlockId, Vec<(ValueId, ValueId)>> =
                    FxHashMap::default();
                for &pid in &bb.phis {
                    if !self.phi_names.contains_key(&pid) {
                        continue;
                    }
                    if let SsaOp::Phi { incoming, .. } = &self.ssa.values[pid.0 as usize].op {
                        for &(pred, val) in incoming {
                            edge_map.entry(pred).or_default().push((pid, val));
                        }
                    }
                }
                self.phi_edge_cache.insert(bb.id, edge_map);
            }
        }
    }

    /// The import whose address a load reads from a read-only Mach-O slot bound to it, printed
    /// as the import's name, as a global's address is.
    fn bound_import_name(&self, addr: ValueId, width: Width) -> Option<String> {
        if width != Width::B64 {
            return None;
        }
        let SsaOp::GlobalAddr(slot) = self.ssa.values[self.ssa.resolve(addr).0 as usize].op else {
            return None;
        };
        let name = binstudio_ir::simplify::readonly_bound_import(self.index, slot)?;
        Some(self.strip_macho_prefix(name).to_string())
    }

    /// The symbol a global address is named after. A Mach-O location bound to an import that the
    /// program does not write is not named after the import: a load from it prints the import
    /// itself, and its address is not the import's (a CFString's first word is bound to its
    /// class). A writable one keeps the name, which says what it holds.
    fn global_addr_symbol(&self, va: u64) -> Option<std::borrow::Cow<'_, str>> {
        if binstudio_ir::simplify::readonly_bound_import(self.index, va).is_some()
            && !self.index.import_stubs.contains_key(&va)
            && self.index.function_by_va(va).is_none()
        {
            return None;
        }
        self.index.resolve_symbol(va)
    }

    /// The imported symbol name printed by value for `SsaOp::GlobalAddr(va)` when `va` is a
    /// writable non-classref bound slot (such as a Mach-O TLV descriptor referencing
    /// `_tlv_bootstrap`) or an import stub whose address is taken rather than loaded through a
    /// read-only GOT/classref slot. Returns `(c_name, is_function_stub)`.
    fn global_addr_import_name(&self, va: u64) -> Option<(String, bool)> {
        if self.overlay.function_name(va).is_some()
            || binstudio_ir::simplify::readonly_bound_import(self.index, va).is_some()
        {
            return None;
        }
        if let Some(stub) = self.index.import_stubs.get(&va) {
            return Some((self.strip_macho_prefix(&stub.symbol_name).to_string(), true));
        }
        if self.index.function_by_va(va).is_some() {
            return None;
        }
        self.index
            .imports_by_got_va
            .get(&va)
            .map(|raw| (self.strip_macho_prefix(raw).to_string(), false))
    }

    fn strip_macho_prefix<'b>(&self, name: &'b str) -> &'b str {
        if self.index.format == BinaryFormat::MachO {
            name.strip_prefix('_').unwrap_or(name)
        } else {
            name
        }
    }

    fn clean_func_name(&self) -> String {
        if let Some(ov) = self.overlay.function_name(self.ssa.start_va) {
            return ov.to_string();
        }
        let raw = self
            .ssa
            .name
            .strip_prefix("[swift] ")
            .unwrap_or(&self.ssa.name);
        self.strip_macho_prefix(raw).to_string()
    }

    fn effective_var_name(&self, canonical_id: &str) -> String {
        self.overlay
            .variable_name(self.ssa.start_va, canonical_id)
            .unwrap_or(canonical_id)
            .to_string()
    }

    fn effective_var_type(&self, canonical_id: &str, default_type: &str) -> String {
        self.overlay
            .variable_type(self.ssa.start_va, canonical_id)
            .unwrap_or(default_type)
            .to_string()
    }

    fn param_c_index(&self, is_fp: bool, reg_slot: u16) -> usize {
        self.ssa
            .param_slots
            .iter()
            .position(|&(f, r)| f == is_fp && r == reg_slot)
            .unwrap_or(reg_slot as usize)
    }

    fn assign_names(&mut self) {
        let mut next_var = 0usize;
        for (i, &base) in self.ssa.escaping_stack_bases.iter().enumerate() {
            self.array_names.insert(base, format!("buf_{i}"));
        }

        // Count use counts linearly O(V + E) so shared pure DAG subexpressions are never
        // exponentially re-walked, and compute approximate expression depth to avoid `op_expr` limits.
        let mut use_counts = vec![0usize; self.ssa.values.len()];
        let mut expanded = vec![false; self.ssa.values.len()];
        let mut expand_wl: Vec<ValueId> = Vec::new();
        for bb in &self.ssa.blocks {
            for &sid in &bb.stmts {
                let s = sid.0 as usize;
                if s < expanded.len() && !expanded[s] {
                    expanded[s] = true;
                    expand_wl.push(sid);
                }
            }
            for &pid in &bb.phis {
                if let SsaOp::Phi { incoming, .. } = &self.ssa.values[pid.0 as usize].op {
                    for &(_, v) in incoming {
                        let r = self.ssa.resolve(v);
                        if (r.0 as usize) < use_counts.len() {
                            use_counts[r.0 as usize] += 1;
                            if !expanded[r.0 as usize]
                                && !matches!(
                                    self.ssa.values[r.0 as usize].op,
                                    SsaOp::Load { .. }
                                        | SsaOp::Call { .. }
                                        | SsaOp::Phi { .. }
                                        | SsaOp::Intrinsic(_)
                                )
                            {
                                expanded[r.0 as usize] = true;
                                expand_wl.push(r);
                            }
                        }
                    }
                }
            }
            match &bb.term {
                Terminator::Branch { cond, .. } => {
                    let c = self.ssa.resolve(*cond);
                    if (c.0 as usize) < use_counts.len() {
                        use_counts[c.0 as usize] += 1;
                        if !expanded[c.0 as usize]
                            && !matches!(
                                self.ssa.values[c.0 as usize].op,
                                SsaOp::Load { .. }
                                    | SsaOp::Call { .. }
                                    | SsaOp::Phi { .. }
                                    | SsaOp::Intrinsic(_)
                            )
                        {
                            expanded[c.0 as usize] = true;
                            expand_wl.push(c);
                        }
                    }
                }
                Terminator::Switch { val, .. } => {
                    let v = self.ssa.resolve(*val);
                    if (v.0 as usize) < use_counts.len() {
                        use_counts[v.0 as usize] += 1;
                        if !expanded[v.0 as usize]
                            && !matches!(
                                self.ssa.values[v.0 as usize].op,
                                SsaOp::Load { .. }
                                    | SsaOp::Call { .. }
                                    | SsaOp::Phi { .. }
                                    | SsaOp::Intrinsic(_)
                            )
                        {
                            expanded[v.0 as usize] = true;
                            expand_wl.push(v);
                        }
                    }
                }
                Terminator::Ret(Some(rv)) if self.ssa.has_return_value => {
                    let r = self.ssa.resolve(*rv);
                    if (r.0 as usize) < use_counts.len() {
                        use_counts[r.0 as usize] += 1;
                        if !expanded[r.0 as usize]
                            && !matches!(
                                self.ssa.values[r.0 as usize].op,
                                SsaOp::Load { .. }
                                    | SsaOp::Call { .. }
                                    | SsaOp::Phi { .. }
                                    | SsaOp::Intrinsic(_)
                            )
                        {
                            expanded[r.0 as usize] = true;
                            expand_wl.push(r);
                        }
                    }
                }
                _ => {}
            }
        }
        drain_use_worklist(self.ssa, &mut expand_wl, &mut expanded, &mut use_counts);

        let mut expr_depth = vec![0u16; self.ssa.values.len()];
        for &bb_id in &self.ssa.rpo {
            let bb = &self.ssa.blocks[bb_id.0 as usize];
            for &pid in &bb.phis {
                self.phi_names.insert(pid, format!("v{next_var}"));
                next_var += 1;
            }
            for &sid in &bb.stmts {
                if !self.ssa.live_values.contains(&sid) {
                    continue;
                }
                match &self.ssa.values[sid.0 as usize].op {
                    SsaOp::Store { .. } => {}
                    SsaOp::Call { ret_width, .. } => {
                        if ret_width.is_some() && use_counts[sid.0 as usize] > 0 {
                            self.var_names.insert(sid, format!("v{next_var}"));
                            next_var += 1;
                        }
                    }
                    SsaOp::Intrinsic(_) => {}
                    SsaOp::Const(_, _)
                    | SsaOp::Param(_)
                    | SsaOp::FpParam(_)
                    | SsaOp::GlobalAddr(_)
                    | SsaOp::StackAddr(_) => {}
                    _ => {
                        let op_d =
                            if matches!(self.ssa.values[sid.0 as usize].op, SsaOp::Load { .. }) {
                                0
                            } else {
                                let child_d = direct_child_max_depth(
                                    self.ssa,
                                    sid,
                                    &expr_depth,
                                    &self.var_names,
                                );
                                child_d.saturating_add(1)
                            };
                        let must_bind =
                            matches!(self.ssa.values[sid.0 as usize].op, SsaOp::Load { .. })
                                || use_counts[sid.0 as usize] > 1
                                || op_d >= 9;
                        if must_bind {
                            self.var_names.insert(sid, format!("v{next_var}"));
                            next_var += 1;
                        } else if let Some(slot) = expr_depth.get_mut(sid.0 as usize) {
                            *slot = op_d;
                        }
                    }
                }
            }
        }

        // Collect any leftover non-promoted StackAddr into declared local buffers so
        // generated C never contains undeclared identifiers.
        let mut next_sloc = 0usize;
        for vd in &self.ssa.values {
            if !self.ssa.live_values.contains(&vd.id) {
                continue;
            }
            if let SsaOp::StackAddr(off) = vd.op
                && self.is_in_escaping_array(off).is_none()
                && !self.unpromoted_stack_names.contains_key(&off)
            {
                self.unpromoted_stack_names
                    .insert(off, format!("stack_loc_{next_sloc}"));
                next_sloc += 1;
            }
        }
    }

    fn is_in_escaping_array(&self, off: i64) -> Option<(i64, usize)> {
        for &base in &self.ssa.escaping_stack_bases {
            let sz = self.ssa.stack_array_sizes.get(&base).copied().unwrap_or(16) as i64;
            if off >= base && off < base + sz {
                return Some((base, (off - base) as usize));
            }
        }
        None
    }

    fn detect_natural_loops(&mut self) {
        let mut in_rpo = vec![false; self.ssa.blocks.len()];
        for &b in &self.ssa.rpo {
            if (b.0 as usize) < in_rpo.len() {
                in_rpo[b.0 as usize] = true;
            }
        }
        let mut back_edges_by_hdr: FxHashMap<BlockId, Vec<BlockId>> = FxHashMap::default();
        for bb in &self.ssa.blocks {
            if !in_rpo[bb.id.0 as usize] {
                continue;
            }
            for &succ in &bb.succs {
                if self.fast_dominates(succ, bb.id) {
                    back_edges_by_hdr.entry(succ).or_default().push(bb.id);
                }
            }
        }

        for (hdr, latches) in back_edges_by_hdr {
            let mut nodes = FxHashSet::default();
            nodes.insert(hdr);
            let mut wl = VecDeque::new();
            for &l in &latches {
                if nodes.insert(l) {
                    wl.push_back(l);
                }
            }
            while let Some(n) = wl.pop_front() {
                for &p in &self.ssa.blocks[n.0 as usize].preds {
                    if in_rpo[p.0 as usize] && nodes.insert(p) {
                        wl.push_back(p);
                    }
                }
            }
            let mut exit = None;
            for &n in &nodes {
                for &s in &self.ssa.blocks[n.0 as usize].succs {
                    if !nodes.contains(&s) {
                        exit = Some(s);
                        break;
                    }
                }
                if exit.is_some() {
                    break;
                }
            }
            self.loops.insert(
                hdr,
                NaturalLoop {
                    header: hdr,
                    latches,
                    nodes,
                    exit,
                },
            );
        }
    }

    fn call_name(&self, target: &CallTarget) -> String {
        match target {
            CallTarget::Named(n) => {
                let tail = n.split('!').next_back().unwrap_or(n);
                let tail = tail.split('@').next().unwrap_or(tail);
                self.strip_macho_prefix(tail).to_string()
            }
            CallTarget::Direct(va) => {
                if let Some(ov) = self.overlay.function_name(*va) {
                    return ov.to_string();
                }
                self.index
                    .function_by_va(*va)
                    .map(|(fid, _)| {
                        let r = self.index.raw_function_name(fid);
                        self.strip_macho_prefix(r).to_string()
                    })
                    .or_else(|| {
                        self.index
                            .resolve_symbol(*va)
                            .map(|s| self.strip_macho_prefix(&s).to_string())
                    })
                    .unwrap_or_else(|| format!("sub_{va:x}"))
            }
            CallTarget::Indirect => "indirect_call".to_string(),
        }
    }

    /// An unresolved indirect jump, printed as a warning comment and a call to the
    /// `__unresolved_jump` marker with the jump target, so the reader sees where the decompiled
    /// code stops and what the jump goes through.
    fn unresolved_jump_stmts(&self, target: ValueId, addr: u64) -> [CStmt; 2] {
        [
            CStmt::Comment {
                text: format!("/* WARNING: {} */", unresolved_jump_warning(addr)),
                rva: Some(addr),
            },
            CStmt::Expr {
                expr: CExpr::Call {
                    func: UNRESOLVED_JUMP_MARKER.to_string(),
                    args: vec![self.val_expr(target)],
                },
                rva: Some(addr),
            },
        ]
    }

    fn val_expr(&self, vid: ValueId) -> CExpr {
        let r = self.ssa.resolve(vid);
        if let Some((alias, _)) = self.post_phi_alias.get(&r) {
            return CExpr::Var(alias.clone());
        }
        if let Some(name) = self.phi_names.get(&r) {
            return CExpr::Var(self.effective_var_name(name));
        }
        if let Some(name) = self.var_names.get(&r) {
            return CExpr::Var(self.effective_var_name(name));
        }
        self.op_expr(r, 0)
    }

    fn op_expr(&self, vid: ValueId, depth: usize) -> CExpr {
        let r = self.ssa.resolve(vid);
        if depth > 12 {
            return CExpr::Var(format!("v_{}", r.0));
        }
        if depth > 0 {
            if let Some((alias, _)) = self.post_phi_alias.get(&r) {
                return CExpr::Var(alias.clone());
            }
            if let Some(name) = self.phi_names.get(&r) {
                return CExpr::Var(self.effective_var_name(name));
            }
            if let Some(name) = self.var_names.get(&r) {
                return CExpr::Var(self.effective_var_name(name));
            }
        }

        match &self.ssa.values[r.0 as usize].op {
            SsaOp::Param(idx) => {
                let c_idx = self.param_c_index(false, *idx);
                CExpr::Var(self.effective_var_name(&format!("arg{c_idx}")))
            }
            SsaOp::FpParam(idx) => {
                let c_idx = self.param_c_index(true, *idx);
                CExpr::Var(self.effective_var_name(&format!("arg{c_idx}")))
            }
            SsaOp::InitialSaved(reg) => CExpr::Var(saved_value_name(*reg)),
            SsaOp::EntryValue(reg) => CExpr::Var(entry_value_name(self.index.arch, *reg)),
            SsaOp::AfterCall(reg) => CExpr::Var(after_call_value_name(
                self.index.arch,
                *reg,
                self.ssa.values[r.0 as usize].addr,
            )),
            SsaOp::Undef => CExpr::Var(undef_value_name(self.ssa.values[r.0 as usize].addr)),
            SsaOp::Const(v, w) => {
                let ty = self.types.value_types.get(r.0 as usize);
                if let Some(TypeLat::Float(fb)) = ty {
                    return CExpr::FloatLit(format_c_float_bits(*v, *fb <= 32 || *w == Width::B32));
                }
                if *v > 0x1000
                    && !matches!(ty, Some(TypeLat::Ptr(_)))
                    && let Some(s) = is_likely_cstring(self.index, *v)
                {
                    return CExpr::StrLit(s);
                }
                let is_unsigned = matches!(ty, Some(TypeLat::Int(_, SignHint::Unsigned)));
                let masked = *v & w.mask();
                if is_unsigned {
                    CExpr::UintLit(masked)
                } else {
                    let sign_bits = match ty {
                        Some(TypeLat::Int(tb, _))
                            if *tb < w.bits() && masked <= ((1u64 << *tb) - 1) =>
                        {
                            *tb
                        }
                        _ => w.bits(),
                    };
                    CExpr::IntLit(sign_ext_i64(masked, sign_bits))
                }
            }
            SsaOp::Const128 { lo, .. } => CExpr::UintLit(*lo),
            SsaOp::GlobalAddr(va) => {
                let is_wide_ptr = matches!(
                    self.types.value_types.get(r.0 as usize),
                    Some(TypeLat::Ptr(Pointee::Int(b, _))) if *b > 8
                );
                if !is_wide_ptr && let Some(s) = is_likely_cstring(self.index, *va) {
                    CExpr::StrLit(s)
                } else if let Some(ov) = self.overlay.function_name(*va) {
                    CExpr::Var(ov.to_string())
                } else if let Some(sym) = self.global_addr_symbol(*va) {
                    CExpr::Var(self.strip_macho_prefix(&sym).to_string())
                } else {
                    CExpr::Cast {
                        c_type: "void *".to_string(),
                        inner: Box::new(CExpr::UintLit(*va)),
                    }
                }
            }
            SsaOp::StackAddr(off) => {
                if let Some((base, delta)) = self.is_in_escaping_array(*off) {
                    let name = self.array_names[&base].clone();
                    if delta == 0 {
                        CExpr::Var(name)
                    } else if delta.is_multiple_of(4) {
                        CExpr::Unary {
                            op: CUnOp::AddrOf,
                            inner: Box::new(CExpr::Index {
                                base: Box::new(CExpr::Var(name)),
                                idx: Box::new(CExpr::IntLit((delta / 4) as i64)),
                            }),
                        }
                    } else {
                        CExpr::Binary {
                            op: CBinOp::Add,
                            lhs: Box::new(CExpr::Cast {
                                c_type: "uint8_t *".to_string(),
                                inner: Box::new(CExpr::Var(name)),
                            }),
                            rhs: Box::new(CExpr::IntLit(delta as i64)),
                        }
                    }
                } else if let Some(lname) = self.unpromoted_stack_names.get(off) {
                    CExpr::Unary {
                        op: CUnOp::AddrOf,
                        inner: Box::new(CExpr::Var(lname.clone())),
                    }
                } else {
                    CExpr::IntLit(0)
                }
            }
            SsaOp::UnaryOp { kind, val, width } => match kind {
                UnKind::Neg | UnKind::FNeg => CExpr::Unary {
                    op: CUnOp::Neg,
                    inner: Box::new(self.val_expr(*val)),
                },
                UnKind::Not => CExpr::Unary {
                    op: CUnOp::BitNot,
                    inner: Box::new(self.val_expr(*val)),
                },
                UnKind::Sext | UnKind::Zext => self.extension_expr(*kind, *val, depth),
                UnKind::Trunc => self.op_expr(*val, depth + 1),
                UnKind::FAbs => CExpr::Call {
                    func: if *width == Width::B32 {
                        "__builtin_fabsf"
                    } else {
                        "__builtin_fabs"
                    }
                    .to_string(),
                    args: vec![self.val_expr(*val)],
                },
                UnKind::IntToFloat => CExpr::Cast {
                    c_type: if *width == Width::B32 {
                        "float"
                    } else {
                        "double"
                    }
                    .to_string(),
                    inner: Box::new(self.val_expr(*val)),
                },
                UnKind::UintToFloat => {
                    let vr = self.ssa.resolve(*val);
                    let uty = if self.ssa.values[vr.0 as usize].width == Width::B32 {
                        "uint32_t"
                    } else {
                        "uint64_t"
                    };
                    CExpr::Cast {
                        c_type: if *width == Width::B32 {
                            "float"
                        } else {
                            "double"
                        }
                        .to_string(),
                        inner: Box::new(CExpr::Cast {
                            c_type: uty.to_string(),
                            inner: Box::new(self.val_expr(vr)),
                        }),
                    }
                }
                UnKind::FloatToInt => CExpr::Cast {
                    c_type: if *width == Width::B32 {
                        "int32_t"
                    } else {
                        "int64_t"
                    }
                    .to_string(),
                    inner: Box::new(self.val_expr(*val)),
                },
                UnKind::FloatToUint => CExpr::Cast {
                    c_type: if *width == Width::B32 {
                        "uint32_t"
                    } else {
                        "uint64_t"
                    }
                    .to_string(),
                    inner: Box::new(self.val_expr(*val)),
                },
                UnKind::FloatCast => CExpr::Cast {
                    c_type: if *width == Width::B32 {
                        "float"
                    } else {
                        "double"
                    }
                    .to_string(),
                    inner: Box::new(self.val_expr(*val)),
                },
                UnKind::Popcount => CExpr::Call {
                    func: if *width == Width::B64 {
                        "__builtin_popcountll"
                    } else {
                        "__builtin_popcount"
                    }
                    .to_string(),
                    args: vec![self.val_expr(*val)],
                },
            },
            SsaOp::BitSlice { val, lsb, width } => {
                let inner_e = self.op_expr(*val, depth + 1);
                if *lsb == 0 && matches!(width, Width::B32 | Width::B64 | Width::B128 | Width::B256)
                {
                    inner_e
                } else if *lsb == 0 {
                    let mask = width.mask();
                    CExpr::Binary {
                        op: CBinOp::BitAnd,
                        lhs: Box::new(inner_e),
                        rhs: Box::new(CExpr::UintLit(mask)),
                    }
                } else {
                    CExpr::Binary {
                        op: CBinOp::BitAnd,
                        lhs: Box::new(CExpr::Binary {
                            op: CBinOp::Shr,
                            lhs: Box::new(inner_e),
                            rhs: Box::new(CExpr::IntLit(*lsb as i64)),
                        }),
                        rhs: Box::new(CExpr::UintLit(width.mask())),
                    }
                }
            }
            SsaOp::BitInsert {
                base,
                val,
                lsb,
                width,
            } => {
                let br = self.ssa.resolve(*base);
                let vr = self.ssa.resolve(*val);
                if *lsb == 0 && matches!(self.ssa.values[br.0 as usize].op, SsaOp::Const(0, _)) {
                    return self.val_expr(vr);
                }
                let mask = width.mask() << *lsb;
                let cleared = CExpr::Binary {
                    op: CBinOp::BitAnd,
                    lhs: Box::new(self.val_expr(br)),
                    rhs: Box::new(CExpr::UintLit(!mask)),
                };
                let ins_v = CExpr::Binary {
                    op: CBinOp::BitAnd,
                    lhs: Box::new(self.val_expr(vr)),
                    rhs: Box::new(CExpr::UintLit(width.mask())),
                };
                let shifted = if *lsb == 0 {
                    ins_v
                } else {
                    CExpr::Binary {
                        op: CBinOp::Shl,
                        lhs: Box::new(ins_v),
                        rhs: Box::new(CExpr::IntLit(*lsb as i64)),
                    }
                };
                CExpr::Binary {
                    op: CBinOp::BitOr,
                    lhs: Box::new(cleared),
                    rhs: Box::new(shifted),
                }
            }
            SsaOp::BinOp {
                kind: kind @ (BinKind::UMulHi | BinKind::SMulHi),
                lhs,
                rhs,
                width,
            } => self.mul_hi_expr(*kind, *lhs, *rhs, *width),
            SsaOp::BinOp { kind, lhs, rhs, .. } => self.binop_expr(*kind, *lhs, *rhs),
            SsaOp::Cmp {
                pred,
                lhs,
                rhs,
                width,
            } if !pred.is_flag_only() => self.cmp_expr(*pred, *lhs, *rhs, *width),
            SsaOp::Select {
                cond, t_val, f_val, ..
            } => {
                let tr = self.ssa.resolve(*t_val);
                let fr = self.ssa.resolve(*f_val);
                if matches!(self.ssa.values[tr.0 as usize].op, SsaOp::Const(1, _))
                    && matches!(self.ssa.values[fr.0 as usize].op, SsaOp::Const(0, _))
                {
                    self.val_expr(*cond)
                } else {
                    CExpr::Cond {
                        cond: Box::new(self.val_expr(*cond)),
                        t_val: Box::new(self.val_expr(*t_val)),
                        f_val: Box::new(self.val_expr(*f_val)),
                    }
                }
            }
            SsaOp::Load { addr, width } => {
                if let Some(name) = self.bound_import_name(*addr, *width) {
                    return CExpr::Var(name);
                }
                let is_float = matches!(
                    self.types.value_types.get(r.0 as usize),
                    Some(TypeLat::Float(_))
                );
                if is_float && let Some(lit) = self.try_rodata_float_literal(*addr, *width) {
                    return lit;
                }
                self.mem_lvalue_expr(*addr, *width, true, is_float)
            }
            SsaOp::Call {
                target,
                callee,
                args,
                ..
            } => {
                let rendered_args = args.iter().map(|&a| self.val_expr(a)).collect();
                match callee {
                    Some(c) => CExpr::CallPtr {
                        target: Box::new(self.val_expr(*c)),
                        args: rendered_args,
                    },
                    None => CExpr::Call {
                        func: self.call_name(target),
                        args: rendered_args,
                    },
                }
            }
            SsaOp::Copy(inner) => self.op_expr(*inner, depth + 1),
            SsaOp::Phi { .. } => self
                .phi_names
                .get(&r)
                .map(|n| CExpr::Var(self.effective_var_name(n)))
                .unwrap_or_else(|| CExpr::Var(format!("phi_{}", r.0))),
            SsaOp::VecSplat { .. } => self.splat_scalar(r).unwrap_or_else(|| {
                CExpr::Var(unlifted_value_name(self.ssa.values[r.0 as usize].addr))
            }),
            // The ops in `has_no_c_form`: declared by `unknown_values` with a warning.
            _ => CExpr::Var(unlifted_value_name(self.ssa.values[r.0 as usize].addr)),
        }
    }

    /// The high half of the full product, which C has no operator for:
    /// `(uint64_t)((unsigned __int128)(uint64_t)a * (uint64_t)b >> 64)`, and the same with
    /// `__int128` and `int64_t` for a signed product.
    fn mul_hi_expr(&self, kind: BinKind, lhs: ValueId, rhs: ValueId, width: Width) -> CExpr {
        let bits = width.bits().min(64);
        let sign = if kind == BinKind::SMulHi { "" } else { "u" };
        let narrow = format!("{sign}int{bits}_t");
        let wide = match (bits > 32, sign) {
            (true, "") => "__int128".to_string(),
            (true, _) => "unsigned __int128".to_string(),
            (false, _) => format!("{sign}int64_t"),
        };
        let cast = |c_type: &str, inner: CExpr| CExpr::Cast {
            c_type: c_type.to_string(),
            inner: Box::new(inner),
        };
        let prod = CExpr::Binary {
            op: CBinOp::Mul,
            lhs: Box::new(cast(&wide, cast(&narrow, self.val_expr(lhs)))),
            rhs: Box::new(cast(&narrow, self.val_expr(rhs))),
        };
        cast(
            &narrow,
            CExpr::Binary {
                op: CBinOp::Shr,
                lhs: Box::new(prod),
                rhs: Box::new(CExpr::IntLit(i64::from(bits))),
            },
        )
    }

    fn binop_expr(&self, kind: BinKind, lhs: ValueId, rhs: ValueId) -> CExpr {
        let lr = self.ssa.resolve(lhs);
        let rr = self.ssa.resolve(rhs);

        // Byte-stride pointer arithmetic normalization for `ptr +/- byte_offset` (and commutative `byte_offset + ptr`) on typed `T *`.
        let scaled_ptr_pair = if matches!(kind, BinKind::Add | BinKind::Sub) {
            if let Some(elem_bytes) = self.types.pointee_byte_size(self.ssa, lr)
                && elem_bytes > 1
            {
                Some((lr, rr, elem_bytes))
            } else if kind == BinKind::Add
                && let Some(elem_bytes) = self.types.pointee_byte_size(self.ssa, rr)
                && elem_bytes > 1
            {
                Some((rr, lr, elem_bytes))
            } else {
                None
            }
        } else {
            None
        };
        if let Some((ptr_v, off_v, elem_bytes)) = scaled_ptr_pair {
            if let SsaOp::Const(c, cw) = self.ssa.values[off_v.0 as usize].op {
                let sc = sign_ext_i64(c, cw.bits());
                let delta = if kind == BinKind::Add { sc } else { -sc };
                if delta == 0 {
                    return self.val_expr(ptr_v);
                }
                if delta % (elem_bytes as i64) == 0 {
                    let step = delta / (elem_bytes as i64);
                    return if step > 0 {
                        CExpr::Binary {
                            op: CBinOp::Add,
                            lhs: Box::new(self.val_expr(ptr_v)),
                            rhs: Box::new(CExpr::IntLit(step)),
                        }
                    } else {
                        CExpr::Binary {
                            op: CBinOp::Sub,
                            lhs: Box::new(self.val_expr(ptr_v)),
                            rhs: Box::new(CExpr::IntLit(-step)),
                        }
                    };
                }
                let ptr_ty = self.types.c_type_str(ptr_v);
                return CExpr::Cast {
                    c_type: ptr_ty,
                    inner: Box::new(CExpr::Binary {
                        op: CBinOp::Add,
                        lhs: Box::new(CExpr::Cast {
                            c_type: "uint8_t *".to_string(),
                            inner: Box::new(self.val_expr(ptr_v)),
                        }),
                        rhs: Box::new(CExpr::IntLit(delta)),
                    }),
                };
            }
            if let Some((idx_val, scale)) = extract_scaled_index(self.ssa, off_v)
                && scale >= elem_bytes
                && scale.is_multiple_of(elem_bytes)
            {
                let factor = scale / elem_bytes;
                let idx_expr = if factor == 1 {
                    self.val_expr(idx_val)
                } else {
                    CExpr::Binary {
                        op: CBinOp::Mul,
                        lhs: Box::new(self.val_expr(idx_val)),
                        rhs: Box::new(CExpr::IntLit(factor as i64)),
                    }
                };
                return CExpr::Binary {
                    op: if kind == BinKind::Add {
                        CBinOp::Add
                    } else {
                        CBinOp::Sub
                    },
                    lhs: Box::new(self.val_expr(ptr_v)),
                    rhs: Box::new(idx_expr),
                };
            }
        }

        // Shift-add multiplication if uncollapsed: `x + (x << k)` -> `x * ((1 << k) + 1)`.
        if kind == BinKind::Add
            && let SsaOp::BinOp {
                kind: BinKind::Shl,
                lhs: sl,
                rhs: sr,
                ..
            } = self.ssa.values[rr.0 as usize].op
            && self.ssa.resolve(sl) == lr
            && let SsaOp::Const(sh, _) = self.ssa.values[self.ssa.resolve(sr).0 as usize].op
            && sh <= 4
        {
            return CExpr::Binary {
                op: CBinOp::Mul,
                lhs: Box::new(self.val_expr(lr)),
                rhs: Box::new(CExpr::IntLit((1i64 << sh) + 1)),
            };
        }

        let op = match kind {
            BinKind::Add | BinKind::FAdd => CBinOp::Add,
            BinKind::Sub | BinKind::FSub => CBinOp::Sub,
            BinKind::Mul | BinKind::FMul => CBinOp::Mul,
            BinKind::UDiv | BinKind::SDiv | BinKind::FDiv => CBinOp::Div,
            BinKind::URem | BinKind::SRem => CBinOp::Mod,
            BinKind::And => CBinOp::BitAnd,
            BinKind::Or => CBinOp::BitOr,
            BinKind::Xor => CBinOp::BitXor,
            BinKind::Shl => CBinOp::Shl,
            BinKind::Lshr | BinKind::Ashr => CBinOp::Shr,
            BinKind::UMulHi | BinKind::SMulHi => return self.mul_hi_expr(kind, lr, rr, Width::B64),
        };
        let is_ptr_lat = |id: ValueId| -> bool {
            matches!(
                self.types.value_types.get(id.0 as usize),
                Some(TypeLat::Ptr(_) | TypeLat::CStr | TypeLat::FuncPtr)
            )
        };
        let l_is_ptr = is_ptr_lat(lr);
        let r_is_ptr = is_ptr_lat(rr);
        let mut l_expr = self.val_expr(lr);
        let mut r_expr = self.val_expr(rr);
        if kind == BinKind::Add && l_is_ptr && r_is_ptr {
            r_expr = CExpr::Cast {
                c_type: "intptr_t".to_string(),
                inner: Box::new(r_expr),
            };
        } else if !matches!(
            kind,
            BinKind::Add
                | BinKind::Sub
                | BinKind::FAdd
                | BinKind::FSub
                | BinKind::FMul
                | BinKind::FDiv
        ) || (kind == BinKind::Sub && !l_is_ptr && r_is_ptr)
        {
            if l_is_ptr {
                l_expr = CExpr::Cast {
                    c_type: "uintptr_t".to_string(),
                    inner: Box::new(l_expr),
                };
            }
            if r_is_ptr {
                r_expr = CExpr::Cast {
                    c_type: "uintptr_t".to_string(),
                    inner: Box::new(r_expr),
                };
            }
        }
        CExpr::Binary {
            op,
            lhs: Box::new(l_expr),
            rhs: Box::new(r_expr),
        }
    }

    /// A zero (`Zext`) or sign (`Sext`) extension of `val` from its own width. C extends a
    /// value by the signedness of its type and does arithmetic on 8- and 16-bit values in
    /// `int`, so an 8- or 16-bit operand is cast to the unsigned or signed type of its width
    /// unless it is a variable whose type already extends it that way. Without the cast, a
    /// byte the binary zero-extends and that is typed `int8_t` is sign-extended. A 32-bit
    /// operand is cast only when it is sign-extended and its type is unsigned: x86-64 and
    /// arm64 zero-extend every 32-bit register write, so most zero extensions from 32 bits
    /// are of registers whose upper half the code does not read, while a sign extension
    /// from 32 bits is always an instruction of its own.
    fn extension_expr(&self, kind: UnKind, val: ValueId, depth: usize) -> CExpr {
        let inner = self.op_expr(val, depth + 1);
        let r = self.ssa.resolve(val);
        let src_bits = self.ssa.values[r.0 as usize].width.bits();
        if !matches!(src_bits, 8 | 16 | 32) {
            return inner;
        }
        let zext = kind == UnKind::Zext;
        let mask = (1u64 << src_bits) - 1;
        // A literal is printed as the value the extension gives.
        match inner {
            CExpr::IntLit(n) if zext => return CExpr::IntLit((n as u64 & mask) as i64),
            CExpr::UintLit(n) if zext => return CExpr::UintLit(n & mask),
            CExpr::IntLit(n) => return CExpr::IntLit(sign_ext_i64(n as u64 & mask, src_bits)),
            CExpr::UintLit(n) => return CExpr::IntLit(sign_ext_i64(n & mask, src_bits)),
            _ => {}
        }
        let sign = if zext {
            SignHint::Unsigned
        } else {
            SignHint::Signed
        };
        let needs_cast = match self.types.value_types.get(r.0 as usize) {
            // A comparison is 0 or 1, which both extensions keep.
            _ if is_zero_or_one(&inner) => false,
            // Pointers and floats keep their own types, and a boolean is 0 or 1.
            Some(
                TypeLat::Ptr(_)
                | TypeLat::CStr
                | TypeLat::FuncPtr
                | TypeLat::Float(_)
                | TypeLat::Bool,
            ) => false,
            // `c_type_str` prints an unknown sign as signed.
            Some(TypeLat::Int(bits, have)) => {
                let same_sign = *have == sign || (!zext && *have == SignHint::Unknown);
                if src_bits == 32 {
                    !zext && *have == SignHint::Unsigned
                } else {
                    !(same_sign && *bits <= src_bits && matches!(inner, CExpr::Var(_)))
                }
            }
            _ => src_bits < 32,
        };
        if !needs_cast {
            return inner;
        }
        CExpr::Cast {
            c_type: int_c_str(src_bits, sign),
            inner: Box::new(inner),
        }
    }

    fn cmp_expr(&self, pred: CmpPred, lhs: ValueId, rhs: ValueId, width: Width) -> CExpr {
        let op = match pred {
            CmpPred::Eq => CBinOp::Eq,
            CmpPred::Ne => CBinOp::Ne,
            CmpPred::Ult | CmpPred::Slt => CBinOp::Lt,
            CmpPred::Ule | CmpPred::Sle => CBinOp::Le,
            CmpPred::Ugt | CmpPred::Sgt => CBinOp::Gt,
            CmpPred::Uge | CmpPred::Sge => CBinOp::Ge,
            // `val_expr` names a `Cmp` with one of these as a value with no C form instead.
            _ => unreachable!("a flag-only predicate has no C operator"),
        };
        let lr = self.ssa.resolve(lhs);
        let rr = self.ssa.resolve(rhs);
        let mut l_expr = self.val_expr(lr);
        if pred.is_unsigned()
            && !matches!(
                self.types.value_types.get(lr.0 as usize),
                Some(TypeLat::Int(_, SignHint::Unsigned))
            )
            && !matches!(
                self.types.value_types.get(lr.0 as usize),
                Some(TypeLat::Ptr(_))
            )
        {
            let uty = if width == Width::B64 {
                "uint64_t"
            } else {
                "uint32_t"
            };
            l_expr = CExpr::Cast {
                c_type: uty.to_string(),
                inner: Box::new(l_expr),
            };
        }

        let r_expr = if pred.is_unsigned() {
            if let SsaOp::Const(c, _) = self.ssa.values[rr.0 as usize].op {
                CExpr::UintLit(c & width.mask())
            } else {
                self.val_expr(rr)
            }
        } else {
            self.val_expr(rr)
        };

        CExpr::Binary {
            op,
            lhs: Box::new(l_expr),
            rhs: Box::new(r_expr),
        }
    }

    fn try_rodata_float_literal(&self, addr: ValueId, width: Width) -> Option<CExpr> {
        if !matches!(width, Width::B32 | Width::B64) {
            return None;
        }
        let ar = self.ssa.resolve(addr);
        let (base, byte_off) = peel_const_offset_ro(self.ssa, ar);
        let base_va = match self.ssa.values[base.0 as usize].op {
            SsaOp::GlobalAddr(va) => va,
            SsaOp::Const(va, _) if va > 0x1000 => va,
            _ => return None,
        };
        let eff_va = base_va.checked_add_signed(byte_off)?;
        let nbytes = width.bytes() as usize;
        let in_rodata = self.index.sections.iter().any(|sec| {
            sec.is_rodata
                && eff_va >= sec.va
                && eff_va.saturating_add(nbytes as u64)
                    <= sec.va.saturating_add(sec.file_size as u64)
        });
        if !in_rodata {
            return None;
        }
        let raw = self.index.read_bytes_at_va(eff_va, nbytes)?;
        if raw.len() < nbytes {
            return None;
        }
        let lit = if nbytes == 4 {
            let bits = u32::from_le_bytes(raw[..4].try_into().ok()?);
            format_c_float_bits(bits as u64, true)
        } else {
            let bits = u64::from_le_bytes(raw[..8].try_into().ok()?);
            format_c_float_bits(bits, false)
        };
        Some(CExpr::FloatLit(lit))
    }

    fn mem_lvalue_expr(&self, addr: ValueId, width: Width, is_read: bool, is_float: bool) -> CExpr {
        let ar = self.ssa.resolve(addr);
        let (base, byte_off) = peel_const_offset_ro(self.ssa, ar);

        let elem_ptr = match (is_float, width, is_read) {
            (true, Width::B32, true) => "const float *",
            (true, Width::B32, false) => "float *",
            (true, _, true) => "const double *",
            (true, _, false) => "double *",
            (false, Width::B8, true) => "const uint8_t *",
            (false, Width::B8, false) => "uint8_t *",
            (false, Width::B16, true) => "const uint16_t *",
            (false, Width::B16, false) => "uint16_t *",
            (false, Width::B32, true) => "const int32_t *",
            (false, Width::B32, false) => "int32_t *",
            (false, Width::B64 | Width::B128 | Width::B256, true) => "const uint64_t *",
            (false, Width::B64 | Width::B128 | Width::B256, false) => "uint64_t *",
        };

        // 1. Escaping stack buffer slot (`buf_0[idx]` for 32-bit int slots, typed deref otherwise).
        if let SsaOp::StackAddr(s_off) = self.ssa.values[base.0 as usize].op {
            let eff_off = s_off.wrapping_add(byte_off);
            if let Some((arr_base, delta)) = self.is_in_escaping_array(eff_off) {
                let arr_name = self.array_names[&arr_base].clone();
                if !is_float && width == Width::B32 && delta.is_multiple_of(4) {
                    return CExpr::Index {
                        base: Box::new(CExpr::Var(arr_name)),
                        idx: Box::new(CExpr::IntLit((delta / 4) as i64)),
                    };
                }
                let ptr_inner = if delta == 0 {
                    CExpr::Var(arr_name)
                } else {
                    CExpr::Binary {
                        op: CBinOp::Add,
                        lhs: Box::new(CExpr::Cast {
                            c_type: "uint8_t *".to_string(),
                            inner: Box::new(CExpr::Var(arr_name)),
                        }),
                        rhs: Box::new(CExpr::IntLit(delta as i64)),
                    }
                };
                return CExpr::Unary {
                    op: CUnOp::Deref,
                    inner: Box::new(CExpr::Cast {
                        c_type: elem_ptr.to_string(),
                        inner: Box::new(ptr_inner),
                    }),
                };
            }
            if let Some(lname) = self.unpromoted_stack_names.get(&eff_off)
                && width.bytes() <= 8
            {
                return CExpr::Var(lname.clone());
            }
        }

        // 2. Synthetic `struct_K` member access (`p->field_4`).
        let w_bits = width.bits().clamp(8, 64);
        if let Some(field) = self.types.field_at(self.ssa, base, byte_off)
            && field.elem_bits == w_bits
        {
            return CExpr::Member {
                ptr: Box::new(self.val_expr(base)),
                field: field.name.clone(),
            };
        }

        // 3. Base + scaled index (+ optional constant field/element offset).
        if let SsaOp::BinOp {
            kind: BinKind::Add,
            lhs,
            rhs,
            ..
        } = self.ssa.values[base.0 as usize].op
        {
            let lr = self.ssa.resolve(lhs);
            let rr = self.ssa.resolve(rhs);
            for (ptr_c, idx_c) in [(lr, rr), (rr, lr)] {
                if let Some(elem_bytes) = self.types.pointee_byte_size(self.ssa, ptr_c)
                    && elem_bytes == width.bytes() as u64
                    && let Some((idx_v, scale)) = extract_scaled_index(self.ssa, idx_c)
                    && scale == elem_bytes
                    && byte_off % (elem_bytes as i64) == 0
                {
                    let extra = byte_off / (elem_bytes as i64);
                    let final_idx = if extra == 0 {
                        self.val_expr(idx_v)
                    } else if extra > 0 {
                        CExpr::Binary {
                            op: CBinOp::Add,
                            lhs: Box::new(self.val_expr(idx_v)),
                            rhs: Box::new(CExpr::IntLit(extra)),
                        }
                    } else {
                        CExpr::Binary {
                            op: CBinOp::Sub,
                            lhs: Box::new(self.val_expr(idx_v)),
                            rhs: Box::new(CExpr::IntLit(-extra)),
                        }
                    };
                    return CExpr::Index {
                        base: Box::new(self.val_expr(ptr_c)),
                        idx: Box::new(final_idx),
                    };
                }
            }
        }

        // 4. Direct typed pointer offset `p[k]` or `*p`.
        if let Some(elem_bytes) = self.types.pointee_byte_size(self.ssa, base)
            && elem_bytes == width.bytes() as u64
            && byte_off % (elem_bytes as i64) == 0
        {
            let idx = byte_off / (elem_bytes as i64);
            if idx == 0 && !self.types.is_array_root(base) {
                return CExpr::Unary {
                    op: CUnOp::Deref,
                    inner: Box::new(self.val_expr(base)),
                };
            }
            return CExpr::Index {
                base: Box::new(self.val_expr(base)),
                idx: Box::new(CExpr::IntLit(idx)),
            };
        }

        let is_typed_scalar_ptr = matches!(
            self.types.value_types.get(ar.0 as usize),
            Some(TypeLat::Ptr(_))
        ) && self.types.pointee_byte_size(self.ssa, ar)
            == Some(width.bytes() as u64)
            && !matches!(self.ssa.values[ar.0 as usize].op, SsaOp::GlobalAddr(_));
        if is_typed_scalar_ptr {
            CExpr::Unary {
                op: CUnOp::Deref,
                inner: Box::new(self.val_expr(ar)),
            }
        } else {
            CExpr::Unary {
                op: CUnOp::Deref,
                inner: Box::new(CExpr::Cast {
                    c_type: elem_ptr.to_string(),
                    inner: Box::new(self.val_expr(ar)),
                }),
            }
        }
    }

    fn block_stmts(&self, bb: BlockId) -> Vec<CStmt> {
        let mut out = Vec::new();
        let stmts = &self.ssa.blocks[bb.0 as usize].stmts;
        for &sid in stmts {
            let rva = Some(self.ssa.values[sid.0 as usize].addr);
            match &self.ssa.values[sid.0 as usize].op {
                SsaOp::Store { addr, val, width } => {
                    let vr = self.ssa.resolve(*val);
                    let is_float = matches!(
                        self.types.value_types.get(vr.0 as usize),
                        Some(TypeLat::Float(_))
                    );
                    let lhs = self.mem_lvalue_expr(*addr, *width, false, is_float);
                    let rhs = self.val_expr(*val);
                    out.push(CStmt::Assign { lhs, rhs, rva });
                }
                SsaOp::Call { .. } => {
                    let call_expr = self.op_expr(sid, 0);
                    if let Some(canon) = self.var_names.get(&sid) {
                        out.push(CStmt::Assign {
                            lhs: CExpr::Var(self.effective_var_name(canon)),
                            rhs: call_expr,
                            rva,
                        });
                    } else {
                        out.push(CStmt::Expr {
                            expr: call_expr,
                            rva,
                        });
                    }
                }
                SsaOp::Intrinsic(s) => {
                    out.push(CStmt::Comment {
                        text: format!("/* intrinsic: {s} */"),
                        rva,
                    });
                }
                _ => {
                    if let Some(canon) = self.var_names.get(&sid) {
                        let rhs = self.op_expr(sid, 0);
                        out.push(CStmt::Assign {
                            lhs: CExpr::Var(self.effective_var_name(canon)),
                            rhs,
                            rva,
                        });
                    }
                }
            }
        }
        out
    }

    fn phi_moves_for_edge(&self, from_bb: BlockId, to_bb: BlockId) -> Vec<(String, CExpr, String)> {
        let mut moves = Vec::new();
        if let Some(edge_map) = self.phi_edge_cache.get(&to_bb) {
            let Some(pairs) = edge_map.get(&from_bb) else {
                return moves;
            };
            for &(pid, val) in pairs {
                let Some(canon) = self.phi_names.get(&pid) else {
                    continue;
                };
                if self.is_undef(val) {
                    continue;
                }
                let eff_name = self.effective_var_name(canon);
                let eff_ty = self.effective_var_type(canon, &self.types.c_type_str(pid));
                let rhs = self.val_expr(val);
                if !matches!(&rhs, CExpr::Var(s) if s == &eff_name) {
                    moves.push((eff_name, rhs, eff_ty));
                }
            }
            return moves;
        }
        for &pid in &self.ssa.blocks[to_bb.0 as usize].phis {
            let Some(canon) = self.phi_names.get(&pid) else {
                continue;
            };
            let eff_name = self.effective_var_name(canon);
            let eff_ty = self.effective_var_type(canon, &self.types.c_type_str(pid));
            if let SsaOp::Phi { incoming, .. } = &self.ssa.values[pid.0 as usize].op {
                for &(pred, val) in incoming {
                    if pred == from_bb {
                        if self.is_undef(val) {
                            break;
                        }
                        let rhs = self.val_expr(val);
                        if !matches!(&rhs, CExpr::Var(s) if s == &eff_name) {
                            moves.push((eff_name, rhs, eff_ty));
                        }
                        break;
                    }
                }
            }
        }
        moves
    }

    /// A value no write reaches. A phi gets no copy from such a value: on that edge the variable
    /// is not assigned, rather than assigned something the binary never computes.
    fn is_undef(&self, v: ValueId) -> bool {
        matches!(
            self.ssa.values[self.ssa.resolve(v).0 as usize].op,
            SsaOp::Undef
        )
    }

    /// A splat read as one scalar of its whole width, where C can write that scalar exactly: a
    /// splat of zero, a single lane, or a constant splat of at most 64 bits (`movi v0.2s, #1` is
    /// `4294967297`). `None` for any other splat; it then prints as an unlifted value.
    fn splat_scalar(&self, v: ValueId) -> Option<CExpr> {
        let vd = &self.ssa.values[v.0 as usize];
        let SsaOp::VecSplat { val, elem, .. } = vd.op else {
            return None;
        };
        let val_r = self.ssa.resolve(val);
        let val_d = &self.ssa.values[val_r.0 as usize];
        if let SsaOp::Const(c, _) = val_d.op {
            let lane = c & elem.mask();
            if lane == 0 {
                return Some(CExpr::IntLit(0));
            }
            if vd.width.bits() > 64 {
                return None;
            }
            let lanes = (vd.width.bits() / elem.bits()).max(1);
            let all = (0..lanes).fold(0u64, |acc, k| acc | lane << (k * elem.bits()));
            return Some(CExpr::UintLit(all & vd.width.mask()));
        }
        (vd.width.bits() <= elem.bits() && val_d.width.bits() <= elem.bits())
            .then(|| self.val_expr(val))
    }

    fn emit_phi_copies_into(&mut self, from_bb: BlockId, to_bb: BlockId, out: &mut Vec<CStmt>) {
        let moves = self.phi_moves_for_edge(from_bb, to_bb);
        let rva = Some(self.ssa.blocks[from_bb.0 as usize].start_va);
        emit_parallel_phi_copies(moves, rva, &mut self.temp_decls, &mut self.next_temp, out);
    }

    fn phi_reads_written_on_edge(
        &self,
        cond_val: ValueId,
        from_bb: BlockId,
        to_bb: BlockId,
    ) -> FxHashSet<String> {
        let mut phi_writes = FxHashSet::default();
        for &pid in &self.ssa.blocks[to_bb.0 as usize].phis {
            if let Some(canon) = self.phi_names.get(&pid) {
                let eff = self.effective_var_name(canon);
                if let SsaOp::Phi { incoming, .. } = &self.ssa.values[pid.0 as usize].op
                    && incoming
                        .iter()
                        .any(|&(p, v)| p == from_bb && self.ssa.resolve(v) != pid)
                {
                    phi_writes.insert(eff);
                }
            }
        }
        let mut cond_vars = FxHashSet::default();
        self.val_expr(cond_val).collect_vars(&mut cond_vars);
        phi_writes.intersection(&cond_vars).cloned().collect()
    }

    /// Attempts P2/P5 duplication of a small acyclic tail block (`<= 4` stmts, no nested loop/switch)
    /// into caller edge `from_bb -> target_bb` with full Phi substitution.
    fn try_duplicate_tail(
        &mut self,
        from_bb: BlockId,
        target_bb: BlockId,
        stop: Option<BlockId>,
        loop_ctx: Option<LoopCtx>,
    ) -> Option<Vec<CStmt>> {
        let b = &self.ssa.blocks[target_bb.0 as usize];
        if self.loops.contains_key(&target_bb) || b.stmts.len() > 4 {
            return None;
        }
        let allow_dup = self.dup_budget.get(&target_bb).copied().unwrap_or(0) < 8;
        if !allow_dup {
            return None;
        }
        let has_side = b.stmts.iter().any(|&sid| {
            matches!(
                self.ssa.values[sid.0 as usize].op,
                SsaOp::Store { .. } | SsaOp::Call { .. } | SsaOp::Intrinsic(_)
            )
        });
        if has_side && b.stmts.len() > 2 {
            return None;
        }

        // Build Phi substitution mapping `(phi_name -> edge_incoming_expr)`.
        let mut substs: Vec<(String, CExpr)> = Vec::new();
        for &pid in &b.phis {
            if let Some(canon) = self.phi_names.get(&pid)
                && let SsaOp::Phi { incoming, .. } = &self.ssa.values[pid.0 as usize].op
            {
                let phi_name = self.effective_var_name(canon);
                if let Some(&(_, v)) = incoming.iter().find(|&&(p, _)| p == from_bb) {
                    substs.push((phi_name, self.val_expr(v)));
                }
            }
        }

        let mut dup_stmts = self.block_stmts(target_bb);
        let bb_va = Some(b.start_va);
        match b.term {
            Terminator::Ret(opt) => {
                let expr = if self.ssa.has_return_value {
                    Some(opt.map_or(CExpr::IntLit(0), |v| self.val_expr(v)))
                } else {
                    None
                };
                dup_stmts.push(CStmt::Return { expr, rva: bb_va });
            }
            Terminator::Trap => {
                dup_stmts.push(CStmt::Expr {
                    expr: CExpr::Call {
                        func: "abort".to_string(),
                        args: Vec::new(),
                    },
                    rva: bb_va,
                });
            }
            Terminator::IndirectJump { target, addr } => {
                dup_stmts.extend(self.unresolved_jump_stmts(target, addr));
            }
            Terminator::Jump(next) if Some(next) == stop => {
                // Falls directly out to `stop`; include any phi copies to `stop`.
                self.emit_phi_copies_into(target_bb, next, &mut dup_stmts);
            }
            Terminator::Jump(next)
                if loop_ctx.is_some_and(|l| next == l.header && !l.inside_switch) =>
            {
                self.emit_phi_copies_into(target_bb, next, &mut dup_stmts);
                dup_stmts.push(CStmt::Continue { rva: bb_va });
            }
            _ => return None,
        }

        for (from_name, to_expr) in &substs {
            for s in &mut dup_stmts {
                s.substitute_var(from_name, to_expr);
            }
        }
        *self.dup_budget.entry(target_bb).or_insert(0) += 1;
        Some(dup_stmts)
    }

    /// Whether `bb` is in the body of the loop that `loop_ctx` structures (any block, outside a
    /// loop).
    fn in_loop_body(&self, bb: BlockId, loop_ctx: Option<LoopCtx>) -> bool {
        loop_ctx.is_none_or(|l| {
            self.loops
                .get(&l.header)
                .is_none_or(|lp| lp.nodes.contains(&bb))
        })
    }

    fn is_trivial_return_target(&self, bb: BlockId) -> bool {
        let b = &self.ssa.blocks[bb.0 as usize];
        matches!(b.term, Terminator::Ret(_))
            && b.stmts.len() <= 2
            && !b.stmts.iter().any(|&sid| {
                matches!(
                    self.ssa.values[sid.0 as usize].op,
                    SsaOp::Store { .. } | SsaOp::Call { .. }
                )
            })
    }

    fn structurize_from(
        &mut self,
        start: BlockId,
        stop: Option<BlockId>,
        loop_ctx: Option<LoopCtx>,
        out: &mut Vec<CStmt>,
    ) {
        const MAX_STRUCT_DEPTH: usize = 48;
        self.struct_depth += 1;
        let mut cur = Some(start);
        while let Some(bb) = cur {
            if Some(bb) == stop {
                break;
            }
            let bb_va = Some(self.ssa.blocks[bb.0 as usize].start_va);
            if self.struct_depth > MAX_STRUCT_DEPTH && !self.emitted_blocks.contains(&bb) {
                out.push(CStmt::Goto {
                    label: format!("L_bb_{}", bb.0),
                    rva: bb_va,
                });
                break;
            }
            if let Some(lctx) = loop_ctx {
                if Some(bb) == lctx.exit && !lctx.inside_switch {
                    out.push(CStmt::Break { rva: bb_va });
                    break;
                }
                if bb == lctx.header && self.emitted_blocks.contains(&bb) {
                    if lctx.inside_switch {
                        out.push(CStmt::Goto {
                            label: format!("L_bb_{}", bb.0),
                            rva: bb_va,
                        });
                    } else {
                        out.push(CStmt::Continue { rva: bb_va });
                    }
                    break;
                }
            }

            if self.emitted_blocks.contains(&bb) {
                out.push(CStmt::Goto {
                    label: format!("L_bb_{}", bb.0),
                    rva: bb_va,
                });
                break;
            }

            if loop_ctx.is_none_or(|lctx| lctx.header != bb)
                && let Some(lp) = self.loops.get(&bb).cloned()
            {
                cur = self.emit_natural_loop(&lp, stop, loop_ctx, out);
                continue;
            }

            out.push(CStmt::Label {
                name: format!("L_bb_{}", bb.0),
                rva: bb_va,
            });
            self.emitted_blocks.insert(bb);
            out.extend(self.block_stmts(bb));

            let term = self.ssa.blocks[bb.0 as usize].term.clone();
            match term {
                Terminator::Ret(opt) => {
                    let expr = if self.ssa.has_return_value {
                        Some(opt.map_or(CExpr::IntLit(0), |v| self.val_expr(v)))
                    } else {
                        None
                    };
                    out.push(CStmt::Return { expr, rva: bb_va });
                    cur = None;
                }
                Terminator::Trap => {
                    out.push(CStmt::Expr {
                        expr: CExpr::Call {
                            func: "abort".to_string(),
                            args: Vec::new(),
                        },
                        rva: bb_va,
                    });
                    cur = None;
                }
                Terminator::IndirectJump { target, addr } => {
                    out.extend(self.unresolved_jump_stmts(target, addr));
                    cur = None;
                }
                Terminator::Jump(next) => {
                    if let Some(lctx) = loop_ctx {
                        if next == lctx.header {
                            // The top of the loop emits `continue`, unless the code after this
                            // statement list is the header anyway (`stop`).
                            self.emit_phi_copies_into(bb, next, out);
                            cur = Some(next);
                            continue;
                        }
                        if Some(next) == lctx.exit && !lctx.inside_switch {
                            self.emit_phi_copies_into(bb, next, out);
                            out.push(CStmt::Break { rva: bb_va });
                            cur = None;
                            continue;
                        }
                    }
                    if self.emitted_blocks.contains(&next)
                        && Some(next) != stop
                        && let Some(dup) = self.try_duplicate_tail(bb, next, stop, loop_ctx)
                    {
                        out.extend(dup);
                        cur = None;
                        continue;
                    }
                    self.emit_phi_copies_into(bb, next, out);
                    cur = Some(next);
                }
                Terminator::Branch { cond, t_bb, f_bb } => {
                    cur = self.structurize_branch(bb, cond, t_bb, f_bb, stop, loop_ctx, out);
                }
                Terminator::Switch {
                    val,
                    cases,
                    default,
                } => {
                    cur = self.emit_switch(
                        bb,
                        self.val_expr(val),
                        &cases,
                        default,
                        &FxHashMap::default(),
                        stop,
                        loop_ctx,
                        out,
                    );
                }
            }
        }
        self.struct_depth -= 1;
    }

    fn emit_natural_loop(
        &mut self,
        lp: &NaturalLoop,
        stop: Option<BlockId>,
        outer_loop: Option<LoopCtx>,
        out: &mut Vec<CStmt>,
    ) -> Option<BlockId> {
        let hdr = lp.header;
        let hdr_va = Some(self.ssa.blocks[hdr.0 as usize].start_va);
        let hdr_term = self.ssa.blocks[hdr.0 as usize].term.clone();
        let hdr_has_side_effects = self.ssa.blocks[hdr.0 as usize].stmts.iter().any(|&sid| {
            matches!(
                self.ssa.values[sid.0 as usize].op,
                SsaOp::Store { .. } | SsaOp::Call { .. } | SsaOp::Intrinsic(_)
            ) || self.var_names.contains_key(&sid)
        });

        // Pre-tested `while` header: one succ stays in loop, one exits, side-effect-free header.
        if let Terminator::Branch { cond, t_bb, f_bb } = hdr_term {
            let t_in = lp.nodes.contains(&t_bb);
            let f_in = lp.nodes.contains(&f_bb);
            if t_in != f_in && t_bb != hdr && f_bb != hdr && !hdr_has_side_effects {
                let (body_bb, exit_bb, cond_expr) = if t_in {
                    (t_bb, f_bb, self.val_expr(cond))
                } else {
                    (f_bb, t_bb, self.val_expr(cond).negate())
                };
                out.push(CStmt::Label {
                    name: format!("L_bb_{}", hdr.0),
                    rva: hdr_va,
                });
                self.emitted_blocks.insert(hdr);
                out.extend(self.block_stmts(hdr));
                let mut body = Vec::new();
                self.emit_phi_copies_into(hdr, body_bb, &mut body);
                self.structurize_from(
                    body_bb,
                    Some(hdr),
                    Some(LoopCtx {
                        header: hdr,
                        exit: Some(exit_bb),
                        inside_switch: false,
                    }),
                    &mut body,
                );
                let mut exit_copies = Vec::new();
                self.emit_phi_copies_into(hdr, exit_bb, &mut exit_copies);
                if !exit_copies.is_empty() && stmt_list_breaks(&body) {
                    // A `break` lands after the loop too: the copies of the header's exit edge go
                    // before that exit alone.
                    exit_copies.push(CStmt::Break { rva: hdr_va });
                    body.insert(
                        0,
                        CStmt::If {
                            cond: cond_expr.negate(),
                            then_body: exit_copies,
                            else_body: Vec::new(),
                            rva: hdr_va,
                        },
                    );
                    out.push(CStmt::While {
                        cond: CExpr::IntLit(1),
                        body,
                        rva: hdr_va,
                    });
                } else {
                    out.push(CStmt::While {
                        cond: cond_expr,
                        body,
                        rva: hdr_va,
                    });
                    out.extend(exit_copies);
                }
                return if Some(exit_bb) == stop {
                    None
                } else {
                    Some(exit_bb)
                };
            }
        }

        // Bottom-tested / multi-block `do { ... } while (...);`.
        let single_self_loop = lp.latches.len() == 1 && lp.latches[0] == hdr;
        out.push(CStmt::Label {
            name: format!("L_bb_{}", hdr.0),
            rva: hdr_va,
        });
        self.emitted_blocks.insert(hdr);
        let mut body = self.block_stmts(hdr);

        if single_self_loop
            && let Terminator::Branch { cond, t_bb, f_bb } = hdr_term
            && let exit_target = if t_bb == hdr { f_bb } else { t_bb }
            && !self.latch_copies_clobber_exit_reads(lp, hdr, exit_target)
        {
            let cond_expr =
                self.emit_latch_condition_and_copies(hdr, hdr, cond, t_bb == hdr, &mut body);
            out.push(CStmt::DoWhile {
                body,
                cond: cond_expr,
                rva: hdr_va,
            });
            self.emit_phi_copies_into(hdr, exit_target, out);
            return if Some(exit_target) == stop {
                None
            } else {
                Some(exit_target)
            };
        }

        // Multi-block loop body: emit header branch/jump continuation and walk to latch!
        let cont = match hdr_term {
            Terminator::Jump(next) if next != hdr && lp.nodes.contains(&next) => {
                self.emit_phi_copies_into(hdr, next, &mut body);
                Some(next)
            }
            Terminator::Branch { cond, t_bb, f_bb } => self.structurize_branch(
                hdr,
                cond,
                t_bb,
                f_bb,
                Some(hdr),
                Some(LoopCtx {
                    header: hdr,
                    exit: lp.exit,
                    inside_switch: false,
                }),
                &mut body,
            ),
            Terminator::Switch {
                val,
                cases,
                default,
            } => self.emit_switch(
                hdr,
                self.val_expr(val),
                &cases,
                default,
                &FxHashMap::default(),
                Some(hdr),
                Some(LoopCtx {
                    header: hdr,
                    exit: lp.exit,
                    inside_switch: false,
                }),
                &mut body,
            ),
            _ => None,
        };

        let latch_test = if let Some(c_bb) = cont {
            self.structurize_do_body(c_bb, lp, &mut body)
        } else if lp.latches.len() == 1
            && lp.latches[0] != hdr
            && !self.emitted_blocks.contains(&lp.latches[0])
            && stmt_list_always_exits(&body)
        {
            // The body falls off its end at the header, so the latch can follow it only when no
            // path falls off: then the latch is reached by `goto` alone. A latch structured in
            // the body has tested its condition there, and its test is not the loop condition.
            self.structurize_do_body(lp.latches[0], lp, &mut body)
        } else {
            None
        };

        let mut loop_cond = CExpr::IntLit(1);
        let mut exit_target = lp.exit;
        let mut exit_copies = Vec::new();
        if let Some((latch_cond, latch_exit)) = latch_test {
            exit_target = Some(latch_exit);
            self.emit_phi_copies_into(lp.latches[0], latch_exit, &mut exit_copies);
            if !exit_copies.is_empty() && stmt_list_breaks(&body) {
                // A `break` lands after the loop too: the copies of the latch's exit edge go
                // before that exit alone.
                exit_copies.push(CStmt::Break { rva: hdr_va });
                body.push(CStmt::If {
                    cond: latch_cond.negate(),
                    then_body: std::mem::take(&mut exit_copies),
                    else_body: Vec::new(),
                    rva: hdr_va,
                });
            } else {
                loop_cond = latch_cond;
            }
        }

        out.push(CStmt::DoWhile {
            body,
            cond: loop_cond,
            rva: hdr_va,
        });
        out.extend(exit_copies);

        if let Some(et) = exit_target
            && outer_loop.is_some_and(|o| Some(et) == o.exit || Some(et) == stop)
        {
            return Some(et);
        }
        exit_target.filter(|&e| Some(e) != stop)
    }

    /// The values the copies of the back edge `latch -> hdr` write into the header phis, each
    /// with the phi's name: after the copies, the phi's variable holds the value.
    fn back_edge_aliases(&self, latch: BlockId, hdr: BlockId) -> Vec<(ValueId, String)> {
        let mut aliases: Vec<(ValueId, String)> = Vec::new();
        for &pid in &self.ssa.blocks[hdr.0 as usize].phis {
            if let Some(canon) = self.phi_names.get(&pid)
                && let SsaOp::Phi { incoming, .. } = &self.ssa.values[pid.0 as usize].op
            {
                let phi_name = self.effective_var_name(canon);
                for &(pred, val) in incoming {
                    if pred == latch {
                        let rv = self.ssa.resolve(val);
                        if rv != pid
                            && !matches!(
                                self.ssa.values[rv.0 as usize].op,
                                SsaOp::Const(_, _)
                                    | SsaOp::Param(_)
                                    | SsaOp::FpParam(_)
                                    | SsaOp::EntryValue(_)
                                    | SsaOp::AfterCall(_)
                                    | SsaOp::GlobalAddr(_)
                                    | SsaOp::StackAddr(_)
                            )
                        {
                            aliases.push((rv, phi_name.clone()));
                            // Also alias unwrapped 32-bit inner arithmetic entering a canonical 64-bit Phi.
                            let unwrapped = match &self.ssa.values[rv.0 as usize].op {
                                SsaOp::UnaryOp {
                                    kind: UnKind::Zext | UnKind::Sext,
                                    val,
                                    ..
                                }
                                | SsaOp::BitSlice { val, lsb: 0, .. } => {
                                    Some(self.ssa.resolve(*val))
                                }
                                _ => None,
                            };
                            if let Some(iv) = unwrapped
                                && iv != pid
                                && !matches!(
                                    self.ssa.values[iv.0 as usize].op,
                                    SsaOp::Const(_, _)
                                        | SsaOp::Param(_)
                                        | SsaOp::FpParam(_)
                                        | SsaOp::EntryValue(_)
                                        | SsaOp::AfterCall(_)
                                        | SsaOp::GlobalAddr(_)
                                        | SsaOp::StackAddr(_)
                                        | SsaOp::Phi { .. }
                                )
                            {
                                aliases.push((iv, phi_name.clone()));
                            }
                        }
                    }
                }
            }
        }
        aliases
    }

    /// Whether the code after `do { } while (cond)`, which leaves the loop at the exit `exit` of
    /// `latch`, would read a value of the last iteration through a variable that the copies of
    /// the back edge overwrite: that form runs the copies before the loop condition. A value the
    /// copies write into a phi is read as the phi after them, which holds on the exit edge, and
    /// after the loop only where nothing else reaches.
    fn latch_copies_clobber_exit_reads(
        &self,
        lp: &NaturalLoop,
        latch: BlockId,
        exit: BlockId,
    ) -> bool {
        let overwritten: FxHashSet<String> = self
            .phi_moves_for_edge(latch, lp.header)
            .into_iter()
            .map(|(name, _, _)| name)
            .collect();
        if overwritten.is_empty() {
            return false;
        }
        let copied: FxHashSet<ValueId> = self
            .back_edge_aliases(latch, lp.header)
            .into_iter()
            .map(|(v, _)| v)
            .collect();
        let exit_alone = self.ssa.blocks[exit.0 as usize].preds == [latch];
        // A value of the loop read at `at` after the loop, or on the exit edge (`None`).
        let clobbered = |v: ValueId, at: Option<BlockId>| {
            let r = self.ssa.resolve(v);
            if !lp.nodes.contains(&self.ssa.values[r.0 as usize].block) {
                return false;
            }
            if copied.contains(&r) {
                return at.is_some_and(|b| !(exit_alone && self.ssa.dominates(exit, b)));
            }
            let mut vars = FxHashSet::default();
            self.val_expr(r).collect_vars(&mut vars);
            !vars.is_disjoint(&overwritten)
        };
        for vd in &self.ssa.values {
            if lp.nodes.contains(&vd.block) || !self.ssa.live_values.contains(&vd.id) {
                continue;
            }
            let mut found = false;
            if let SsaOp::Phi { incoming, .. } = &vd.op {
                for &(p, v) in incoming {
                    // The copies of an edge out of the loop run where it leaves: a `break` before
                    // the back edge copies, the exit of the latch after them.
                    if !lp.nodes.contains(&p) {
                        found |= clobbered(v, Some(p));
                    } else if p == latch && vd.block == exit {
                        found |= clobbered(v, None);
                    }
                }
            } else {
                vd.op
                    .for_each_operand(|v| found |= clobbered(v, Some(vd.block)));
            }
            if found {
                return true;
            }
        }
        self.ssa.blocks.iter().any(|b| {
            !lp.nodes.contains(&b.id)
                && match b.term {
                    Terminator::Branch { cond: v, .. }
                    | Terminator::Switch { val: v, .. }
                    | Terminator::IndirectJump { target: v, .. }
                    | Terminator::Ret(Some(v)) => clobbered(v, Some(b.id)),
                    _ => false,
                }
        })
    }

    fn emit_latch_condition_and_copies(
        &mut self,
        latch: BlockId,
        hdr: BlockId,
        cond: ValueId,
        cond_true_continues: bool,
        body: &mut Vec<CStmt>,
    ) -> CExpr {
        // Alias post-update values equal to backedge Phi incoming values so post-update loop tests
        // like `while (v0 != 1)` and post-loop exit uses reference the canonical Phi name directly.
        let aliases = self.back_edge_aliases(latch, hdr);

        // Check whether `cond` reads a pre-update Phi overwritten by `latch -> hdr` copies.
        let cr = self.ssa.resolve(cond);
        let overwritten = self.phi_reads_written_on_edge(cr, latch, hdr);
        let cond_expr_raw = if overwritten.is_empty() {
            self.emit_phi_copies_into(latch, hdr, body);
            for (rv, pname) in &aliases {
                self.post_phi_alias.insert(*rv, (pname.clone(), hdr));
            }
            self.val_expr(cr)
        } else {
            // Snapshot pre-update condition BEFORE overwriting header Phis!
            let cond_tmp = format!("loop_cond_{}", self.next_temp);
            self.next_temp += 1;
            self.temp_decls.push(LocalDecl {
                c_type: "int32_t".to_string(),
                name: cond_tmp.clone(),
                init: None,
                array_len: None,
                rva: Some(self.ssa.values[cr.0 as usize].addr),
            });
            let snap = self.val_expr(cr);
            body.push(CStmt::Assign {
                lhs: CExpr::Var(cond_tmp.clone()),
                rhs: snap,
                rva: Some(self.ssa.blocks[latch.0 as usize].start_va),
            });
            self.emit_phi_copies_into(latch, hdr, body);
            for (rv, pname) in &aliases {
                self.post_phi_alias.insert(*rv, (pname.clone(), hdr));
            }
            CExpr::Var(cond_tmp)
        };

        if cond_true_continues {
            cond_expr_raw
        } else {
            cond_expr_raw.negate()
        }
    }

    /// Structures the loop body from `start` to the latch. Returns the loop condition and the
    /// exit of the latch when the latch test is the loop condition (`do { } while (cond)`), and
    /// `None` when the loop is `do { } while (1)`.
    fn structurize_do_body(
        &mut self,
        start: BlockId,
        lp: &NaturalLoop,
        body: &mut Vec<CStmt>,
    ) -> Option<(CExpr, BlockId)> {
        let mut cur = Some(start);
        while let Some(bb) = cur {
            if bb == lp.header {
                break;
            }
            if !lp.nodes.contains(&bb) {
                // The path leaves the loop: `break` at its exit, or the code out of the loop.
                self.structurize_from(
                    bb,
                    Some(lp.header),
                    Some(LoopCtx {
                        header: lp.header,
                        exit: lp.exit,
                        inside_switch: false,
                    }),
                    body,
                );
                break;
            }
            let bb_va = Some(self.ssa.blocks[bb.0 as usize].start_va);
            if self.emitted_blocks.contains(&bb) {
                body.push(CStmt::Goto {
                    label: format!("L_bb_{}", bb.0),
                    rva: bb_va,
                });
                break;
            }

            body.push(CStmt::Label {
                name: format!("L_bb_{}", bb.0),
                rva: bb_va,
            });
            self.emitted_blocks.insert(bb);
            body.extend(self.block_stmts(bb));

            let term = self.ssa.blocks[bb.0 as usize].term.clone();
            match term {
                Terminator::Jump(next) => {
                    self.emit_phi_copies_into(bb, next, body);
                    if next == lp.header {
                        break;
                    }
                    cur = Some(next);
                }
                Terminator::Branch { cond, t_bb, f_bb } => {
                    let cond_true_cont = t_bb == lp.header;
                    let exit_bb = if cond_true_cont { f_bb } else { t_bb };
                    // The code after the loop is the latch's exit, and a `break` goes there too:
                    // the latch test is the loop condition only when `break` goes to that exit,
                    // or nothing breaks, and the code after the loop does not need the values
                    // that the copies before the condition overwrite.
                    let is_single_latch_test = lp.latches.len() == 1
                        && lp.latches[0] == bb
                        && (t_bb == lp.header || f_bb == lp.header)
                        && !lp.nodes.contains(&exit_bb)
                        && (Some(exit_bb) == lp.exit || !stmt_list_breaks(body))
                        && !self.latch_copies_clobber_exit_reads(lp, bb, exit_bb);
                    if is_single_latch_test {
                        let cond_expr = self.emit_latch_condition_and_copies(
                            bb,
                            lp.header,
                            cond,
                            cond_true_cont,
                            body,
                        );
                        return Some((cond_expr, exit_bb));
                    }
                    cur = self.structurize_branch(
                        bb,
                        cond,
                        t_bb,
                        f_bb,
                        Some(lp.header),
                        Some(LoopCtx {
                            header: lp.header,
                            exit: lp.exit,
                            inside_switch: false,
                        }),
                        body,
                    );
                }
                Terminator::Switch {
                    val,
                    cases,
                    default,
                } => {
                    cur = self.emit_switch(
                        bb,
                        self.val_expr(val),
                        &cases,
                        default,
                        &FxHashMap::default(),
                        Some(lp.header),
                        Some(LoopCtx {
                            header: lp.header,
                            exit: lp.exit,
                            inside_switch: false,
                        }),
                        body,
                    );
                }
                Terminator::Ret(opt) => {
                    let expr = if self.ssa.has_return_value {
                        Some(opt.map_or(CExpr::IntLit(0), |v| self.val_expr(v)))
                    } else {
                        None
                    };
                    body.push(CStmt::Return { expr, rva: bb_va });
                    cur = None;
                }
                Terminator::Trap => {
                    body.push(CStmt::Expr {
                        expr: CExpr::Call {
                            func: "abort".to_string(),
                            args: Vec::new(),
                        },
                        rva: bb_va,
                    });
                    cur = None;
                }
                Terminator::IndirectJump { target, addr } => {
                    body.extend(self.unresolved_jump_stmts(target, addr));
                    cur = None;
                }
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn structurize_branch(
        &mut self,
        bb: BlockId,
        cond: ValueId,
        t_bb: BlockId,
        f_bb: BlockId,
        stop: Option<BlockId>,
        loop_ctx: Option<LoopCtx>,
        out: &mut Vec<CStmt>,
    ) -> Option<BlockId> {
        // P4a: Absorb jump-table bounds-check guard into direct `switch (x) { ... default: ... }`.
        if let Some((next_cur, handled)) =
            self.try_absorb_switch_guard(bb, cond, t_bb, f_bb, stop, loop_ctx, out)
            && handled
        {
            return next_cur;
        }

        // P4b: Recover binary comparison tree `switch` when pure decision tree tests >= 3 constants on 1 var.
        if let Some((scrut, cases, def_bb, interior_bbs, edge_srcs)) =
            self.try_extract_cmp_switch_tree(bb)
        {
            for ib in interior_bbs {
                self.emitted_blocks.insert(ib);
            }
            return self.emit_switch(bb, scrut, &cases, def_bb, &edge_srcs, stop, loop_ctx, out);
        }

        // P1: Sound short-circuit `&&` / `||` (must verify identical Phi values on shared target!).
        if let Some((sc_cond, mid_bb, sc_t, sc_f)) = self.try_short_circuit(bb, cond, t_bb, f_bb) {
            self.emitted_blocks.insert(mid_bb);
            return self.emit_structured_if(bb, mid_bb, sc_cond, sc_t, sc_f, stop, loop_ctx, out);
        }

        let cond_expr = self.val_expr(cond);
        self.emit_structured_if(bb, bb, cond_expr, t_bb, f_bb, stop, loop_ctx, out)
    }

    #[allow(clippy::too_many_arguments)]
    fn try_absorb_switch_guard(
        &mut self,
        bb: BlockId,
        cond: ValueId,
        t_bb: BlockId,
        f_bb: BlockId,
        stop: Option<BlockId>,
        loop_ctx: Option<LoopCtx>,
        out: &mut Vec<CStmt>,
    ) -> Option<(Option<BlockId>, bool)> {
        let cr = self.ssa.resolve(cond);
        let SsaOp::Cmp { pred, lhs, rhs, .. } = self.ssa.values[cr.0 as usize].op else {
            return None;
        };
        if !matches!(
            pred,
            CmpPred::Ugt
                | CmpPred::Uge
                | CmpPred::Ule
                | CmpPred::Ult
                | CmpPred::Sgt
                | CmpPred::Sge
                | CmpPred::Sle
                | CmpPred::Slt
        ) || !matches!(
            self.ssa.values[self.ssa.resolve(rhs).0 as usize].op,
            SsaOp::Const(_, _)
        ) {
            return None;
        }
        let guard_lhs_root = peel_scrutinee_root(self.ssa, lhs);

        for (sw_cand, def_cand) in [(f_bb, t_bb), (t_bb, f_bb)] {
            let swb = &self.ssa.blocks[sw_cand.0 as usize];
            if self.emitted_blocks.contains(&sw_cand)
                || !swb.phis.is_empty()
                || swb.preds.len() != 1
                || self.loops.contains_key(&sw_cand)
            {
                continue;
            }
            let has_side = swb.stmts.iter().any(|&sid| {
                matches!(
                    self.ssa.values[sid.0 as usize].op,
                    SsaOp::Store { .. } | SsaOp::Call { .. }
                )
            });
            if has_side {
                continue;
            }
            // The default is entered from the guard; when the jump table also enters it, both
            // edges have to carry the same phi values for one arm to stand for them.
            if let Terminator::Switch {
                val,
                ref cases,
                default,
            } = swb.term
                && peel_scrutinee_root(self.ssa, val) == guard_lhs_root
                && default.is_none_or(|d| d == def_cand)
                && (!swb.succs.contains(&def_cand)
                    || self.phis_equal_on_edge_pair(bb, sw_cand, def_cand))
            {
                let scrut = self.val_expr(val);
                let cases_clone = cases.clone();
                self.emitted_blocks.insert(sw_cand);
                let edge_srcs = FxHashMap::from_iter([(def_cand, bb)]);
                let res = self.emit_switch(
                    sw_cand,
                    scrut,
                    &cases_clone,
                    Some(def_cand),
                    &edge_srcs,
                    stop,
                    loop_ctx,
                    out,
                );
                return Some((res, true));
            }
        }
        None
    }

    fn try_extract_cmp_switch_tree(&self, root_bb: BlockId) -> Option<CmpSwitchTree> {
        let extract_cmp = |cond: ValueId| -> Option<(ValueId, CmpPred, i64)> {
            let r = self.ssa.resolve(cond);
            if let SsaOp::Cmp {
                pred,
                lhs,
                rhs,
                width,
            } = self.ssa.values[r.0 as usize].op
                && !pred.is_flag_only()
            {
                let rl = self.ssa.resolve(lhs);
                let rr = self.ssa.resolve(rhs);
                if matches!(
                    self.types.value_types.get(rl.0 as usize),
                    Some(TypeLat::Float(_))
                ) || matches!(
                    self.types.value_types.get(rr.0 as usize),
                    Some(TypeLat::Float(_))
                ) {
                    return None;
                }
                if let SsaOp::Const(c, _) = self.ssa.values[rr.0 as usize].op {
                    return Some((
                        peel_scrutinee_root(self.ssa, rl),
                        pred,
                        sign_ext_i64(c, width.bits()),
                    ));
                }
                if let SsaOp::Const(c, _) = self.ssa.values[rl.0 as usize].op {
                    let flipped = match pred {
                        CmpPred::Eq => CmpPred::Eq,
                        CmpPred::Ne => CmpPred::Ne,
                        CmpPred::Slt => CmpPred::Sgt,
                        CmpPred::Sle => CmpPred::Sge,
                        CmpPred::Sgt => CmpPred::Slt,
                        CmpPred::Sge => CmpPred::Sle,
                        CmpPred::Ult => CmpPred::Ugt,
                        CmpPred::Ule => CmpPred::Uge,
                        CmpPred::Ugt => CmpPred::Ult,
                        CmpPred::Uge => CmpPred::Ule,
                        _ => return None,
                    };
                    return Some((
                        peel_scrutinee_root(self.ssa, rr),
                        flipped,
                        sign_ext_i64(c, width.bits()),
                    ));
                }
            }
            None
        };

        let Terminator::Branch { cond, .. } = self.ssa.blocks[root_bb.0 as usize].term else {
            return None;
        };
        let (var_root, _, _) = extract_cmp(cond)?;
        let max_lo = |a: Option<i64>, b: Option<i64>| match (a, b) {
            (Some(x), Some(y)) => Some(x.max(y)),
            _ => a.or(b),
        };
        let min_hi = |a: Option<i64>, b: Option<i64>| match (a, b) {
            (Some(x), Some(y)) => Some(x.min(y)),
            _ => a.or(b),
        };

        let mut case_map: BTreeMap<i64, BlockId> = BTreeMap::new();
        let mut interior = Vec::new();
        let mut defaults: FxHashSet<BlockId> = FxHashSet::default();
        // Each worklist entry carries the tree block whose edge reaches it. A target entered
        // from two tree blocks takes one arm only when both edges carry the same phi values.
        let mut wl: Vec<(BlockId, Option<i64>, Option<i64>, BlockId)> =
            vec![(root_bb, None, None, root_bb)];
        let mut seen = FxHashSet::default();
        let mut edge_srcs: FxHashMap<BlockId, BlockId> = FxHashMap::default();
        let mut one_arm_per_target = true;
        let mut enter = |target: BlockId, src: BlockId| match edge_srcs.get(&target) {
            Some(&prev) => {
                one_arm_per_target &= self.phis_equal_on_edge_pair(prev, src, target);
            }
            None => {
                edge_srcs.insert(target, src);
            }
        };

        while let Some((b, lo, hi, from)) = wl.pop() {
            if let (Some(l), Some(h)) = (lo, hi) {
                if l > h {
                    continue;
                }
                if l == h && b != root_bb {
                    if let Some(&prev) = case_map.get(&l) {
                        if prev != b {
                            // Unreachable path: this singleton case value was already dispatched earlier.
                            continue;
                        }
                    } else {
                        case_map.insert(l, b);
                    }
                    enter(b, from);
                    continue;
                }
            }
            if defaults.contains(&b) {
                enter(b, from);
                continue;
            }
            if !seen.insert(b) || seen.len() > 96 {
                return None;
            }
            let blk = &self.ssa.blocks[b.0 as usize];
            if b != root_bb {
                if self.emitted_blocks.contains(&b)
                    || !blk.phis.is_empty()
                    || blk.preds.len() != 1
                    || self.loops.contains_key(&b)
                {
                    defaults.insert(b);
                    enter(b, from);
                    continue;
                }
                let has_side = blk.stmts.iter().any(|&sid| {
                    matches!(
                        self.ssa.values[sid.0 as usize].op,
                        SsaOp::Store { .. } | SsaOp::Call { .. }
                    ) || self.var_names.contains_key(&sid)
                });
                if has_side {
                    defaults.insert(b);
                    enter(b, from);
                    continue;
                }
            }
            if let Terminator::Branch { cond, t_bb, f_bb } = blk.term
                && let Some((v, pred, kval)) = extract_cmp(cond)
                && v == var_root
            {
                if b != root_bb {
                    interior.push(b);
                }
                match pred {
                    CmpPred::Eq | CmpPred::Ne => {
                        let (match_bb, fall_bb) = if pred == CmpPred::Eq {
                            (t_bb, f_bb)
                        } else {
                            (f_bb, t_bb)
                        };
                        if let Some(&prev) = case_map.get(&kval)
                            && prev != match_bb
                        {
                            return None;
                        }
                        case_map.insert(kval, match_bb);
                        enter(match_bb, b);
                        let next_lo = if lo == Some(kval) {
                            kval.checked_add(1)
                        } else {
                            lo
                        };
                        let next_hi = if hi == Some(kval) {
                            kval.checked_sub(1)
                        } else {
                            hi
                        };
                        wl.push((fall_bb, next_lo, next_hi, b));
                    }
                    CmpPred::Slt | CmpPred::Sle | CmpPred::Sgt | CmpPred::Sge => {
                        let ((t_lo, t_hi), (f_lo, f_hi)) = match pred {
                            CmpPred::Slt => (
                                (lo, min_hi(hi, kval.checked_sub(1))),
                                (max_lo(lo, Some(kval)), hi),
                            ),
                            CmpPred::Sle => (
                                (lo, min_hi(hi, Some(kval))),
                                (max_lo(lo, kval.checked_add(1)), hi),
                            ),
                            CmpPred::Sgt => (
                                (max_lo(lo, kval.checked_add(1)), hi),
                                (lo, min_hi(hi, Some(kval))),
                            ),
                            CmpPred::Sge => (
                                (max_lo(lo, Some(kval)), hi),
                                (lo, min_hi(hi, kval.checked_sub(1))),
                            ),
                            _ => unreachable!(),
                        };
                        wl.push((t_bb, t_lo, t_hi, b));
                        wl.push((f_bb, f_lo, f_hi, b));
                    }
                    CmpPred::Ult | CmpPred::Ule | CmpPred::Ugt | CmpPred::Uge => {
                        if kval < 0 {
                            return None;
                        }
                        if lo.is_some_and(|l| l >= 0) {
                            let ((t_lo, t_hi), (f_lo, f_hi)) = match pred {
                                CmpPred::Ult => (
                                    (lo, min_hi(hi, kval.checked_sub(1))),
                                    (max_lo(lo, Some(kval)), hi),
                                ),
                                CmpPred::Ule => (
                                    (lo, min_hi(hi, Some(kval))),
                                    (max_lo(lo, kval.checked_add(1)), hi),
                                ),
                                CmpPred::Ugt => (
                                    (max_lo(lo, kval.checked_add(1)), hi),
                                    (lo, min_hi(hi, Some(kval))),
                                ),
                                CmpPred::Uge => (
                                    (max_lo(lo, Some(kval)), hi),
                                    (lo, min_hi(hi, kval.checked_sub(1))),
                                ),
                                _ => unreachable!(),
                            };
                            wl.push((t_bb, t_lo, t_hi, b));
                            wl.push((f_bb, f_lo, f_hi, b));
                        } else {
                            // Unsigned range guard from unbounded `lo`: `[0, k]` vs outside.
                            match pred {
                                CmpPred::Ugt => {
                                    defaults.insert(t_bb);
                                    enter(t_bb, b);
                                    wl.push((f_bb, Some(0), Some(kval), b));
                                }
                                CmpPred::Ule => {
                                    wl.push((t_bb, Some(0), Some(kval), b));
                                    defaults.insert(f_bb);
                                    enter(f_bb, b);
                                }
                                CmpPred::Ult if kval > 0 => {
                                    wl.push((t_bb, Some(0), Some(kval - 1), b));
                                    defaults.insert(f_bb);
                                    enter(f_bb, b);
                                }
                                CmpPred::Uge if kval > 0 => {
                                    defaults.insert(t_bb);
                                    enter(t_bb, b);
                                    wl.push((f_bb, Some(0), Some(kval - 1), b));
                                }
                                _ => return None,
                            }
                        }
                    }
                    // `extract_cmp` returns no flag-only predicate.
                    _ => return None,
                }
            } else if b != root_bb
                && let Terminator::Jump(next) = blk.term
            {
                interior.push(b);
                wl.push((next, lo, hi, b));
            } else {
                defaults.insert(b);
                enter(b, from);
            }
        }

        if case_map.len() < 3 || defaults.len() > 1 || !one_arm_per_target {
            return None;
        }
        let cases: Vec<(i64, BlockId)> = case_map.into_iter().collect();
        Some((
            self.val_expr(var_root),
            cases,
            defaults.into_iter().next(),
            interior,
            edge_srcs,
        ))
    }

    /// Emits a `switch` on `scrutinee`. A case or default target is entered from `sw_bb`, or from
    /// the block `edge_srcs` maps it to when the `switch` stands for a tree of compares.
    #[allow(clippy::too_many_arguments)]
    fn emit_switch(
        &mut self,
        sw_bb: BlockId,
        scrutinee: CExpr,
        cases: &[(i64, BlockId)],
        default: Option<BlockId>,
        edge_srcs: &FxHashMap<BlockId, BlockId>,
        stop: Option<BlockId>,
        loop_ctx: Option<LoopCtx>,
        out: &mut Vec<CStmt>,
    ) -> Option<BlockId> {
        let sw_va = Some(self.ssa.blocks[sw_bb.0 as usize].start_va);
        let merge = self.ssa.ipdom[sw_bb.0 as usize].filter(|&m| self.in_loop_body(m, loop_ctx));
        let effective_stop = merge.or(stop);
        let src_of = |target: BlockId| edge_srcs.get(&target).copied().unwrap_or(sw_bb);

        // Group cases by target block while keeping case labels sorted ascending.
        let mut groups: BTreeMap<usize, (BlockId, Vec<i64>)> = BTreeMap::new();
        for &(cval, target) in cases {
            groups
                .entry(target.0 as usize)
                .and_modify(|(_, vals)| vals.push(cval))
                .or_insert((target, vec![cval]));
        }

        // Order target arms by minimum case value for deterministic readable output.
        let mut ordered_arms: Vec<(BlockId, Vec<i64>)> = groups.into_values().collect();
        for (_, vals) in &mut ordered_arms {
            vals.sort_unstable();
        }
        ordered_arms.sort_by_key(|(_, vals)| vals[0]);

        let sw_loop_ctx = loop_ctx.map(|mut lctx| {
            lctx.inside_switch = true;
            lctx
        });

        let mut arms = Vec::new();
        let mut default_consumed = false;
        for (target, cvals) in ordered_arms {
            let is_def = default == Some(target);
            if is_def {
                default_consumed = true;
            }
            if Some(target) == effective_stop {
                let mut body = Vec::new();
                self.emit_phi_copies_into(src_of(target), target, &mut body);
                body.push(CStmt::Break { rva: sw_va });
                arms.push(SwitchArm {
                    cases: cvals,
                    has_default: is_def,
                    body,
                    rva: sw_va,
                });
                continue;
            }
            let mut body = Vec::new();
            self.emit_arm_target(
                src_of(target),
                target,
                effective_stop,
                sw_loop_ctx,
                &mut body,
            );
            arms.push(SwitchArm {
                cases: cvals,
                has_default: is_def,
                body,
                rva: Some(self.ssa.blocks[target.0 as usize].start_va),
            });
        }

        if let Some(def_bb) = default
            && !default_consumed
        {
            let mut body = Vec::new();
            if Some(def_bb) == effective_stop {
                // The default arm is needed only for the phi copies of its edge.
                self.emit_phi_copies_into(src_of(def_bb), def_bb, &mut body);
                if !body.is_empty() {
                    body.push(CStmt::Break { rva: sw_va });
                }
            } else {
                self.emit_arm_target(
                    src_of(def_bb),
                    def_bb,
                    effective_stop,
                    sw_loop_ctx,
                    &mut body,
                );
            }
            if !body.is_empty() {
                arms.push(SwitchArm {
                    cases: Vec::new(),
                    has_default: true,
                    body,
                    rva: Some(self.ssa.blocks[def_bb.0 as usize].start_va),
                });
            }
        }

        out.push(CStmt::Switch {
            scrutinee,
            arms,
            rva: sw_va,
        });

        effective_stop.filter(|&m| Some(m) != stop)
    }

    fn emit_arm_target(
        &mut self,
        sw_bb: BlockId,
        target: BlockId,
        effective_stop: Option<BlockId>,
        sw_loop_ctx: Option<LoopCtx>,
        body: &mut Vec<CStmt>,
    ) {
        let t_va = Some(self.ssa.blocks[target.0 as usize].start_va);
        if self.emitted_blocks.contains(&target) {
            if let Some(dup) = self.try_duplicate_tail(sw_bb, target, effective_stop, sw_loop_ctx) {
                body.extend(dup);
            } else {
                self.emit_phi_copies_into(sw_bb, target, body);
                body.push(CStmt::Goto {
                    label: format!("L_bb_{}", target.0),
                    rva: t_va,
                });
                return;
            }
        } else {
            self.emit_phi_copies_into(sw_bb, target, body);
            self.structurize_from(target, effective_stop, sw_loop_ctx, body);
        }

        if !matches!(
            body.last(),
            Some(
                CStmt::Return { .. }
                    | CStmt::Goto { .. }
                    | CStmt::Break { .. }
                    | CStmt::Continue { .. }
            )
        ) {
            body.push(CStmt::Break { rva: t_va });
        }
    }

    fn phis_equal_on_edge_pair(&self, a: BlockId, b: BlockId, shared_target: BlockId) -> bool {
        for &pid in &self.ssa.blocks[shared_target.0 as usize].phis {
            if let SsaOp::Phi { incoming, .. } = &self.ssa.values[pid.0 as usize].op {
                let va = incoming
                    .iter()
                    .find(|&&(p, _)| p == a)
                    .map(|&(_, v)| self.ssa.resolve(v));
                let vb = incoming
                    .iter()
                    .find(|&&(p, _)| p == b)
                    .map(|&(_, v)| self.ssa.resolve(v));
                if va != vb {
                    return false;
                }
            }
        }
        true
    }

    fn try_short_circuit(
        &self,
        bb: BlockId,
        cond: ValueId,
        t_bb: BlockId,
        f_bb: BlockId,
    ) -> Option<(CExpr, BlockId, BlockId, BlockId)> {
        let is_pure_branch = |blk: BlockId| -> Option<(ValueId, BlockId, BlockId)> {
            if self.emitted_blocks.contains(&blk) || self.loops.contains_key(&blk) {
                return None;
            }
            let b = &self.ssa.blocks[blk.0 as usize];
            if !b.phis.is_empty() || b.preds.len() != 1 {
                return None;
            }
            let side = b.stmts.iter().any(|&sid| {
                matches!(
                    self.ssa.values[sid.0 as usize].op,
                    SsaOp::Store { .. } | SsaOp::Call { .. } | SsaOp::Intrinsic(_)
                ) || self.var_names.contains_key(&sid)
            });
            if side {
                return None;
            }
            if let Terminator::Branch {
                cond: c2,
                t_bb: t2,
                f_bb: f2,
            } = b.term
            {
                Some((c2, t2, f2))
            } else {
                None
            }
        };

        if let Some((c2, t2, f2)) = is_pure_branch(f_bb) {
            if t2 == t_bb && self.phis_equal_on_edge_pair(bb, f_bb, t_bb) {
                let c = CExpr::Binary {
                    op: CBinOp::LogOr,
                    lhs: Box::new(self.val_expr(cond)),
                    rhs: Box::new(self.val_expr(c2)),
                };
                return Some((c, f_bb, t_bb, f2));
            }
            if f2 == t_bb && self.phis_equal_on_edge_pair(bb, f_bb, t_bb) {
                let c = CExpr::Binary {
                    op: CBinOp::LogOr,
                    lhs: Box::new(self.val_expr(cond)),
                    rhs: Box::new(self.val_expr(c2).negate()),
                };
                return Some((c, f_bb, t_bb, t2));
            }
        }
        if let Some((c2, t2, f2)) = is_pure_branch(t_bb) {
            if f2 == f_bb && self.phis_equal_on_edge_pair(bb, t_bb, f_bb) {
                let c = CExpr::Binary {
                    op: CBinOp::LogAnd,
                    lhs: Box::new(self.val_expr(cond)),
                    rhs: Box::new(self.val_expr(c2)),
                };
                return Some((c, t_bb, t2, f_bb));
            }
            if t2 == f_bb && self.phis_equal_on_edge_pair(bb, t_bb, f_bb) {
                let c = CExpr::Binary {
                    op: CBinOp::LogAnd,
                    lhs: Box::new(self.val_expr(cond)),
                    rhs: Box::new(self.val_expr(c2).negate()),
                };
                return Some((c, t_bb, f2, f_bb));
            }
        }
        None
    }

    fn is_quick_exit_block(&self, bb: BlockId) -> bool {
        let blk = &self.ssa.blocks[bb.0 as usize];
        self.emitted_blocks.contains(&bb)
            || matches!(blk.term, Terminator::Trap | Terminator::Ret(_))
            || matches!(blk.term, Terminator::Jump(next) if self.emitted_blocks.contains(&next))
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_structured_if(
        &mut self,
        bb: BlockId,
        edge_src: BlockId,
        cond_expr: CExpr,
        t_bb: BlockId,
        f_bb: BlockId,
        stop: Option<BlockId>,
        loop_ctx: Option<LoopCtx>,
        out: &mut Vec<CStmt>,
    ) -> Option<BlockId> {
        let bb_va = Some(self.ssa.blocks[bb.0 as usize].start_va);

        // P2: Eager return duplication with Phi substitution when a target is trivial exit!
        if self.is_trivial_return_target(t_bb)
            && !self.is_trivial_return_target(f_bb)
            && let Some(ret_body) = self.try_duplicate_tail(edge_src, t_bb, stop, loop_ctx)
        {
            out.push(CStmt::If {
                cond: cond_expr,
                then_body: ret_body,
                else_body: Vec::new(),
                rva: bb_va,
            });
            self.emit_phi_copies_into(edge_src, f_bb, out);
            return if Some(f_bb) == stop { None } else { Some(f_bb) };
        }
        if self.is_trivial_return_target(f_bb)
            && !self.is_trivial_return_target(t_bb)
            && let Some(ret_body) = self.try_duplicate_tail(edge_src, f_bb, stop, loop_ctx)
        {
            out.push(CStmt::If {
                cond: cond_expr.negate(),
                then_body: ret_body,
                else_body: Vec::new(),
                rva: bb_va,
            });
            self.emit_phi_copies_into(edge_src, t_bb, out);
            return if Some(t_bb) == stop { None } else { Some(t_bb) };
        }

        if let Some(lctx) = loop_ctx
            && !lctx.inside_switch
        {
            if Some(t_bb) == lctx.exit {
                let mut then_body = Vec::new();
                self.emit_phi_copies_into(edge_src, t_bb, &mut then_body);
                then_body.push(CStmt::Break { rva: bb_va });
                out.push(CStmt::If {
                    cond: cond_expr,
                    then_body,
                    else_body: Vec::new(),
                    rva: bb_va,
                });
                self.emit_phi_copies_into(edge_src, f_bb, out);
                return Some(f_bb);
            }
            if Some(f_bb) == lctx.exit {
                let mut then_body = Vec::new();
                self.emit_phi_copies_into(edge_src, f_bb, &mut then_body);
                then_body.push(CStmt::Break { rva: bb_va });
                out.push(CStmt::If {
                    cond: cond_expr.negate(),
                    then_body,
                    else_body: Vec::new(),
                    rva: bb_va,
                });
                self.emit_phi_copies_into(edge_src, t_bb, out);
                return Some(t_bb);
            }
        }

        // The arms leave the condition from `edge_src`: for `a && b` that is the block testing `b`,
        // and the merge of `bb` alone can be that block. Inside a loop, a merge outside the loop
        // does not follow the `if` in the loop body.
        let merge = self.ssa.ipdom[edge_src.0 as usize].filter(|&m| self.in_loop_body(m, loop_ctx));

        // One arm is the block after the `if` (the region's `stop`, or the merge): the `if` holds
        // the other arm, and the phi copies of the edge into the block after it run only on the
        // path that skips that arm.
        let join = [stop, merge]
            .into_iter()
            .flatten()
            .find_map(|b| [t_bb, f_bb].into_iter().find(|&arm| arm == b));
        if let Some(join_bb) = join {
            let (cond, arm_bb) = if join_bb == t_bb {
                (cond_expr.negate(), f_bb)
            } else {
                (cond_expr, t_bb)
            };
            let mut then_body = Vec::new();
            self.emit_phi_copies_into(edge_src, arm_bb, &mut then_body);
            self.structurize_from(arm_bb, Some(join_bb), loop_ctx, &mut then_body);
            let then_exits = matches!(
                then_body.last(),
                Some(
                    CStmt::Return { .. }
                        | CStmt::Break { .. }
                        | CStmt::Continue { .. }
                        | CStmt::Goto { .. }
                )
            );
            let mut else_body = Vec::new();
            if !then_exits {
                self.emit_phi_copies_into(edge_src, join_bb, &mut else_body);
            }
            out.push(CStmt::If {
                cond,
                then_body,
                else_body,
                rva: bb_va,
            });
            if then_exits {
                self.emit_phi_copies_into(edge_src, join_bb, out);
            }
            return if Some(join_bb) == stop {
                None
            } else {
                Some(join_bb)
            };
        }

        // P5: Consult SAILR H1/H2/H3 edge virtualization ONLY when an arm is already
        // emitted or can be cleanly duplicated; never emit a forward `goto` to an
        // unvisited block when structured if/else handles it directly.
        let t_emitted = self.emitted_blocks.contains(&t_bb);
        let f_emitted = self.emitted_blocks.contains(&f_bb);
        if t_emitted || f_emitted {
            let choice = select_virtualized_edge(self.ssa, bb, t_bb, f_bb, &self.emitted_blocks);
            let (virt_is_true, virt_bb, cont_bb) = match choice {
                SailrChoice::TrueEdge => (true, t_bb, f_bb),
                SailrChoice::FalseEdge => (false, f_bb, t_bb),
            };
            // `cont_bb` follows the `if`, so a copy of `virt_bb` has to end in a jump: no `stop`.
            let dup_opt = if self.emitted_blocks.contains(&virt_bb) {
                self.try_duplicate_tail(edge_src, virt_bb, None, loop_ctx)
            } else {
                None
            };
            if self.emitted_blocks.contains(&virt_bb) || dup_opt.is_some() {
                let if_cond = if virt_is_true {
                    cond_expr
                } else {
                    cond_expr.negate()
                };
                let mut then_body = Vec::new();
                if let Some(dup) = dup_opt {
                    then_body.extend(dup);
                } else {
                    self.emit_phi_copies_into(edge_src, virt_bb, &mut then_body);
                    then_body.push(CStmt::Goto {
                        label: format!("L_bb_{}", virt_bb.0),
                        rva: Some(self.ssa.blocks[virt_bb.0 as usize].start_va),
                    });
                }
                out.push(CStmt::If {
                    cond: if_cond,
                    then_body,
                    else_body: Vec::new(),
                    rva: bb_va,
                });
                self.emit_phi_copies_into(edge_src, cont_bb, out);
                return if Some(cont_bb) == stop {
                    None
                } else {
                    Some(cont_bb)
                };
            }
        }

        let effective_stop = merge.or(stop);
        if merge.is_none() && !t_emitted && !f_emitted {
            if Some(t_bb) != stop
                && self.ssa.blocks[t_bb.0 as usize].preds.len() >= 2
                && self.ssa.blocks[t_bb.0 as usize].phis.is_empty()
                && !self.loops.contains_key(&t_bb)
                && loop_ctx.is_none_or(|l| Some(t_bb) != l.exit && t_bb != l.header)
                && can_reach_within(self.ssa, f_bb, t_bb, stop)
            {
                let mut then_body = Vec::new();
                self.emit_phi_copies_into(edge_src, f_bb, &mut then_body);
                self.structurize_from(f_bb, Some(t_bb), loop_ctx, &mut then_body);
                out.push(CStmt::If {
                    cond: cond_expr.negate(),
                    then_body,
                    else_body: Vec::new(),
                    rva: bb_va,
                });
                self.emit_phi_copies_into(edge_src, t_bb, out);
                return Some(t_bb);
            }
            if Some(f_bb) != stop
                && self.ssa.blocks[f_bb.0 as usize].preds.len() >= 2
                && self.ssa.blocks[f_bb.0 as usize].phis.is_empty()
                && !self.loops.contains_key(&f_bb)
                && loop_ctx.is_none_or(|l| Some(f_bb) != l.exit && f_bb != l.header)
                && can_reach_within(self.ssa, t_bb, f_bb, stop)
            {
                let mut then_body = Vec::new();
                self.emit_phi_copies_into(edge_src, t_bb, &mut then_body);
                self.structurize_from(t_bb, Some(f_bb), loop_ctx, &mut then_body);
                out.push(CStmt::If {
                    cond: cond_expr,
                    then_body,
                    else_body: Vec::new(),
                    rva: bb_va,
                });
                self.emit_phi_copies_into(edge_src, f_bb, out);
                return Some(f_bb);
            }
        }

        let (cond_expr, t_bb, f_bb) =
            if self.is_quick_exit_block(f_bb) && !self.is_quick_exit_block(t_bb) {
                (cond_expr.negate(), f_bb, t_bb)
            } else {
                (cond_expr, t_bb, f_bb)
            };

        let mut then_body = Vec::new();
        self.emit_phi_copies_into(edge_src, t_bb, &mut then_body);
        self.structurize_from(t_bb, effective_stop, loop_ctx, &mut then_body);

        if stmt_list_always_exits(&then_body) {
            out.push(CStmt::If {
                cond: cond_expr,
                then_body,
                else_body: Vec::new(),
                rva: bb_va,
            });
            self.emit_phi_copies_into(edge_src, f_bb, out);
            return if Some(f_bb) == effective_stop {
                effective_stop.filter(|&m| Some(m) != stop)
            } else {
                Some(f_bb)
            };
        }

        let mut else_body = Vec::new();
        self.emit_phi_copies_into(edge_src, f_bb, &mut else_body);
        self.structurize_from(f_bb, effective_stop, loop_ctx, &mut else_body);

        let flatten_else_guard = !stmt_list_always_exits(&then_body)
            && stmt_list_always_exits(&else_body)
            && (then_body.len() > 4
                || then_body.iter().any(|s| {
                    matches!(
                        s,
                        CStmt::If { .. }
                            | CStmt::While { .. }
                            | CStmt::DoWhile { .. }
                            | CStmt::Switch { .. }
                    )
                }));
        if flatten_else_guard {
            out.push(CStmt::If {
                cond: cond_expr.negate(),
                then_body: else_body,
                else_body: Vec::new(),
                rva: bb_va,
            });
            out.extend(then_body);
        } else {
            out.push(CStmt::If {
                cond: cond_expr,
                then_body,
                else_body,
                rva: bb_va,
            });
        }

        effective_stop.filter(|&m| Some(m) != stop)
    }

    fn emit_function(&mut self, func_id: FuncId) -> DecompiledFunction {
        let mut body_stmts = Vec::new();
        self.structurize_from(BlockId(0), None, None, &mut body_stmts);

        // Safety invariant: any forward `goto L_bb_<id>` referencing an unemitted block must still emit its block.
        let mut batch_refs = FxHashSet::default();
        let mut pending_blocks = BTreeSet::<u32>::new();
        let mut scan_from = 0usize;
        loop {
            if scan_from < body_stmts.len() {
                batch_refs.clear();
                collect_referenced_labels(&body_stmts[scan_from..], &mut batch_refs);
                scan_from = body_stmts.len();
                for lbl in &batch_refs {
                    if let Some(id_str) = lbl.strip_prefix("L_bb_")
                        && let Ok(id) = id_str.parse::<u32>()
                        && (id as usize) < self.ssa.blocks.len()
                        && !self.emitted_blocks.contains(&BlockId(id))
                    {
                        pending_blocks.insert(id);
                    }
                }
            }
            let mut next_miss = None;
            while let Some(id) = pending_blocks.pop_first() {
                if !self.emitted_blocks.contains(&BlockId(id)) {
                    next_miss = Some(id);
                    break;
                }
            }
            let Some(miss_id) = next_miss else {
                break;
            };
            // In a loop body, a block printed here runs before the back edge copies: it reads
            // the values they copy as themselves, not as the phis.
            let loops = &self.loops;
            let inside: Vec<(ValueId, (String, BlockId))> = self
                .post_phi_alias
                .iter()
                .filter(|(_, (_, hdr))| {
                    loops
                        .get(hdr)
                        .is_some_and(|lp| lp.nodes.contains(&BlockId(miss_id)))
                })
                .map(|(&v, alias)| (v, alias.clone()))
                .collect();
            for (v, _) in &inside {
                self.post_phi_alias.remove(v);
            }
            self.structurize_from(BlockId(miss_id), None, None, &mut body_stmts);
            self.post_phi_alias.extend(inside);
        }

        let mut known_var_types: FxHashMap<String, String> = FxHashMap::default();
        for (i, ty) in self.types.param_types.iter().enumerate() {
            let canon_id = format!("arg{i}");
            let eff_name = self.effective_var_name(&canon_id);
            let default_ty = type_lat_to_c(ty, &self.types.structs);
            let eff_ty = self.effective_var_type(&canon_id, &default_ty);
            known_var_types.insert(eff_name, eff_ty);
        }
        for name in self.array_names.values() {
            known_var_types.insert(name.clone(), "int32_t *".to_string());
        }
        for name in self.unpromoted_stack_names.values() {
            known_var_types.insert(name.clone(), "uint64_t".to_string());
        }
        let unknown_values = self.unknown_values();
        for (_, name, ty, _) in &unknown_values {
            known_var_types.insert(name.clone(), ty.clone());
        }
        for (&vid, canon) in self.phi_names.iter().chain(self.var_names.iter()) {
            let eff_name = self.effective_var_name(canon);
            let def_ty = self.types.c_type_str(vid);
            let eff_ty = self.effective_var_type(canon, &def_ty);
            known_var_types.insert(eff_name, eff_ty);
        }

        let mut struct_field_types: FxHashMap<(String, String), String> = FxHashMap::default();
        for sdef in &self.types.structs {
            let sty = format!("struct {} *", sdef.name);
            for field in &sdef.fields {
                struct_field_types.insert((sty.clone(), field.name.clone()), field.c_type.clone());
            }
        }
        let mut call_ret_types: FxHashMap<String, String> = FxHashMap::default();
        for (name, ret) in [
            ("malloc", "void *"),
            ("calloc", "void *"),
            ("realloc", "void *"),
            ("memcpy", "void *"),
            ("memset", "void *"),
            ("strlen", "uint64_t"),
            ("strcmp", "int32_t"),
            ("puts", "int32_t"),
            ("printf", "int32_t"),
            ("__builtin_fabsf", "float"),
            ("__builtin_fabs", "double"),
            ("__builtin_popcount", "uint32_t"),
            ("__builtin_popcountll", "uint64_t"),
        ] {
            call_ret_types.insert(name.to_string(), ret.to_string());
        }
        for vd in &self.ssa.values {
            if let SsaOp::Call {
                target, ret_width, ..
            } = &vd.op
            {
                let cname = self.call_name(target);
                let rty = if ret_width.is_none()
                    || matches!(
                        self.types.value_types.get(vd.id.0 as usize),
                        Some(TypeLat::Void)
                    ) {
                    "void".to_string()
                } else {
                    self.types.c_type_str(vd.id)
                };
                call_ret_types.entry(cname).or_insert(rty);
            }
        }

        let ret_str = type_lat_to_c(&self.types.ret_type, &self.types.structs);
        sanitize_c_stmts_types(
            &mut body_stmts,
            &known_var_types,
            &struct_field_types,
            &call_ret_types,
            &ret_str,
        );

        enforce_complexity_budgets_with_types(
            &mut body_stmts,
            1,
            &mut self.temp_decls,
            &mut self.next_temp,
            &mut known_var_types,
        );

        let mut used_vars = FxHashSet::default();
        collect_referenced_vars(&body_stmts, &mut used_vars);
        let mut needed_labels = FxHashSet::default();
        collect_referenced_labels(&body_stmts, &mut needed_labels);

        let fn_name = self.clean_func_name();
        let mut vars = Vec::new();

        let params: Vec<String> = self
            .types
            .param_types
            .iter()
            .enumerate()
            .map(|(i, ty)| {
                let canon_id = format!("arg{i}");
                let eff_name = self.effective_var_name(&canon_id);
                let default_ty = type_lat_to_c(ty, &self.types.structs);
                let eff_type = self.effective_var_type(&canon_id, &default_ty);
                vars.push(RecoveredVar {
                    id: canon_id,
                    name: eff_name.clone(),
                    c_type: eff_type.clone(),
                });
                format!("{eff_type} {eff_name}")
            })
            .collect();
        let param_sig = if params.is_empty() {
            "void".to_string()
        } else {
            params.join(", ")
        };
        let signature = format!("{ret_str} {fn_name}({param_sig})");

        let mut out_lines: Vec<DecompiledLine> = Vec::new();

        // Emit synthetic struct definitions used by signature or locals.
        for sdef in &self.types.structs {
            out_lines.push(DecompiledLine {
                text: format!("struct {} {{", sdef.name),
                rva: None,
            });
            for field in &sdef.fields {
                out_lines.push(DecompiledLine {
                    text: format!("    {} {};", field.c_type, field.name),
                    rva: None,
                });
            }
            out_lines.push(DecompiledLine {
                text: "};".to_string(),
                rva: None,
            });
        }

        // An import printed by name as a value is its address, read from the slot dyld binds to
        // it. Declare it as an array of bytes, whose name is its address, or as a function where
        // this function also calls it by name (#58).
        let called: FxHashSet<String> = self
            .ssa
            .values
            .iter()
            .filter_map(|v| match &v.op {
                SsaOp::Call {
                    target,
                    callee: None,
                    ..
                } => Some(self.call_name(target)),
                _ => None,
            })
            .collect();
        let mut imports: BTreeMap<String, bool> = BTreeMap::new();
        for v in &self.ssa.values {
            let entry = match v.op {
                SsaOp::Load { addr, width } => self
                    .bound_import_name(addr, width)
                    .map(|name| (name.clone(), called.contains(&name))),
                SsaOp::GlobalAddr(va) => self
                    .global_addr_import_name(va)
                    .map(|(name, is_stub)| (name.clone(), is_stub || called.contains(&name))),
                _ => None,
            };
            if let Some((name, is_fn)) = entry
                && name != fn_name
                && used_vars.contains(&name)
            {
                imports
                    .entry(name)
                    .and_modify(|prev| *prev |= is_fn)
                    .or_insert(is_fn);
            }
        }
        for (name, is_fn) in imports {
            let text = if is_fn {
                format!("int {name}();")
            } else {
                format!("extern uint8_t {name}[];")
            };
            out_lines.push(DecompiledLine { text, rva: None });
        }

        if let Some(plate) = self.overlay.comment(self.ssa.start_va) {
            out_lines.push(DecompiledLine {
                text: format!("// {plate}"),
                rva: Some(self.ssa.start_va),
            });
        }
        out_lines.push(DecompiledLine {
            text: format!("{signature} {{"),
            rva: Some(self.ssa.start_va),
        });

        // Escaping stack array locals sized accurately via `stack_array_sizes`.
        for &base in &self.ssa.escaping_stack_bases {
            let name = &self.array_names[&base];
            if !used_vars.contains(name) {
                continue;
            }
            let bytes = self.ssa.stack_array_sizes.get(&base).copied().unwrap_or(16);
            let count = (bytes / 4).max(1);
            out_lines.push(DecompiledLine {
                text: format!("    int32_t {name}[{count}];"),
                rva: Some(self.ssa.start_va),
            });
        }
        for (&off, name) in &self.unpromoted_stack_names {
            let _ = off;
            if used_vars.contains(name) {
                out_lines.push(DecompiledLine {
                    text: format!("    uint64_t {name} = 0;"),
                    rva: Some(self.ssa.start_va),
                });
            }
        }
        let mut unknown_warnings = Vec::new();
        for (addr, name, ty, warning) in unknown_values {
            if !used_vars.contains(&name) {
                continue;
            }
            out_lines.push(DecompiledLine {
                text: format!(
                    "    {ty} {name}; /* WARNING: {} */",
                    warning.replace("*/", "* /")
                ),
                rva: Some(addr),
            });
            unknown_warnings.push((addr, warning));
        }

        let mut declared = FxHashSet::default();
        for &bb_id in &self.ssa.rpo {
            let bb = &self.ssa.blocks[bb_id.0 as usize];
            for &pid in &bb.phis {
                if let Some(canon_id) = self.phi_names.get(&pid) {
                    let eff_name = self.effective_var_name(canon_id);
                    if !used_vars.contains(&eff_name) || !declared.insert(eff_name.clone()) {
                        continue;
                    }
                    let def_ty = self.types.c_type_str(pid);
                    let eff_ty = self.effective_var_type(canon_id, &def_ty);
                    vars.push(RecoveredVar {
                        id: canon_id.clone(),
                        name: eff_name.clone(),
                        c_type: eff_ty.clone(),
                    });
                    out_lines.push(DecompiledLine {
                        text: format!("    {eff_ty} {eff_name} = 0;"),
                        rva: Some(self.ssa.values[pid.0 as usize].addr),
                    });
                }
            }
            for &sid in &bb.stmts {
                if let Some(canon_id) = self.var_names.get(&sid) {
                    let eff_name = self.effective_var_name(canon_id);
                    if !used_vars.contains(&eff_name) || !declared.insert(eff_name.clone()) {
                        continue;
                    }
                    let def_ty = self.types.c_type_str(sid);
                    let eff_ty = self.effective_var_type(canon_id, &def_ty);
                    vars.push(RecoveredVar {
                        id: canon_id.clone(),
                        name: eff_name.clone(),
                        c_type: eff_ty.clone(),
                    });
                    out_lines.push(DecompiledLine {
                        text: format!("    {eff_ty} {eff_name};"),
                        rva: Some(self.ssa.values[sid.0 as usize].addr),
                    });
                }
            }
        }

        for td in &self.temp_decls {
            if !used_vars.contains(&td.name) || !declared.insert(td.name.clone()) {
                continue;
            }
            let decl_line = if let Some(alen) = td.array_len {
                format!("    {} {}[{alen}];", td.c_type, td.name)
            } else if let Some(ref init) = td.init {
                format!("    {} {} = {init};", td.c_type, td.name)
            } else {
                format!("    {} {};", td.c_type, td.name)
            };
            out_lines.push(DecompiledLine {
                text: decl_line,
                rva: td.rva,
            });
        }

        let mut annotated_rvas = FxHashSet::default();
        annotated_rvas.insert(self.ssa.start_va);
        let overlay = self.overlay;
        let mut comment_lookup = |va: u64| -> Option<String> {
            if annotated_rvas.insert(va) {
                overlay.comment(va).map(str::to_string)
            } else {
                None
            }
        };
        render_stmts(
            &body_stmts,
            1,
            &needed_labels,
            &mut comment_lookup,
            &mut out_lines,
        );

        out_lines.push(DecompiledLine {
            text: "}".to_string(),
            rva: None,
        });

        let line_to_rva: Vec<Option<u64>> = out_lines.iter().map(|l| l.rva).collect();
        let c_code = out_lines
            .iter()
            .map(|l| l.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");

        DecompiledFunction {
            func_id,
            rva: self.ssa.start_va,
            name: fn_name,
            signature,
            vars,
            lines: out_lines,
            line_to_rva,
            c_code,
            warnings: decompile_warnings(self.ssa, unknown_warnings),
        }
    }

    /// The values the C output has no expression for, each to be declared once, uninitialized, with
    /// a warning, as (address, name, declared type, warning):
    /// - a register read on entry that is not a parameter (`SsaOp::EntryValue`): `in_rax`;
    /// - a register the calling convention preserves, read on entry (`SsaOp::InitialSaved`):
    ///   `saved_r20`. Swift passes `self`, the error and the async context in such registers;
    /// - a register read after a call that does not preserve it (`SsaOp::AfterCall`):
    ///   `x1_after_<call address>`;
    /// - the result of an instruction that is not lifted, or of an operation with no C form
    ///   (`has_no_c_form`): `unlifted_<address>`;
    /// - a read that no write reaches (`SsaOp::Undef`): `undef_<address>`.
    fn unknown_values(&self) -> Vec<(u64, String, String, String)> {
        let arch = self.index.arch;
        let mut out: Vec<(u64, String, String, String)> = Vec::new();
        let mut seen = FxHashSet::default();
        for vd in &self.ssa.values {
            let (addr, name, warning) = match &vd.op {
                SsaOp::EntryValue(reg) => {
                    let name = entry_value_name(arch, *reg);
                    let warning = format!(
                        "reads {} before writing it, and it is not a parameter; {name} is its unknown value on entry",
                        gpr_name(arch, *reg)
                    );
                    (self.ssa.start_va, name, warning)
                }
                SsaOp::InitialSaved(reg) => {
                    let name = saved_value_name(*reg);
                    let reg_s = reg_name(arch, *reg);
                    let role = swift_parameter_role(arch, *reg)
                        .map(|role| format!(" (Swift passes {role} in {reg_s})"))
                        .unwrap_or_default();
                    let warning = format!(
                        "reads {reg_s}, which the calling convention preserves, before writing it{role}; {name} is its value on entry"
                    );
                    (self.ssa.start_va, name, warning)
                }
                SsaOp::AfterCall(reg) => {
                    let name = after_call_value_name(arch, *reg, vd.addr);
                    let reg_s = reg_name(arch, *reg);
                    let second_ret = match (arch, self.index.format) {
                        (BinaryArch::Arm64, _) => Some(1),
                        (BinaryArch::X86_64, BinaryFormat::Pe) => None,
                        (BinaryArch::X86_64, _) => Some(X64_RDX),
                    };
                    let what = if *reg == swift_error_reg(arch) {
                        format!("can set {reg_s}, Swift's error register")
                    } else if Some(*reg) == second_ret {
                        format!("does not preserve {reg_s}, which can hold a second return value")
                    } else {
                        format!("does not preserve {reg_s}")
                    };
                    let warning = format!(
                        "the call at {:#x} {what}; {name} stands for {reg_s} after it",
                        vd.addr
                    );
                    (vd.addr, name, warning)
                }
                SsaOp::Undef => {
                    let name = undef_value_name(vd.addr);
                    let warning = format!(
                        "no write reaches the read at {:#x}; {name} stands for the value read",
                        vd.addr
                    );
                    (vd.addr, name, warning)
                }
                op if has_no_c_form(op)
                    || (matches!(op, SsaOp::VecSplat { .. })
                        && self.splat_scalar(vd.id).is_none()) =>
                {
                    let name = unlifted_value_name(vd.addr);
                    let what = match op {
                        SsaOp::Intrinsic(text) => format!("`{text}` is not lifted"),
                        SsaOp::SetFlags { .. } | SsaOp::Ccmp { .. } => {
                            "a flags value has no C form".to_string()
                        }
                        SsaOp::FlagCond { .. } | SsaOp::Cmp { .. } => {
                            "the condition reads flags that are not modeled".to_string()
                        }
                        _ => "a vector operation has no C form".to_string(),
                    };
                    let warning =
                        format!("at {:#x}, {what}; {name} stands for its result", vd.addr);
                    (vd.addr, name, warning)
                }
                _ => continue,
            };
            if !seen.insert(name.clone()) {
                continue;
            }
            // Nothing constrains it: declare the whole register rather than `c_type_str`'s int32_t.
            let ty = match self.types.value_types.get(vd.id.0 as usize) {
                None
                | Some(
                    TypeLat::Top
                    | TypeLat::Bottom
                    | TypeLat::Void
                    | TypeLat::Int(64, SignHint::Unknown),
                ) => "uint64_t".to_string(),
                Some(_) => self.types.c_type_str(vd.id),
            };
            out.push((addr, name, ty, warning));
        }
        out.sort_unstable();
        out
    }
}

/// The ops `op_expr` has no C expression for. A value computed by one is printed as
/// `unlifted_<address>` and declared with a warning, as is a splat `splat_scalar` cannot write.
fn has_no_c_form(op: &SsaOp) -> bool {
    matches!(op, SsaOp::Cmp { pred, .. } if pred.is_flag_only())
        || matches!(
            op,
            SsaOp::Intrinsic(_)
                | SsaOp::SetFlags { .. }
                | SsaOp::Ccmp { .. }
                | SsaOp::FlagCond { .. }
                | SsaOp::VecBinOp { .. }
                | SsaOp::VecReduceAdd { .. }
                | SsaOp::VecUzp1 { .. }
                | SsaOp::VecUzp2 { .. }
                | SsaOp::VecDot { .. }
                | SsaOp::VecShuffle { .. }
                | SsaOp::VecInsertLane { .. }
                | SsaOp::VecExtractLane { .. }
        )
}

fn unlifted_value_name(addr: u64) -> String {
    format!("unlifted_{addr:x}")
}

fn undef_value_name(addr: u64) -> String {
    format!("undef_{addr:x}")
}

/// The name the C output gives the value a register holds when the function starts, for a register
/// that is not a parameter: `in_rax`, `in_x8`.
fn entry_value_name(arch: BinaryArch, reg: u16) -> String {
    format!("in_{}", gpr_name(arch, reg))
}

/// The name the C output gives the value a register the calling convention preserves holds when
/// the function starts: `saved_r20` for `x20`.
fn saved_value_name(reg: u16) -> String {
    format!("saved_r{reg}")
}

/// What Swift passes in a register that the C calling convention preserves: `self` (or a
/// closure's context) in `x20` and `r13`, the error in `x21` and `r12`, and the async context in
/// `x22` and `r14`.
fn swift_parameter_role(arch: BinaryArch, reg: u16) -> Option<&'static str> {
    match (arch, reg) {
        (BinaryArch::Arm64, 20) | (BinaryArch::X86_64, 13) => Some("self"),
        (BinaryArch::Arm64, 21) | (BinaryArch::X86_64, 12) => Some("the error"),
        (BinaryArch::Arm64, 22) | (BinaryArch::X86_64, 14) => Some("the async context"),
        _ => None,
    }
}

/// The name the C output gives the value a register holds after a call that does not preserve it:
/// `x1_after_100003f2c` for `x1` after the call at `0x100003f2c`.
fn after_call_value_name(arch: BinaryArch, reg: u16, call_addr: u64) -> String {
    format!("{}_after_{call_addr:x}", reg_name(arch, reg))
}

/// A general-purpose or vector register's name: `x1`, `rdx`, `v1`, `xmm1`.
fn reg_name(arch: BinaryArch, reg: u16) -> String {
    match (arch, reg.checked_sub(REG_VEC_BASE)) {
        (BinaryArch::Arm64, Some(n)) => format!("v{n}"),
        (BinaryArch::X86_64, Some(n)) => format!("xmm{n}"),
        (_, None) => gpr_name(arch, reg),
    }
}

fn gpr_name(arch: BinaryArch, reg: u16) -> String {
    const X64: [&str; 16] = [
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15",
    ];
    match arch {
        BinaryArch::X86_64 => X64
            .get(reg as usize)
            .map_or_else(|| format!("r{reg}"), |n| (*n).to_string()),
        BinaryArch::Arm64 => format!("x{reg}"),
    }
}

/// The function the decompiler calls, in its C output, where an indirect jump was not resolved.
pub const UNRESOLVED_JUMP_MARKER: &str = "__unresolved_jump";

fn unresolved_jump_warning(addr: u64) -> String {
    format!("unresolved indirect jump at {addr:#x}; the code it reaches is not shown")
}

/// One entry per place where the C output is known to be incomplete or uncertain, in address
/// order. Each one also has a `/* WARNING: ... */` comment at its site in the C.
fn decompile_warnings(ssa: &SsaFunc, more: Vec<(u64, String)>) -> Vec<String> {
    let mut sites: Vec<(u64, String)> = ssa
        .rpo
        .iter()
        .filter_map(|b| match ssa.blocks[b.0 as usize].term {
            Terminator::IndirectJump { addr, .. } => Some((addr, unresolved_jump_warning(addr))),
            _ => None,
        })
        .chain(more)
        .collect();
    sites.sort_unstable();
    sites.dedup();
    sites.into_iter().map(|(_, warning)| warning).collect()
}

fn format_c_float_bits(bits: u64, is_f32: bool) -> String {
    if is_f32 {
        let f = f32::from_bits(bits as u32);
        if f.is_nan() {
            "((float)(0.0f / 0.0f))".to_string()
        } else if f.is_infinite() {
            if f.is_sign_positive() {
                "((float)(1.0f / 0.0f))".to_string()
            } else {
                "((float)(-1.0f / 0.0f))".to_string()
            }
        } else if f == 0.0 {
            if f.is_sign_negative() {
                "-0.0f".to_string()
            } else {
                "0.0f".to_string()
            }
        } else {
            let s = format!("{f}");
            if !s.contains('.') && !s.contains('e') && !s.contains('E') {
                format!("{s}.0f")
            } else {
                format!("{s}f")
            }
        }
    } else {
        let d = f64::from_bits(bits);
        if d.is_nan() {
            "(0.0 / 0.0)".to_string()
        } else if d.is_infinite() {
            if d.is_sign_positive() {
                "(1.0 / 0.0)".to_string()
            } else {
                "(-1.0 / 0.0)".to_string()
            }
        } else if d == 0.0 {
            if d.is_sign_negative() {
                "-0.0".to_string()
            } else {
                "0.0".to_string()
            }
        } else {
            let s = format!("{d}");
            if !s.contains('.') && !s.contains('e') && !s.contains('E') {
                format!("{s}.0")
            } else {
                s
            }
        }
    }
}

fn is_ptr_c_type(ty: &str) -> bool {
    ty.trim_end().ends_with('*')
}

fn is_void_ptr_c_type(ty: &str) -> bool {
    matches!(ty.trim(), "void *" | "const void *")
}

fn is_float_c_type(ty: &str) -> bool {
    matches!(ty.trim(), "float" | "double")
}

fn deref_c_type(ty: &str) -> String {
    let trimmed = ty.trim();
    if let Some(base) = trimmed.strip_suffix('*') {
        let b = base.trim();
        let b = b.strip_prefix("const ").unwrap_or(b).trim();
        if b.is_empty() || b == "void" {
            "uint8_t".to_string()
        } else {
            b.to_string()
        }
    } else {
        "int64_t".to_string()
    }
}

fn infer_c_expr_type(
    expr: &CExpr,
    var_types: &FxHashMap<String, String>,
    struct_fields: &FxHashMap<(String, String), String>,
    call_rets: &FxHashMap<String, String>,
) -> String {
    match expr {
        CExpr::Var(name) => var_types
            .get(name)
            .cloned()
            .unwrap_or_else(|| "int64_t".to_string()),
        CExpr::IntLit(_) => "int64_t".to_string(),
        CExpr::UintLit(_) => "uint64_t".to_string(),
        CExpr::FloatLit(s) => {
            if s.ends_with('f') || s.contains("0.0f") {
                "float".to_string()
            } else {
                "double".to_string()
            }
        }
        CExpr::StrLit(_) => "const char *".to_string(),
        CExpr::Cast { c_type, .. } => c_type.clone(),
        CExpr::Call { func, .. } => call_rets
            .get(func)
            .cloned()
            .unwrap_or_else(|| "int64_t".to_string()),
        CExpr::CallPtr { .. } => "int64_t".to_string(),
        CExpr::Index { base, .. } => deref_c_type(&infer_c_expr_type(
            base,
            var_types,
            struct_fields,
            call_rets,
        )),
        CExpr::Member { ptr, field } => {
            let pty = infer_c_expr_type(ptr, var_types, struct_fields, call_rets);
            struct_fields
                .get(&(pty, field.clone()))
                .cloned()
                .unwrap_or_else(|| "int64_t".to_string())
        }
        CExpr::Unary {
            op: CUnOp::Deref,
            inner,
        } => deref_c_type(&infer_c_expr_type(
            inner,
            var_types,
            struct_fields,
            call_rets,
        )),
        CExpr::Unary {
            op: CUnOp::AddrOf,
            inner,
        } => {
            let it = infer_c_expr_type(inner, var_types, struct_fields, call_rets);
            format!("{} *", it.trim_end())
        }
        CExpr::Unary {
            op: CUnOp::Neg,
            inner,
        } => infer_c_expr_type(inner, var_types, struct_fields, call_rets),
        CExpr::Unary { .. } => "int32_t".to_string(),
        CExpr::Binary { op, lhs, rhs } => {
            let lt = infer_c_expr_type(lhs, var_types, struct_fields, call_rets);
            let rt = infer_c_expr_type(rhs, var_types, struct_fields, call_rets);
            if op.is_cmp() || matches!(op, CBinOp::LogAnd | CBinOp::LogOr) {
                "int32_t".to_string()
            } else if *op == CBinOp::Add {
                if is_ptr_c_type(&lt) {
                    lt
                } else if is_ptr_c_type(&rt) {
                    rt
                } else if lt == "double" || rt == "double" {
                    "double".to_string()
                } else if lt == "float" || rt == "float" {
                    "float".to_string()
                } else {
                    "int64_t".to_string()
                }
            } else if *op == CBinOp::Sub {
                if is_ptr_c_type(&lt) && !is_ptr_c_type(&rt) {
                    lt
                } else if lt == "double" || rt == "double" {
                    "double".to_string()
                } else if lt == "float" || rt == "float" {
                    "float".to_string()
                } else {
                    "int64_t".to_string()
                }
            } else if matches!(op, CBinOp::Mul | CBinOp::Div)
                && (is_float_c_type(&lt) || is_float_c_type(&rt))
            {
                if lt == "double" || rt == "double" {
                    "double".to_string()
                } else {
                    "float".to_string()
                }
            } else {
                "int64_t".to_string()
            }
        }
        CExpr::Cond { t_val, f_val, .. } => {
            let tt = infer_c_expr_type(t_val, var_types, struct_fields, call_rets);
            let ft = infer_c_expr_type(f_val, var_types, struct_fields, call_rets);
            if is_ptr_c_type(&tt) {
                tt
            } else if is_ptr_c_type(&ft) {
                ft
            } else if tt == "double" || ft == "double" {
                "double".to_string()
            } else if tt == "float" || ft == "float" {
                "float".to_string()
            } else {
                tt
            }
        }
    }
}

fn wrap_cast_if_needed(expr: CExpr, from_ty: &str, to_ty: &str) -> CExpr {
    let from = from_ty.trim();
    let to = to_ty.trim();
    if from == to || to == "void" || matches!(expr, CExpr::IntLit(0) | CExpr::UintLit(0)) {
        return expr;
    }
    if is_ptr_c_type(to) {
        if is_ptr_c_type(from) {
            if (is_void_ptr_c_type(from) && !from.starts_with("const "))
                || (is_void_ptr_c_type(to) && !from.starts_with("const "))
            {
                return expr;
            }
            return CExpr::Cast {
                c_type: to.to_string(),
                inner: Box::new(expr),
            };
        }
        let inner = if is_float_c_type(from) {
            CExpr::Cast {
                c_type: "uintptr_t".to_string(),
                inner: Box::new(CExpr::Cast {
                    c_type: "int64_t".to_string(),
                    inner: Box::new(expr),
                }),
            }
        } else if matches!(expr, CExpr::IntLit(_) | CExpr::UintLit(_)) {
            expr
        } else {
            CExpr::Cast {
                c_type: "uintptr_t".to_string(),
                inner: Box::new(expr),
            }
        };
        return CExpr::Cast {
            c_type: to.to_string(),
            inner: Box::new(inner),
        };
    }
    if is_ptr_c_type(from) {
        let ptr_int = if to == "int64_t" {
            CExpr::Cast {
                c_type: "intptr_t".to_string(),
                inner: Box::new(expr),
            }
        } else {
            CExpr::Cast {
                c_type: "uintptr_t".to_string(),
                inner: Box::new(expr),
            }
        };
        return if matches!(to, "uintptr_t" | "intptr_t") {
            ptr_int
        } else {
            CExpr::Cast {
                c_type: to.to_string(),
                inner: Box::new(ptr_int),
            }
        };
    }
    expr
}

fn sanitize_c_expr_types(
    expr: &mut CExpr,
    var_types: &FxHashMap<String, String>,
    struct_fields: &FxHashMap<(String, String), String>,
    call_rets: &FxHashMap<String, String>,
) {
    match expr {
        CExpr::Call { args, .. } => {
            for a in args {
                sanitize_c_expr_types(a, var_types, struct_fields, call_rets);
            }
        }
        CExpr::CallPtr { target, args } => {
            sanitize_c_expr_types(target, var_types, struct_fields, call_rets);
            for a in args {
                sanitize_c_expr_types(a, var_types, struct_fields, call_rets);
            }
        }
        CExpr::Index { base, idx } => {
            sanitize_c_expr_types(base, var_types, struct_fields, call_rets);
            sanitize_c_expr_types(idx, var_types, struct_fields, call_rets);
            let bt = infer_c_expr_type(base, var_types, struct_fields, call_rets);
            if !is_ptr_c_type(&bt) {
                let taken = std::mem::replace(&mut **base, CExpr::IntLit(0));
                **base = wrap_cast_if_needed(taken, &bt, "int32_t *");
            }
            let it = infer_c_expr_type(idx, var_types, struct_fields, call_rets);
            if is_ptr_c_type(&it) {
                let taken = std::mem::replace(&mut **idx, CExpr::IntLit(0));
                **idx = wrap_cast_if_needed(taken, &it, "intptr_t");
            }
        }
        CExpr::Member { ptr, .. } => {
            sanitize_c_expr_types(ptr, var_types, struct_fields, call_rets);
        }
        CExpr::Unary { op, inner } => {
            sanitize_c_expr_types(inner, var_types, struct_fields, call_rets);
            let it = infer_c_expr_type(inner, var_types, struct_fields, call_rets);
            match op {
                CUnOp::Deref if !is_ptr_c_type(&it) => {
                    let taken = std::mem::replace(&mut **inner, CExpr::IntLit(0));
                    **inner = wrap_cast_if_needed(taken, &it, "uint8_t *");
                }
                CUnOp::Neg | CUnOp::BitNot if is_ptr_c_type(&it) => {
                    let taken = std::mem::replace(&mut **inner, CExpr::IntLit(0));
                    **inner = wrap_cast_if_needed(taken, &it, "uintptr_t");
                }
                _ => {}
            }
        }
        CExpr::Cast { inner, .. } => {
            sanitize_c_expr_types(inner, var_types, struct_fields, call_rets);
        }
        CExpr::Binary { op, lhs, rhs } => {
            sanitize_c_expr_types(lhs, var_types, struct_fields, call_rets);
            sanitize_c_expr_types(rhs, var_types, struct_fields, call_rets);
            let lt = infer_c_expr_type(lhs, var_types, struct_fields, call_rets);
            let rt = infer_c_expr_type(rhs, var_types, struct_fields, call_rets);
            if *op == CBinOp::Add && is_ptr_c_type(&lt) && is_ptr_c_type(&rt) {
                let taken = std::mem::replace(&mut **rhs, CExpr::IntLit(0));
                **rhs = wrap_cast_if_needed(taken, &rt, "intptr_t");
            } else if *op == CBinOp::Sub && !is_ptr_c_type(&lt) && is_ptr_c_type(&rt) {
                let taken = std::mem::replace(&mut **rhs, CExpr::IntLit(0));
                **rhs = wrap_cast_if_needed(taken, &rt, "uintptr_t");
            } else if !matches!(
                op,
                CBinOp::Add
                    | CBinOp::Sub
                    | CBinOp::Eq
                    | CBinOp::Ne
                    | CBinOp::Lt
                    | CBinOp::Le
                    | CBinOp::Gt
                    | CBinOp::Ge
                    | CBinOp::LogAnd
                    | CBinOp::LogOr
            ) {
                if is_ptr_c_type(&lt) {
                    let taken = std::mem::replace(&mut **lhs, CExpr::IntLit(0));
                    **lhs = wrap_cast_if_needed(taken, &lt, "uintptr_t");
                }
                if is_ptr_c_type(&rt) {
                    let taken = std::mem::replace(&mut **rhs, CExpr::IntLit(0));
                    **rhs = wrap_cast_if_needed(taken, &rt, "uintptr_t");
                }
            }
        }
        CExpr::Cond { cond, t_val, f_val } => {
            sanitize_c_expr_types(cond, var_types, struct_fields, call_rets);
            sanitize_c_expr_types(t_val, var_types, struct_fields, call_rets);
            sanitize_c_expr_types(f_val, var_types, struct_fields, call_rets);
            let tt = infer_c_expr_type(t_val, var_types, struct_fields, call_rets);
            let ft = infer_c_expr_type(f_val, var_types, struct_fields, call_rets);
            if is_ptr_c_type(&tt) && !is_ptr_c_type(&ft) {
                let taken = std::mem::replace(&mut **f_val, CExpr::IntLit(0));
                **f_val = wrap_cast_if_needed(taken, &ft, &tt);
            } else if is_ptr_c_type(&ft) && !is_ptr_c_type(&tt) {
                let taken = std::mem::replace(&mut **t_val, CExpr::IntLit(0));
                **t_val = wrap_cast_if_needed(taken, &tt, &ft);
            }
        }
        CExpr::Var(_)
        | CExpr::IntLit(_)
        | CExpr::UintLit(_)
        | CExpr::FloatLit(_)
        | CExpr::StrLit(_) => {}
    }
}

fn sanitize_c_stmts_types(
    stmts: &mut [CStmt],
    var_types: &FxHashMap<String, String>,
    struct_fields: &FxHashMap<(String, String), String>,
    call_rets: &FxHashMap<String, String>,
    ret_str: &str,
) {
    for stmt in stmts {
        match stmt {
            CStmt::Assign { lhs, rhs, .. } => {
                sanitize_c_expr_types(lhs, var_types, struct_fields, call_rets);
                sanitize_c_expr_types(rhs, var_types, struct_fields, call_rets);
                let l_ty = infer_c_expr_type(lhs, var_types, struct_fields, call_rets);
                let r_ty = infer_c_expr_type(rhs, var_types, struct_fields, call_rets);
                let taken = std::mem::replace(rhs, CExpr::IntLit(0));
                *rhs = wrap_cast_if_needed(taken, &r_ty, &l_ty);
            }
            CStmt::Expr { expr, .. } => {
                sanitize_c_expr_types(expr, var_types, struct_fields, call_rets);
            }
            CStmt::Return {
                expr: Some(expr), ..
            } => {
                sanitize_c_expr_types(expr, var_types, struct_fields, call_rets);
                let r_ty = infer_c_expr_type(expr, var_types, struct_fields, call_rets);
                let taken = std::mem::replace(expr, CExpr::IntLit(0));
                *expr = wrap_cast_if_needed(taken, &r_ty, ret_str);
            }
            CStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                sanitize_c_expr_types(cond, var_types, struct_fields, call_rets);
                sanitize_c_stmts_types(then_body, var_types, struct_fields, call_rets, ret_str);
                sanitize_c_stmts_types(else_body, var_types, struct_fields, call_rets, ret_str);
            }
            CStmt::While { cond, body, .. } | CStmt::DoWhile { body, cond, .. } => {
                sanitize_c_expr_types(cond, var_types, struct_fields, call_rets);
                sanitize_c_stmts_types(body, var_types, struct_fields, call_rets, ret_str);
            }
            CStmt::Switch {
                scrutinee, arms, ..
            } => {
                sanitize_c_expr_types(scrutinee, var_types, struct_fields, call_rets);
                let st = infer_c_expr_type(scrutinee, var_types, struct_fields, call_rets);
                if is_ptr_c_type(&st) {
                    let taken = std::mem::replace(scrutinee, CExpr::IntLit(0));
                    *scrutinee = wrap_cast_if_needed(taken, &st, "uintptr_t");
                }
                for arm in arms {
                    sanitize_c_stmts_types(
                        &mut arm.body,
                        var_types,
                        struct_fields,
                        call_rets,
                        ret_str,
                    );
                }
            }
            _ => {}
        }
    }
}

fn can_reach_within(ssa: &SsaFunc, start: BlockId, target: BlockId, stop: Option<BlockId>) -> bool {
    const MAX_REACH_VISITS: usize = 256;
    let mut seen = FxHashSet::default();
    let mut stack = vec![start];
    while let Some(u) = stack.pop() {
        if u == target {
            return true;
        }
        if Some(u) == stop || !seen.insert(u) {
            continue;
        }
        if seen.len() >= MAX_REACH_VISITS {
            return false;
        }
        for &s in &ssa.blocks[u.0 as usize].succs {
            stack.push(s);
        }
    }
    false
}

/// SAILR H1/H2/H3 heuristic for selecting which outgoing edge of `bb` to virtualize:
/// - **H1**: prefer already-emitted / higher in-degree target so fallthrough stays structured.
/// - **H2**: for small CFGs (`|V| <= 50 && |E| <= 10`), maximize post-dominator recovery.
/// - **H3**: prefer targeting simple trivial return blocks.
/// - Deterministic `(src_va, dst_va)` tie-breaker.
pub(crate) fn select_virtualized_edge(
    ssa: &SsaFunc,
    bb: BlockId,
    t_bb: BlockId,
    f_bb: BlockId,
    emitted: &FxHashSet<BlockId>,
) -> SailrChoice {
    let n_edges: usize = ssa.blocks.iter().map(|b| b.succs.len()).sum();
    let compute_h2 = ssa.blocks.len() <= 50 && n_edges <= 10;

    let score = |dst: BlockId| -> EdgeScore {
        let b = &ssa.blocks[dst.0 as usize];
        let is_already_emitted = u8::from(emitted.contains(&dst));
        let is_simple_return = u8::from(matches!(b.term, Terminator::Ret(_)) && b.stmts.len() <= 2);
        let postdom_gain = if compute_h2 && is_already_emitted == 0 {
            count_recovered_postdom(ssa, bb, dst)
        } else {
            0
        };
        let neg_in_degree = -(b.preds.len() as isize);
        EdgeScore {
            is_already_emitted,
            is_simple_return,
            postdom_gain,
            neg_in_degree,
            src_va: ssa.blocks[bb.0 as usize].start_va,
            dst_va: b.start_va,
        }
    };

    let st = score(t_bb);
    let sf = score(f_bb);
    let key = |s: &EdgeScore| {
        (
            s.is_already_emitted,
            s.is_simple_return,
            s.postdom_gain,
            -s.neg_in_degree, // higher in-degree preferred for H1 virtualization
            std::cmp::Reverse(s.src_va),
            std::cmp::Reverse(s.dst_va),
        )
    };
    if key(&st) >= key(&sf) {
        SailrChoice::TrueEdge
    } else {
        SailrChoice::FalseEdge
    }
}

fn count_recovered_postdom(ssa: &SsaFunc, src: BlockId, drop_dst: BlockId) -> usize {
    // Approximate H2: count exit-reaching ancestors of `src` that would have unique ipdom
    // when edge `src -> drop_dst` is virtually redirected.
    let mut reach_no_edge = vec![false; ssa.blocks.len()];
    let other_succs: Vec<BlockId> = ssa.blocks[src.0 as usize]
        .succs
        .iter()
        .copied()
        .filter(|&s| s != drop_dst)
        .collect();
    let mut stack = other_succs;
    while let Some(u) = stack.pop() {
        let ui = u.0 as usize;
        if ui >= reach_no_edge.len() || reach_no_edge[ui] {
            continue;
        }
        reach_no_edge[ui] = true;
        for &s in &ssa.blocks[ui].succs {
            stack.push(s);
        }
    }
    reach_no_edge.iter().filter(|&&r| r).count()
}

/// Whether a statement list leaves the loop it is the body of with `break`. A `break` in a loop
/// or `switch` inside the list leaves that statement instead.
fn stmt_list_breaks(stmts: &[CStmt]) -> bool {
    stmts.iter().any(|s| match s {
        CStmt::Break { .. } => true,
        CStmt::If {
            then_body,
            else_body,
            ..
        } => stmt_list_breaks(then_body) || stmt_list_breaks(else_body),
        _ => false,
    })
}

fn stmt_list_always_exits(stmts: &[CStmt]) -> bool {
    let Some(last) = stmts
        .iter()
        .rev()
        .find(|s| !matches!(s, CStmt::Label { .. } | CStmt::Comment { .. }))
    else {
        return false;
    };
    match last {
        CStmt::Return { .. }
        | CStmt::Break { .. }
        | CStmt::Continue { .. }
        | CStmt::Goto { .. } => true,
        CStmt::Expr {
            expr: CExpr::Call { func, .. },
            ..
        } => {
            func == "abort"
                || func == UNRESOLVED_JUMP_MARKER
                || binstudio_ir::abi::is_known_noreturn_symbol(func)
        }
        CStmt::If {
            then_body,
            else_body,
            ..
        } => {
            !else_body.is_empty()
                && stmt_list_always_exits(then_body)
                && stmt_list_always_exits(else_body)
        }
        _ => false,
    }
}

fn direct_child_max_depth(
    ssa: &SsaFunc,
    vid: ValueId,
    depths: &[u16],
    bound_vars: &FxHashMap<ValueId, String>,
) -> u16 {
    let mut max_d = 0u16;
    let mut consider = |child: ValueId| {
        let r = ssa.resolve(child);
        if (r.0 as usize) < depths.len() && !bound_vars.contains_key(&r) {
            max_d = max_d.max(depths[r.0 as usize]);
        }
    };
    match &ssa.values[vid.0 as usize].op {
        SsaOp::BinOp { lhs, rhs, .. } | SsaOp::Cmp { lhs, rhs, .. } => {
            consider(*lhs);
            consider(*rhs);
        }
        SsaOp::UnaryOp { val, .. } | SsaOp::BitSlice { val, .. } | SsaOp::Copy(val) => {
            consider(*val);
        }
        SsaOp::BitInsert { base, val, .. } => {
            consider(*base);
            consider(*val);
        }
        SsaOp::Select {
            cond, t_val, f_val, ..
        } => {
            consider(*cond);
            consider(*t_val);
            consider(*f_val);
        }
        SsaOp::Load { addr, .. } => consider(*addr),
        _ => {}
    }
    max_d
}

fn drain_use_worklist(
    ssa: &SsaFunc,
    wl: &mut Vec<ValueId>,
    expanded: &mut [bool],
    use_counts: &mut [usize],
) {
    while let Some(vid) = wl.pop() {
        let mut bump = |child: ValueId| {
            let r = ssa.resolve(child);
            if (r.0 as usize) < use_counts.len() {
                use_counts[r.0 as usize] += 1;
                if !expanded[r.0 as usize]
                    && !matches!(
                        ssa.values[r.0 as usize].op,
                        SsaOp::Load { .. }
                            | SsaOp::Call { .. }
                            | SsaOp::Phi { .. }
                            | SsaOp::Intrinsic(_)
                    )
                {
                    expanded[r.0 as usize] = true;
                    wl.push(r);
                }
            }
        };
        match &ssa.values[vid.0 as usize].op {
            SsaOp::BinOp { lhs, rhs, .. } | SsaOp::Cmp { lhs, rhs, .. } => {
                bump(*lhs);
                bump(*rhs);
            }
            SsaOp::UnaryOp { val, .. } | SsaOp::BitSlice { val, .. } | SsaOp::Copy(val) => {
                bump(*val);
            }
            SsaOp::BitInsert { base, val, .. } => {
                bump(*base);
                bump(*val);
            }
            SsaOp::Select {
                cond, t_val, f_val, ..
            } => {
                bump(*cond);
                bump(*t_val);
                bump(*f_val);
            }
            SsaOp::Load { addr, .. } => bump(*addr),
            SsaOp::Store { addr, val, .. } => {
                bump(*addr);
                bump(*val);
            }
            SsaOp::Call { callee, args, .. } => {
                for &a in args.iter().chain(callee) {
                    bump(a);
                }
            }
            _ => {}
        }
    }
}

fn peel_const_offset_ro(ssa: &SsaFunc, mut addr: ValueId) -> (ValueId, i64) {
    let mut acc = 0i64;
    for _ in 0..8 {
        addr = ssa.resolve(addr);
        match &ssa.values[addr.0 as usize].op {
            SsaOp::UnaryOp {
                kind: UnKind::Zext | UnKind::Sext,
                val,
                ..
            }
            | SsaOp::BitSlice { val, lsb: 0, .. } => {
                addr = *val;
            }
            SsaOp::BinOp {
                kind: BinKind::Add,
                lhs,
                rhs,
                ..
            } => {
                let rr = ssa.resolve(*rhs);
                let lr = ssa.resolve(*lhs);
                if let SsaOp::Const(c, w) = ssa.values[rr.0 as usize].op {
                    acc = acc.wrapping_add(sign_ext_i64(c, w.bits()));
                    addr = lr;
                } else if let SsaOp::Const(c, w) = ssa.values[lr.0 as usize].op {
                    acc = acc.wrapping_add(sign_ext_i64(c, w.bits()));
                    addr = rr;
                } else {
                    break;
                }
            }
            SsaOp::BinOp {
                kind: BinKind::Sub,
                lhs,
                rhs,
                ..
            } => {
                let rr = ssa.resolve(*rhs);
                let lr = ssa.resolve(*lhs);
                if let SsaOp::Const(c, w) = ssa.values[rr.0 as usize].op {
                    acc = acc.wrapping_sub(sign_ext_i64(c, w.bits()));
                    addr = lr;
                } else {
                    break;
                }
            }
            _ => break,
        }
    }
    (addr, acc)
}

fn peel_scrutinee_root(ssa: &SsaFunc, mut v: ValueId) -> ValueId {
    for _ in 0..6 {
        v = ssa.resolve(v);
        match &ssa.values[v.0 as usize].op {
            SsaOp::BitSlice { val, lsb: 0, .. }
            | SsaOp::UnaryOp {
                kind: UnKind::Zext | UnKind::Sext | UnKind::Trunc,
                val,
                ..
            } => v = *val,
            _ => break,
        }
    }
    v
}

fn extract_scaled_index(ssa: &SsaFunc, v: ValueId) -> Option<(ValueId, u64)> {
    let r = ssa.resolve(v);
    match &ssa.values[r.0 as usize].op {
        SsaOp::BinOp {
            kind: BinKind::Mul,
            lhs,
            rhs,
            ..
        } => {
            let rr = ssa.resolve(*rhs);
            let lr = ssa.resolve(*lhs);
            if let SsaOp::Const(c, _) = ssa.values[rr.0 as usize].op {
                Some((lr, c))
            } else if let SsaOp::Const(c, _) = ssa.values[lr.0 as usize].op {
                Some((rr, c))
            } else {
                None
            }
        }
        SsaOp::BinOp {
            kind: BinKind::Shl,
            lhs,
            rhs,
            ..
        } => {
            let rr = ssa.resolve(*rhs);
            let lr = ssa.resolve(*lhs);
            if let SsaOp::Const(sh, _) = ssa.values[rr.0 as usize].op
                && sh <= 6
            {
                Some((lr, 1u64 << sh))
            } else {
                None
            }
        }
        SsaOp::UnaryOp {
            kind: UnKind::Zext | UnKind::Sext,
            val,
            ..
        } => extract_scaled_index(ssa, *val),
        _ => None,
    }
}

/// Whether `e` is a comparison or a logical or bitwise combination of comparisons, which C
/// evaluates to 0 or 1.
fn is_zero_or_one(e: &CExpr) -> bool {
    match e {
        CExpr::Binary { op, lhs, rhs } => match op {
            CBinOp::Lt
            | CBinOp::Le
            | CBinOp::Gt
            | CBinOp::Ge
            | CBinOp::Eq
            | CBinOp::Ne
            | CBinOp::LogAnd
            | CBinOp::LogOr => true,
            CBinOp::BitAnd | CBinOp::BitOr | CBinOp::BitXor => {
                is_zero_or_one(lhs) && is_zero_or_one(rhs)
            }
            _ => false,
        },
        CExpr::Unary {
            op: CUnOp::LogNot, ..
        } => true,
        _ => false,
    }
}

fn sign_ext_i64(v: u64, bits: u32) -> i64 {
    if bits >= 64 {
        v as i64
    } else {
        let shift = 64 - bits;
        ((v << shift) as i64) >> shift
    }
}

#[cfg(test)]
mod tests {
    use binstudio_ir::{LowCond, LowExpr, LowFunc, LowInsn, LowInsnKind, lower_to_ssa};
    use binstudio_loader::{BinaryArch, BinaryFormat};

    use super::*;
    use crate::EmptyOverlay;

    fn dummy_elf() -> BinaryIndex {
        let mut buf = vec![0u8; 0x3000];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[6] = 1;
        buf[16..18].copy_from_slice(&2u16.to_le_bytes());
        buf[18..20].copy_from_slice(&183u16.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[24..32].copy_from_slice(&0x401000u64.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes());
        buf[52..54].copy_from_slice(&64u16.to_le_bytes());
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&1u16.to_le_bytes());
        let ph = 64;
        buf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
        buf[ph + 4..ph + 8].copy_from_slice(&7u32.to_le_bytes());
        buf[ph + 8..ph + 16].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[ph + 16..ph + 24].copy_from_slice(&0x401000u64.to_le_bytes());
        buf[ph + 24..ph + 32].copy_from_slice(&0x401000u64.to_le_bytes());
        buf[ph + 32..ph + 40].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[ph + 40..ph + 48].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        BinaryIndex::from_bytes(buf).expect("dummy elf")
    }

    #[test]
    fn test_binary_tree_switch_pointer_stride_and_sailr_heuristics() {
        let index = dummy_elf();

        // 1. Binary comparison tree switch (`x == 1`, `x == 2`, `x == 5`):
        let low_sw = LowFunc {
            arch: BinaryArch::Arm64,
            format: BinaryFormat::Elf,
            name: "cmp_tree".to_string(),
            start_va: 0x401000,
            end_va: 0x401040,
            insns: vec![
                LowInsn {
                    addr: 0x401000,
                    kind: LowInsnKind::SetFlags(binstudio_ir::LowFlagOp::Sub {
                        lhs: Box::new(LowExpr::Reg(0, Width::B32)),
                        rhs: Box::new(LowExpr::Const(1, Width::B32)),
                        width: Width::B32,
                        res_reg: None,
                    }),
                },
                LowInsn {
                    addr: 0x401004,
                    kind: LowInsnKind::BranchCond {
                        cond: LowCond::Flag(CmpPred::Eq),
                        target: 0x401020,
                    },
                },
                LowInsn {
                    addr: 0x401008,
                    kind: LowInsnKind::SetFlags(binstudio_ir::LowFlagOp::Sub {
                        lhs: Box::new(LowExpr::Reg(0, Width::B32)),
                        rhs: Box::new(LowExpr::Const(2, Width::B32)),
                        width: Width::B32,
                        res_reg: None,
                    }),
                },
                LowInsn {
                    addr: 0x40100c,
                    kind: LowInsnKind::BranchCond {
                        cond: LowCond::Flag(CmpPred::Eq),
                        target: 0x401028,
                    },
                },
                LowInsn {
                    addr: 0x401010,
                    kind: LowInsnKind::SetFlags(binstudio_ir::LowFlagOp::Sub {
                        lhs: Box::new(LowExpr::Reg(0, Width::B32)),
                        rhs: Box::new(LowExpr::Const(5, Width::B32)),
                        width: Width::B32,
                        res_reg: None,
                    }),
                },
                LowInsn {
                    addr: 0x401014,
                    kind: LowInsnKind::BranchCond {
                        cond: LowCond::Flag(CmpPred::Eq),
                        target: 0x401030,
                    },
                },
                LowInsn {
                    addr: 0x401018,
                    kind: LowInsnKind::Assign {
                        dst: 0,
                        expr: LowExpr::Const(99, Width::B32),
                    },
                },
                LowInsn {
                    addr: 0x40101c,
                    kind: LowInsnKind::Ret,
                },
                LowInsn {
                    addr: 0x401020,
                    kind: LowInsnKind::Assign {
                        dst: 0,
                        expr: LowExpr::Const(10, Width::B32),
                    },
                },
                LowInsn {
                    addr: 0x401024,
                    kind: LowInsnKind::Ret,
                },
                LowInsn {
                    addr: 0x401028,
                    kind: LowInsnKind::Assign {
                        dst: 0,
                        expr: LowExpr::Const(20, Width::B32),
                    },
                },
                LowInsn {
                    addr: 0x40102c,
                    kind: LowInsnKind::Ret,
                },
                LowInsn {
                    addr: 0x401030,
                    kind: LowInsnKind::Assign {
                        dst: 0,
                        expr: LowExpr::Const(50, Width::B32),
                    },
                },
                LowInsn {
                    addr: 0x401034,
                    kind: LowInsnKind::Ret,
                },
            ],
        };
        let ssa_sw = lower_to_ssa(low_sw, &index);
        let dec_sw = decompile_ssa_to_c(0, &ssa_sw, &index, &EmptyOverlay);
        assert!(dec_sw.c_code.contains("switch ("), "{}", dec_sw.c_code);
        assert!(dec_sw.c_code.contains("case 1:"));
        assert!(dec_sw.c_code.contains("case 2:"));
        assert!(dec_sw.c_code.contains("case 5:"));
        assert!(dec_sw.c_code.contains("default:"));

        // 2. Pointer stride normalization in loop: `+ 16` on `int32_t *` emits `+ 4`:
        let low_ptr = LowFunc {
            arch: BinaryArch::Arm64,
            format: BinaryFormat::Elf,
            name: "ptr_stride".to_string(),
            start_va: 0x401000,
            end_va: 0x401020,
            insns: vec![
                LowInsn {
                    addr: 0x401000,
                    kind: LowInsnKind::Store {
                        addr: LowExpr::BinOp(
                            BinKind::Add,
                            Box::new(LowExpr::Reg(0, Width::B64)),
                            Box::new(LowExpr::Const(4, Width::B64)),
                            Width::B64,
                        ),
                        val: LowExpr::Const(7, Width::B32),
                        width: Width::B32,
                    },
                },
                LowInsn {
                    addr: 0x401004,
                    kind: LowInsnKind::Assign {
                        dst: 0,
                        expr: LowExpr::BinOp(
                            BinKind::Add,
                            Box::new(LowExpr::Reg(0, Width::B64)),
                            Box::new(LowExpr::Const(16, Width::B64)),
                            Width::B64,
                        ),
                    },
                },
                LowInsn {
                    addr: 0x401008,
                    kind: LowInsnKind::Assign {
                        dst: 1,
                        expr: LowExpr::BinOp(
                            BinKind::Sub,
                            Box::new(LowExpr::Reg(1, Width::B32)),
                            Box::new(LowExpr::Const(1, Width::B32)),
                            Width::B32,
                        ),
                    },
                },
                LowInsn {
                    addr: 0x40100c,
                    kind: LowInsnKind::BranchCond {
                        cond: LowCond::Zero {
                            val: Box::new(LowExpr::Reg(1, Width::B32)),
                            width: Width::B32,
                            not_zero: true,
                        },
                        target: 0x401000,
                    },
                },
                LowInsn {
                    addr: 0x401010,
                    kind: LowInsnKind::Ret,
                },
            ],
        };
        let ssa_ptr = lower_to_ssa(low_ptr, &index);
        let dec_ptr = decompile_ssa_to_c(0, &ssa_ptr, &index, &EmptyOverlay);
        assert!(
            dec_ptr.c_code.contains("[1] = 7;") && dec_ptr.c_code.contains("+ 4;"),
            "expected element stride normalization on int32_t *:\n{}",
            dec_ptr.c_code
        );

        // 3. SAILR H1/H2/H3 edge virtualization prefers simple return target / already-emitted target:
        let emitted = FxHashSet::from_iter([BlockId(1)]);
        let choice = select_virtualized_edge(&ssa_sw, BlockId(0), BlockId(1), BlockId(2), &emitted);
        assert_eq!(choice, SailrChoice::TrueEdge);
    }

    #[test]
    fn test_strip_macho_prefix_preserves_elf_fortified_symbols() {
        let elf_index = dummy_elf();
        let low_elf = LowFunc {
            arch: BinaryArch::X86_64,
            format: BinaryFormat::Elf,
            name: "caller".to_string(),
            start_va: 0x401000,
            end_va: 0x401010,
            insns: vec![
                LowInsn {
                    addr: 0x401000,
                    kind: LowInsnKind::Call {
                        target: CallTarget::Named("__printf_chk@PLT".to_string()),
                        is_noreturn: false,
                    },
                },
                LowInsn {
                    addr: 0x401005,
                    kind: LowInsnKind::Ret,
                },
            ],
        };
        let ssa_elf = lower_to_ssa(low_elf, &elf_index);
        let dec_elf = decompile_ssa_to_c(0, &ssa_elf, &elf_index, &EmptyOverlay);
        assert!(
            dec_elf.c_code.contains("__printf_chk(") && !dec_elf.c_code.contains(" _printf_chk("),
            "ELF must preserve leading underscores on __printf_chk:\n{}",
            dec_elf.c_code
        );

        let mut macho_index = dummy_elf();
        macho_index.format = BinaryFormat::MachO;
        let low_macho = LowFunc {
            arch: BinaryArch::Arm64,
            format: BinaryFormat::MachO,
            name: "_caller".to_string(),
            start_va: 0x401000,
            end_va: 0x401010,
            insns: vec![
                LowInsn {
                    addr: 0x401000,
                    kind: LowInsnKind::Call {
                        target: CallTarget::Named("_printf".to_string()),
                        is_noreturn: false,
                    },
                },
                LowInsn {
                    addr: 0x401004,
                    kind: LowInsnKind::Ret,
                },
            ],
        };
        let ssa_macho = lower_to_ssa(low_macho, &macho_index);
        let dec_macho = decompile_ssa_to_c(0, &ssa_macho, &macho_index, &EmptyOverlay);
        assert!(
            dec_macho.c_code.contains("caller(") && dec_macho.c_code.contains("printf("),
            "Mach-O must strip single leading underscore on _caller and _printf:\n{}",
            dec_macho.c_code
        );
    }

    #[test]
    fn test_swift_display_tag_stripped_from_c_func_name() {
        let mut macho_index = dummy_elf();
        macho_index.format = BinaryFormat::MachO;
        let low_macho = LowFunc {
            arch: BinaryArch::Arm64,
            format: BinaryFormat::MachO,
            name: "[swift] _$s4demo5twiceyS2iF".to_string(),
            start_va: 0x401000,
            end_va: 0x401008,
            insns: vec![LowInsn {
                addr: 0x401000,
                kind: LowInsnKind::Ret,
            }],
        };
        let ssa_macho = lower_to_ssa(low_macho, &macho_index);
        let dec_macho = decompile_ssa_to_c(0, &ssa_macho, &macho_index, &EmptyOverlay);
        assert_eq!(dec_macho.name, "$s4demo5twiceyS2iF");
        assert!(
            !dec_macho.signature.contains("[swift]")
                && !dec_macho.c_code.contains("[swift]")
                && dec_macho.signature.contains("$s4demo5twiceyS2iF("),
            "Mach-O C output must strip `[swift] _`:\nsig={}\n{}",
            dec_macho.signature,
            dec_macho.c_code
        );

        let elf_index = dummy_elf();
        let low_elf = LowFunc {
            arch: BinaryArch::X86_64,
            format: BinaryFormat::Elf,
            name: "[swift] $s4demo5twiceyS2iF".to_string(),
            start_va: 0x401000,
            end_va: 0x401008,
            insns: vec![LowInsn {
                addr: 0x401000,
                kind: LowInsnKind::Ret,
            }],
        };
        let ssa_elf = lower_to_ssa(low_elf, &elf_index);
        let dec_elf = decompile_ssa_to_c(0, &ssa_elf, &elf_index, &EmptyOverlay);
        assert_eq!(dec_elf.name, "$s4demo5twiceyS2iF");
        assert!(
            !dec_elf.signature.contains("[swift]")
                && !dec_elf.c_code.contains("[swift]")
                && dec_elf.signature.contains("$s4demo5twiceyS2iF("),
            "ELF C output must strip `[swift] `:\nsig={}\n{}",
            dec_elf.signature,
            dec_elf.c_code
        );
    }

    #[test]
    fn test_writable_bound_slot_import_is_declared() {
        let mut macho_index = dummy_elf();
        macho_index.format = BinaryFormat::MachO;
        let slot_va = 0x402000u64;
        macho_index
            .imports_by_got_va
            .insert(slot_va, "__tlv_bootstrap".to_string());

        let low = LowFunc {
            arch: BinaryArch::Arm64,
            format: BinaryFormat::MachO,
            name: "_read_tlv".to_string(),
            start_va: 0x401000,
            end_va: 0x401010,
            insns: vec![
                LowInsn {
                    addr: 0x401000,
                    kind: LowInsnKind::Assign {
                        dst: 0,
                        expr: LowExpr::GlobalAddr(slot_va),
                    },
                },
                LowInsn {
                    addr: 0x401004,
                    kind: LowInsnKind::Ret,
                },
            ],
        };
        let ssa = lower_to_ssa(low, &macho_index);
        let dec = decompile_ssa_to_c(0, &ssa, &macho_index, &EmptyOverlay);
        assert!(
            dec.c_code.contains("_tlv_bootstrap")
                && dec.c_code.contains("extern uint8_t _tlv_bootstrap[];"),
            "writable bound slot symbol resolved via GlobalAddr must be declared:\n{}",
            dec.c_code
        );
    }
}
