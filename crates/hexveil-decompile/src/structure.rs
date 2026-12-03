//! Phoenix + SAILR-Lite control-flow structuring over `SsaFunc` and `TypeEnv`.

use std::collections::{BTreeMap, VecDeque};

use hexveil_ir::{
    BinKind, BlockId, CallTarget, CmpPred, SsaFunc, SsaOp, Terminator, UnKind, ValueId, Width,
};
use hexveil_loader::{BinaryFormat, BinaryIndex, FuncId};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::c_ast::{
    CBinOp, CExpr, CStmt, CUnOp, LocalDecl, SwitchArm, collect_referenced_labels,
    collect_referenced_vars, emit_parallel_phi_copies, enforce_complexity_budgets_with_types,
    render_stmts,
};
use crate::types_infer::{Pointee, SignHint, TypeEnv, TypeLat, is_likely_cstring, type_lat_to_c};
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

type CmpSwitchTree = (CExpr, Vec<(i64, BlockId)>, Option<BlockId>, Vec<BlockId>);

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
    post_phi_alias: FxHashMap<ValueId, String>,
    loops: FxHashMap<BlockId, NaturalLoop>,
    emitted_blocks: FxHashSet<BlockId>,
    dup_budget: FxHashMap<BlockId, usize>,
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
            temp_decls: Vec::new(),
            next_temp: 0,
        }
    }

    fn analyze(&mut self) {
        self.assign_names();
        self.detect_natural_loops();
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
        self.strip_macho_prefix(&self.ssa.name).to_string()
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

    fn assign_names(&mut self) {
        let mut next_var = 0usize;
        for (i, &base) in self.ssa.escaping_stack_bases.iter().enumerate() {
            self.array_names.insert(base, format!("buf_{i}"));
        }

        // Count use counts so single-use pure expressions can stay inline (subject to depth cap).
        let mut use_counts = vec![0usize; self.ssa.values.len()];
        for bb in &self.ssa.blocks {
            for &sid in &bb.stmts {
                count_uses_rec(self.ssa, sid, &mut use_counts);
            }
            for &pid in &bb.phis {
                if let SsaOp::Phi { incoming, .. } = &self.ssa.values[pid.0 as usize].op {
                    for &(_, v) in incoming {
                        let r = self.ssa.resolve(v);
                        use_counts[r.0 as usize] += 1;
                        count_uses_rec(self.ssa, r, &mut use_counts);
                    }
                }
            }
            match &bb.term {
                Terminator::Branch { cond, .. } => {
                    let c = self.ssa.resolve(*cond);
                    use_counts[c.0 as usize] += 1;
                    count_uses_rec(self.ssa, c, &mut use_counts);
                }
                Terminator::Switch { val, .. } => {
                    let v = self.ssa.resolve(*val);
                    use_counts[v.0 as usize] += 1;
                    count_uses_rec(self.ssa, v, &mut use_counts);
                }
                Terminator::Ret(Some(rv)) if self.ssa.has_return_value => {
                    let r = self.ssa.resolve(*rv);
                    use_counts[r.0 as usize] += 1;
                    count_uses_rec(self.ssa, r, &mut use_counts);
                }
                _ => {}
            }
        }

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
                    | SsaOp::GlobalAddr(_)
                    | SsaOp::StackAddr(_) => {}
                    _ => {
                        let must_bind =
                            matches!(self.ssa.values[sid.0 as usize].op, SsaOp::Load { .. })
                                || use_counts[sid.0 as usize] > 1;
                        if must_bind {
                            self.var_names.insert(sid, format!("v{next_var}"));
                            next_var += 1;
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
        let reachable: FxHashSet<BlockId> = self.ssa.rpo.iter().copied().collect();
        let mut back_edges_by_hdr: FxHashMap<BlockId, Vec<BlockId>> = FxHashMap::default();
        for bb in &self.ssa.blocks {
            if !reachable.contains(&bb.id) {
                continue;
            }
            for &succ in &bb.succs {
                if self.ssa.dominates(succ, bb.id) {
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
                    if reachable.contains(&p) && nodes.insert(p) {
                        wl.push_back(p);
                    }
                }
            }
            let mut exits = Vec::new();
            for &n in &nodes {
                for &s in &self.ssa.blocks[n.0 as usize].succs {
                    if !nodes.contains(&s) && !exits.contains(&s) {
                        exits.push(s);
                    }
                }
            }
            let exit = exits.into_iter().next();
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

    fn val_expr(&self, vid: ValueId) -> CExpr {
        let r = self.ssa.resolve(vid);
        if let Some(alias) = self.post_phi_alias.get(&r) {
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
            if let Some(alias) = self.post_phi_alias.get(&r) {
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
            SsaOp::Param(idx) => CExpr::Var(self.effective_var_name(&format!("arg{idx}"))),
            SsaOp::InitialSaved(reg) => CExpr::Var(format!("saved_r{reg}")),
            SsaOp::Undef => CExpr::IntLit(0),
            SsaOp::Const(v, w) => {
                let ty = self.types.value_types.get(r.0 as usize);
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
                } else if let Some(sym) = self.index.resolve_symbol(*va) {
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
            SsaOp::UnaryOp { kind, val, .. } => match kind {
                UnKind::Neg => CExpr::Unary {
                    op: CUnOp::Neg,
                    inner: Box::new(self.val_expr(*val)),
                },
                UnKind::Not => CExpr::Unary {
                    op: CUnOp::BitNot,
                    inner: Box::new(self.val_expr(*val)),
                },
                UnKind::Sext | UnKind::Zext | UnKind::Trunc => self.op_expr(*val, depth + 1),
            },
            SsaOp::BitSlice { val, lsb, width } => {
                let inner_e = self.op_expr(*val, depth + 1);
                if *lsb == 0 && matches!(width, Width::B32 | Width::B64) {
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
            SsaOp::BinOp { kind, lhs, rhs, .. } => self.binop_expr(*kind, *lhs, *rhs),
            SsaOp::Cmp {
                pred,
                lhs,
                rhs,
                width,
            } => self.cmp_expr(*pred, *lhs, *rhs, *width),
            SsaOp::FlagCond { pred, .. } => CExpr::Var(format!("flags_{pred:?}")),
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
            SsaOp::Load { addr, width } => self.mem_lvalue_expr(*addr, *width, true),
            SsaOp::Call { target, args, .. } => {
                let func = self.call_name(target);
                let rendered_args = args.iter().map(|&a| self.val_expr(a)).collect();
                CExpr::Call {
                    func,
                    args: rendered_args,
                }
            }
            SsaOp::Copy(inner) => self.op_expr(*inner, depth + 1),
            SsaOp::Phi { .. } => self
                .phi_names
                .get(&r)
                .map(|n| CExpr::Var(self.effective_var_name(n)))
                .unwrap_or_else(|| CExpr::Var(format!("phi_{}", r.0))),
            _ => CExpr::IntLit(0),
        }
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
            BinKind::Add => CBinOp::Add,
            BinKind::Sub => CBinOp::Sub,
            BinKind::Mul => CBinOp::Mul,
            BinKind::UDiv | BinKind::SDiv => CBinOp::Div,
            BinKind::URem | BinKind::SRem => CBinOp::Mod,
            BinKind::And => CBinOp::BitAnd,
            BinKind::Or => CBinOp::BitOr,
            BinKind::Xor => CBinOp::BitXor,
            BinKind::Shl => CBinOp::Shl,
            BinKind::Lshr | BinKind::Ashr => CBinOp::Shr,
        };
        CExpr::Binary {
            op,
            lhs: Box::new(self.val_expr(lr)),
            rhs: Box::new(self.val_expr(rr)),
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

    fn mem_lvalue_expr(&self, addr: ValueId, width: Width, is_read: bool) -> CExpr {
        let ar = self.ssa.resolve(addr);
        let (base, byte_off) = peel_const_offset_ro(self.ssa, ar);

        // 1. Escaping stack buffer slot (`buf_0[idx]`).
        if let SsaOp::StackAddr(s_off) = self.ssa.values[base.0 as usize].op {
            let eff_off = s_off.wrapping_add(byte_off);
            if let Some((arr_base, delta)) = self.is_in_escaping_array(eff_off)
                && delta.is_multiple_of(4)
            {
                return CExpr::Index {
                    base: Box::new(CExpr::Var(self.array_names[&arr_base].clone())),
                    idx: Box::new(CExpr::IntLit((delta / 4) as i64)),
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

        let elem_ptr = match (width, is_read) {
            (Width::B8, true) => "const uint8_t *",
            (Width::B8, false) => "uint8_t *",
            (Width::B16, true) => "const uint16_t *",
            (Width::B16, false) => "uint16_t *",
            (Width::B32, true) => "const int32_t *",
            (Width::B32, false) => "int32_t *",
            (Width::B64 | Width::B128 | Width::B256, true) => "const uint64_t *",
            (Width::B64 | Width::B128 | Width::B256, false) => "uint64_t *",
        };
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
                    let lhs = self.mem_lvalue_expr(*addr, *width, false);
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
        for &pid in &self.ssa.blocks[to_bb.0 as usize].phis {
            let Some(canon) = self.phi_names.get(&pid) else {
                continue;
            };
            let eff_name = self.effective_var_name(canon);
            let eff_ty = self.effective_var_type(canon, &self.types.c_type_str(pid));
            if let SsaOp::Phi { incoming, .. } = &self.ssa.values[pid.0 as usize].op {
                for &(pred, val) in incoming {
                    if pred == from_bb {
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
            Terminator::Jump(next) if Some(next) == stop => {
                // Falls directly out to `stop`; include any phi copies to `stop`.
                self.emit_phi_copies_into(target_bb, next, &mut dup_stmts);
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
        let mut cur = Some(start);
        while let Some(bb) = cur {
            if Some(bb) == stop {
                break;
            }
            let bb_va = Some(self.ssa.blocks[bb.0 as usize].start_va);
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
                Terminator::Jump(next) => {
                    if let Some(lctx) = loop_ctx {
                        if next == lctx.header {
                            self.emit_phi_copies_into(bb, next, out);
                            cur = None;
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
                        && let Some(dup) = self.try_duplicate_tail(bb, next, stop)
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
                        stop,
                        loop_ctx,
                        out,
                    );
                }
            }
        }
    }

    fn emit_natural_loop(
        &mut self,
        lp: &NaturalLoop,
        stop: Option<BlockId>,
        outer_loop: Option<LoopCtx>,
        out: &mut Vec<CStmt>,
    ) -> Option<BlockId> {
        self.post_phi_alias.clear();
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
                out.push(CStmt::While {
                    cond: cond_expr,
                    body,
                    rva: hdr_va,
                });
                self.emit_phi_copies_into(hdr, exit_bb, out);
                return if Some(exit_bb) == stop {
                    None
                } else {
                    Some(exit_bb)
                };
            }
        }

        // Bottom-tested / multi-block `do { ... } while (...);`.
        let saved_aliases = self.post_phi_alias.clone();
        let single_self_loop = lp.latches.len() == 1 && lp.latches[0] == hdr;
        out.push(CStmt::Label {
            name: format!("L_bb_{}", hdr.0),
            rva: hdr_va,
        });
        self.emitted_blocks.insert(hdr);
        let mut body = self.block_stmts(hdr);

        if single_self_loop && let Terminator::Branch { cond, t_bb, f_bb } = hdr_term {
            let exit_target = if t_bb == hdr { f_bb } else { t_bb };
            let cond_expr =
                self.emit_latch_condition_and_copies(hdr, hdr, cond, t_bb == hdr, &mut body);
            out.push(CStmt::DoWhile {
                body,
                cond: cond_expr,
                rva: hdr_va,
            });
            self.emit_phi_copies_into(hdr, exit_target, out);
            if !self.ssa.dominates(hdr, exit_target) {
                self.post_phi_alias = saved_aliases;
            }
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
                lp.exit,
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
                lp.exit,
                Some(LoopCtx {
                    header: hdr,
                    exit: lp.exit,
                    inside_switch: false,
                }),
                &mut body,
            ),
            _ => None,
        };

        let mut loop_cond = CExpr::IntLit(1);
        let mut exit_target = lp.exit;
        if let Some(c_bb) = cont {
            if let Some((latch_cond, latch_exit)) = self.structurize_do_body(c_bb, lp, &mut body) {
                loop_cond = latch_cond;
                exit_target = latch_exit;
            }
        } else if lp.latches.len() == 1 && lp.latches[0] != hdr {
            let latch = lp.latches[0];
            if !self.emitted_blocks.contains(&latch) {
                if let Some((lc, le)) = self.structurize_do_body(latch, lp, &mut body) {
                    loop_cond = lc;
                    exit_target = le;
                }
            } else if let Terminator::Branch { cond, t_bb, f_bb } =
                self.ssa.blocks[latch.0 as usize].term
            {
                if t_bb == hdr {
                    loop_cond = self.val_expr(cond);
                    exit_target = Some(f_bb);
                } else if f_bb == hdr {
                    loop_cond = self.val_expr(cond).negate();
                    exit_target = Some(t_bb);
                }
            }
        }

        out.push(CStmt::DoWhile {
            body,
            cond: loop_cond,
            rva: hdr_va,
        });

        if let Some(et) = exit_target {
            if lp.latches.len() == 1 {
                self.emit_phi_copies_into(lp.latches[0], et, out);
                if !self.ssa.dominates(lp.latches[0], et) {
                    self.post_phi_alias = saved_aliases;
                }
            } else {
                self.post_phi_alias = saved_aliases;
            }
            if outer_loop.is_some_and(|o| Some(et) == o.exit || Some(et) == stop) {
                return Some(et);
            }
        } else {
            self.post_phi_alias = saved_aliases;
        }
        exit_target.filter(|&e| Some(e) != stop)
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

        // Check whether `cond` reads a pre-update Phi overwritten by `latch -> hdr` copies.
        let cr = self.ssa.resolve(cond);
        let overwritten = self.phi_reads_written_on_edge(cr, latch, hdr);
        let cond_expr_raw = if overwritten.is_empty() {
            self.emit_phi_copies_into(latch, hdr, body);
            for (rv, pname) in &aliases {
                self.post_phi_alias.insert(*rv, pname.clone());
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
                self.post_phi_alias.insert(*rv, pname.clone());
            }
            CExpr::Var(cond_tmp)
        };

        if cond_true_continues {
            cond_expr_raw
        } else {
            cond_expr_raw.negate()
        }
    }

    fn structurize_do_body(
        &mut self,
        start: BlockId,
        lp: &NaturalLoop,
        body: &mut Vec<CStmt>,
    ) -> Option<(CExpr, Option<BlockId>)> {
        let mut cur = Some(start);
        while let Some(bb) = cur {
            if bb == lp.header || !lp.nodes.contains(&bb) {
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
                    if next == lp.header {
                        self.emit_phi_copies_into(bb, next, body);
                        return Some((CExpr::IntLit(1), lp.exit));
                    }
                    self.emit_phi_copies_into(bb, next, body);
                    cur = Some(next);
                }
                Terminator::Branch { cond, t_bb, f_bb } => {
                    let is_single_latch_test = lp.latches.len() == 1
                        && lp.latches[0] == bb
                        && ((t_bb == lp.header && !lp.nodes.contains(&f_bb))
                            || (f_bb == lp.header && !lp.nodes.contains(&t_bb)));
                    if is_single_latch_test {
                        let cond_true_cont = t_bb == lp.header;
                        let exit_bb = if cond_true_cont { f_bb } else { t_bb };
                        let cond_expr = self.emit_latch_condition_and_copies(
                            bb,
                            lp.header,
                            cond,
                            cond_true_cont,
                            body,
                        );
                        return Some((cond_expr, Some(exit_bb)));
                    }
                    cur = self.structurize_branch(
                        bb,
                        cond,
                        t_bb,
                        f_bb,
                        lp.exit,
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
                        lp.exit,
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
        if let Some((scrut, cases, def_bb, interior_bbs)) = self.try_extract_cmp_switch_tree(bb) {
            for ib in interior_bbs {
                self.emitted_blocks.insert(ib);
            }
            return self.emit_switch(bb, scrut, &cases, def_bb, stop, loop_ctx, out);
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
        _bb: BlockId,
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
            if let Terminator::Switch {
                val,
                ref cases,
                default,
            } = swb.term
                && peel_scrutinee_root(self.ssa, val) == guard_lhs_root
                && default.is_none_or(|d| d == def_cand)
            {
                let scrut = self.val_expr(val);
                let cases_clone = cases.clone();
                self.emitted_blocks.insert(sw_cand);
                let res = self.emit_switch(
                    sw_cand,
                    scrut,
                    &cases_clone,
                    Some(def_cand),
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
        let extract_eq = |cond: ValueId| -> Option<(ValueId, i64, bool)> {
            let r = self.ssa.resolve(cond);
            if let SsaOp::Cmp {
                pred: pred @ (CmpPred::Eq | CmpPred::Ne),
                lhs,
                rhs,
                width,
            } = self.ssa.values[r.0 as usize].op
            {
                let rl = self.ssa.resolve(lhs);
                let rr = self.ssa.resolve(rhs);
                if let SsaOp::Const(c, _) = self.ssa.values[rr.0 as usize].op {
                    return Some((
                        peel_scrutinee_root(self.ssa, rl),
                        sign_ext_i64(c, width.bits()),
                        pred == CmpPred::Eq,
                    ));
                }
            }
            None
        };

        let Terminator::Branch { cond, .. } = self.ssa.blocks[root_bb.0 as usize].term else {
            return None;
        };
        let (var_root, _, _) = extract_eq(cond)?;
        let mut cases = Vec::new();
        let mut interior = Vec::new();
        let mut defaults = Vec::new();
        let mut wl = vec![root_bb];
        let mut seen = FxHashSet::default();

        while let Some(b) = wl.pop() {
            if !seen.insert(b) || seen.len() > 24 {
                return None;
            }
            let blk = &self.ssa.blocks[b.0 as usize];
            if b != root_bb {
                if self.emitted_blocks.contains(&b)
                    || !blk.phis.is_empty()
                    || blk.preds.len() != 1
                    || self.loops.contains_key(&b)
                {
                    defaults.push(b);
                    continue;
                }
                let has_side = blk.stmts.iter().any(|&sid| {
                    matches!(
                        self.ssa.values[sid.0 as usize].op,
                        SsaOp::Store { .. } | SsaOp::Call { .. }
                    ) || self.var_names.contains_key(&sid)
                });
                if has_side {
                    defaults.push(b);
                    continue;
                }
            }
            if let Terminator::Branch { cond, t_bb, f_bb } = blk.term
                && let Some((v, kval, is_eq)) = extract_eq(cond)
                && v == var_root
            {
                if b != root_bb {
                    interior.push(b);
                }
                let (match_bb, fall_bb) = if is_eq { (t_bb, f_bb) } else { (f_bb, t_bb) };
                cases.push((kval, match_bb));
                wl.push(fall_bb);
            } else {
                defaults.push(b);
            }
        }

        if cases.len() < 3 || defaults.len() != 1 {
            return None;
        }
        let mut unique_vals = FxHashSet::default();
        for &(k, _) in &cases {
            if !unique_vals.insert(k) {
                return None;
            }
        }
        cases.sort_by_key(|x| x.0);
        Some((
            self.val_expr(var_root),
            cases,
            defaults.into_iter().next(),
            interior,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_switch(
        &mut self,
        sw_bb: BlockId,
        scrutinee: CExpr,
        cases: &[(i64, BlockId)],
        default: Option<BlockId>,
        stop: Option<BlockId>,
        loop_ctx: Option<LoopCtx>,
        out: &mut Vec<CStmt>,
    ) -> Option<BlockId> {
        let sw_va = Some(self.ssa.blocks[sw_bb.0 as usize].start_va);
        let merge = self.ssa.ipdom[sw_bb.0 as usize];
        let effective_stop = merge.or(stop);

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
                arms.push(SwitchArm {
                    cases: cvals,
                    has_default: is_def,
                    body: vec![CStmt::Break { rva: sw_va }],
                    rva: sw_va,
                });
                continue;
            }
            let mut body = Vec::new();
            self.emit_arm_target(sw_bb, target, effective_stop, sw_loop_ctx, &mut body);
            arms.push(SwitchArm {
                cases: cvals,
                has_default: is_def,
                body,
                rva: Some(self.ssa.blocks[target.0 as usize].start_va),
            });
        }

        if let Some(def_bb) = default
            && !default_consumed
            && Some(def_bb) != effective_stop
        {
            let mut body = Vec::new();
            self.emit_arm_target(sw_bb, def_bb, effective_stop, sw_loop_ctx, &mut body);
            arms.push(SwitchArm {
                cases: Vec::new(),
                has_default: true,
                body,
                rva: Some(self.ssa.blocks[def_bb.0 as usize].start_va),
            });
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
            if let Some(dup) = self.try_duplicate_tail(sw_bb, target, effective_stop) {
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
            && let Some(ret_body) = self.try_duplicate_tail(edge_src, t_bb, stop)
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
            && let Some(ret_body) = self.try_duplicate_tail(edge_src, f_bb, stop)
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
                return if f_bb == lctx.header {
                    None
                } else {
                    Some(f_bb)
                };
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
                return if t_bb == lctx.header {
                    None
                } else {
                    Some(t_bb)
                };
            }
        }

        if Some(t_bb) == stop {
            let mut then_body = Vec::new();
            self.emit_phi_copies_into(edge_src, f_bb, &mut then_body);
            self.structurize_from(f_bb, stop, loop_ctx, &mut then_body);
            out.push(CStmt::If {
                cond: cond_expr.negate(),
                then_body,
                else_body: Vec::new(),
                rva: bb_va,
            });
            return None;
        }
        if Some(f_bb) == stop {
            let mut then_body = Vec::new();
            self.emit_phi_copies_into(edge_src, t_bb, &mut then_body);
            self.structurize_from(t_bb, stop, loop_ctx, &mut then_body);
            out.push(CStmt::If {
                cond: cond_expr,
                then_body,
                else_body: Vec::new(),
                rva: bb_va,
            });
            return None;
        }

        let merge = self.ssa.ipdom[bb.0 as usize];
        if merge == Some(t_bb) {
            let mut then_body = Vec::new();
            self.emit_phi_copies_into(edge_src, f_bb, &mut then_body);
            self.structurize_from(f_bb, merge, loop_ctx, &mut then_body);
            out.push(CStmt::If {
                cond: cond_expr.negate(),
                then_body,
                else_body: Vec::new(),
                rva: bb_va,
            });
            self.emit_phi_copies_into(edge_src, t_bb, out);
            return Some(t_bb);
        }
        if merge == Some(f_bb) {
            let mut then_body = Vec::new();
            self.emit_phi_copies_into(edge_src, t_bb, &mut then_body);
            self.structurize_from(t_bb, merge, loop_ctx, &mut then_body);
            out.push(CStmt::If {
                cond: cond_expr,
                then_body,
                else_body: Vec::new(),
                rva: bb_va,
            });
            self.emit_phi_copies_into(edge_src, f_bb, out);
            return Some(f_bb);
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
            let dup_opt = if self.emitted_blocks.contains(&virt_bb) {
                self.try_duplicate_tail(edge_src, virt_bb, stop)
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
        let mut then_body = Vec::new();
        self.emit_phi_copies_into(edge_src, t_bb, &mut then_body);
        self.structurize_from(t_bb, effective_stop, loop_ctx, &mut then_body);

        let mut else_body = Vec::new();
        self.emit_phi_copies_into(edge_src, f_bb, &mut else_body);
        self.structurize_from(f_bb, effective_stop, loop_ctx, &mut else_body);

        out.push(CStmt::If {
            cond: cond_expr,
            then_body,
            else_body,
            rva: bb_va,
        });

        effective_stop.filter(|&m| Some(m) != stop)
    }

    fn emit_function(&mut self, func_id: FuncId) -> DecompiledFunction {
        let mut body_stmts = Vec::new();
        self.structurize_from(BlockId(0), None, None, &mut body_stmts);

        // Safety invariant: any forward `goto L_bb_<id>` referencing an unemitted block must still emit its block.
        loop {
            let mut refs = FxHashSet::default();
            collect_referenced_labels(&body_stmts, &mut refs);
            let missing: Option<u32> = refs
                .iter()
                .filter_map(|lbl| lbl.strip_prefix("L_bb_")?.parse::<u32>().ok())
                .filter(|&id| {
                    (id as usize) < self.ssa.blocks.len()
                        && !self.emitted_blocks.contains(&BlockId(id))
                })
                .min();
            let Some(miss_id) = missing else {
                break;
            };
            self.structurize_from(BlockId(miss_id), None, None, &mut body_stmts);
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
        for (&vid, canon) in self.phi_names.iter().chain(self.var_names.iter()) {
            let eff_name = self.effective_var_name(canon);
            let def_ty = self.types.c_type_str(vid);
            let eff_ty = self.effective_var_type(canon, &def_ty);
            known_var_types.insert(eff_name, eff_ty);
        }

        enforce_complexity_budgets_with_types(
            &mut body_stmts,
            1,
            &mut self.temp_decls,
            &mut self.next_temp,
            &known_var_types,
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
        let ret_str = type_lat_to_c(&self.types.ret_type, &self.types.structs);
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
            warnings: Vec::new(),
        }
    }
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

fn count_uses_rec(ssa: &SsaFunc, vid: ValueId, use_counts: &mut [usize]) {
    let op = &ssa.values[vid.0 as usize].op;
    let mut bump = |child: ValueId| {
        let r = ssa.resolve(child);
        if (r.0 as usize) < use_counts.len() {
            use_counts[r.0 as usize] += 1;
            if !matches!(
                ssa.values[r.0 as usize].op,
                SsaOp::Load { .. } | SsaOp::Call { .. } | SsaOp::Phi { .. } | SsaOp::Intrinsic(_)
            ) {
                count_uses_rec(ssa, r, use_counts);
            }
        }
    };
    match op {
        SsaOp::BinOp { lhs, rhs, .. } | SsaOp::Cmp { lhs, rhs, .. } => {
            bump(*lhs);
            bump(*rhs);
        }
        SsaOp::UnaryOp { val, .. } | SsaOp::BitSlice { val, .. } => bump(*val),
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
        SsaOp::Call { args, .. } => {
            for &a in args {
                bump(a);
            }
        }
        _ => {}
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
    use hexveil_ir::{LowCond, LowExpr, LowFunc, LowInsn, LowInsnKind, lower_to_ssa};
    use hexveil_loader::{BinaryArch, BinaryFormat};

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
                    kind: LowInsnKind::SetFlags(hexveil_ir::LowFlagOp::Sub {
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
                    kind: LowInsnKind::SetFlags(hexveil_ir::LowFlagOp::Sub {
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
                    kind: LowInsnKind::SetFlags(hexveil_ir::LowFlagOp::Sub {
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
}
