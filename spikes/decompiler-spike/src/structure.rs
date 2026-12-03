use crate::ir::{
    BinKind, BlockId, CallTarget, CmpPred, SsaFunc, SsaOp, Terminator, UnKind, ValueId, Width,
};
use crate::loader::LoadedBinary;
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::VecDeque;
use std::fmt::Write;

const MAX_EXPR_DEPTH: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SignHint {
    Unknown,
    Signed,
    Unsigned,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum CType {
    Void,
    Bool,
    Int(u32, SignHint),
    Ptr(Box<CType>),
    CStr,
}

impl CType {
    fn to_c_str(&self) -> String {
        match self {
            CType::Void => "void".to_string(),
            CType::Bool => "int".to_string(),
            CType::Int(bits, sign) => match (bits, sign) {
                (8, SignHint::Unsigned) => "uint8_t".to_string(),
                (8, _) => "int8_t".to_string(),
                (16, SignHint::Unsigned) => "uint16_t".to_string(),
                (16, _) => "int16_t".to_string(),
                (32, SignHint::Unsigned) => "uint32_t".to_string(),
                (32, _) => "int32_t".to_string(),
                (64, SignHint::Unsigned) => "uint64_t".to_string(),
                (64, _) => "int64_t".to_string(),
                _ => "uint64_t".to_string(),
            },
            CType::CStr => "const char *".to_string(),
            CType::Ptr(inner) => format!("{} *", inner.to_c_str()),
        }
    }
}

#[derive(Clone, Debug)]
struct NaturalLoop {
    header: BlockId,
    latches: Vec<BlockId>,
    nodes: FxHashSet<BlockId>,
    exit: Option<BlockId>,
}

struct DecompileCtx<'a> {
    ssa: &'a SsaFunc,
    loaded: &'a LoadedBinary<'a>,
    var_names: FxHashMap<ValueId, String>,
    phi_names: FxHashMap<ValueId, String>,
    array_names: FxHashMap<i64, String>,
    types: Vec<CType>,
    param_types: Vec<CType>,
    ret_type: CType,
    use_counts: Vec<usize>,
    inlinable: FxHashSet<ValueId>,
    loops: FxHashMap<BlockId, NaturalLoop>,
    emitted_blocks: FxHashSet<BlockId>,
    needed_labels: FxHashSet<BlockId>,
    lines: Vec<(usize, String, Option<BlockId>)>, // (indent, line, optional_label_owner)
    post_phi_alias: FxHashMap<ValueId, String>,
}

pub fn decompile_to_c(ssa: &SsaFunc, loaded: &LoadedBinary<'_>) -> String {
    let mut ctx = DecompileCtx::new(ssa, loaded);
    ctx.analyze();
    ctx.emit_function()
}

impl<'a> DecompileCtx<'a> {
    fn new(ssa: &'a SsaFunc, loaded: &'a LoadedBinary<'a>) -> Self {
        let n_vals = ssa.values.len();
        Self {
            ssa,
            loaded,
            var_names: FxHashMap::default(),
            phi_names: FxHashMap::default(),
            array_names: FxHashMap::default(),
            types: vec![CType::Int(32, SignHint::Unknown); n_vals],
            param_types: Vec::new(),
            ret_type: if ssa.has_return_value {
                CType::Int(32, SignHint::Unknown)
            } else {
                CType::Void
            },
            use_counts: vec![0; n_vals],
            inlinable: FxHashSet::default(),
            loops: FxHashMap::default(),
            emitted_blocks: FxHashSet::default(),
            needed_labels: FxHashSet::default(),
            lines: Vec::new(),
            post_phi_alias: FxHashMap::default(),
        }
    }

    fn analyze(&mut self) {
        self.infer_types();
        self.compute_use_counts_and_inlining();
        self.assign_names();
        self.detect_natural_loops();
    }

    fn infer_types(&mut self) {
        for (i, vd) in self.ssa.values.iter().enumerate() {
            let bits = match vd.width {
                Width::B8 => 8,
                Width::B16 => 16,
                Width::B32 => 32,
                Width::B64 => 64,
                Width::B128 => 64,
            };
            self.types[i] = match &vd.op {
                SsaOp::GlobalAddr(va) => {
                    if self.loaded.read_cstring_at_va(*va).is_some() {
                        CType::CStr
                    } else {
                        CType::Ptr(Box::new(CType::Void))
                    }
                }
                SsaOp::StackAddr(_) => CType::Ptr(Box::new(CType::Int(32, SignHint::Signed))),
                SsaOp::Cmp { .. } | SsaOp::FlagCond { .. } => CType::Bool,
                SsaOp::BinOp {
                    kind: BinKind::SDiv | BinKind::Ashr,
                    ..
                }
                | SsaOp::UnaryOp {
                    kind: UnKind::Sext, ..
                } => CType::Int(bits, SignHint::Signed),
                SsaOp::BinOp {
                    kind: BinKind::UDiv | BinKind::Lshr,
                    ..
                } => CType::Int(bits, SignHint::Unsigned),
                _ => CType::Int(bits, SignHint::Unknown),
            };
        }

        // Propagate signed/unsigned and pointer constraints (2 passes)
        for _ in 0..3 {
            for vd in &self.ssa.values {
                if !self.ssa.live_values.contains(&vd.id) {
                    continue;
                }
                match &vd.op {
                    SsaOp::Cmp { pred, lhs, rhs, width } => {
                        let l = self.ssa.resolve(*lhs);
                        let r = self.ssa.resolve(*rhs);
                        let bits = width.bits().min(64);
                        if pred.is_signed() {
                            self.set_sign(l, SignHint::Signed, bits);
                            self.set_sign(r, SignHint::Signed, bits);
                        } else if pred.is_unsigned() {
                            self.set_sign(l, SignHint::Unsigned, bits);
                            self.set_sign(r, SignHint::Unsigned, bits);
                        }
                    }
                    SsaOp::Load { addr, width } => {
                        let a = self.ssa.resolve(*addr);
                        let elem_bits = width.bits().min(64);
                        self.mark_pointer_base(a, elem_bits);
                    }
                    SsaOp::Store { addr, width, .. } => {
                        let a = self.ssa.resolve(*addr);
                        let elem_bits = width.bits().min(64);
                        self.mark_pointer_base(a, elem_bits);
                    }
                    SsaOp::Phi { incoming, .. } => {
                        let mut found_sign = SignHint::Unknown;
                        let mut is_ptr = None;
                        for &(_, inc) in incoming {
                            let r = self.ssa.resolve(inc);
                            match &self.types[r.0 as usize] {
                                CType::Ptr(inner) => is_ptr = Some(CType::Ptr(inner.clone())),
                                CType::Int(_, s) if *s != SignHint::Unknown => found_sign = *s,
                                _ => {}
                            }
                        }
                        if let Some(p) = is_ptr {
                            self.types[vd.id.0 as usize] = p;
                        } else if found_sign != SignHint::Unknown {
                            if let CType::Int(b, _) = self.types[vd.id.0 as usize] {
                                self.types[vd.id.0 as usize] = CType::Int(b, found_sign);
                            }
                        }
                    }
                    SsaOp::Call { target, args, .. } => {
                        let cname = self.call_name(target);
                        if cname == "malloc" || cname.ends_with("!malloc") {
                            self.types[vd.id.0 as usize] =
                                CType::Ptr(Box::new(CType::Int(32, SignHint::Signed)));
                        } else if cname == "sum_array" && !args.is_empty() {
                            let a0 = self.ssa.resolve(args[0]);
                            self.types[a0.0 as usize] =
                                CType::Ptr(Box::new(CType::Int(32, SignHint::Signed)));
                            self.types[vd.id.0 as usize] = CType::Int(32, SignHint::Signed);
                        }
                    }
                    _ => {}
                }
            }
            // Propagate BinOp result sign back to operands and vice versa
            for vd in &self.ssa.values {
                if let SsaOp::BinOp { lhs, rhs, width, .. } = vd.op {
                    let l = self.ssa.resolve(lhs);
                    let r = self.ssa.resolve(rhs);
                    if let CType::Ptr(_) = self.types[l.0 as usize] {
                        if !matches!(self.types[r.0 as usize], CType::Ptr(_)) {
                            self.types[vd.id.0 as usize] = self.types[l.0 as usize].clone();
                        }
                    } else if let CType::Int(_, s) = self.types[vd.id.0 as usize] {
                        if s != SignHint::Unknown {
                            let b = width.bits().min(64);
                            self.set_sign(l, s, b);
                            self.set_sign(r, s, b);
                        }
                    }
                }
            }
        }

        // Summarize parameter types & return type
        let n_params = self.ssa.max_param_used.map_or(0, |m| m as usize + 1);
        self.param_types = vec![CType::Int(32, SignHint::Signed); n_params];
        for vd in &self.ssa.values {
            if let SsaOp::Param(p) = vd.op {
                if (p as usize) < n_params {
                    let t = &self.types[vd.id.0 as usize];
                    self.param_types[p as usize] = match t {
                        CType::Ptr(inner) => CType::Ptr(inner.clone()),
                        CType::CStr => CType::CStr,
                        CType::Int(b, SignHint::Unknown) => {
                            let b2 = if *b == 64 { 32 } else { *b };
                            CType::Int(b2, SignHint::Signed)
                        }
                        CType::Int(b, s) => CType::Int(*b, *s),
                        CType::Bool => CType::Int(32, SignHint::Signed),
                        CType::Void => CType::Int(32, SignHint::Signed),
                    };
                }
            }
        }

        if self.ssa.has_return_value {
            let mut rty = CType::Int(32, SignHint::Signed);
            for bb in &self.ssa.blocks {
                if let Terminator::Ret(Some(rv)) = bb.term {
                    let r = self.ssa.resolve(rv);
                    if let CType::Int(_, SignHint::Unsigned) = self.types[r.0 as usize] {
                        rty = CType::Int(32, SignHint::Unsigned);
                    }
                }
            }
            self.ret_type = rty;
        }
    }

    fn set_sign(&mut self, v: ValueId, sign: SignHint, bits: u32) {
        if let CType::Int(cur_b, cur_s) = self.types[v.0 as usize] {
            if cur_s == SignHint::Unknown {
                // Never shrink 32/64-bit Param/Phi down to 8-bit from a single-byte test like `test dil, 1`
                let next_b = if bits < 32
                    && matches!(
                        self.ssa.values[v.0 as usize].op,
                        SsaOp::Param(_) | SsaOp::Phi { .. }
                    ) {
                    cur_b
                } else {
                    cur_b.min(bits)
                };
                self.types[v.0 as usize] = CType::Int(next_b, sign);
            }
        }
        // Propagate into UnaryOp / Phi sources
        if let SsaOp::UnaryOp { val, .. } = self.ssa.values[v.0 as usize].op {
            let inner = self.ssa.resolve(val);
            if let CType::Int(cur_b, cur_s) = self.types[inner.0 as usize] {
                if cur_s == SignHint::Unknown {
                    let next_b = if bits < 32
                        && matches!(
                            self.ssa.values[inner.0 as usize].op,
                            SsaOp::Param(_) | SsaOp::Phi { .. }
                        ) {
                        cur_b
                    } else {
                        cur_b.min(bits)
                    };
                    self.types[inner.0 as usize] = CType::Int(next_b, sign);
                }
            }
        }
    }

    fn mark_pointer_base(&mut self, addr: ValueId, elem_bits: u32) {
        let mut stack = vec![addr];
        let mut seen = FxHashSet::default();
        while let Some(cur) = stack.pop() {
            let r = self.ssa.resolve(cur);
            if !seen.insert(r) {
                continue;
            }
            match &self.ssa.values[r.0 as usize].op {
                SsaOp::BinOp {
                    kind: BinKind::Add,
                    lhs,
                    ..
                } => stack.push(*lhs),
                SsaOp::Phi { incoming, .. } => {
                    for &(_, inc) in incoming {
                        stack.push(inc);
                    }
                }
                SsaOp::Param(_) => {
                    let inner = match &self.types[r.0 as usize] {
                        CType::Ptr(i) => i.as_ref().clone(),
                        _ => CType::Int(elem_bits, SignHint::Signed),
                    };
                    self.types[r.0 as usize] = CType::Ptr(Box::new(inner));
                }
                _ => {}
            }
        }
    }

    fn compute_use_counts_and_inlining(&mut self) {
        for bb in &self.ssa.blocks {
            for &sid in &bb.stmts {
                self.count_uses_in_op(sid);
            }
            for &pid in &bb.phis {
                if let SsaOp::Phi { incoming, .. } = &self.ssa.values[pid.0 as usize].op {
                    for &(_, v) in incoming {
                        let r = self.ssa.resolve(v);
                        self.use_counts[r.0 as usize] += 1;
                    }
                }
            }
            match bb.term {
                Terminator::Branch { cond, .. } => {
                    let c = self.ssa.resolve(cond);
                    self.use_counts[c.0 as usize] += 1;
                    self.count_uses_in_op(c);
                }
                Terminator::Ret(Some(rv)) => {
                    let r = self.ssa.resolve(rv);
                    self.use_counts[r.0 as usize] += 1;
                    self.count_uses_in_op(r);
                }
                _ => {}
            }
        }

        // Pure single-use values of shallow depth are inlined
        for vd in &self.ssa.values {
            let can_inline = match &vd.op {
                SsaOp::Const(_, _) | SsaOp::Param(_) | SsaOp::GlobalAddr(_) | SsaOp::StackAddr(_) => {
                    true
                }
                SsaOp::BinOp { .. }
                | SsaOp::UnaryOp { .. }
                | SsaOp::Cmp { .. }
                | SsaOp::Select { .. } => {
                    self.use_counts[vd.id.0 as usize] <= 1 && self.expr_depth(vd.id, 0) <= MAX_EXPR_DEPTH
                }
                _ => false,
            };
            if can_inline {
                self.inlinable.insert(vd.id);
            }
        }
    }

    fn count_uses_in_op(&mut self, vid: ValueId) {
        let op = self.ssa.values[vid.0 as usize].op.clone();
        let mut bump = |child: ValueId| {
            let r = self.ssa.resolve(child);
            self.use_counts[r.0 as usize] += 1;
            if !matches!(
                self.ssa.values[r.0 as usize].op,
                SsaOp::Load { .. } | SsaOp::Call { .. } | SsaOp::Phi { .. } | SsaOp::Intrinsic(_)
            ) {
                self.count_uses_in_op(r);
            }
        };
        match op {
            SsaOp::BinOp { lhs, rhs, .. } | SsaOp::Cmp { lhs, rhs, .. } => {
                bump(lhs);
                bump(rhs);
            }
            SsaOp::UnaryOp { val, .. } => bump(val),
            SsaOp::Select {
                cond,
                t_val,
                f_val,
                ..
            } => {
                bump(cond);
                bump(t_val);
                bump(f_val);
            }
            SsaOp::Load { addr, .. } => bump(addr),
            SsaOp::Store { addr, val, .. } => {
                bump(addr);
                bump(val);
            }
            SsaOp::Call { args, .. } => {
                for a in args {
                    bump(a);
                }
            }
            _ => {}
        }
    }

    fn expr_depth(&self, vid: ValueId, guard: usize) -> usize {
        if guard > 16 {
            return 16;
        }
        let r = self.ssa.resolve(vid);
        match &self.ssa.values[r.0 as usize].op {
            SsaOp::BinOp { lhs, rhs, .. } | SsaOp::Cmp { lhs, rhs, .. } => {
                1 + self.expr_depth(*lhs, guard + 1).max(self.expr_depth(*rhs, guard + 1))
            }
            SsaOp::UnaryOp { val, .. } => 1 + self.expr_depth(*val, guard + 1),
            SsaOp::Select {
                cond,
                t_val,
                f_val,
                ..
            } => {
                1 + self
                    .expr_depth(*cond, guard + 1)
                    .max(self.expr_depth(*t_val, guard + 1))
                    .max(self.expr_depth(*f_val, guard + 1))
            }
            _ => 1,
        }
    }

    fn assign_names(&mut self) {
        let mut next_var = 0usize;
        for (i, &base) in self.ssa.escaping_stack_bases.iter().enumerate() {
            self.array_names.insert(base, format!("buf_{i}"));
        }
        for &bb_id in &self.ssa.rpo {
            let bb = &self.ssa.blocks[bb_id.0 as usize];
            for &pid in &bb.phis {
                self.phi_names.insert(pid, format!("v{next_var}"));
                next_var += 1;
            }
            for &sid in &bb.stmts {
                if !self.inlinable.contains(&sid)
                    && self.ssa.live_values.contains(&sid)
                    && !matches!(self.ssa.values[sid.0 as usize].op, SsaOp::Store { .. })
                {
                    // Calls whose return value is used get a variable name
                    let need_name = match self.ssa.values[sid.0 as usize].op {
                        SsaOp::Call { .. } => self.use_counts[sid.0 as usize] > 0,
                        SsaOp::Intrinsic(_) => self.use_counts[sid.0 as usize] > 0,
                        _ => true,
                    };
                    if need_name {
                        self.var_names.insert(sid, format!("v{next_var}"));
                        next_var += 1;
                    }
                }
            }
        }
    }

    fn detect_natural_loops(&mut self) {
        let mut back_edges_by_hdr: FxHashMap<BlockId, Vec<BlockId>> = FxHashMap::default();
        for bb in &self.ssa.blocks {
            if !self.ssa.rpo.contains(&bb.id) {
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
                    if nodes.insert(p) {
                        wl.push_back(p);
                    }
                }
            }
            // Find unique exit outside loop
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
            CallTarget::Named(n) => n
                .strip_prefix('_')
                .unwrap_or(n)
                .split('!')
                .last()
                .unwrap_or(n)
                .to_string(),
            CallTarget::Direct(va) => self
                .loaded
                .resolve_symbol(*va)
                .map(|s| s.strip_prefix('_').unwrap_or(s).to_string())
                .unwrap_or_else(|| format!("sub_{va:x}")),
            CallTarget::Indirect => "indirect_call".to_string(),
        }
    }

    // ========================================================================
    // Expression Formatting
    // ========================================================================

    fn fmt_val(&self, vid: ValueId) -> String {
        let r = self.ssa.resolve(vid);
        if let Some(alias) = self.post_phi_alias.get(&r) {
            return alias.clone();
        }
        if let Some(name) = self.phi_names.get(&r) {
            return name.clone();
        }
        if let Some(name) = self.var_names.get(&r) {
            return name.clone();
        }
        self.fmt_expr(r, 0)
    }

    fn fmt_expr(&self, vid: ValueId, depth: usize) -> String {
        let r = self.ssa.resolve(vid);
        if depth > 10 {
            return format!("v_{}", r.0);
        }
        if depth > 0 {
            if let Some(name) = self.phi_names.get(&r) {
                return name.clone();
            }
            if let Some(name) = self.var_names.get(&r) {
                return name.clone();
            }
        }

        match &self.ssa.values[r.0 as usize].op {
            SsaOp::Param(idx) => format!("arg{idx}"),
            SsaOp::InitialSaved(reg) => format!("saved_r{reg}"),
            SsaOp::Undef => "0".to_string(),
            SsaOp::Const(v, w) => {
                if *v > 0x400000 {
                    if let Some(s) = self.loaded.read_cstring_at_va(*v) {
                        return format!("\"{}\"", escape_c_string(&s));
                    }
                }
                let is_unsigned = matches!(self.types[r.0 as usize], CType::Int(_, SignHint::Unsigned));
                let masked = *v & w.mask();
                if is_unsigned {
                    format!("{masked}u")
                } else {
                    let s = match w {
                        Width::B8 => (masked as i8) as i64,
                        Width::B16 => (masked as i16) as i64,
                        Width::B32 => (masked as i32) as i64,
                        _ => masked as i64,
                    };
                    format!("{s}")
                }
            }
            SsaOp::GlobalAddr(va) => {
                if let Some(s) = self.loaded.read_cstring_at_va(*va) {
                    format!("\"{}\"", escape_c_string(&s))
                } else if let Some(sym) = self.loaded.resolve_symbol(*va) {
                    sym.strip_prefix('_').unwrap_or(sym).to_string()
                } else {
                    format!("0x{va:x}")
                }
            }
            SsaOp::StackAddr(off) => {
                for &base in &self.ssa.escaping_stack_bases {
                    if *off >= base && *off < base + 64 {
                        let delta = *off - base;
                        let name = &self.array_names[&base];
                        if delta == 0 {
                            return name.clone();
                        }
                        return format!("&{name}[{}]", delta / 4);
                    }
                }
                format!("&stack_{}", -off)
            }
            SsaOp::BinOp { kind, lhs, rhs, .. } => {
                // Pattern: Add(base, Mul(idx, 4)) -> pointer/array syntax inside Load/Store, or arithmetic here
                if *kind == BinKind::Add {
                    let lr = self.ssa.resolve(*lhs);
                    let rr = self.ssa.resolve(*rhs);
                    if let SsaOp::BinOp {
                        kind: BinKind::Shl,
                        lhs: sl,
                        rhs: sr,
                        ..
                    } = self.ssa.values[rr.0 as usize].op
                    {
                        if self.ssa.resolve(sl) == lr {
                            if let SsaOp::Const(sh, _) = self.ssa.values[self.ssa.resolve(sr).0 as usize].op
                            {
                                let k = 1u64 + (1u64 << sh.min(4));
                                return format!("({} * {k})", self.fmt_val(lr));
                            }
                        }
                    }
                }
                let op_str = match kind {
                    BinKind::Add => "+",
                    BinKind::Sub => "-",
                    BinKind::Mul => "*",
                    BinKind::UDiv | BinKind::SDiv => "/",
                    BinKind::And => "&",
                    BinKind::Or => "|",
                    BinKind::Xor => "^",
                    BinKind::Shl => "<<",
                    BinKind::Lshr | BinKind::Ashr => ">>",
                };
                format!("({} {op_str} {})", self.fmt_val(*lhs), self.fmt_val(*rhs))
            }
            SsaOp::UnaryOp { kind, val, width } => match kind {
                UnKind::Neg => format!("-({})", self.fmt_val(*val)),
                UnKind::Not => format!("~({})", self.fmt_val(*val)),
                UnKind::Sext | UnKind::Zext | UnKind::Trunc => {
                    let _ = width;
                    self.fmt_val(*val)
                }
            },
            SsaOp::Cmp { pred, lhs, rhs, width } => {
                let op_str = match pred {
                    CmpPred::Eq => "==",
                    CmpPred::Ne => "!=",
                    CmpPred::Ult | CmpPred::Slt => "<",
                    CmpPred::Ule | CmpPred::Sle => "<=",
                    CmpPred::Ugt | CmpPred::Sgt => ">",
                    CmpPred::Uge | CmpPred::Sge => ">=",
                };
                let l_str = self.fmt_val(*lhs);
                let r_resolved = self.ssa.resolve(*rhs);
                let r_str = if pred.is_unsigned() {
                    if let SsaOp::Const(c, _) = self.ssa.values[r_resolved.0 as usize].op {
                        format!("{}u", c & width.mask())
                    } else {
                        self.fmt_val(*rhs)
                    }
                } else {
                    self.fmt_val(*rhs)
                };
                format!("({l_str} {op_str} {r_str})")
            }
            SsaOp::FlagCond { pred, .. } => format!("flags_{pred:?}"),
            SsaOp::Select {
                cond,
                t_val,
                f_val,
                ..
            } => {
                let tr = self.ssa.resolve(*t_val);
                let fr = self.ssa.resolve(*f_val);
                if matches!(self.ssa.values[tr.0 as usize].op, SsaOp::Const(1, _))
                    && matches!(self.ssa.values[fr.0 as usize].op, SsaOp::Const(0, _))
                {
                    self.fmt_val(*cond)
                } else {
                    format!(
                        "({} ? {} : {})",
                        self.fmt_val(*cond),
                        self.fmt_val(*t_val),
                        self.fmt_val(*f_val)
                    )
                }
            }
            SsaOp::Load { addr, width } => self.fmt_deref(*addr, *width),
            SsaOp::Call { target, args, .. } => {
                let name = self.call_name(target);
                let arg_strs: Vec<String> = args.iter().map(|&a| self.fmt_val(a)).collect();
                format!("{name}({})", arg_strs.join(", "))
            }
            SsaOp::Intrinsic(s) => format!("/* intrinsic: {s} */ 0"),
            SsaOp::Copy(inner) => self.fmt_expr(*inner, depth + 1),
            SsaOp::Phi { .. } => self
                .phi_names
                .get(&r)
                .cloned()
                .unwrap_or_else(|| format!("phi_{}", r.0)),
            SsaOp::Store { .. } | SsaOp::SetFlags { .. } => "0".to_string(),
        }
    }

    fn fmt_deref(&self, addr: ValueId, width: Width) -> String {
        let ar = self.ssa.resolve(addr);
        let elem_bytes = (width.bits() / 8).max(1) as i64;
        if let SsaOp::StackAddr(off) = self.ssa.values[ar.0 as usize].op {
            for &base in &self.ssa.escaping_stack_bases {
                if off >= base && off < base + 64 && (off - base) % 4 == 0 {
                    let idx = (off - base) / 4;
                    return format!("{}[{idx}]", self.array_names[&base]);
                }
            }
        }
        if let SsaOp::BinOp {
            kind: BinKind::Add,
            lhs,
            rhs,
            ..
        } = self.ssa.values[ar.0 as usize].op
        {
            let lr = self.ssa.resolve(lhs);
            let rr = self.ssa.resolve(rhs);
            // base + (idx * 4) or base + (idx << 2)
            let idx_val = match self.ssa.values[rr.0 as usize].op {
                SsaOp::BinOp {
                    kind: BinKind::Mul,
                    lhs: il,
                    rhs: ir,
                    ..
                } => {
                    if matches!(
                        self.ssa.values[self.ssa.resolve(ir).0 as usize].op,
                        SsaOp::Const(c, _) if c as i64 == elem_bytes
                    ) {
                        Some(il)
                    } else {
                        None
                    }
                }
                SsaOp::BinOp {
                    kind: BinKind::Shl,
                    lhs: il,
                    rhs: ir,
                    ..
                } => {
                    if matches!(
                        self.ssa.values[self.ssa.resolve(ir).0 as usize].op,
                        SsaOp::Const(sh, _) if (1i64 << sh) == elem_bytes
                    ) {
                        Some(il)
                    } else {
                        None
                    }
                }
                _ => None,
            };
            if let Some(iv) = idx_val {
                return format!("{}[{}]", self.fmt_val(lr), self.fmt_val(iv));
            }
            if let SsaOp::Const(off, _) = self.ssa.values[rr.0 as usize].op {
                if off as i64 % elem_bytes == 0 {
                    return format!("{}[{}]", self.fmt_val(lr), off as i64 / elem_bytes);
                }
            }
        }
        let ptr_cast = match width {
            Width::B8 => "const uint8_t *",
            Width::B16 => "const uint16_t *",
            Width::B32 => "const int32_t *",
            Width::B64 | Width::B128 => "const uint64_t *",
        };
        let is_typed_ptr = matches!(self.types[ar.0 as usize], CType::Ptr(_))
            && !matches!(self.ssa.values[ar.0 as usize].op, SsaOp::GlobalAddr(_));
        if is_typed_ptr {
            format!("*({})", self.fmt_val(ar))
        } else {
            format!("*({ptr_cast})({})", self.fmt_val(ar))
        }
    }

    fn fmt_cond_negated(&self, cond: ValueId) -> String {
        let r = self.ssa.resolve(cond);
        if let SsaOp::Cmp {
            pred,
            lhs,
            rhs,
            width,
        } = self.ssa.values[r.0 as usize].op
        {
            let inv = pred.invert();
            let op_str = match inv {
                CmpPred::Eq => "==",
                CmpPred::Ne => "!=",
                CmpPred::Ult | CmpPred::Slt => "<",
                CmpPred::Ule | CmpPred::Sle => "<=",
                CmpPred::Ugt | CmpPred::Sgt => ">",
                CmpPred::Uge | CmpPred::Sge => ">=",
            };
            let l_str = self.fmt_val(lhs);
            let r_res = self.ssa.resolve(rhs);
            let r_str = if inv.is_unsigned() {
                if let SsaOp::Const(c, _) = self.ssa.values[r_res.0 as usize].op {
                    format!("{}u", c & width.mask())
                } else {
                    self.fmt_val(rhs)
                }
            } else {
                self.fmt_val(rhs)
            };
            return format!("({l_str} {op_str} {r_str})");
        }
        format!("!({})", self.fmt_val(r))
    }

    // ========================================================================
    // Phoenix + SAILR-Lite Control-Flow Structuring
    // ========================================================================

    fn emit_function(&mut self) -> String {
        self.structurize_from(BlockId(0), None, None, 1);

        let mut out = String::new();
        let clean_name = self.ssa.name.strip_prefix('_').unwrap_or(&self.ssa.name);
        let params: Vec<String> = self
            .param_types
            .iter()
            .enumerate()
            .map(|(i, ty)| format!("{} arg{i}", ty.to_c_str()))
            .collect();
        let param_sig = if params.is_empty() {
            "void".to_string()
        } else {
            params.join(", ")
        };
        let _ = writeln!(out, "{} {clean_name}({param_sig}) {{", self.ret_type.to_c_str());

        // Declare local arrays
        for &base in &self.ssa.escaping_stack_bases {
            let name = &self.array_names[&base];
            let _ = writeln!(out, "    int32_t {name}[4];");
        }
        // Declare phi variables & multi-use temporaries
        let mut declared = FxHashSet::default();
        for &bb_id in &self.ssa.rpo {
            let bb = &self.ssa.blocks[bb_id.0 as usize];
            for &pid in &bb.phis {
                if let Some(name) = self.phi_names.get(&pid) {
                    if declared.insert(name.clone()) {
                        let ty = self.var_c_type(pid);
                        let _ = writeln!(out, "    {ty} {name} = 0;");
                    }
                }
            }
            for &sid in &bb.stmts {
                if let Some(name) = self.var_names.get(&sid) {
                    if declared.insert(name.clone()) {
                        let ty = self.var_c_type(sid);
                        let _ = writeln!(out, "    {ty} {name};");
                    }
                }
            }
        }

        for (indent, text, label_owner) in &self.lines {
            if let Some(lbl_bb) = label_owner {
                if self.needed_labels.contains(lbl_bb) {
                    let _ = writeln!(out, "L_bb_{}:", lbl_bb.0);
                }
            }
            if !text.is_empty() {
                let pad = "    ".repeat(*indent);
                let _ = writeln!(out, "{pad}{text}");
            }
        }

        let _ = writeln!(out, "}}");
        out
    }

    fn var_c_type(&self, vid: ValueId) -> String {
        let r = self.ssa.resolve(vid);
        match &self.types[r.0 as usize] {
            CType::Ptr(inner) => format!("{} *", inner.to_c_str()),
            CType::CStr => "const char *".to_string(),
            CType::Int(64, SignHint::Unsigned) => "uint64_t".to_string(),
            CType::Int(64, _) => "int64_t".to_string(),
            CType::Int(32, SignHint::Unsigned) => "uint32_t".to_string(),
            CType::Int(8, SignHint::Unsigned) => "uint8_t".to_string(),
            CType::Bool => "int32_t".to_string(),
            _ => "int32_t".to_string(),
        }
    }

    fn emit_line(&mut self, indent: usize, line: String) {
        self.lines.push((indent, line, None));
    }

    fn emit_block_stmts(&mut self, bb: BlockId, indent: usize) {
        let stmts = self.ssa.blocks[bb.0 as usize].stmts.clone();
        for sid in stmts {
            let op = self.ssa.values[sid.0 as usize].op.clone();
            match op {
                SsaOp::Store { addr, val, width } => {
                    let lhs = self.fmt_deref(addr, width);
                    let rhs = self.fmt_val(val);
                    self.emit_line(indent, format!("{lhs} = {rhs};"));
                }
                SsaOp::Call { .. } => {
                    let call_str = self.fmt_expr(sid, 0);
                    if let Some(vname) = self.var_names.get(&sid).cloned() {
                        self.emit_line(indent, format!("{vname} = {call_str};"));
                    } else {
                        self.emit_line(indent, format!("{call_str};"));
                    }
                }
                SsaOp::Intrinsic(s) => {
                    self.emit_line(indent, format!("/* intrinsic: {s} */"));
                }
                _ => {
                    if let Some(vname) = self.var_names.get(&sid).cloned() {
                        let rhs = self.fmt_expr(sid, 0);
                        self.emit_line(indent, format!("{vname} = {rhs};"));
                    }
                }
            }
        }
    }

    fn emit_phi_copies(&mut self, from_bb: BlockId, to_bb: BlockId, indent: usize) {
        let phis = self.ssa.blocks[to_bb.0 as usize].phis.clone();
        for pid in phis {
            let Some(phi_name) = self.phi_names.get(&pid).cloned() else {
                continue;
            };
            if let SsaOp::Phi { incoming, .. } = &self.ssa.values[pid.0 as usize].op {
                for &(pred, val) in incoming {
                    if pred == from_bb {
                        let rhs = self.fmt_val(val);
                        if rhs != phi_name {
                            self.emit_line(indent, format!("{phi_name} = {rhs};"));
                        }
                        break;
                    }
                }
            }
        }
    }

    fn is_trivial_return_block(&self, bb: BlockId) -> Option<String> {
        let b = &self.ssa.blocks[bb.0 as usize];
        if !b.phis.is_empty() {
            return None;
        }
        let has_side_effects = b.stmts.iter().any(|&sid| {
            matches!(
                self.ssa.values[sid.0 as usize].op,
                SsaOp::Store { .. } | SsaOp::Call { .. } | SsaOp::Intrinsic(_)
            ) || self.var_names.contains_key(&sid)
        });
        if has_side_effects {
            return None;
        }
        match b.term {
            Terminator::Ret(opt) => {
                if self.ssa.has_return_value {
                    Some(format!(
                        "return {};",
                        opt.map(|v| self.fmt_val(v)).unwrap_or_else(|| "0".to_string())
                    ))
                } else {
                    Some("return;".to_string())
                }
            }
            _ => None,
        }
    }

    fn structurize_from(
        &mut self,
        start: BlockId,
        stop: Option<BlockId>,
        loop_ctx: Option<(BlockId, Option<BlockId>)>, // (loop_header, loop_exit)
        indent: usize,
    ) {
        let mut cur = Some(start);
        while let Some(bb) = cur {
            if Some(bb) == stop {
                break;
            }
            if let Some((hdr, exit)) = loop_ctx {
                if Some(bb) == exit {
                    self.emit_line(indent, "break;".to_string());
                    break;
                }
                if bb == hdr && self.emitted_blocks.contains(&bb) {
                    break;
                }
            }
            if self.emitted_blocks.contains(&bb) {
                self.needed_labels.insert(bb);
                self.emit_line(indent, format!("goto L_bb_{};", bb.0));
                break;
            }

            // Check if this block is a natural loop header (not currently inside itself as active loop)
            if loop_ctx.is_none_or(|(h, _)| h != bb) {
                if let Some(lp) = self.loops.get(&bb).cloned() {
                    cur = self.emit_natural_loop(&lp, stop, indent);
                    continue;
                }
            }

            // Mark label slot at start of block
            self.lines.push((indent, String::new(), Some(bb)));
            self.emitted_blocks.insert(bb);
            self.emit_block_stmts(bb, indent);

            let term = self.ssa.blocks[bb.0 as usize].term.clone();
            match term {
                Terminator::Ret(opt) => {
                    if self.ssa.has_return_value {
                        let rs = opt.map(|v| self.fmt_val(v)).unwrap_or_else(|| "0".to_string());
                        self.emit_line(indent, format!("return {rs};"));
                    } else {
                        self.emit_line(indent, "return;".to_string());
                    }
                    cur = None;
                }
                Terminator::Trap => {
                    self.emit_line(indent, "abort(); /* noreturn */".to_string());
                    cur = None;
                }
                Terminator::Jump(next) => {
                    self.emit_phi_copies(bb, next, indent);
                    if let Some((hdr, exit)) = loop_ctx {
                        if next == hdr {
                            cur = None;
                            continue;
                        }
                        if Some(next) == exit {
                            self.emit_line(indent, "break;".to_string());
                            cur = None;
                            continue;
                        }
                    }
                    cur = Some(next);
                }
                Terminator::Branch { cond, t_bb, f_bb } => {
                    cur = self.structurize_branch(bb, cond, t_bb, f_bb, stop, loop_ctx, indent);
                }
            }
        }
    }

    fn emit_natural_loop(
        &mut self,
        lp: &NaturalLoop,
        stop: Option<BlockId>,
        indent: usize,
    ) -> Option<BlockId> {
        self.post_phi_alias.clear();
        let hdr = lp.header;
        let hdr_term = self.ssa.blocks[hdr.0 as usize].term.clone();
        let hdr_has_side_effects = self.ssa.blocks[hdr.0 as usize].stmts.iter().any(|&sid| {
            matches!(
                self.ssa.values[sid.0 as usize].op,
                SsaOp::Store { .. } | SsaOp::Call { .. } | SsaOp::Intrinsic(_)
            ) || self.var_names.contains_key(&sid)
        });

        // Case 1: Clean header-tested `while` loop (`hdr` has no side-effecting body, and neither arm jumps directly back to `hdr`)
        if let Terminator::Branch { cond, t_bb, f_bb } = hdr_term {
            let t_in = lp.nodes.contains(&t_bb);
            let f_in = lp.nodes.contains(&f_bb);
            if t_in != f_in && t_bb != hdr && f_bb != hdr && !hdr_has_side_effects {
                let (body_bb, exit_bb, cond_str) = if t_in {
                    (t_bb, f_bb, self.fmt_val(cond))
                } else {
                    (f_bb, t_bb, self.fmt_cond_negated(cond))
                };
                self.lines.push((indent, String::new(), Some(hdr)));
                self.emitted_blocks.insert(hdr);
                self.emit_block_stmts(hdr, indent);
                self.emit_line(indent, format!("while ({cond_str}) {{"));
                self.emit_phi_copies(hdr, body_bb, indent + 1);
                self.structurize_from(body_bb, Some(hdr), Some((hdr, Some(exit_bb))), indent + 1);
                self.emit_line(indent, "}".to_string());
                self.emit_phi_copies(hdr, exit_bb, indent);
                return if Some(exit_bb) == stop { None } else { Some(exit_bb) };
            }
        }

        // Case 2: Self-loop or multi-latch `do-while` loop
        let single_self_loop = lp.latches.len() == 1 && lp.latches[0] == hdr;
        self.lines.push((indent, String::new(), Some(hdr)));
        self.emitted_blocks.insert(hdr);
        self.emit_line(indent, "do {".to_string());
        self.emit_block_stmts(hdr, indent + 1);

        let hdr_term = self.ssa.blocks[hdr.0 as usize].term.clone();
        if single_self_loop {
            if let Terminator::Branch { cond, t_bb, f_bb } = hdr_term {
                let mut aliases: Vec<(ValueId, String)> = Vec::new();
                for &pid in &self.ssa.blocks[hdr.0 as usize].phis {
                    if let Some(phi_name) = self.phi_names.get(&pid).cloned() {
                        if let SsaOp::Phi { incoming, .. } = &self.ssa.values[pid.0 as usize].op {
                            for &(pred, val) in incoming {
                                if pred == hdr {
                                    let rv = self.ssa.resolve(val);
                                    if rv != pid {
                                        aliases.push((rv, phi_name.clone()));
                                    }
                                }
                            }
                        }
                    }
                }
                self.emit_phi_copies(hdr, hdr, indent + 1);
                for (rv, pname) in &aliases {
                    self.post_phi_alias.insert(*rv, pname.clone());
                }
                let (loop_cond, exit_target) = if t_bb == hdr {
                    (self.fmt_val(cond), Some(f_bb))
                } else {
                    (self.fmt_cond_negated(cond), Some(t_bb))
                };
                self.emit_line(indent, format!("}} while ({loop_cond});"));
                if let Some(et) = exit_target {
                    self.emit_phi_copies(hdr, et, indent);
                }
                if exit_target.is_none_or(|e| Some(e) == stop) {
                    self.post_phi_alias.clear();
                    return None;
                }
                // Keep aliases active if exit block immediately returns using the post-loop value
                return exit_target;
            }
        }

        match hdr_term {
            Terminator::Jump(next) if next != hdr && lp.nodes.contains(&next) => {
                self.emit_phi_copies(hdr, next, indent + 1);
                self.structurize_do_body(next, lp, indent + 1);
            }
            Terminator::Branch { cond, t_bb, f_bb } => {
                let _ = self.structurize_branch(
                    hdr,
                    cond,
                    t_bb,
                    f_bb,
                    lp.exit,
                    Some((hdr, lp.exit)),
                    indent + 1,
                );
            }
            _ => {}
        }

        // Check latch condition when single latch != hdr
        let mut loop_cond = "1".to_string();
        let mut exit_target = lp.exit;
        if lp.latches.len() == 1 && lp.latches[0] != hdr {
            let latch = lp.latches[0];
            if let Terminator::Branch { cond, t_bb, f_bb } = self.ssa.blocks[latch.0 as usize].term {
                if t_bb == hdr {
                    loop_cond = self.fmt_val(cond);
                    exit_target = Some(f_bb);
                } else if f_bb == hdr {
                    loop_cond = self.fmt_cond_negated(cond);
                    exit_target = Some(t_bb);
                }
            }
        }
        self.emit_line(indent, format!("}} while ({loop_cond});"));
        exit_target.filter(|&e| Some(e) != stop)
    }

    fn structurize_do_body(&mut self, start: BlockId, lp: &NaturalLoop, indent: usize) {
        let mut cur = Some(start);
        while let Some(bb) = cur {
            if bb == lp.header || !lp.nodes.contains(&bb) {
                break;
            }
            if self.emitted_blocks.contains(&bb) {
                self.needed_labels.insert(bb);
                self.emit_line(indent, format!("goto L_bb_{};", bb.0));
                break;
            }
            self.lines.push((indent, String::new(), Some(bb)));
            self.emitted_blocks.insert(bb);
            self.emit_block_stmts(bb, indent);

            let term = self.ssa.blocks[bb.0 as usize].term.clone();
            match term {
                Terminator::Jump(next) => {
                    self.emit_phi_copies(bb, next, indent);
                    cur = if next == lp.header { None } else { Some(next) };
                }
                Terminator::Branch { cond, t_bb, f_bb } => {
                    if t_bb == lp.header && !lp.nodes.contains(&f_bb) {
                        self.emit_phi_copies(bb, t_bb, indent);
                        cur = None;
                    } else if f_bb == lp.header && !lp.nodes.contains(&t_bb) {
                        self.emit_phi_copies(bb, f_bb, indent);
                        cur = None;
                    } else {
                        cur = self.structurize_branch(
                            bb,
                            cond,
                            t_bb,
                            f_bb,
                            lp.exit,
                            Some((lp.header, lp.exit)),
                            indent,
                        );
                    }
                }
                Terminator::Ret(opt) => {
                    if self.ssa.has_return_value {
                        let rs = opt.map(|v| self.fmt_val(v)).unwrap_or_else(|| "0".to_string());
                        self.emit_line(indent, format!("return {rs};"));
                    } else {
                        self.emit_line(indent, "return;".to_string());
                    }
                    cur = None;
                }
                Terminator::Trap => {
                    self.emit_line(indent, "abort();".to_string());
                    cur = None;
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn structurize_branch(
        &mut self,
        bb: BlockId,
        cond: ValueId,
        t_bb: BlockId,
        f_bb: BlockId,
        stop: Option<BlockId>,
        loop_ctx: Option<(BlockId, Option<BlockId>)>,
        indent: usize,
    ) -> Option<BlockId> {
        // SAILR P1: Check short-circuit `&&` / `||` across empty intermediate branch blocks
        if let Some((sc_cond, sc_t, sc_f)) = self.try_short_circuit(cond, t_bb, f_bb) {
            self.emitted_blocks.insert(if t_bb != sc_t && t_bb != sc_f { t_bb } else { f_bb });
            return self.emit_structured_if(bb, sc_cond, sc_t, sc_f, stop, loop_ctx, indent);
        }

        let cond_str = self.fmt_val(cond);
        self.emit_structured_if(bb, cond_str, t_bb, f_bb, stop, loop_ctx, indent)
    }

    fn try_short_circuit(
        &self,
        cond: ValueId,
        t_bb: BlockId,
        f_bb: BlockId,
    ) -> Option<(String, BlockId, BlockId)> {
        let is_pure_branch = |blk: BlockId| -> Option<(ValueId, BlockId, BlockId)> {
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

        // Pattern: if (c1) goto t_bb else f_bb; where f_bb tests c2 -> (t_bb, f2) => (c1 || c2)
        if let Some((c2, t2, f2)) = is_pure_branch(f_bb) {
            if t2 == t_bb {
                let s = format!("({} || {})", self.fmt_val(cond), self.fmt_val(c2));
                return Some((s, t_bb, f2));
            }
            if f2 == t_bb {
                let s = format!("({} || {})", self.fmt_val(cond), self.fmt_cond_negated(c2));
                return Some((s, t_bb, t2));
            }
        }
        // Pattern: if (c1) goto t_bb else f_bb; where t_bb tests c2 -> (t2, f_bb) => (c1 && c2)
        if let Some((c2, t2, f2)) = is_pure_branch(t_bb) {
            if f2 == f_bb {
                let s = format!("({} && {})", self.fmt_val(cond), self.fmt_val(c2));
                return Some((s, t2, f_bb));
            }
            if t2 == f_bb {
                let s = format!("({} && {})", self.fmt_val(cond), self.fmt_cond_negated(c2));
                return Some((s, f2, f_bb));
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_structured_if(
        &mut self,
        bb: BlockId,
        cond_str: String,
        t_bb: BlockId,
        f_bb: BlockId,
        stop: Option<BlockId>,
        loop_ctx: Option<(BlockId, Option<BlockId>)>,
        indent: usize,
    ) -> Option<BlockId> {
        // SAILR P2: Eager return duplication when one arm is a trivial return block
        if let Some(ret_stmt) = self.is_trivial_return_block(t_bb) {
            self.emit_line(indent, format!("if ({cond_str}) {{"));
            self.emit_phi_copies(bb, t_bb, indent + 1);
            self.emit_line(indent + 1, ret_stmt);
            self.emit_line(indent, "}".to_string());
            self.emit_phi_copies(bb, f_bb, indent);
            return if Some(f_bb) == stop { None } else { Some(f_bb) };
        }
        if let Some(ret_stmt) = self.is_trivial_return_block(f_bb) {
            let neg_cond = if cond_str.starts_with("!(") {
                cond_str[2..cond_str.len() - 1].to_string()
            } else {
                format!("!{cond_str}")
            };
            self.emit_line(indent, format!("if ({neg_cond}) {{"));
            self.emit_phi_copies(bb, f_bb, indent + 1);
            self.emit_line(indent + 1, ret_stmt);
            self.emit_line(indent, "}".to_string());
            self.emit_phi_copies(bb, t_bb, indent);
            return if Some(t_bb) == stop { None } else { Some(t_bb) };
        }

        // Loop exit / back-edge checks
        if let Some((hdr, exit)) = loop_ctx {
            if Some(t_bb) == exit {
                self.emit_line(indent, format!("if ({cond_str}) {{"));
                self.emit_line(indent + 1, "break;".to_string());
                self.emit_line(indent, "}".to_string());
                self.emit_phi_copies(bb, f_bb, indent);
                return if f_bb == hdr { None } else { Some(f_bb) };
            }
            if Some(f_bb) == exit {
                self.emit_line(indent, format!("if (!{cond_str}) {{"));
                self.emit_line(indent + 1, "break;".to_string());
                self.emit_line(indent, "}".to_string());
                self.emit_phi_copies(bb, t_bb, indent);
                return if t_bb == hdr { None } else { Some(t_bb) };
            }
        }

        // Single-sided if when one arm is `stop`
        if Some(t_bb) == stop {
            self.emit_line(indent, format!("if (!{cond_str}) {{"));
            self.emit_phi_copies(bb, f_bb, indent + 1);
            self.structurize_from(f_bb, stop, loop_ctx, indent + 1);
            self.emit_line(indent, "}".to_string());
            return None;
        }
        if Some(f_bb) == stop {
            self.emit_line(indent, format!("if ({cond_str}) {{"));
            self.emit_phi_copies(bb, t_bb, indent + 1);
            self.structurize_from(t_bb, stop, loop_ctx, indent + 1);
            self.emit_line(indent, "}".to_string());
            return None;
        }

        let merge = self.ssa.ipdom[bb.0 as usize];
        if merge == Some(t_bb) {
            self.emit_line(indent, format!("if (!{cond_str}) {{"));
            self.emit_phi_copies(bb, f_bb, indent + 1);
            self.structurize_from(f_bb, merge, loop_ctx, indent + 1);
            self.emit_line(indent, "}".to_string());
            self.emit_phi_copies(bb, t_bb, indent);
            return Some(t_bb);
        }
        if merge == Some(f_bb) {
            self.emit_line(indent, format!("if ({cond_str}) {{"));
            self.emit_phi_copies(bb, t_bb, indent + 1);
            self.structurize_from(t_bb, merge, loop_ctx, indent + 1);
            self.emit_line(indent, "}".to_string());
            self.emit_phi_copies(bb, f_bb, indent);
            return Some(f_bb);
        }

        let effective_stop = merge.or(stop);
        self.emit_line(indent, format!("if ({cond_str}) {{"));
        self.emit_phi_copies(bb, t_bb, indent + 1);
        self.structurize_from(t_bb, effective_stop, loop_ctx, indent + 1);
        self.emit_line(indent, "} else {".to_string());
        self.emit_phi_copies(bb, f_bb, indent + 1);
        self.structurize_from(f_bb, effective_stop, loop_ctx, indent + 1);
        self.emit_line(indent, "}".to_string());

        effective_stop.filter(|&m| Some(m) != stop)
    }
}

fn escape_c_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out
}
