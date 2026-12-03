//! TIE-inspired bidirectional type lattice, Union-Find type solver,
//! C-string restoration, and synthetic `struct_K` field offset grouping.

use std::collections::BTreeMap;

use hexveil_ir::abi::{StdlibTypeHint, lookup_stdlib_sig};
use hexveil_ir::{
    AbiProfile, BinKind, CallTarget, SsaFunc, SsaOp, Terminator, UnKind, ValueId, Width,
    compute_noreturn_set_from_va, summarize_callee,
};
use hexveil_loader::BinaryIndex;
use rustc_hash::{FxHashMap, FxHashSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignHint {
    Unknown,
    Signed,
    Unsigned,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pointee {
    Unknown,
    Void,
    Int(u32, SignHint),
    Struct(usize),
    CStr,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TypeLat {
    Top,
    Void,
    Bool,
    Int(u32, SignHint),
    Ptr(Pointee),
    CStr,
    FuncPtr,
    Bottom,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StructField {
    pub offset: u64,
    pub name: String,
    pub c_type: String,
    pub elem_bits: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StructDef {
    pub id: usize,
    pub name: String,
    pub fields: Vec<StructField>,
}

#[derive(Clone, Debug)]
pub struct TypeEnv {
    pub value_types: Vec<TypeLat>,
    pub param_types: Vec<TypeLat>,
    pub ret_type: TypeLat,
    pub structs: Vec<StructDef>,
    pub value_struct_id: FxHashMap<ValueId, usize>,
    uf: UnionFind,
    array_roots: FxHashSet<usize>,
}

#[derive(Clone, Debug)]
struct UnionFind {
    parent: Vec<usize>,
    lat: Vec<TypeLat>,
}

impl UnionFind {
    fn new(n: usize) -> Self {
        Self {
            parent: (0..n).collect(),
            lat: vec![TypeLat::Top; n],
        }
    }

    fn find(&mut self, mut x: usize) -> usize {
        if x >= self.parent.len() {
            return x;
        }
        while self.parent[x] != x {
            let p = self.parent[x];
            self.parent[x] = self.parent[p];
            x = p;
        }
        x
    }

    fn find_ro(&self, mut x: usize) -> usize {
        if x >= self.parent.len() {
            return x;
        }
        while self.parent[x] != x {
            x = self.parent[x];
        }
        x
    }

    fn constrain(&mut self, x: usize, ty: TypeLat) {
        if x >= self.parent.len() {
            return;
        }
        let r = self.find(x);
        self.lat[r] = meet_type(&self.lat[r], &ty);
    }

    fn unify(&mut self, a: usize, b: usize) {
        if a >= self.parent.len() || b >= self.parent.len() {
            return;
        }
        let ra = self.find(a);
        let rb = self.find(b);
        if ra == rb {
            return;
        }
        let merged = meet_type(&self.lat[ra], &self.lat[rb]);
        self.parent[rb] = ra;
        self.lat[ra] = merged;
    }

    fn get(&mut self, x: usize) -> &TypeLat {
        let r = self.find(x);
        &self.lat[r]
    }
}

fn meet_sign(a: SignHint, b: SignHint) -> SignHint {
    match (a, b) {
        (SignHint::Unknown, x) | (x, SignHint::Unknown) => x,
        (SignHint::Signed, SignHint::Signed) => SignHint::Signed,
        (SignHint::Unsigned, SignHint::Unsigned) => SignHint::Unsigned,
        // Preserve Signed over conflicting Unsigned bounds-check guards when both appear.
        (SignHint::Signed, SignHint::Unsigned) | (SignHint::Unsigned, SignHint::Signed) => {
            SignHint::Signed
        }
    }
}

fn meet_pointee(a: &Pointee, b: &Pointee) -> Pointee {
    match (a, b) {
        (Pointee::Unknown, x) | (x, Pointee::Unknown) => x.clone(),
        (Pointee::Void, Pointee::Int(bits, sign)) | (Pointee::Int(bits, sign), Pointee::Void) => {
            Pointee::Int(*bits, *sign)
        }
        (Pointee::Void, Pointee::Struct(id)) | (Pointee::Struct(id), Pointee::Void) => {
            Pointee::Struct(*id)
        }
        (Pointee::Void, Pointee::CStr) | (Pointee::CStr, Pointee::Void) => Pointee::CStr,
        (Pointee::Void, Pointee::Void) => Pointee::Void,
        (Pointee::Struct(id), _) | (_, Pointee::Struct(id)) => Pointee::Struct(*id),
        (Pointee::CStr, Pointee::CStr) => Pointee::CStr,
        (Pointee::Int(b1, s1), Pointee::Int(b2, s2)) => {
            // Prefer narrowest specific element width only when compatible, else keep first width
            // unless unknown.
            let bits = if *b1 == 0 {
                *b2
            } else if *b2 == 0 || (*b1 == 8 && *b2 >= 32) {
                *b1
            } else {
                *b1.min(b2)
            };
            Pointee::Int(bits, meet_sign(*s1, *s2))
        }
        _ => Pointee::Void,
    }
}

fn meet_type(a: &TypeLat, b: &TypeLat) -> TypeLat {
    match (a, b) {
        (TypeLat::Top, x) | (x, TypeLat::Top) => x.clone(),
        (TypeLat::Bottom, _) | (_, TypeLat::Bottom) => TypeLat::Bottom,
        (TypeLat::Void, x) | (x, TypeLat::Void) => x.clone(),
        (TypeLat::CStr, TypeLat::CStr) => TypeLat::CStr,
        (TypeLat::CStr, TypeLat::Ptr(p)) | (TypeLat::Ptr(p), TypeLat::CStr) => {
            if matches!(p, Pointee::Unknown | Pointee::Void | Pointee::Int(8, _)) {
                TypeLat::CStr
            } else {
                TypeLat::Ptr(p.clone())
            }
        }
        (TypeLat::CStr, TypeLat::Int(64, _)) | (TypeLat::Int(64, _), TypeLat::CStr) => {
            TypeLat::CStr
        }
        (TypeLat::Ptr(p), TypeLat::Int(_, SignHint::Unknown))
        | (TypeLat::Int(_, SignHint::Unknown), TypeLat::Ptr(p)) => TypeLat::Ptr(p.clone()),
        (TypeLat::Ptr(p), TypeLat::Int(64, _)) | (TypeLat::Int(64, _), TypeLat::Ptr(p)) => {
            TypeLat::Ptr(p.clone())
        }
        (TypeLat::FuncPtr, TypeLat::FuncPtr) => TypeLat::FuncPtr,
        (TypeLat::FuncPtr, TypeLat::Ptr(_)) | (TypeLat::Ptr(_), TypeLat::FuncPtr) => {
            TypeLat::FuncPtr
        }
        (TypeLat::Ptr(pa), TypeLat::Ptr(pb)) => TypeLat::Ptr(meet_pointee(pa, pb)),
        (TypeLat::Bool, TypeLat::Bool) => TypeLat::Bool,
        (TypeLat::Bool, TypeLat::Int(b, _)) | (TypeLat::Int(b, _), TypeLat::Bool) => {
            if *b == 8 {
                TypeLat::Bool
            } else {
                TypeLat::Int(*b, SignHint::Signed)
            }
        }
        (TypeLat::Int(b1, s1), TypeLat::Int(b2, s2)) => {
            let bits = match (*b1, *b2) {
                (64, x) | (x, 64) if x < 64 => x,
                _ => (*b1).min(*b2),
            };
            TypeLat::Int(bits, meet_sign(*s1, *s2))
        }
        _ => TypeLat::Bottom,
    }
}

pub fn int_c_str(bits: u32, sign: SignHint) -> String {
    match (bits, sign) {
        (8, SignHint::Unsigned) => "uint8_t".to_string(),
        (8, _) => "int8_t".to_string(),
        (16, SignHint::Unsigned) => "uint16_t".to_string(),
        (16, _) => "int16_t".to_string(),
        (32, SignHint::Unsigned) => "uint32_t".to_string(),
        (32, _) => "int32_t".to_string(),
        (64 | 128, SignHint::Unsigned) => "uint64_t".to_string(),
        (64 | 128, _) => "int64_t".to_string(),
        _ => "int32_t".to_string(),
    }
}

pub fn type_lat_to_c(ty: &TypeLat, structs: &[StructDef]) -> String {
    match ty {
        TypeLat::Void => "void".to_string(),
        TypeLat::Bool => "int32_t".to_string(),
        TypeLat::CStr => "const char *".to_string(),
        TypeLat::FuncPtr => "void *".to_string(),
        TypeLat::Ptr(pointee) => match pointee {
            Pointee::Unknown | Pointee::Void => "void *".to_string(),
            Pointee::Int(b, s) => format!("{} *", int_c_str(*b, *s)),
            Pointee::Struct(sid) => structs
                .get(*sid)
                .map_or_else(|| "void *".to_string(), |s| format!("struct {} *", s.name)),
            Pointee::CStr => "const char **".to_string(),
        },
        TypeLat::Int(bits, sign) => int_c_str(*bits, *sign),
        TypeLat::Top | TypeLat::Bottom => "int32_t".to_string(),
    }
}

/// Returns `Some(s)` if `va` points to a plausible C string rather than a small
/// integer lookup table (e.g. `[101, 0, 0, 0]` reading as `"e"` in `__const`/`.rodata`).
pub(crate) fn is_likely_cstring(index: &BinaryIndex, va: u64) -> Option<String> {
    let s = index.read_cstring_at_va(va)?;
    let in_cstring_sec = index.sections.iter().any(|sec| {
        let end = sec
            .va
            .saturating_add(sec.virtual_size.max(sec.file_size as u64));
        va >= sec.va
            && va < end
            && (sec.name.contains("cstring")
                || sec.name.contains(".rodata.str")
                || sec.name.contains("str1"))
    });
    if in_cstring_sec || s.len() >= 2 {
        Some(s)
    } else {
        None
    }
}

impl TypeEnv {
    /// Runs TIE-inspired bidirectional type inference and Union-Find solving over `ssa`.
    pub fn infer(ssa: &SsaFunc, index: &BinaryIndex) -> Self {
        let n = ssa.values.len();
        let mut uf = UnionFind::new(n);
        let abi = AbiProfile::for_binary(ssa.arch, ssa.format);
        let noreturn_set = compute_noreturn_set_from_va(index, ssa.start_va);
        let mut callee_cache: FxHashMap<u64, Option<hexveil_ir::CalleeSummary>> =
            FxHashMap::default();

        // 1. Seed initial local constraints from every SSA operation.
        for vd in &ssa.values {
            let bits = vd.width.bits().clamp(8, 64);
            match &vd.op {
                SsaOp::GlobalAddr(va) => {
                    if is_likely_cstring(index, *va).is_some() {
                        uf.constrain(vd.id.0 as usize, TypeLat::CStr);
                    } else if index.function_by_va(*va).is_some() {
                        uf.constrain(vd.id.0 as usize, TypeLat::FuncPtr);
                    } else {
                        uf.constrain(vd.id.0 as usize, TypeLat::Ptr(Pointee::Unknown));
                    }
                }
                SsaOp::Const(va, _) if *va > 0x1000 && is_likely_cstring(index, *va).is_some() => {
                    uf.constrain(vd.id.0 as usize, TypeLat::CStr);
                }
                SsaOp::Const(_, _) => {
                    uf.constrain(vd.id.0 as usize, TypeLat::Int(bits, SignHint::Unknown));
                }
                SsaOp::StackAddr(_) => {
                    uf.constrain(
                        vd.id.0 as usize,
                        TypeLat::Ptr(Pointee::Int(32, SignHint::Signed)),
                    );
                }
                SsaOp::Cmp { .. } | SsaOp::FlagCond { .. } => {
                    uf.constrain(vd.id.0 as usize, TypeLat::Bool);
                }
                SsaOp::BinOp {
                    kind: BinKind::SDiv | BinKind::SRem | BinKind::Ashr,
                    ..
                }
                | SsaOp::UnaryOp {
                    kind: UnKind::Sext, ..
                } => {
                    uf.constrain(vd.id.0 as usize, TypeLat::Int(bits, SignHint::Signed));
                }
                SsaOp::BinOp {
                    kind: BinKind::UDiv | BinKind::URem | BinKind::Lshr,
                    ..
                } => {
                    uf.constrain(vd.id.0 as usize, TypeLat::Int(bits, SignHint::Unsigned));
                }
                SsaOp::Param(_) => {
                    // Canonical GP params start at Top / Int(32|64, Unknown) so 32-bit uses narrow them.
                    uf.constrain(vd.id.0 as usize, TypeLat::Top);
                }
                SsaOp::Copy(inner) => {
                    uf.unify(vd.id.0 as usize, ssa.resolve(*inner).0 as usize);
                }
                _ => {
                    uf.constrain(vd.id.0 as usize, TypeLat::Int(bits, SignHint::Unknown));
                }
            }
        }

        // 2. Detect pointer array induction / dynamic scaling roots so synthetic struct inference
        //    never mistakes loops over `int32_t *` (e.g. `sum_array`, `alloc_helper`) for structs.
        let mut array_roots = FxHashSet::default();
        for vd in &ssa.values {
            if !ssa.live_values.contains(&vd.id) {
                continue;
            }
            if let SsaOp::BinOp {
                kind: BinKind::Add | BinKind::Sub,
                lhs,
                rhs,
                ..
            } = vd.op
            {
                let l = ssa.resolve(lhs);
                let r = ssa.resolve(rhs);
                if !matches!(ssa.values[r.0 as usize].op, SsaOp::Const(_, _)) {
                    mark_ptr_chain_root(ssa, l, &mut uf, &mut array_roots);
                }
            }
        }

        // 3. Fixed-point bidirectional constraint solving.
        for _ in 0..4 {
            for vd in &ssa.values {
                if !ssa.live_values.contains(&vd.id) {
                    continue;
                }
                match &vd.op {
                    SsaOp::Copy(inner) => {
                        uf.unify(vd.id.0 as usize, ssa.resolve(*inner).0 as usize);
                    }
                    SsaOp::Cmp {
                        pred,
                        lhs,
                        rhs,
                        width,
                    } => {
                        let l = ssa.resolve(*lhs);
                        let r = ssa.resolve(*rhs);
                        let bits = width.bits().clamp(8, 64);
                        if pred.is_signed() {
                            constrain_scalar_use(ssa, &mut uf, l, bits, SignHint::Signed);
                            constrain_scalar_use(ssa, &mut uf, r, bits, SignHint::Signed);
                        } else if pred.is_unsigned() {
                            constrain_scalar_use(ssa, &mut uf, l, bits, SignHint::Unsigned);
                            constrain_scalar_use(ssa, &mut uf, r, bits, SignHint::Unsigned);
                        }
                    }
                    SsaOp::BitSlice { val, lsb: 0, width } => {
                        let inner = ssa.resolve(*val);
                        let w_bits = width.bits().clamp(8, 64);
                        if !matches!(uf.get(inner.0 as usize), TypeLat::Ptr(_) | TypeLat::CStr) {
                            uf.constrain(vd.id.0 as usize, TypeLat::Int(w_bits, SignHint::Unknown));
                            if let TypeLat::Int(_, sign) = uf.get(vd.id.0 as usize).clone()
                                && sign != SignHint::Unknown
                            {
                                constrain_scalar_use(ssa, &mut uf, inner, w_bits, sign);
                            }
                        }
                    }
                    SsaOp::UnaryOp { kind, val, width } => {
                        let inner = ssa.resolve(*val);
                        let w_bits = width.bits().clamp(8, 64);
                        if *kind == UnKind::Sext {
                            constrain_scalar_use(ssa, &mut uf, inner, 32, SignHint::Signed);
                            uf.constrain(vd.id.0 as usize, TypeLat::Int(w_bits, SignHint::Signed));
                        } else if *kind == UnKind::Zext
                            && matches!(
                                uf.get(inner.0 as usize),
                                TypeLat::Ptr(_) | TypeLat::CStr | TypeLat::FuncPtr
                            )
                        {
                            let ity = uf.get(inner.0 as usize).clone();
                            uf.constrain(vd.id.0 as usize, ity);
                        }
                    }
                    SsaOp::Select { t_val, f_val, .. } => {
                        let tr = ssa.resolve(*t_val);
                        let fr = ssa.resolve(*f_val);
                        if !matches!(ssa.values[tr.0 as usize].op, SsaOp::Const(0, _)) {
                            uf.unify(vd.id.0 as usize, tr.0 as usize);
                        }
                        if !matches!(ssa.values[fr.0 as usize].op, SsaOp::Const(0, _)) {
                            uf.unify(vd.id.0 as usize, fr.0 as usize);
                        }
                    }
                    SsaOp::Load { addr, width } => {
                        let a = ssa.resolve(*addr);
                        let elem_bits = width.bits().clamp(8, 64);
                        propagate_ptr_from_deref(
                            ssa,
                            &mut uf,
                            a,
                            elem_bits,
                            &mut array_roots,
                            false,
                        );
                    }
                    SsaOp::Store { addr, val, width } => {
                        let a = ssa.resolve(*addr);
                        let v = ssa.resolve(*val);
                        let elem_bits = width.bits().clamp(8, 64);
                        propagate_ptr_from_deref(
                            ssa,
                            &mut uf,
                            a,
                            elem_bits,
                            &mut array_roots,
                            true,
                        );
                        if let TypeLat::Int(_, sign) = uf.get(v.0 as usize).clone()
                            && sign != SignHint::Unknown
                        {
                            propagate_ptr_sign(ssa, &mut uf, a, elem_bits, sign);
                        }
                    }
                    SsaOp::Phi { incoming, .. } => {
                        for &(_, inc) in incoming {
                            let ir = ssa.resolve(inc);
                            if ir == vd.id
                                || matches!(
                                    ssa.values[ir.0 as usize].op,
                                    SsaOp::Undef | SsaOp::Const(0, _)
                                )
                            {
                                continue;
                            }
                            uf.unify(vd.id.0 as usize, ir.0 as usize);
                        }
                        if matches!(uf.get(vd.id.0 as usize), TypeLat::Ptr(_))
                            && incoming
                                .iter()
                                .any(|&(_, inc)| is_ptr_plus_const(ssa, inc, vd.id))
                        {
                            let r = uf.find(vd.id.0 as usize);
                            array_roots.insert(r);
                        }
                    }
                    SsaOp::BinOp {
                        kind,
                        lhs,
                        rhs,
                        width,
                    } => {
                        let l = ssa.resolve(*lhs);
                        let r = ssa.resolve(*rhs);
                        let lty = uf.get(l.0 as usize).clone();
                        let rty = uf.get(r.0 as usize).clone();
                        if matches!(kind, BinKind::Add | BinKind::Sub) {
                            if matches!(lty, TypeLat::Ptr(_) | TypeLat::CStr)
                                && !matches!(rty, TypeLat::Ptr(_) | TypeLat::CStr)
                            {
                                uf.unify(vd.id.0 as usize, l.0 as usize);
                                continue;
                            }
                            if matches!(rty, TypeLat::Ptr(_) | TypeLat::CStr)
                                && !matches!(lty, TypeLat::Ptr(_) | TypeLat::CStr)
                            {
                                uf.unify(vd.id.0 as usize, r.0 as usize);
                                continue;
                            }
                        }
                        if matches!(kind, BinKind::SDiv | BinKind::SRem | BinKind::Ashr) {
                            let b = width.bits().clamp(8, 64);
                            constrain_scalar_use(ssa, &mut uf, l, b, SignHint::Signed);
                            constrain_scalar_use(ssa, &mut uf, r, b, SignHint::Signed);
                        } else if matches!(kind, BinKind::UDiv | BinKind::URem | BinKind::Lshr) {
                            let b = width.bits().clamp(8, 64);
                            constrain_scalar_use(ssa, &mut uf, l, b, SignHint::Unsigned);
                            constrain_scalar_use(ssa, &mut uf, r, b, SignHint::Unsigned);
                        } else if let TypeLat::Int(_, s) = uf.get(vd.id.0 as usize).clone()
                            && s != SignHint::Unknown
                        {
                            let b = width.bits().clamp(8, 64);
                            constrain_scalar_use(ssa, &mut uf, l, b, s);
                            constrain_scalar_use(ssa, &mut uf, r, b, s);
                        }
                    }
                    SsaOp::Call { target, args, .. } => {
                        apply_call_type_constraints(
                            ssa,
                            index,
                            &abi,
                            &noreturn_set,
                            &mut callee_cache,
                            &mut uf,
                            vd.id,
                            target,
                            args,
                        );
                    }
                    _ => {}
                }
            }
        }

        // 4. Refine `array_roots` across final UF equivalence classes.
        let final_array_roots: FxHashSet<usize> =
            array_roots.iter().map(|&idx| uf.find(idx)).collect();

        // 5. Synthesize `struct struct_K` definitions for non-array pointer roots accessed
        //    at >= 2 distinct non-negative constant offsets.
        let mut accesses_by_root: BTreeMap<usize, BTreeMap<u64, (u32, SignHint)>> = BTreeMap::new();
        let mut root_has_stack_or_global: FxHashSet<usize> = FxHashSet::default();
        for vd in &ssa.values {
            let r = uf.find(vd.id.0 as usize);
            if matches!(vd.op, SsaOp::StackAddr(_) | SsaOp::GlobalAddr(_)) {
                root_has_stack_or_global.insert(r);
            }
        }

        for bb in &ssa.blocks {
            for &sid in &bb.stmts {
                let (addr, width, val_opt) = match ssa.values[sid.0 as usize].op {
                    SsaOp::Load { addr, width } => (addr, width, None),
                    SsaOp::Store { addr, val, width } => (addr, width, Some(val)),
                    _ => continue,
                };
                if let Some((base, off)) = peel_const_offset(ssa, addr)
                    && (0..4096).contains(&off)
                {
                    let br = uf.find(base.0 as usize);
                    if final_array_roots.contains(&br) || root_has_stack_or_global.contains(&br) {
                        continue;
                    }
                    if !matches!(uf.lat[br], TypeLat::Ptr(_)) {
                        continue;
                    }
                    let bits = width.bits().clamp(8, 64);
                    let mut sign = SignHint::Signed;
                    if let Some(val) = val_opt {
                        let vr = ssa.resolve(val);
                        if let TypeLat::Int(_, vs) = uf.get(vr.0 as usize)
                            && *vs != SignHint::Unknown
                        {
                            sign = *vs;
                        }
                    } else if let TypeLat::Int(_, ls) = uf.get(sid.0 as usize)
                        && *ls != SignHint::Unknown
                    {
                        sign = *ls;
                    }
                    accesses_by_root
                        .entry(br)
                        .or_default()
                        .entry(off as u64)
                        .and_modify(|cur| {
                            if bits > cur.0 {
                                cur.0 = bits;
                            }
                            cur.1 = meet_sign(cur.1, sign);
                        })
                        .or_insert((bits, sign));
                }
            }
        }

        let mut structs = Vec::new();
        let mut root_to_struct: FxHashMap<usize, usize> = FxHashMap::default();
        for (root, field_map) in accesses_by_root {
            if field_map.len() < 2 {
                continue;
            }
            let sid = structs.len();
            let fields = field_map
                .into_iter()
                .map(|(offset, (bits, sign))| StructField {
                    offset,
                    name: format!("field_{offset}"),
                    c_type: int_c_str(bits, sign),
                    elem_bits: bits,
                })
                .collect();
            structs.push(StructDef {
                id: sid,
                name: format!("struct_{sid}"),
                fields,
            });
            root_to_struct.insert(root, sid);
            uf.lat[root] = TypeLat::Ptr(Pointee::Struct(sid));
        }

        let mut value_types = Vec::with_capacity(n);
        let mut value_struct_id = FxHashMap::default();
        for i in 0..n {
            let root = uf.find(i);
            let ty = normalize_final_type(&uf.lat[root], &ssa.values[i].op);
            if let Some(&sid) = root_to_struct.get(&root) {
                value_struct_id.insert(ValueId(i as u32), sid);
            }
            value_types.push(ty);
        }

        let n_params = ssa.max_param_used.map_or(0, |m| m as usize + 1);
        let mut param_types = vec![TypeLat::Int(32, SignHint::Signed); n_params];
        for vd in &ssa.values {
            if let SsaOp::Param(p) = vd.op
                && (p as usize) < n_params
            {
                let inferred = &value_types[vd.id.0 as usize];
                param_types[p as usize] = finalize_param_type(ssa, vd.id, inferred);
            }
        }

        let ret_type = if !ssa.has_return_value {
            TypeLat::Void
        } else {
            let mut rty = TypeLat::Int(32, SignHint::Signed);
            for bb in &ssa.blocks {
                if let Terminator::Ret(Some(rv)) = bb.term {
                    let r = ssa.resolve(rv);
                    let t = &value_types[r.0 as usize];
                    match t {
                        TypeLat::Ptr(_) | TypeLat::CStr | TypeLat::FuncPtr => {
                            rty = t.clone();
                            break;
                        }
                        TypeLat::Int(b, SignHint::Unsigned) => {
                            rty = TypeLat::Int((*b).max(32), SignHint::Unsigned);
                        }
                        TypeLat::Int(b, SignHint::Signed) if *b >= 64 => {
                            rty = TypeLat::Int(64, SignHint::Signed);
                        }
                        _ => {}
                    }
                }
            }
            rty
        };

        Self {
            value_types,
            param_types,
            ret_type,
            structs,
            value_struct_id,
            uf,
            array_roots: final_array_roots,
        }
    }

    /// Returns the pointee element size in bytes if `v` is a typed scalar pointer (`T *`).
    /// Returns `None` for structs, `void *`, `const char *`, and non-pointers.
    pub fn pointee_byte_size(&self, ssa: &SsaFunc, v: ValueId) -> Option<u64> {
        let r = ssa.resolve(v);
        match self.value_types.get(r.0 as usize)? {
            TypeLat::Ptr(Pointee::Int(bits, _)) => Some((*bits as u64 / 8).max(1)),
            TypeLat::Ptr(Pointee::CStr) => Some(8),
            _ => None,
        }
    }

    /// Returns the struct field definition if `addr` accesses a known synthetic struct field.
    pub fn field_at(&self, ssa: &SsaFunc, base: ValueId, byte_off: i64) -> Option<&StructField> {
        if byte_off < 0 {
            return None;
        }
        let r = ssa.resolve(base);
        let sid = self.value_struct_id.get(&r).copied().or_else(|| {
            match &self.value_types[r.0 as usize] {
                TypeLat::Ptr(Pointee::Struct(s)) => Some(*s),
                _ => None,
            }
        })?;
        let def = self.structs.get(sid)?;
        def.fields.iter().find(|f| f.offset == byte_off as u64)
    }

    pub fn c_type_str(&self, v: ValueId) -> String {
        let idx = v.0 as usize;
        if idx >= self.value_types.len() {
            return "int32_t".to_string();
        }
        let ty = &self.value_types[idx];
        match ty {
            TypeLat::Top | TypeLat::Bottom | TypeLat::Void => "int32_t".to_string(),
            TypeLat::Int(b, SignHint::Unknown) => {
                let nb = if *b == 64 { 32 } else { *b };
                int_c_str(nb, SignHint::Signed)
            }
            other => type_lat_to_c(other, &self.structs),
        }
    }

    pub fn is_array_root(&self, v: ValueId) -> bool {
        let r = self.uf.find_ro(v.0 as usize);
        self.array_roots.contains(&r)
    }
}

fn peel_const_offset(ssa: &SsaFunc, mut addr: ValueId) -> Option<(ValueId, i64)> {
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
    Some((addr, acc))
}

fn sign_ext_i64(v: u64, bits: u32) -> i64 {
    if bits >= 64 {
        v as i64
    } else {
        let shift = 64 - bits;
        ((v << shift) as i64) >> shift
    }
}

fn is_ptr_plus_const(ssa: &SsaFunc, val: ValueId, target_phi: ValueId) -> bool {
    let r = ssa.resolve(val);
    if let SsaOp::BinOp {
        kind: BinKind::Add | BinKind::Sub,
        lhs,
        rhs,
        ..
    } = ssa.values[r.0 as usize].op
    {
        return ssa.resolve(lhs) == target_phi
            && matches!(
                ssa.values[ssa.resolve(rhs).0 as usize].op,
                SsaOp::Const(_, _)
            );
    }
    false
}

fn mark_ptr_chain_root(
    ssa: &SsaFunc,
    base: ValueId,
    uf: &mut UnionFind,
    array_roots: &mut FxHashSet<usize>,
) {
    let mut stack = vec![base];
    let mut seen = FxHashSet::default();
    while let Some(cur) = stack.pop() {
        let r = ssa.resolve(cur);
        if !seen.insert(r) {
            continue;
        }
        array_roots.insert(uf.find(r.0 as usize));
        match &ssa.values[r.0 as usize].op {
            SsaOp::BinOp {
                kind: BinKind::Add | BinKind::Sub,
                lhs,
                rhs,
                ..
            } => {
                let lr = ssa.resolve(*lhs);
                let rr = ssa.resolve(*rhs);
                if matches!(
                    ssa.values[lr.0 as usize].op,
                    SsaOp::BinOp {
                        kind: BinKind::Mul | BinKind::Shl,
                        ..
                    }
                ) {
                    stack.push(rr);
                } else {
                    stack.push(lr);
                }
            }
            SsaOp::Phi { incoming, .. } => {
                for &(_, inc) in incoming {
                    stack.push(inc);
                }
            }
            _ => {}
        }
    }
}

fn constrain_scalar_use(ssa: &SsaFunc, uf: &mut UnionFind, v: ValueId, bits: u32, sign: SignHint) {
    let r = ssa.resolve(v);
    if !matches!(
        uf.get(r.0 as usize),
        TypeLat::Ptr(_) | TypeLat::CStr | TypeLat::FuncPtr
    ) {
        uf.constrain(r.0 as usize, TypeLat::Int(bits, sign));
    }
    match &ssa.values[r.0 as usize].op {
        SsaOp::BitSlice { val, lsb: 0, .. }
        | SsaOp::UnaryOp {
            kind: UnKind::Zext | UnKind::Sext | UnKind::Trunc,
            val,
            ..
        } => {
            let inner = ssa.resolve(*val);
            if !matches!(
                uf.get(inner.0 as usize),
                TypeLat::Ptr(_) | TypeLat::CStr | TypeLat::FuncPtr
            ) {
                let adj_bits = if bits < 32
                    && matches!(
                        ssa.values[inner.0 as usize].op,
                        SsaOp::Param(_) | SsaOp::Phi { .. }
                    ) {
                    32
                } else {
                    bits
                };
                uf.constrain(inner.0 as usize, TypeLat::Int(adj_bits, sign));
            }
        }
        _ => {}
    }
}

fn propagate_ptr_from_deref(
    ssa: &SsaFunc,
    uf: &mut UnionFind,
    addr: ValueId,
    elem_bits: u32,
    array_roots: &mut FxHashSet<usize>,
    is_store: bool,
) {
    let _ = is_store;
    let mut stack = vec![addr];
    let mut seen = FxHashSet::default();
    while let Some(cur) = stack.pop() {
        let r = ssa.resolve(cur);
        if !seen.insert(r) {
            continue;
        }
        match &ssa.values[r.0 as usize].op {
            SsaOp::BinOp {
                kind: BinKind::Add | BinKind::Sub,
                lhs,
                rhs,
                ..
            } => {
                let l = ssa.resolve(*lhs);
                let rr = ssa.resolve(*rhs);
                let (ptr_side, idx_side) = if matches!(
                    ssa.values[l.0 as usize].op,
                    SsaOp::BinOp {
                        kind: BinKind::Mul | BinKind::Shl,
                        ..
                    }
                ) && matches!(
                    ssa.values[rr.0 as usize].op,
                    SsaOp::Param(_) | SsaOp::Call { .. } | SsaOp::Phi { .. } | SsaOp::StackAddr(_)
                ) {
                    (rr, l)
                } else {
                    (l, rr)
                };
                if !matches!(ssa.values[idx_side.0 as usize].op, SsaOp::Const(_, _)) {
                    array_roots.insert(uf.find(ptr_side.0 as usize));
                }
                stack.push(ptr_side);
            }
            SsaOp::Phi { incoming, .. } => {
                uf.constrain(
                    r.0 as usize,
                    TypeLat::Ptr(Pointee::Int(elem_bits, SignHint::Signed)),
                );
                if incoming
                    .iter()
                    .any(|&(_, inc)| is_ptr_plus_const(ssa, inc, r))
                {
                    array_roots.insert(uf.find(r.0 as usize));
                }
                for &(_, inc) in incoming {
                    if !matches!(
                        ssa.values[ssa.resolve(inc).0 as usize].op,
                        SsaOp::Undef | SsaOp::Const(0, _)
                    ) {
                        stack.push(inc);
                    }
                }
            }
            SsaOp::Param(_) | SsaOp::Call { .. } => {
                uf.constrain(
                    r.0 as usize,
                    TypeLat::Ptr(Pointee::Int(elem_bits, SignHint::Signed)),
                );
            }
            _ => {}
        }
    }
}

fn propagate_ptr_sign(
    ssa: &SsaFunc,
    uf: &mut UnionFind,
    addr: ValueId,
    elem_bits: u32,
    sign: SignHint,
) {
    if let Some((base, _)) = peel_const_offset(ssa, addr) {
        let br = ssa.resolve(base);
        if matches!(uf.get(br.0 as usize), TypeLat::Ptr(_)) {
            uf.constrain(br.0 as usize, TypeLat::Ptr(Pointee::Int(elem_bits, sign)));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_call_type_constraints(
    ssa: &SsaFunc,
    index: &BinaryIndex,
    abi: &AbiProfile,
    noreturn_set: &FxHashSet<u64>,
    callee_cache: &mut FxHashMap<u64, Option<hexveil_ir::CalleeSummary>>,
    uf: &mut UnionFind,
    call_id: ValueId,
    target: &CallTarget,
    args: &[ValueId],
) {
    let cname = match target {
        CallTarget::Named(n) => n.clone(),
        CallTarget::Direct(va) => index
            .function_by_va(*va)
            .map(|(fid, _)| index.raw_function_name(fid).to_string())
            .or_else(|| index.resolve_symbol(*va).map(|s| s.into_owned()))
            .unwrap_or_default(),
        CallTarget::Indirect => String::new(),
    };

    if let Some(sig) = lookup_stdlib_sig(&cname) {
        let hint_to_lat = |hint: StdlibTypeHint| -> TypeLat {
            match hint {
                StdlibTypeHint::Void => TypeLat::Void,
                StdlibTypeHint::Bool => TypeLat::Bool,
                StdlibTypeHint::Int32 => TypeLat::Int(32, SignHint::Signed),
                StdlibTypeHint::UInt32 => TypeLat::Int(32, SignHint::Unsigned),
                StdlibTypeHint::Int64 => TypeLat::Int(64, SignHint::Signed),
                StdlibTypeHint::UInt64 | StdlibTypeHint::SizeT => {
                    TypeLat::Int(64, SignHint::Unsigned)
                }
                StdlibTypeHint::CStr | StdlibTypeHint::PtrChar => TypeLat::CStr,
                StdlibTypeHint::PtrInt32 => TypeLat::Ptr(Pointee::Int(32, SignHint::Signed)),
                StdlibTypeHint::PtrVoid => TypeLat::Ptr(Pointee::Unknown),
            }
        };
        uf.constrain(call_id.0 as usize, hint_to_lat(sig.ret_type));

        for (i, &arg) in args.iter().enumerate() {
            let ar = ssa.resolve(arg);
            if let Some(&hint) = sig.arg_types.get(i) {
                uf.constrain(ar.0 as usize, hint_to_lat(hint));
            }
        }
        return;
    }

    if let CallTarget::Direct(va) = target
        && let Some(summary) = callee_cache
            .entry(*va)
            .or_insert_with(|| summarize_callee(index, *va, abi, noreturn_set))
            .as_ref()
    {
        if !summary.returns_value {
            uf.constrain(call_id.0 as usize, TypeLat::Void);
        } else {
            uf.constrain(call_id.0 as usize, TypeLat::Int(32, SignHint::Signed));
        }
        for &pidx in &summary.ptr_args {
            if let Some(&arg) = args.get(pidx) {
                let ar = ssa.resolve(arg);
                uf.constrain(ar.0 as usize, TypeLat::Ptr(Pointee::Unknown));
            }
        }
    }
}

fn normalize_final_type(ty: &TypeLat, op: &SsaOp) -> TypeLat {
    match ty {
        TypeLat::Top | TypeLat::Bottom => match op {
            SsaOp::GlobalAddr(_) => TypeLat::Ptr(Pointee::Void),
            SsaOp::StackAddr(_) => TypeLat::Ptr(Pointee::Int(32, SignHint::Signed)),
            _ => TypeLat::Int(32, SignHint::Signed),
        },
        TypeLat::Int(b, SignHint::Unknown) => {
            let nb = if *b == 64 { 32 } else { *b };
            TypeLat::Int(nb, SignHint::Signed)
        }
        TypeLat::Ptr(Pointee::Unknown) => TypeLat::Ptr(Pointee::Void),
        other => other.clone(),
    }
}

fn finalize_param_type(ssa: &SsaFunc, param_id: ValueId, inferred: &TypeLat) -> TypeLat {
    match inferred {
        TypeLat::Ptr(_) | TypeLat::CStr | TypeLat::FuncPtr => inferred.clone(),
        TypeLat::Bool | TypeLat::Void | TypeLat::Top | TypeLat::Bottom => {
            TypeLat::Int(32, SignHint::Signed)
        }
        TypeLat::Int(b, sign) => {
            // Check whether parameter is ever used as a genuine 64-bit integer outside sub-32 BitSlices.
            let used_as_64 = ssa.values.iter().any(|vd| {
                ssa.live_values.contains(&vd.id)
                    && matches!(
                        vd.op,
                        SsaOp::BinOp { lhs, rhs, width: Width::B64, .. }
                            if ssa.resolve(lhs) == param_id || ssa.resolve(rhs) == param_id
                    )
            });
            let nb = if (*b >= 64 && !used_as_64) || *b < 8 {
                32
            } else {
                *b
            };
            let ns = if *sign == SignHint::Unknown {
                SignHint::Signed
            } else {
                *sign
            };
            TypeLat::Int(nb, ns)
        }
    }
}

#[cfg(test)]
mod tests {
    use hexveil_ir::{LowExpr, LowFunc, LowInsn, LowInsnKind, lower_to_ssa};
    use hexveil_loader::{BinaryArch, BinaryFormat};

    use super::*;

    fn empty_index(arch: BinaryArch, format: BinaryFormat) -> BinaryIndex {
        let mut buf = vec![0u8; 0x3000];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[6] = 1;
        buf[16..18].copy_from_slice(&2u16.to_le_bytes());
        let mach: u16 = if arch == BinaryArch::Arm64 { 183 } else { 62 };
        buf[18..20].copy_from_slice(&mach.to_le_bytes());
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
        let _ = format;
        BinaryIndex::from_bytes(buf).expect("minimal elf")
    }

    #[test]
    fn test_tie_union_find_struct_vs_array_induction() {
        let index = empty_index(BinaryArch::Arm64, BinaryFormat::Elf);
        // Struct parameter accessed at +0 (B32) and +8 (B64) -> synthesizes struct_0!
        let low_struct = LowFunc {
            arch: BinaryArch::Arm64,
            format: BinaryFormat::Elf,
            name: "read_pair".to_string(),
            start_va: 0x401000,
            end_va: 0x401020,
            insns: vec![
                LowInsn {
                    addr: 0x401000,
                    kind: LowInsnKind::Assign {
                        dst: 8,
                        expr: LowExpr::Load(Box::new(LowExpr::Reg(0, Width::B64)), Width::B32),
                    },
                },
                LowInsn {
                    addr: 0x401004,
                    kind: LowInsnKind::Assign {
                        dst: 9,
                        expr: LowExpr::Load(
                            Box::new(LowExpr::BinOp(
                                BinKind::Add,
                                Box::new(LowExpr::Reg(0, Width::B64)),
                                Box::new(LowExpr::Const(8, Width::B64)),
                                Width::B64,
                            )),
                            Width::B64,
                        ),
                    },
                },
                LowInsn {
                    addr: 0x401008,
                    kind: LowInsnKind::Assign {
                        dst: 0,
                        expr: LowExpr::BinOp(
                            BinKind::Add,
                            Box::new(LowExpr::UnaryOp(
                                UnKind::Sext,
                                Box::new(LowExpr::Reg(8, Width::B32)),
                                Width::B64,
                            )),
                            Box::new(LowExpr::Reg(9, Width::B64)),
                            Width::B64,
                        ),
                    },
                },
                LowInsn {
                    addr: 0x40100c,
                    kind: LowInsnKind::Ret,
                },
            ],
        };
        let ssa_s = lower_to_ssa(low_struct, &index);
        let env_s = TypeEnv::infer(&ssa_s, &index);
        assert_eq!(env_s.structs.len(), 1);
        assert_eq!(env_s.structs[0].fields.len(), 2);
        assert_eq!(env_s.structs[0].fields[0].offset, 0);
        assert_eq!(env_s.structs[0].fields[1].offset, 8);

        // Pointer incremented inside a loop (`p += 16`) must stay `int32_t *`, NEVER struct_0:
        let low_arr = LowFunc {
            arch: BinaryArch::Arm64,
            format: BinaryFormat::Elf,
            name: "walk_arr".to_string(),
            start_va: 0x401000,
            end_va: 0x401020,
            insns: vec![
                LowInsn {
                    addr: 0x401000,
                    kind: LowInsnKind::Assign {
                        dst: 8,
                        expr: LowExpr::Load(
                            Box::new(LowExpr::BinOp(
                                BinKind::Add,
                                Box::new(LowExpr::Reg(0, Width::B64)),
                                Box::new(LowExpr::Const(4, Width::B64)),
                                Width::B64,
                            )),
                            Width::B32,
                        ),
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
                    kind: LowInsnKind::SetFlags(hexveil_ir::LowFlagOp::Sub {
                        lhs: Box::new(LowExpr::Reg(1, Width::B32)),
                        rhs: Box::new(LowExpr::Const(0, Width::B32)),
                        width: Width::B32,
                        res_reg: None,
                    }),
                },
                LowInsn {
                    addr: 0x40100c,
                    kind: LowInsnKind::BranchCond {
                        cond: hexveil_ir::LowCond::Flag(hexveil_ir::CmpPred::Ne),
                        target: 0x401000,
                    },
                },
                LowInsn {
                    addr: 0x401010,
                    kind: LowInsnKind::Assign {
                        dst: 0,
                        expr: LowExpr::Reg(8, Width::B32),
                    },
                },
                LowInsn {
                    addr: 0x401014,
                    kind: LowInsnKind::Ret,
                },
            ],
        };
        let ssa_a = lower_to_ssa(low_arr, &index);
        let env_a = TypeEnv::infer(&ssa_a, &index);
        assert!(
            env_a.structs.is_empty(),
            "loop-induction array pointer must not synthesize struct"
        );
        assert!(matches!(
            env_a.param_types.first(),
            Some(TypeLat::Ptr(Pointee::Int(32, SignHint::Signed)))
        ));
    }
}
