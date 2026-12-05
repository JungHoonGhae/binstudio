//! TIE-inspired bidirectional type lattice, Union-Find type solver,
//! C-string restoration, and synthetic `struct_K` field offset grouping.

use std::collections::BTreeMap;

use binstudio_ir::abi::{StdlibTypeHint, lookup_stdlib_sig};
use binstudio_ir::{
    AbiProfile, BinKind, CallTarget, SsaFunc, SsaOp, Terminator, UnKind, ValueId, Width,
    compute_noreturn_set_from_va, summarize_callee,
};
use binstudio_loader::BinaryIndex;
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
    Float(u32),
    Struct(usize),
    CStr,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TypeLat {
    Top,
    Void,
    Bool,
    Int(u32, SignHint),
    Float(u32),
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
        (Pointee::Void, Pointee::Float(bits)) | (Pointee::Float(bits), Pointee::Void) => {
            Pointee::Float(*bits)
        }
        (Pointee::Void, Pointee::Struct(id)) | (Pointee::Struct(id), Pointee::Void) => {
            Pointee::Struct(*id)
        }
        (Pointee::Void, Pointee::CStr) | (Pointee::CStr, Pointee::Void) => Pointee::CStr,
        (Pointee::Void, Pointee::Void) => Pointee::Void,
        (Pointee::Struct(id), _) | (_, Pointee::Struct(id)) => Pointee::Struct(*id),
        (Pointee::CStr, Pointee::CStr) => Pointee::CStr,
        (Pointee::Float(b1), Pointee::Float(b2)) => Pointee::Float((*b1).min(*b2)),
        (Pointee::Float(b), Pointee::Int(..)) | (Pointee::Int(..), Pointee::Float(b)) => {
            Pointee::Float(*b)
        }
        (Pointee::Int(b1, s1), Pointee::Int(b2, s2)) => {
            // Prefer narrowest specific element width only when compatible, else keep first width
            // unless unknown.
            let bits = if *b1 == 0 {
                *b2
            } else if *b2 == 0 || (*b1 == 8 && *b2 >= 32) {
                *b1
            } else {
                (*b1).min(*b2)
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
        (TypeLat::CStr, TypeLat::Int(64, _))
        | (TypeLat::Int(64, _), TypeLat::CStr)
        | (TypeLat::CStr, TypeLat::Int(_, SignHint::Unknown))
        | (TypeLat::Int(_, SignHint::Unknown), TypeLat::CStr) => TypeLat::CStr,
        (TypeLat::Ptr(p), TypeLat::Int(_, SignHint::Unknown))
        | (TypeLat::Int(_, SignHint::Unknown), TypeLat::Ptr(p)) => TypeLat::Ptr(p.clone()),
        (TypeLat::Ptr(p), TypeLat::Int(64, _)) | (TypeLat::Int(64, _), TypeLat::Ptr(p)) => {
            TypeLat::Ptr(p.clone())
        }
        (TypeLat::FuncPtr, TypeLat::FuncPtr) => TypeLat::FuncPtr,
        (TypeLat::FuncPtr, TypeLat::Int(64, _) | TypeLat::Int(_, SignHint::Unknown))
        | (TypeLat::Int(64, _) | TypeLat::Int(_, SignHint::Unknown), TypeLat::FuncPtr) => {
            TypeLat::FuncPtr
        }
        (TypeLat::FuncPtr, TypeLat::Ptr(_)) | (TypeLat::Ptr(_), TypeLat::FuncPtr) => {
            TypeLat::FuncPtr
        }
        (TypeLat::Ptr(pa), TypeLat::Ptr(pb)) => TypeLat::Ptr(meet_pointee(pa, pb)),
        (TypeLat::Float(b1), TypeLat::Float(b2)) => TypeLat::Float((*b1).min(*b2)),
        (TypeLat::Float(b), TypeLat::Int(..))
        | (TypeLat::Int(..), TypeLat::Float(b))
        | (TypeLat::Float(b), TypeLat::Bool)
        | (TypeLat::Bool, TypeLat::Float(b)) => TypeLat::Float(*b),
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
        TypeLat::Float(bits) => {
            if *bits <= 32 {
                "float".to_string()
            } else {
                "double".to_string()
            }
        }
        TypeLat::Ptr(pointee) => match pointee {
            Pointee::Unknown | Pointee::Void => "void *".to_string(),
            Pointee::Int(b, s) => format!("{} *", int_c_str(*b, *s)),
            Pointee::Float(b) => {
                if *b <= 32 {
                    "float *".to_string()
                } else {
                    "double *".to_string()
                }
            }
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
                || sec.name == "__objc_methname"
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
        let mut callee_cache: FxHashMap<u64, Option<binstudio_ir::CalleeSummary>> =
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
                SsaOp::Call {
                    callee: Some(c), ..
                } => {
                    uf.constrain(ssa.resolve(*c).0 as usize, TypeLat::FuncPtr);
                }
                SsaOp::Cmp { .. } | SsaOp::FlagCond { .. } => {
                    uf.constrain(vd.id.0 as usize, TypeLat::Bool);
                }
                SsaOp::BinOp {
                    kind: BinKind::SDiv | BinKind::SRem | BinKind::Ashr | BinKind::SMulHi,
                    ..
                }
                | SsaOp::UnaryOp {
                    kind: UnKind::Sext | UnKind::FloatToInt,
                    ..
                } => {
                    uf.constrain(vd.id.0 as usize, TypeLat::Int(bits, SignHint::Signed));
                }
                SsaOp::BinOp {
                    kind: BinKind::UDiv | BinKind::URem | BinKind::Lshr | BinKind::UMulHi,
                    ..
                }
                | SsaOp::UnaryOp {
                    kind: UnKind::FloatToUint | UnKind::Popcount,
                    ..
                } => {
                    uf.constrain(vd.id.0 as usize, TypeLat::Int(bits, SignHint::Unsigned));
                }
                SsaOp::BinOp {
                    kind: BinKind::FAdd | BinKind::FSub | BinKind::FMul | BinKind::FDiv,
                    ..
                }
                | SsaOp::UnaryOp {
                    kind:
                        UnKind::FNeg
                        | UnKind::FAbs
                        | UnKind::IntToFloat
                        | UnKind::UintToFloat
                        | UnKind::FloatCast,
                    ..
                } => {
                    let fb = if bits <= 32 { 32 } else { 64 };
                    uf.constrain(vd.id.0 as usize, TypeLat::Float(fb));
                }
                SsaOp::FpParam(_) => {
                    uf.constrain(vd.id.0 as usize, TypeLat::Float(64));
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

        // 1b. Precompute GP params used in explicitly narrow (32-bit/sext/sub-64 slice) operations
        //     in a single O(V) pass so `ptr_likelihood_score` is O(1) on Param nodes.
        let mut narrow_int_params: FxHashSet<ValueId> = FxHashSet::default();
        let mut mark_if_param = |val: ValueId| {
            let r = ssa.resolve(val);
            if matches!(ssa.values[r.0 as usize].op, SsaOp::Param(_)) {
                narrow_int_params.insert(r);
            }
        };
        for vd in &ssa.values {
            if !ssa.live_values.contains(&vd.id) {
                continue;
            }
            match vd.op {
                SsaOp::BitSlice { val, lsb: 0, width } if width.bits() < 64 => {
                    mark_if_param(val);
                }
                SsaOp::UnaryOp {
                    kind: UnKind::Sext,
                    val,
                    ..
                } => {
                    mark_if_param(val);
                }
                SsaOp::BinOp {
                    lhs,
                    rhs,
                    width: Width::B32,
                    ..
                }
                | SsaOp::Cmp {
                    lhs,
                    rhs,
                    width: Width::B32,
                    ..
                } => {
                    mark_if_param(lhs);
                    mark_if_param(rhs);
                }
                _ => {}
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
                    let base = if matches!(
                        vd.op,
                        SsaOp::BinOp {
                            kind: BinKind::Add,
                            ..
                        }
                    ) && ptr_likelihood_score(ssa, &uf, &narrow_int_params, r, 0)
                        > ptr_likelihood_score(ssa, &uf, &narrow_int_params, l, 0)
                    {
                        r
                    } else {
                        l
                    };
                    if ptr_likelihood_score(ssa, &uf, &narrow_int_params, base, 0) >= 0 {
                        mark_ptr_chain_root(
                            ssa,
                            base,
                            &narrow_int_params,
                            &mut uf,
                            &mut array_roots,
                        );
                    }
                }
            }
        }

        // 3. Fixed-point bidirectional constraint solving.
        for iter in 0..4 {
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
                        let l_fp = match uf.get(l.0 as usize) {
                            TypeLat::Float(fb) => Some(*fb),
                            _ => None,
                        };
                        let r_fp = match uf.get(r.0 as usize) {
                            TypeLat::Float(fb) => Some(*fb),
                            _ => None,
                        };
                        if let Some(fb) = l_fp.or(r_fp) {
                            uf.constrain(l.0 as usize, TypeLat::Float(fb));
                            uf.constrain(r.0 as usize, TypeLat::Float(fb));
                        } else {
                            let bits = width.bits().clamp(8, 64);
                            if pred.is_signed() {
                                constrain_scalar_use(ssa, &mut uf, l, bits, SignHint::Signed);
                                constrain_scalar_use(ssa, &mut uf, r, bits, SignHint::Signed);
                            } else if pred.is_unsigned() {
                                constrain_scalar_use(ssa, &mut uf, l, bits, SignHint::Unsigned);
                                constrain_scalar_use(ssa, &mut uf, r, bits, SignHint::Unsigned);
                            }
                        }
                    }
                    SsaOp::BitSlice { val, lsb: 0, width } => {
                        let inner = ssa.resolve(*val);
                        let w_bits = width.bits().clamp(8, 64);
                        if let TypeLat::Float(_) = uf.get(inner.0 as usize).clone() {
                            let fb = if w_bits <= 32 { 32 } else { 64 };
                            uf.constrain(vd.id.0 as usize, TypeLat::Float(fb));
                            if w_bits == 32 || w_bits == 64 {
                                uf.constrain(inner.0 as usize, TypeLat::Float(fb));
                            }
                        } else if !matches!(
                            uf.get(inner.0 as usize),
                            TypeLat::Ptr(_) | TypeLat::CStr | TypeLat::FuncPtr
                        ) {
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
                        } else if matches!(kind, UnKind::FNeg | UnKind::FAbs) {
                            let fb = if w_bits <= 32 { 32 } else { 64 };
                            uf.constrain(vd.id.0 as usize, TypeLat::Float(fb));
                            uf.constrain(inner.0 as usize, TypeLat::Float(fb));
                        } else if matches!(
                            kind,
                            UnKind::FloatToInt | UnKind::FloatToUint | UnKind::FloatCast
                        ) {
                            let src_fb = match ssa.values[inner.0 as usize].width {
                                Width::B32 => 32,
                                _ => 64,
                            };
                            uf.constrain(inner.0 as usize, TypeLat::Float(src_fb));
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
                        if let TypeLat::Float(fb) = uf.get(vd.id.0 as usize).clone() {
                            propagate_ptr_from_deref_pointee(
                                ssa,
                                &narrow_int_params,
                                &mut uf,
                                a,
                                Pointee::Float(fb),
                                &mut array_roots,
                            );
                        } else {
                            propagate_ptr_from_deref(
                                ssa,
                                &narrow_int_params,
                                &mut uf,
                                a,
                                elem_bits,
                                &mut array_roots,
                                false,
                            );
                        }
                    }
                    SsaOp::Store { addr, val, width } => {
                        let a = ssa.resolve(*addr);
                        let v = ssa.resolve(*val);
                        let elem_bits = width.bits().clamp(8, 64);
                        if let TypeLat::Float(fb) = uf.get(v.0 as usize).clone() {
                            propagate_ptr_from_deref_pointee(
                                ssa,
                                &narrow_int_params,
                                &mut uf,
                                a,
                                Pointee::Float(fb),
                                &mut array_roots,
                            );
                            if let Some((base, _)) = peel_const_offset(ssa, a) {
                                let br = ssa.resolve(base);
                                if matches!(uf.get(br.0 as usize), TypeLat::Ptr(_)) {
                                    uf.constrain(br.0 as usize, TypeLat::Ptr(Pointee::Float(fb)));
                                }
                            }
                        } else {
                            propagate_ptr_from_deref(
                                ssa,
                                &narrow_int_params,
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
                        if matches!(
                            kind,
                            BinKind::FAdd | BinKind::FSub | BinKind::FMul | BinKind::FDiv
                        ) {
                            let fb = if width.bits() <= 32 { 32 } else { 64 };
                            uf.constrain(vd.id.0 as usize, TypeLat::Float(fb));
                            uf.constrain(l.0 as usize, TypeLat::Float(fb));
                            uf.constrain(r.0 as usize, TypeLat::Float(fb));
                            continue;
                        }
                        if matches!(kind, BinKind::Add | BinKind::Sub) {
                            if matches!(lty, TypeLat::Ptr(_) | TypeLat::CStr)
                                && !matches!(rty, TypeLat::Ptr(_) | TypeLat::CStr)
                            {
                                uf.unify(vd.id.0 as usize, l.0 as usize);
                                continue;
                            }
                            if *kind == BinKind::Add
                                && matches!(rty, TypeLat::Ptr(_) | TypeLat::CStr)
                                && !matches!(lty, TypeLat::Ptr(_) | TypeLat::CStr)
                            {
                                uf.unify(vd.id.0 as usize, r.0 as usize);
                                continue;
                            }
                        }
                        if matches!(
                            kind,
                            BinKind::SDiv | BinKind::SRem | BinKind::Ashr | BinKind::SMulHi
                        ) {
                            let b = width.bits().clamp(8, 64);
                            constrain_scalar_use(ssa, &mut uf, l, b, SignHint::Signed);
                            constrain_scalar_use(ssa, &mut uf, r, b, SignHint::Signed);
                        } else if matches!(
                            kind,
                            BinKind::UDiv | BinKind::URem | BinKind::Lshr | BinKind::UMulHi
                        ) {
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
                    SsaOp::Call { target, args, .. } if iter == 0 || iter == 3 => {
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
        #[derive(Clone)]
        struct PendingField {
            bits: u32,
            sign: SignHint,
            ptr_target_root: Option<usize>,
            field_ty: Option<TypeLat>,
        }

        let mut accesses_by_root: BTreeMap<usize, BTreeMap<u64, PendingField>> = BTreeMap::new();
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
                    let vref = val_opt.map(|v| ssa.resolve(v)).unwrap_or(sid);
                    let vr = ssa.resolve(vref);
                    let vroot = uf.find(vr.0 as usize);
                    let vlat = uf.lat[vroot].clone();
                    if let TypeLat::Int(_, vs) = &vlat
                        && *vs != SignHint::Unknown
                    {
                        sign = *vs;
                    }
                    let ptr_target_root = if matches!(vlat, TypeLat::Ptr(_)) {
                        Some(vroot)
                    } else {
                        None
                    };
                    let field_ty = matches!(
                        vlat,
                        TypeLat::Ptr(_) | TypeLat::CStr | TypeLat::FuncPtr | TypeLat::Float(_)
                    )
                    .then_some(vlat);

                    accesses_by_root
                        .entry(br)
                        .or_default()
                        .entry(off as u64)
                        .and_modify(|cur| {
                            if bits > cur.bits {
                                cur.bits = bits;
                            }
                            cur.sign = meet_sign(cur.sign, sign);
                            if cur.ptr_target_root.is_none() {
                                cur.ptr_target_root = ptr_target_root;
                            }
                            if cur.field_ty.is_none() {
                                cur.field_ty = field_ty.clone();
                            }
                        })
                        .or_insert(PendingField {
                            bits,
                            sign,
                            ptr_target_root,
                            field_ty,
                        });
                }
            }
        }

        let mut structs = Vec::new();
        let mut root_to_struct: FxHashMap<usize, usize> = FxHashMap::default();
        let mut candidate_roots = Vec::new();
        for (root, field_map) in accesses_by_root {
            if field_map.len() < 2 {
                continue;
            }
            let sid = candidate_roots.len();
            root_to_struct.insert(root, sid);
            uf.lat[root] = TypeLat::Ptr(Pointee::Struct(sid));
            candidate_roots.push((root, sid, field_map));
        }
        for (_root, sid, field_map) in candidate_roots {
            let fields = field_map
                .into_iter()
                .map(|(offset, pf)| {
                    let c_type = if let Some(target_r) = pf.ptr_target_root
                        && let Some(&target_sid) = root_to_struct.get(&target_r)
                    {
                        format!("struct struct_{target_sid} *")
                    } else if let Some(ref fty) = pf.field_ty {
                        match fty {
                            TypeLat::Float(fb) => {
                                if *fb <= 32 {
                                    "float".to_string()
                                } else {
                                    "double".to_string()
                                }
                            }
                            TypeLat::CStr => "const char *".to_string(),
                            TypeLat::FuncPtr => "void *".to_string(),
                            TypeLat::Ptr(Pointee::Unknown | Pointee::Void) => "void *".to_string(),
                            TypeLat::Ptr(Pointee::Int(eb, es)) => {
                                format!("{} *", int_c_str(*eb, *es))
                            }
                            TypeLat::Ptr(Pointee::Float(eb)) => {
                                if *eb <= 32 {
                                    "float *".to_string()
                                } else {
                                    "double *".to_string()
                                }
                            }
                            TypeLat::Ptr(Pointee::CStr) => "const char **".to_string(),
                            TypeLat::Ptr(Pointee::Struct(ts)) => format!("struct struct_{ts} *"),
                            _ => int_c_str(pf.bits, pf.sign),
                        }
                    } else {
                        int_c_str(pf.bits, pf.sign)
                    };
                    StructField {
                        offset,
                        name: format!("field_{offset}"),
                        c_type,
                        elem_bits: pf.bits,
                    }
                })
                .collect();
            structs.push(StructDef {
                id: sid,
                name: format!("struct_{sid}"),
                fields,
            });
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

        let mut gp_param_vals: FxHashMap<u16, ValueId> = FxHashMap::default();
        let mut fp_param_vals: FxHashMap<u16, ValueId> = FxHashMap::default();
        let mut used_as_64_vals: FxHashSet<ValueId> = FxHashSet::default();
        for vd in &ssa.values {
            match vd.op {
                SsaOp::Param(p) => {
                    gp_param_vals.entry(p).or_insert(vd.id);
                }
                SsaOp::FpParam(fp) => {
                    fp_param_vals.entry(fp).or_insert(vd.id);
                }
                SsaOp::BinOp {
                    lhs,
                    rhs,
                    width: Width::B64,
                    ..
                } if ssa.live_values.contains(&vd.id) => {
                    let rl = ssa.resolve(lhs);
                    let rr = ssa.resolve(rhs);
                    if matches!(ssa.values[rl.0 as usize].op, SsaOp::Param(_)) {
                        used_as_64_vals.insert(rl);
                    }
                    if matches!(ssa.values[rr.0 as usize].op, SsaOp::Param(_)) {
                        used_as_64_vals.insert(rr);
                    }
                }
                _ => {}
            }
        }
        let param_types = if !ssa.param_slots.is_empty() {
            ssa.param_slots
                .iter()
                .map(|&(is_fp, reg_slot)| {
                    if is_fp {
                        if let Some(&vid) = fp_param_vals.get(&reg_slot) {
                            match &value_types[vid.0 as usize] {
                                TypeLat::Float(fb) => TypeLat::Float(*fb),
                                _ => TypeLat::Float(64),
                            }
                        } else {
                            TypeLat::Float(64)
                        }
                    } else if let Some(&vid) = gp_param_vals.get(&reg_slot) {
                        finalize_param_type(
                            used_as_64_vals.contains(&vid),
                            &value_types[vid.0 as usize],
                        )
                    } else {
                        TypeLat::Int(32, SignHint::Signed)
                    }
                })
                .collect()
        } else {
            let n_params = ssa.max_param_used.map_or(0, |m| m as usize + 1);
            let mut pt = vec![TypeLat::Int(32, SignHint::Signed); n_params];
            for vd in &ssa.values {
                if let SsaOp::Param(p) = vd.op
                    && (p as usize) < n_params
                {
                    let inferred = &value_types[vd.id.0 as usize];
                    pt[p as usize] =
                        finalize_param_type(used_as_64_vals.contains(&vd.id), inferred);
                }
            }
            pt
        };

        let ret_type = if !ssa.has_return_value {
            TypeLat::Void
        } else if ssa.return_is_fp {
            let mut rty = TypeLat::Float(64);
            for bb in &ssa.blocks {
                if let Terminator::Ret(Some(rv)) = bb.term {
                    let r = ssa.resolve(rv);
                    match &value_types[r.0 as usize] {
                        TypeLat::Float(fb) => {
                            rty = TypeLat::Float(*fb);
                            break;
                        }
                        _ if ssa.values[r.0 as usize].width == Width::B32 => {
                            rty = TypeLat::Float(32);
                        }
                        _ => {}
                    }
                }
            }
            rty
        } else {
            let mut explicit_ptr: Option<TypeLat> = None;
            let mut explicit_int: Option<TypeLat> = None;
            let mut param_ret: Option<TypeLat> = None;
            for bb in &ssa.blocks {
                if let Terminator::Ret(Some(rv)) = bb.term {
                    let r = ssa.resolve(rv);
                    let is_param_or_zero = matches!(
                        ssa.values[r.0 as usize].op,
                        SsaOp::Param(_) | SsaOp::Const(0, _)
                    );
                    let t = &value_types[r.0 as usize];
                    if is_param_or_zero {
                        if param_ret.is_none() {
                            param_ret = Some(t.clone());
                        }
                        continue;
                    }
                    match t {
                        TypeLat::Ptr(_) | TypeLat::CStr | TypeLat::FuncPtr | TypeLat::Float(_)
                            if explicit_ptr.is_none() =>
                        {
                            explicit_ptr = Some(t.clone());
                        }
                        TypeLat::Int(b, SignHint::Unsigned) => {
                            explicit_int = Some(TypeLat::Int((*b).max(32), SignHint::Unsigned));
                        }
                        TypeLat::Int(b, SignHint::Signed)
                            if *b >= 64
                                && !matches!(
                                    explicit_int,
                                    Some(TypeLat::Int(_, SignHint::Unsigned))
                                ) =>
                        {
                            explicit_int = Some(TypeLat::Int(64, SignHint::Signed));
                        }
                        TypeLat::Int(..) | TypeLat::Bool if explicit_int.is_none() => {
                            explicit_int = Some(TypeLat::Int(32, SignHint::Signed));
                        }
                        _ => {}
                    }
                }
            }
            explicit_ptr
                .or(explicit_int)
                .or(param_ret)
                .unwrap_or(TypeLat::Int(32, SignHint::Signed))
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
            TypeLat::Ptr(Pointee::Int(bits, _)) | TypeLat::Ptr(Pointee::Float(bits)) => {
                Some((*bits as u64 / 8).max(1))
            }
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

fn ptr_likelihood_score(
    ssa: &SsaFunc,
    uf: &UnionFind,
    narrow_int_params: &FxHashSet<ValueId>,
    v: ValueId,
    depth: u8,
) -> i32 {
    let mut budget = 64usize;
    ptr_likelihood_score_rec(ssa, uf, narrow_int_params, v, depth, &mut budget)
}

fn ptr_likelihood_score_rec(
    ssa: &SsaFunc,
    uf: &UnionFind,
    narrow_int_params: &FxHashSet<ValueId>,
    v: ValueId,
    depth: u8,
    budget: &mut usize,
) -> i32 {
    if depth > 4 || *budget == 0 {
        return 0;
    }
    *budget -= 1;
    let r = ssa.resolve(v);
    let root = uf.find_ro(r.0 as usize);
    let lat = &uf.lat[root];
    if matches!(lat, TypeLat::Ptr(_) | TypeLat::CStr | TypeLat::FuncPtr) {
        return 45;
    }
    if matches!(lat, TypeLat::Float(_)) {
        return -50;
    }
    match &ssa.values[r.0 as usize].op {
        SsaOp::StackAddr(_) | SsaOp::GlobalAddr(_) => 50,
        SsaOp::Const(c, _) => {
            if *c > 0x10000 {
                5
            } else {
                -50
            }
        }
        SsaOp::Param(p) => {
            if narrow_int_params.contains(&r) {
                -15
            } else if *p < 8 {
                20
            } else {
                5
            }
        }
        SsaOp::UnaryOp {
            kind: UnKind::Sext, ..
        } => -30,
        SsaOp::UnaryOp {
            kind: UnKind::Zext | UnKind::Trunc,
            ..
        } => -15,
        SsaOp::UnaryOp { .. } => -30,
        SsaOp::BitSlice { val, lsb: 0, width } => {
            if *width == Width::B64 {
                ptr_likelihood_score_rec(ssa, uf, narrow_int_params, *val, depth + 1, budget)
            } else {
                -25
            }
        }
        SsaOp::BitSlice { .. } => -25,
        SsaOp::BinOp {
            kind: BinKind::Add,
            lhs,
            rhs,
            ..
        } => ptr_likelihood_score_rec(ssa, uf, narrow_int_params, *lhs, depth + 1, budget).max(
            ptr_likelihood_score_rec(ssa, uf, narrow_int_params, *rhs, depth + 1, budget),
        ),
        SsaOp::BinOp {
            kind: BinKind::Sub,
            lhs,
            ..
        } => ptr_likelihood_score_rec(ssa, uf, narrow_int_params, *lhs, depth + 1, budget),
        SsaOp::BinOp { .. } => -35,
        SsaOp::Phi { incoming, .. } => {
            let mut has_ptr_inc = false;
            let mut has_small_const = false;
            for &(_, inc) in incoming.iter().take(16) {
                let ir = ssa.resolve(inc);
                if ir == r {
                    continue;
                }
                match ssa.values[ir.0 as usize].op {
                    SsaOp::Const(c, _) if c < 0x10000 => has_small_const = true,
                    SsaOp::StackAddr(_) | SsaOp::GlobalAddr(_) | SsaOp::Param(_) => {
                        if matches!(ssa.values[ir.0 as usize].op, SsaOp::Param(_))
                            && narrow_int_params.contains(&ir)
                        {
                            has_small_const = true;
                        } else {
                            has_ptr_inc = true;
                            break;
                        }
                    }
                    _ => {
                        let s = ptr_likelihood_score_rec(
                            ssa,
                            uf,
                            narrow_int_params,
                            ir,
                            depth + 1,
                            budget,
                        );
                        if s >= 20 {
                            has_ptr_inc = true;
                            break;
                        } else if s <= -15 {
                            has_small_const = true;
                        }
                    }
                }
            }
            if has_ptr_inc {
                25
            } else if has_small_const {
                -20
            } else {
                0
            }
        }
        SsaOp::Load {
            width: Width::B64, ..
        } => 10,
        SsaOp::Load { .. } => -25,
        SsaOp::Call { .. } => 5,
        _ => 0,
    }
}

fn mark_ptr_chain_root(
    ssa: &SsaFunc,
    base: ValueId,
    narrow_int_params: &FxHashSet<ValueId>,
    uf: &mut UnionFind,
    array_roots: &mut FxHashSet<usize>,
) {
    let mut stack = vec![base];
    let mut seen = FxHashSet::default();
    while let Some(cur) = stack.pop() {
        if seen.len() >= 64 {
            break;
        }
        let r = ssa.resolve(cur);
        if !seen.insert(r) {
            continue;
        }
        array_roots.insert(uf.find(r.0 as usize));
        match &ssa.values[r.0 as usize].op {
            SsaOp::BinOp {
                kind: BinKind::Add,
                lhs,
                rhs,
                ..
            } => {
                let lr = ssa.resolve(*lhs);
                let rr = ssa.resolve(*rhs);
                if ptr_likelihood_score(ssa, uf, narrow_int_params, rr, 0)
                    > ptr_likelihood_score(ssa, uf, narrow_int_params, lr, 0)
                {
                    stack.push(rr);
                } else {
                    stack.push(lr);
                }
            }
            SsaOp::BinOp {
                kind: BinKind::Sub,
                lhs,
                ..
            } => {
                stack.push(ssa.resolve(*lhs));
            }
            SsaOp::Phi { incoming, .. } => {
                for &(_, inc) in incoming.iter().take(64) {
                    if !matches!(
                        ssa.values[ssa.resolve(inc).0 as usize].op,
                        SsaOp::Undef | SsaOp::Const(0, _)
                    ) {
                        stack.push(inc);
                    }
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
        TypeLat::Ptr(_) | TypeLat::CStr | TypeLat::FuncPtr | TypeLat::Float(_)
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
                TypeLat::Ptr(_) | TypeLat::CStr | TypeLat::FuncPtr | TypeLat::Float(_)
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
    narrow_int_params: &FxHashSet<ValueId>,
    uf: &mut UnionFind,
    addr: ValueId,
    elem_bits: u32,
    array_roots: &mut FxHashSet<usize>,
    is_store: bool,
) {
    let _ = is_store;
    propagate_ptr_from_deref_pointee(
        ssa,
        narrow_int_params,
        uf,
        addr,
        Pointee::Int(elem_bits, SignHint::Signed),
        array_roots,
    );
}

fn propagate_ptr_from_deref_pointee(
    ssa: &SsaFunc,
    narrow_int_params: &FxHashSet<ValueId>,
    uf: &mut UnionFind,
    addr: ValueId,
    pointee: Pointee,
    array_roots: &mut FxHashSet<usize>,
) {
    let mut stack = vec![addr];
    let mut seen = FxHashSet::default();
    while let Some(cur) = stack.pop() {
        if seen.len() >= 64 {
            break;
        }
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
                let is_add = matches!(
                    ssa.values[r.0 as usize].op,
                    SsaOp::BinOp {
                        kind: BinKind::Add,
                        ..
                    }
                );
                let l_score = ptr_likelihood_score(ssa, uf, narrow_int_params, l, 0);
                let r_score = ptr_likelihood_score(ssa, uf, narrow_int_params, rr, 0);
                let (ptr_side, idx_side, p_score) = if is_add && r_score > l_score {
                    (rr, l, r_score)
                } else {
                    (l, rr, l_score)
                };
                if p_score >= -10 {
                    if !matches!(ssa.values[idx_side.0 as usize].op, SsaOp::Const(_, _)) {
                        array_roots.insert(uf.find(ptr_side.0 as usize));
                    }
                    stack.push(ptr_side);
                }
            }
            SsaOp::Phi { incoming, .. } => {
                if ptr_likelihood_score(ssa, uf, narrow_int_params, r, 0) < -10 {
                    continue;
                }
                uf.constrain(r.0 as usize, TypeLat::Ptr(pointee.clone()));
                if incoming
                    .iter()
                    .take(64)
                    .any(|&(_, inc)| is_ptr_plus_const(ssa, inc, r))
                {
                    array_roots.insert(uf.find(r.0 as usize));
                }
                for &(_, inc) in incoming.iter().take(64) {
                    let ir = ssa.resolve(inc);
                    if !matches!(
                        ssa.values[ir.0 as usize].op,
                        SsaOp::Undef | SsaOp::Const(0, _)
                    ) && ptr_likelihood_score(ssa, uf, narrow_int_params, ir, 0) >= -10
                    {
                        stack.push(inc);
                    }
                }
            }
            SsaOp::Param(_) | SsaOp::EntryValue(_) | SsaOp::AfterCall(_) | SsaOp::Call { .. } => {
                uf.constrain(r.0 as usize, TypeLat::Ptr(pointee.clone()));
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
    callee_cache: &mut FxHashMap<u64, Option<binstudio_ir::CalleeSummary>>,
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

    if let CallTarget::Direct(va) = target {
        if !callee_cache.contains_key(va) && callee_cache.len() >= 256 {
            return;
        }
        if let Some(summary) = callee_cache
            .entry(*va)
            .or_insert_with(|| summarize_callee(index, *va, abi, noreturn_set))
            .as_ref()
        {
            if !summary.returns_value {
                uf.constrain(call_id.0 as usize, TypeLat::Void);
            } else if summary.returns_fp {
                let fb = if ssa.values[call_id.0 as usize].width == Width::B32 {
                    32
                } else {
                    64
                };
                uf.constrain(call_id.0 as usize, TypeLat::Float(fb));
            } else if summary.returns_ptr {
                if !matches!(
                    uf.get(call_id.0 as usize),
                    TypeLat::Ptr(_) | TypeLat::CStr | TypeLat::FuncPtr
                ) {
                    uf.constrain(call_id.0 as usize, TypeLat::Ptr(Pointee::Unknown));
                }
            } else if !matches!(
                uf.get(call_id.0 as usize),
                TypeLat::Ptr(_) | TypeLat::CStr | TypeLat::FuncPtr | TypeLat::Float(_)
            ) {
                uf.constrain(call_id.0 as usize, TypeLat::Int(32, SignHint::Signed));
            }
            if !abi.positional_fp_slots {
                for idx in summary.arg_count..args.len() {
                    if let Some(&arg) = args.get(idx) {
                        let ar = ssa.resolve(arg);
                        let fb = if ssa.values[ar.0 as usize].width == Width::B32 {
                            32
                        } else {
                            64
                        };
                        uf.constrain(ar.0 as usize, TypeLat::Float(fb));
                    }
                }
            } else {
                for &fslot in &summary.fp_arg_slots {
                    if let Some(&arg) = args.get(fslot) {
                        let ar = ssa.resolve(arg);
                        let fb = if ssa.values[ar.0 as usize].width == Width::B32 {
                            32
                        } else {
                            64
                        };
                        uf.constrain(ar.0 as usize, TypeLat::Float(fb));
                    }
                }
            }
            for &pidx in &summary.ptr_args {
                if let Some(&arg) = args.get(pidx) {
                    let ar = ssa.resolve(arg);
                    uf.constrain(ar.0 as usize, TypeLat::Ptr(Pointee::Unknown));
                }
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

fn finalize_param_type(used_as_64: bool, inferred: &TypeLat) -> TypeLat {
    match inferred {
        TypeLat::Ptr(_) | TypeLat::CStr | TypeLat::FuncPtr | TypeLat::Float(_) => inferred.clone(),
        TypeLat::Bool | TypeLat::Void | TypeLat::Top | TypeLat::Bottom => {
            TypeLat::Int(32, SignHint::Signed)
        }
        TypeLat::Int(b, sign) => {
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
    use binstudio_ir::{LowExpr, LowFunc, LowInsn, LowInsnKind, lower_to_ssa};
    use binstudio_loader::{BinaryArch, BinaryFormat};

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
                    kind: LowInsnKind::SetFlags(binstudio_ir::LowFlagOp::Sub {
                        lhs: Box::new(LowExpr::Reg(1, Width::B32)),
                        rhs: Box::new(LowExpr::Const(0, Width::B32)),
                        width: Width::B32,
                        res_reg: None,
                    }),
                },
                LowInsn {
                    addr: 0x40100c,
                    kind: LowInsnKind::BranchCond {
                        cond: binstudio_ir::LowCond::Flag(binstudio_ir::CmpPred::Ne),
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
