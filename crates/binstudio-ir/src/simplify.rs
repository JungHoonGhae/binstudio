//! Stage 2 SSA optimization & normalization passes:
//! - Read-only constant pool folding
//! - Flag folding (including `SetFlags` result reuse, flag Phis, and `Ccmp`)
//! - Subregister `BitSlice` / `BitInsert` normalization
//! - Associative constant folding & shift-add multiplication recovery
//! - Granlund–Montgomery magic-number division & modulo recovery
//! - Sparse Conditional Constant Propagation (SCCP)
//! - Core 128-bit NEON vector scalarization & horizontal reduction recovery

use std::collections::VecDeque;

use binstudio_loader::{BinaryArch, BinaryFormat, BinaryIndex};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::ssa::{SsaFunc, SsaOp, Terminator, compute_rpo, prune_unreachable};
use crate::types::{AbiProfile, BinKind, BlockId, CmpPred, FlagOpKind, UnKind, ValueId, Width};

/// Runs bounded fixed-point simplification, SCCP, flag folding, and magic-division recovery.
pub fn run_simplification_passes(ssa: &mut SsaFunc, abi: &AbiProfile, index: &BinaryIndex) {
    let mut flag_phi_cache = FxHashMap::default();
    run_simplification_passes_with_cache(ssa, abi, index, &mut flag_phi_cache);
}

/// Runs bounded simplification passes while sharing a `(flags, pred) -> Phi` cache across calls.
pub(crate) fn run_simplification_passes_with_cache(
    ssa: &mut SsaFunc,
    _abi: &AbiProfile,
    index: &BinaryIndex,
    flag_phi_cache: &mut FxHashMap<(ValueId, CmpPred), ValueId>,
) {
    for _ in 0..5 {
        let mut changed = false;

        if run_sccp(ssa) {
            changed = true;
        }

        let n_vals = ssa.values.len();
        for idx in 0..n_vals {
            let id = ValueId(idx as u32);
            let op = ssa.values[idx].op.clone();
            let val_w = ssa.values[idx].width;
            let new_op = match op {
                SsaOp::Load { addr, width: w } => {
                    let a = ssa.resolve(addr);
                    if let SsaOp::GlobalAddr(va) = ssa.values[a.0 as usize].op
                        && is_readonly_pool_va(index, va)
                        && index.read_cstring_at_va(va).is_none()
                        && let Some(const_op) = fold_const_pool_load(index, va, w)
                    {
                        Some(const_op)
                    } else if a != addr {
                        Some(SsaOp::Load { addr: a, width: w })
                    } else {
                        None
                    }
                }
                SsaOp::BinOp {
                    kind,
                    lhs,
                    rhs,
                    width: w,
                } => {
                    let l = ssa.resolve(lhs);
                    let r = ssa.resolve(rhs);
                    simplify_binop(ssa, kind, l, r, w)
                        .or_else(|| simplify_binop_alloc(ssa, kind, l, r, w))
                        .or_else(|| try_recover_magic_div_or_mod(ssa, kind, l, r, w))
                        .or_else(|| try_recover_div_by_mul_hi(ssa, kind, l, r, w))
                }
                SsaOp::UnaryOp {
                    kind,
                    val,
                    width: w,
                } => {
                    let v = ssa.resolve(val);
                    simplify_unop(ssa, kind, v, w)
                }
                SsaOp::BitSlice { val, lsb, width: w } => {
                    let v = ssa.resolve(val);
                    simplify_bitslice(ssa, v, lsb, w)
                }
                SsaOp::BitInsert {
                    base,
                    val,
                    lsb,
                    width: w,
                } => {
                    let b = ssa.resolve(base);
                    let v = ssa.resolve(val);
                    simplify_bitinsert(ssa, b, v, lsb, w, val_w)
                }
                SsaOp::FlagCond { pred, flags } => {
                    let f = ssa.resolve(flags);
                    simplify_flag_cond(ssa, pred, f, flag_phi_cache)
                }
                SsaOp::Cmp {
                    pred,
                    lhs,
                    rhs,
                    width: w,
                } => {
                    let l = ssa.resolve(lhs);
                    let r = ssa.resolve(rhs);
                    simplify_cmp(ssa, pred, l, r, w)
                }
                SsaOp::Select {
                    cond,
                    t_val,
                    f_val,
                    width: w,
                } => {
                    let c = ssa.resolve(cond);
                    let t = ssa.resolve(t_val);
                    let f = ssa.resolve(f_val);
                    if t == f {
                        Some(SsaOp::Copy(t))
                    } else if let SsaOp::Const(cv, _) = ssa.values[c.0 as usize].op {
                        Some(SsaOp::Copy(if cv != 0 { t } else { f }))
                    } else if c != cond || t != t_val || f != f_val {
                        Some(SsaOp::Select {
                            cond: c,
                            t_val: t,
                            f_val: f,
                            width: w,
                        })
                    } else {
                        None
                    }
                }
                SsaOp::Store {
                    addr,
                    val,
                    width: w,
                } => {
                    let a = ssa.resolve(addr);
                    let v = ssa.resolve(val);
                    (a != addr || v != val).then_some(SsaOp::Store {
                        addr: a,
                        val: v,
                        width: w,
                    })
                }
                SsaOp::Phi { incoming, .. } => {
                    let mut all_same: Option<ValueId> = None;
                    let mut trivial = true;
                    for (_, val) in incoming {
                        let r = ssa.resolve(val);
                        if r != id {
                            match all_same {
                                None => all_same = Some(r),
                                Some(prev) if prev == r => {}
                                Some(_) => trivial = false,
                            }
                        }
                    }
                    if trivial {
                        all_same.map(SsaOp::Copy)
                    } else {
                        None
                    }
                }
                _ => None,
            };

            if let Some(op2) = new_op {
                ssa.values[idx].op = op2;
                changed = true;
            }
        }

        // Resolve Copy chains in terminators.
        for bi in 0..ssa.blocks.len() {
            match ssa.blocks[bi].term {
                Terminator::Branch { cond, .. } => {
                    let c = resolve_chain(ssa, cond);
                    if c != cond
                        && let Terminator::Branch {
                            cond: ref mut cslot,
                            ..
                        } = ssa.blocks[bi].term
                    {
                        *cslot = c;
                        changed = true;
                    }
                }
                Terminator::Ret(Some(rv)) => {
                    let r = resolve_chain(ssa, rv);
                    if r != rv {
                        ssa.blocks[bi].term = Terminator::Ret(Some(r));
                        changed = true;
                    }
                }
                Terminator::Switch { val, .. } => {
                    let r = resolve_chain(ssa, val);
                    if r != val
                        && let Terminator::Switch {
                            val: ref mut vslot, ..
                        } = ssa.blocks[bi].term
                    {
                        *vslot = r;
                        changed = true;
                    }
                }
                _ => {}
            }
        }

        // Fold constant conditional branches.
        let mut cfg_changed = false;
        for idx in 0..ssa.blocks.len() {
            if let Terminator::Branch { cond, t_bb, f_bb } = ssa.blocks[idx].term {
                let c = ssa.resolve(cond);
                if let SsaOp::Const(v, _) = ssa.values[c.0 as usize].op {
                    let keep = if v != 0 { t_bb } else { f_bb };
                    let drop = if v != 0 { f_bb } else { t_bb };
                    ssa.blocks[idx].term = Terminator::Jump(keep);
                    ssa.blocks[idx].succs = vec![keep];
                    if keep != drop {
                        ssa.blocks[drop.0 as usize]
                            .preds
                            .retain(|&p| p.0 as usize != idx);
                        strip_dead_phi_incoming(ssa, drop, BlockId(idx as u32));
                    }
                    changed = true;
                    cfg_changed = true;
                }
            } else if let Terminator::Switch {
                val,
                ref cases,
                default,
            } = ssa.blocks[idx].term
            {
                let v = ssa.resolve(val);
                if let SsaOp::Const(cv, w) = ssa.values[v.0 as usize].op {
                    let mask = w.mask();
                    let target = cases
                        .iter()
                        .find(|&&(k, _)| ((k as u64) & mask) == (cv & mask))
                        .map(|&(_, b)| b)
                        .or(default);
                    if let Some(keep) = target {
                        let old_succs = ssa.blocks[idx].succs.clone();
                        ssa.blocks[idx].term = Terminator::Jump(keep);
                        ssa.blocks[idx].succs = vec![keep];
                        for s in old_succs {
                            if s != keep {
                                ssa.blocks[s.0 as usize]
                                    .preds
                                    .retain(|&p| p.0 as usize != idx);
                                strip_dead_phi_incoming(ssa, s, BlockId(idx as u32));
                            }
                        }
                        changed = true;
                        cfg_changed = true;
                    }
                }
            }
        }
        if cfg_changed {
            compute_rpo(ssa);
            prune_unreachable(ssa);
            compute_rpo(ssa);
        }

        if !changed {
            break;
        }
    }
}

fn resolve_chain(ssa: &SsaFunc, mut v: ValueId) -> ValueId {
    let mut steps = 0;
    while let SsaOp::Copy(inner) = ssa.values[v.0 as usize].op {
        if inner == v || steps > 64 {
            break;
        }
        v = inner;
        steps += 1;
    }
    v
}

fn strip_dead_phi_incoming(ssa: &mut SsaFunc, bb: BlockId, dead_pred: BlockId) {
    let phis = ssa.blocks[bb.0 as usize].phis.clone();
    for pid in phis {
        if let SsaOp::Phi {
            ref mut incoming, ..
        } = ssa.values[pid.0 as usize].op
        {
            incoming.retain(|&(p, _)| p != dead_pred);
        }
    }
}

fn is_readonly_pool_va(index: &BinaryIndex, va: u64) -> bool {
    index.sections.iter().any(|s| {
        (s.is_rodata
            || s.name.starts_with("__literal")
            || s.name == "__const"
            || s.name == ".rodata"
            || s.name == ".rdata")
            && va >= s.va
            && va < s.va.saturating_add(s.file_size as u64)
    })
}

/// The import a Mach-O slot is bound to, when the program does not write the slot: it is in
/// read-only data or in a GOT (`__got`, `__auth_got`), so dyld's write of the import's address
/// is the slot's value for good. An Objective-C class reference (`__objc_classrefs`,
/// `__objc_superrefs`) is writable, but the runtime only points it at the class it names. A slot
/// in other writable data (a table of function pointers in `__DATA`) can be changed later, like
/// any other writable data.
pub fn readonly_bound_import(index: &BinaryIndex, va: u64) -> Option<&str> {
    if index.format != BinaryFormat::MachO {
        return None;
    }
    let name = index.imports_by_got_va.get(&va)?;
    let in_got = index.sections.iter().any(|s| {
        matches!(
            s.name.as_str(),
            "__got" | "__auth_got" | "__objc_classrefs" | "__objc_superrefs"
        ) && va >= s.va
            && va < s.va.saturating_add(s.file_size as u64)
    });
    (in_got || is_readonly_pool_va(index, va)).then_some(name.as_str())
}

fn fold_const_pool_load(index: &BinaryIndex, va: u64, w: Width) -> Option<SsaOp> {
    let n = w.bytes() as usize;
    // A Mach-O pointer that dyld fixes up holds a chain entry in the file, not the pointer. A
    // rebased pointer is its target; an import's address (a bind) is known only at run time, so a
    // load from a bound slot, or one that overlaps a fixup, is not folded.
    if index.format == BinaryFormat::MachO {
        if w == Width::B64
            && let Some(&target) = index.rebases_by_va.get(&va)
        {
            return Some(SsaOp::GlobalAddr(target));
        }
        let overlaps_fixup = (va.saturating_sub(7)..va.saturating_add(n as u64)).any(|loc| {
            index.rebases_by_va.contains_key(&loc) || index.imports_by_got_va.contains_key(&loc)
        });
        if overlaps_fixup {
            return None;
        }
    }
    let bytes = index.read_bytes_at_va(va, n)?;
    if bytes.len() < n {
        return None;
    }
    match w {
        Width::B8 => Some(SsaOp::Const(bytes[0] as u64, Width::B8)),
        Width::B16 => Some(SsaOp::Const(
            u16::from_le_bytes([bytes[0], bytes[1]]) as u64,
            Width::B16,
        )),
        Width::B32 => Some(SsaOp::Const(
            u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64,
            Width::B32,
        )),
        Width::B64 => Some(SsaOp::Const(
            u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
            Width::B64,
        )),
        Width::B128 => {
            let lo = u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
            let hi = u64::from_le_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ]);
            Some(SsaOp::Const128 {
                lo,
                hi,
                width: Width::B128,
            })
        }
        Width::B256 => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SccpLat {
    Top,
    Const(u64),
    Bottom,
}

impl SccpLat {
    fn meet(self, other: Self) -> Self {
        match (self, other) {
            (Self::Top, x) | (x, Self::Top) => x,
            (Self::Const(a), Self::Const(b)) if a == b => Self::Const(a),
            _ => Self::Bottom,
        }
    }
}

/// Wegman-Zadeck sparse conditional constant propagation over reachable CFG and SSA values.
fn run_sccp(ssa: &mut SsaFunc) -> bool {
    let n_vals = ssa.values.len();
    let n_bbs = ssa.blocks.len();
    if n_bbs == 0 {
        return false;
    }

    let mut lat = vec![SccpLat::Top; n_vals];
    let mut values_by_bb: Vec<Vec<ValueId>> = vec![Vec::new(); n_bbs];
    for vd in &ssa.values {
        let bi = vd.block.0 as usize;
        if bi < n_bbs && !matches!(vd.op, SsaOp::Phi { .. }) {
            values_by_bb[bi].push(vd.id);
        }
        // Non-foldable ops must never remain `Top` and poison `Phi` meets.
        let non_foldable = matches!(
            vd.op,
            SsaOp::Param(_)
                | SsaOp::FpParam(_)
                | SsaOp::InitialSaved(_)
                | SsaOp::StackAddr(_)
                | SsaOp::GlobalAddr(_)
                | SsaOp::Load { .. }
                | SsaOp::Store { .. }
                | SsaOp::Call { .. }
                | SsaOp::SetFlags { .. }
                | SsaOp::FlagCond { .. }
                | SsaOp::Ccmp { .. }
                | SsaOp::Intrinsic(_)
                | SsaOp::Const128 { .. }
                | SsaOp::VecSplat { .. }
                | SsaOp::VecBinOp { .. }
                | SsaOp::VecReduceAdd { .. }
                | SsaOp::VecUzp1 { .. }
                | SsaOp::VecUzp2 { .. }
                | SsaOp::VecDot { .. }
                | SsaOp::VecShuffle { .. }
                | SsaOp::VecInsertLane { .. }
                | SsaOp::VecExtractLane { .. }
                | SsaOp::Undef
                | SsaOp::EntryValue(_)
                | SsaOp::AfterCall(_)
        ) || matches!(
            vd.op,
            SsaOp::BinOp {
                kind: BinKind::FAdd | BinKind::FSub | BinKind::FMul | BinKind::FDiv,
                ..
            } | SsaOp::UnaryOp {
                kind: UnKind::FNeg
                    | UnKind::FAbs
                    | UnKind::IntToFloat
                    | UnKind::UintToFloat
                    | UnKind::FloatToInt
                    | UnKind::FloatToUint
                    | UnKind::FloatCast
                    | UnKind::Popcount,
                ..
            }
        );
        if non_foldable {
            lat[vd.id.0 as usize] = SccpLat::Bottom;
        }
    }

    let mut exec_bb = vec![false; n_bbs];
    let mut exec_edges = FxHashSet::<(usize, usize)>::default();

    // Build def -> users map for worklist propagation.
    let mut users: Vec<Vec<ValueId>> = vec![Vec::new(); n_vals];
    let mut bb_of_cond: FxHashMap<ValueId, Vec<usize>> = FxHashMap::default();
    for (idx, vd) in ssa.values.iter().enumerate() {
        let mut add_use = |u: ValueId| {
            let r = ssa.resolve(u);
            if (r.0 as usize) < n_vals {
                users[r.0 as usize].push(ValueId(idx as u32));
            }
        };
        match &vd.op {
            SsaOp::BinOp { lhs, rhs, .. } | SsaOp::Cmp { lhs, rhs, .. } => {
                add_use(*lhs);
                add_use(*rhs);
            }
            SsaOp::UnaryOp { val, .. } | SsaOp::BitSlice { val, .. } | SsaOp::Copy(val) => {
                add_use(*val);
            }
            SsaOp::BitInsert { base, val, .. } => {
                add_use(*base);
                add_use(*val);
            }
            SsaOp::Select {
                cond, t_val, f_val, ..
            } => {
                add_use(*cond);
                add_use(*t_val);
                add_use(*f_val);
            }
            SsaOp::Phi { incoming, .. } => {
                for &(_, v) in incoming {
                    add_use(v);
                }
            }
            _ => {}
        }
    }
    for (bi, bb) in ssa.blocks.iter().enumerate() {
        match &bb.term {
            Terminator::Branch { cond, .. } => {
                bb_of_cond.entry(ssa.resolve(*cond)).or_default().push(bi);
            }
            Terminator::Switch { val, .. } => {
                bb_of_cond.entry(ssa.resolve(*val)).or_default().push(bi);
            }
            _ => {}
        }
    }

    let mut cfg_wl = VecDeque::new();
    let mut ssa_wl = VecDeque::new();
    cfg_wl.push_back((usize::MAX, 0usize));

    let eval_value = |vid: ValueId,
                      lat: &[SccpLat],
                      exec_edges: &FxHashSet<(usize, usize)>|
     -> SccpLat {
        let vd = &ssa.values[vid.0 as usize];
        let w = vd.width;
        match &vd.op {
            SsaOp::Const(c, _) => SccpLat::Const(*c & w.mask()),
            SsaOp::Copy(inner) => lat[ssa.resolve(*inner).0 as usize],
            SsaOp::UnaryOp { kind, val, .. } => match lat[ssa.resolve(*val).0 as usize] {
                SccpLat::Top => SccpLat::Top,
                SccpLat::Bottom => SccpLat::Bottom,
                SccpLat::Const(c) => {
                    let iw = ssa.values[ssa.resolve(*val).0 as usize].width;
                    match kind {
                        UnKind::Neg => SccpLat::Const((c as i64).wrapping_neg() as u64 & w.mask()),
                        UnKind::Not => SccpLat::Const((!c) & w.mask()),
                        UnKind::Zext => SccpLat::Const((c & iw.mask()) & w.mask()),
                        UnKind::Sext => SccpLat::Const(
                            (sign_extend_u64(c & iw.mask(), iw.bits()) as u64) & w.mask(),
                        ),
                        UnKind::Trunc => SccpLat::Const(c & w.mask()),
                        _ => SccpLat::Bottom,
                    }
                }
            },
            SsaOp::BitSlice { val, lsb, width } => match lat[ssa.resolve(*val).0 as usize] {
                SccpLat::Top => SccpLat::Top,
                SccpLat::Bottom => SccpLat::Bottom,
                SccpLat::Const(c) => SccpLat::Const((c >> *lsb) & width.mask()),
            },
            SsaOp::BitInsert {
                base,
                val,
                lsb,
                width,
            } => {
                let bl = lat[ssa.resolve(*base).0 as usize];
                let vl = lat[ssa.resolve(*val).0 as usize];
                match (bl, vl) {
                    (SccpLat::Const(b), SccpLat::Const(v)) => {
                        let mask = width.mask() << *lsb;
                        let combined = ((b & !mask) | ((v & width.mask()) << *lsb)) & w.mask();
                        SccpLat::Const(combined)
                    }
                    (SccpLat::Bottom, _) | (_, SccpLat::Bottom) => SccpLat::Bottom,
                    _ => SccpLat::Top,
                }
            }
            SsaOp::BinOp { kind, lhs, rhs, .. } => {
                let l = lat[ssa.resolve(*lhs).0 as usize];
                let r = lat[ssa.resolve(*rhs).0 as usize];
                match (l, r) {
                    (SccpLat::Const(a), SccpLat::Const(b)) => {
                        eval_const_binop(*kind, a, b, w).map_or(SccpLat::Bottom, SccpLat::Const)
                    }
                    (SccpLat::Const(0), _) | (_, SccpLat::Const(0))
                        if matches!(kind, BinKind::And | BinKind::Mul) =>
                    {
                        SccpLat::Const(0)
                    }
                    (SccpLat::Bottom, _) | (_, SccpLat::Bottom) => SccpLat::Bottom,
                    _ => SccpLat::Top,
                }
            }
            SsaOp::Cmp {
                pred,
                lhs,
                rhs,
                width,
            } => {
                let l = lat[ssa.resolve(*lhs).0 as usize];
                let r = lat[ssa.resolve(*rhs).0 as usize];
                match (l, r) {
                    (SccpLat::Const(a), SccpLat::Const(b)) => {
                        match eval_const_cmp(*pred, a, b, *width) {
                            Some(v) => SccpLat::Const(u64::from(v)),
                            None => SccpLat::Bottom,
                        }
                    }
                    (SccpLat::Bottom, _) | (_, SccpLat::Bottom) => SccpLat::Bottom,
                    _ => SccpLat::Top,
                }
            }
            SsaOp::Select {
                cond, t_val, f_val, ..
            } => {
                let c = lat[ssa.resolve(*cond).0 as usize];
                match c {
                    SccpLat::Const(cv) => {
                        let chosen = if cv != 0 { *t_val } else { *f_val };
                        lat[ssa.resolve(chosen).0 as usize]
                    }
                    SccpLat::Top => SccpLat::Top,
                    SccpLat::Bottom => lat[ssa.resolve(*t_val).0 as usize]
                        .meet(lat[ssa.resolve(*f_val).0 as usize]),
                }
            }
            SsaOp::Phi { incoming, .. } => {
                let bb_idx = vd.block.0 as usize;
                let mut acc = SccpLat::Top;
                for &(pred, val) in incoming {
                    if exec_edges.contains(&(pred.0 as usize, bb_idx)) {
                        acc = acc.meet(lat[ssa.resolve(val).0 as usize]);
                    }
                }
                acc
            }
            _ => SccpLat::Bottom,
        }
    };

    while !cfg_wl.is_empty() || !ssa_wl.is_empty() {
        while let Some((from, to)) = cfg_wl.pop_front() {
            if from != usize::MAX && !exec_edges.insert((from, to)) {
                continue;
            }
            let first_visit = !exec_bb[to];
            exec_bb[to] = true;

            for &pid in &ssa.blocks[to].phis {
                let new_l = eval_value(pid, &lat, &exec_edges);
                if new_l != lat[pid.0 as usize] {
                    lat[pid.0 as usize] = new_l;
                    ssa_wl.push_back(pid);
                }
            }
            if first_visit {
                for &vid in &values_by_bb[to] {
                    let new_l = eval_value(vid, &lat, &exec_edges);
                    if new_l != lat[vid.0 as usize] {
                        lat[vid.0 as usize] = new_l;
                        ssa_wl.push_back(vid);
                    }
                }
            }
            enqueue_succ_edges(ssa, to, &lat, &mut cfg_wl);
        }

        while let Some(v) = ssa_wl.pop_front() {
            for &u in &users[v.0 as usize] {
                let u_bb = ssa.values[u.0 as usize].block.0 as usize;
                if u_bb >= n_bbs || !exec_bb[u_bb] {
                    continue;
                }
                let new_l = eval_value(u, &lat, &exec_edges);
                if new_l != lat[u.0 as usize] {
                    lat[u.0 as usize] = new_l;
                    ssa_wl.push_back(u);
                }
            }
            if let Some(bbs) = bb_of_cond.get(&v) {
                for &bi in bbs {
                    if exec_bb[bi] {
                        enqueue_succ_edges(ssa, bi, &lat, &mut cfg_wl);
                    }
                }
            }
        }
    }

    let mut changed = false;
    let mut folded_phi = false;
    for (idx, &l) in lat.iter().enumerate() {
        if let SccpLat::Const(c) = l
            && !matches!(
                ssa.values[idx].op,
                SsaOp::Const(_, _)
                    | SsaOp::Store { .. }
                    | SsaOp::Call { .. }
                    | SsaOp::Intrinsic(_)
                    | SsaOp::GlobalAddr(_)
                    | SsaOp::StackAddr(_)
            )
        {
            if matches!(ssa.values[idx].op, SsaOp::Phi { .. }) {
                folded_phi = true;
            }
            let w = ssa.values[idx].width;
            ssa.values[idx].op = SsaOp::Const(c & w.mask(), w);
            changed = true;
        }
    }
    if folded_phi {
        for bb in &mut ssa.blocks {
            bb.phis
                .retain(|&pid| matches!(ssa.values[pid.0 as usize].op, SsaOp::Phi { .. }));
        }
    }
    changed
}

fn enqueue_succ_edges(
    ssa: &SsaFunc,
    bb: usize,
    lat: &[SccpLat],
    wl: &mut VecDeque<(usize, usize)>,
) {
    match &ssa.blocks[bb].term {
        Terminator::Jump(t) => wl.push_back((bb, t.0 as usize)),
        Terminator::Branch { cond, t_bb, f_bb } => {
            let c = ssa.resolve(*cond);
            match lat[c.0 as usize] {
                SccpLat::Top => {}
                SccpLat::Const(v) => {
                    let next = if v != 0 { *t_bb } else { *f_bb };
                    wl.push_back((bb, next.0 as usize));
                }
                SccpLat::Bottom => {
                    wl.push_back((bb, t_bb.0 as usize));
                    wl.push_back((bb, f_bb.0 as usize));
                }
            }
        }
        Terminator::Switch {
            val,
            cases,
            default,
        } => {
            let v = ssa.resolve(*val);
            match lat[v.0 as usize] {
                SccpLat::Top => {}
                SccpLat::Const(cv) => {
                    let mask = ssa.values[v.0 as usize].width.mask();
                    let chosen = cases
                        .iter()
                        .find(|&&(k, _)| ((k as u64) & mask) == (cv & mask))
                        .map(|&(_, b)| b)
                        .or(*default);
                    if let Some(t) = chosen {
                        wl.push_back((bb, t.0 as usize));
                    }
                }
                SccpLat::Bottom => {
                    for &(_, t) in cases {
                        wl.push_back((bb, t.0 as usize));
                    }
                    if let Some(d) = default {
                        wl.push_back((bb, d.0 as usize));
                    }
                }
            }
        }
        Terminator::Ret(_) | Terminator::Trap | Terminator::IndirectJump { .. } => {}
    }
}

fn eval_const_binop(kind: BinKind, lv: u64, rv: u64, w: Width) -> Option<u64> {
    let mask = w.mask();
    let a = lv & mask;
    let b = rv & mask;
    match kind {
        BinKind::Add => Some(a.wrapping_add(b) & mask),
        BinKind::Sub => Some(a.wrapping_sub(b) & mask),
        BinKind::Mul => Some(a.wrapping_mul(b) & mask),
        BinKind::UDiv if b != 0 => Some((a / b) & mask),
        BinKind::URem if b != 0 => Some((a % b) & mask),
        BinKind::SDiv => {
            let sa = sign_extend_u64(a, w.bits());
            let sb = sign_extend_u64(b, w.bits());
            (sb != 0).then(|| (sa.wrapping_div(sb) as u64) & mask)
        }
        BinKind::SRem => {
            let sa = sign_extend_u64(a, w.bits());
            let sb = sign_extend_u64(b, w.bits());
            (sb != 0).then(|| (sa.wrapping_rem(sb) as u64) & mask)
        }
        BinKind::And => Some(a & b),
        BinKind::Or => Some(a | b),
        BinKind::Xor => Some(a ^ b),
        BinKind::Shl => Some(a.wrapping_shl((b & 63) as u32) & mask),
        BinKind::Lshr => Some(a.wrapping_shr((b & 63) as u32) & mask),
        BinKind::Ashr => {
            let sa = sign_extend_u64(a, w.bits());
            Some((sa.wrapping_shr((b & 63) as u32) as u64) & mask)
        }
        BinKind::UMulHi if w.bits() <= 64 => {
            Some(((u128::from(a) * u128::from(b)) >> w.bits()) as u64 & mask)
        }
        BinKind::SMulHi if w.bits() <= 64 => {
            let sa = i128::from(sign_extend_u64(a, w.bits()));
            let sb = i128::from(sign_extend_u64(b, w.bits()));
            Some(((sa * sb) >> w.bits()) as u64 & mask)
        }
        _ => None,
    }
}

fn eval_const_cmp(pred: CmpPred, lv: u64, rv: u64, w: Width) -> Option<bool> {
    let mask = w.mask();
    let ua = lv & mask;
    let ub = rv & mask;
    let sa = sign_extend_u64(ua, w.bits());
    let sb = sign_extend_u64(ub, w.bits());
    Some(match pred {
        CmpPred::Eq => ua == ub,
        CmpPred::Ne => ua != ub,
        CmpPred::Ult => ua < ub,
        CmpPred::Ule => ua <= ub,
        CmpPred::Ugt => ua > ub,
        CmpPred::Uge => ua >= ub,
        CmpPred::Slt => sa < sb,
        CmpPred::Sle => sa <= sb,
        CmpPred::Sgt => sa > sb,
        CmpPred::Sge => sa >= sb,
        // Only a `FlagCond` reads a flag.
        _ => return None,
    })
}

fn simplify_binop(ssa: &SsaFunc, kind: BinKind, l: ValueId, r: ValueId, w: Width) -> Option<SsaOp> {
    let lo = &ssa.values[l.0 as usize].op;
    let ro = &ssa.values[r.0 as usize].op;

    // Constant propagation into StackAddr / GlobalAddr.
    if let (SsaOp::StackAddr(off), SsaOp::Const(c, _)) = (lo, ro) {
        let delta = match kind {
            BinKind::Add => Some(sign_extend_u64(*c, w.bits())),
            BinKind::Sub => Some(-sign_extend_u64(*c, w.bits())),
            _ => None,
        };
        if let Some(d) = delta {
            return Some(SsaOp::StackAddr(off.wrapping_add(d)));
        }
    }
    if let (SsaOp::GlobalAddr(va), SsaOp::Const(c, _)) = (lo, ro)
        && kind == BinKind::Add
    {
        return Some(SsaOp::GlobalAddr(va.wrapping_add(*c)));
    }

    // Constant folding.
    if let (SsaOp::Const(lv, _), SsaOp::Const(rv, _)) = (lo, ro)
        && let Some(v) = eval_const_binop(kind, *lv, *rv, w)
    {
        return Some(SsaOp::Const(v, w));
    }

    match (kind, ro) {
        (
            BinKind::Add
            | BinKind::Sub
            | BinKind::Or
            | BinKind::Xor
            | BinKind::Shl
            | BinKind::Lshr
            | BinKind::Ashr,
            SsaOp::Const(0, _),
        ) => return Some(SsaOp::Copy(l)),
        (BinKind::And, SsaOp::Const(0, _)) | (BinKind::Mul, SsaOp::Const(0, _)) => {
            return Some(SsaOp::Const(0, w));
        }
        (BinKind::And, SsaOp::Const(m, _)) if (*m & w.mask()) == w.mask() => {
            return Some(SsaOp::Copy(l));
        }
        (BinKind::Mul, SsaOp::Const(1, _))
        | (BinKind::UDiv | BinKind::SDiv, SsaOp::Const(1, _)) => return Some(SsaOp::Copy(l)),
        _ => {}
    }
    match (kind, lo) {
        (BinKind::Add | BinKind::Or | BinKind::Xor, SsaOp::Const(0, _)) => {
            return Some(SsaOp::Copy(r));
        }
        (BinKind::And | BinKind::Mul, SsaOp::Const(0, _)) => return Some(SsaOp::Const(0, w)),
        (BinKind::Mul, SsaOp::Const(1, _)) => return Some(SsaOp::Copy(r)),
        _ => {}
    }
    if same_val_or_slice(ssa, l, r) && matches!(kind, BinKind::Xor | BinKind::Sub) {
        return Some(SsaOp::Const(0, w));
    }
    if same_val_or_slice(ssa, l, r) && matches!(kind, BinKind::And | BinKind::Or) {
        return Some(SsaOp::Copy(l));
    }
    // A comparison is 0 or 1, so `cmp & 1` is the comparison.
    if kind == BinKind::And {
        for (c, one) in [(l, r), (r, l)] {
            if matches!(ssa.values[one.0 as usize].op, SsaOp::Const(1, _))
                && matches!(ssa.values[c.0 as usize].op, SsaOp::Cmp { .. })
                && ssa.values[c.0 as usize].width == w
            {
                return Some(SsaOp::Copy(c));
            }
        }
    }
    if kind == BinKind::Or
        && let Some(sel) = simplify_blend_or_to_select(ssa, l, r, w)
    {
        return Some(sel);
    }

    None
}

fn simplify_blend_or_to_select(ssa: &SsaFunc, l: ValueId, r: ValueId, w: Width) -> Option<SsaOp> {
    let peel_not_mask = |v: ValueId| -> Option<ValueId> {
        let rv = ssa.resolve(v);
        match &ssa.values[rv.0 as usize].op {
            SsaOp::UnaryOp {
                kind: UnKind::Not,
                val,
                ..
            } => Some(ssa.resolve(*val)),
            _ => None,
        }
    };
    let as_mask_select = |m: ValueId| -> Option<ValueId> {
        let rm = ssa.resolve(m);
        if let SsaOp::Select {
            cond, t_val, f_val, ..
        } = &ssa.values[rm.0 as usize].op
        {
            let tr = ssa.resolve(*t_val);
            let fr = ssa.resolve(*f_val);
            if let (SsaOp::Const(tv, _), SsaOp::Const(0, _)) =
                (&ssa.values[tr.0 as usize].op, &ssa.values[fr.0 as usize].op)
                && (*tv & w.mask()) == w.mask()
            {
                return Some(ssa.resolve(*cond));
            }
        }
        None
    };
    let split_and = |v: ValueId| -> Option<(ValueId, ValueId)> {
        let rv = ssa.resolve(v);
        if let SsaOp::BinOp {
            kind: BinKind::And,
            lhs,
            rhs,
            ..
        } = &ssa.values[rv.0 as usize].op
        {
            Some((ssa.resolve(*lhs), ssa.resolve(*rhs)))
        } else {
            None
        }
    };

    let (al, ar) = split_and(l)?;
    let (bl, br) = split_and(r)?;
    for &(cand_t_a, cand_t_b) in &[(al, ar), (ar, al)] {
        for &(cand_f_a, cand_f_b) in &[(bl, br), (br, bl)] {
            if let Some(m1) = as_mask_select(cand_t_a).map(|_| cand_t_a)
                && let Some(not_m2) = peel_not_mask(cand_f_a)
                && same_val_or_slice(ssa, m1, not_m2)
                && let Some(cond) = as_mask_select(m1)
            {
                return Some(SsaOp::Select {
                    cond,
                    t_val: cand_t_b,
                    f_val: cand_f_b,
                    width: w,
                });
            }
            if let Some(m2) = as_mask_select(cand_f_a).map(|_| cand_f_a)
                && let Some(not_m1) = peel_not_mask(cand_t_a)
                && same_val_or_slice(ssa, m2, not_m1)
                && let Some(cond) = as_mask_select(m2)
            {
                return Some(SsaOp::Select {
                    cond,
                    t_val: cand_f_b,
                    f_val: cand_t_b,
                    width: w,
                });
            }
        }
    }
    None
}

fn same_val_or_slice(ssa: &SsaFunc, a: ValueId, b: ValueId) -> bool {
    let ar = ssa.resolve(a);
    let br = ssa.resolve(b);
    if ar == br {
        return true;
    }
    matches!(
        (&ssa.values[ar.0 as usize].op, &ssa.values[br.0 as usize].op),
        (
            SsaOp::BitSlice {
                val: v1,
                lsb: l1,
                width: w1,
            },
            SsaOp::BitSlice {
                val: v2,
                lsb: l2,
                width: w2,
            },
        ) if l1 == l2 && w1 == w2 && ssa.resolve(*v1) == ssa.resolve(*v2)
    )
}

fn extract_32bit_operand(ssa: &SsaFunc, v: ValueId) -> Option<(ValueId, Option<(ValueId, u64)>)> {
    let r = ssa.resolve(v);
    match &ssa.values[r.0 as usize].op {
        SsaOp::UnaryOp {
            kind: UnKind::Zext | UnKind::Sext,
            val,
            ..
        }
        | SsaOp::BitSlice {
            val,
            lsb: 0,
            width: Width::B32,
        } => {
            let iv = ssa.resolve(*val);
            (ssa.values[iv.0 as usize].width == Width::B32).then_some((iv, None))
        }
        SsaOp::Const(c, _) => Some((r, Some((r, *c & 0xffff_ffff)))),
        _ if ssa.values[r.0 as usize].width == Width::B32 => Some((r, None)),
        _ => None,
    }
}

fn simplify_unop(ssa: &SsaFunc, kind: UnKind, v: ValueId, w: Width) -> Option<SsaOp> {
    let inner = &ssa.values[v.0 as usize].op;
    let inner_w = ssa.values[v.0 as usize].width;
    match kind {
        UnKind::Zext | UnKind::Trunc | UnKind::Sext if inner_w == w => Some(SsaOp::Copy(v)),
        UnKind::Trunc => {
            if let SsaOp::UnaryOp {
                kind: UnKind::Zext | UnKind::Sext,
                val: orig,
                ..
            } = inner
            {
                let orig = ssa.resolve(*orig);
                if ssa.values[orig.0 as usize].width == w {
                    return Some(SsaOp::Copy(orig));
                }
            }
            if w == Width::B32
                && let SsaOp::BinOp {
                    kind:
                        bk @ (BinKind::Add
                        | BinKind::Sub
                        | BinKind::Mul
                        | BinKind::And
                        | BinKind::Or
                        | BinKind::Xor),
                    lhs,
                    rhs,
                    width: Width::B64,
                } = inner
                && let (Some((lv, lconst)), Some((rv, rconst))) = (
                    extract_32bit_operand(ssa, *lhs),
                    extract_32bit_operand(ssa, *rhs),
                )
            {
                let l_op = lconst.map(|(orig_id, _)| orig_id).unwrap_or(lv);
                let r_op = rconst.map(|(orig_id, _)| orig_id).unwrap_or(rv);
                let l_ok = ssa.values[l_op.0 as usize].width == Width::B32
                    || matches!(ssa.values[l_op.0 as usize].op, SsaOp::Const(c, _) if c <= u32::MAX as u64);
                let r_ok = ssa.values[r_op.0 as usize].width == Width::B32
                    || matches!(ssa.values[r_op.0 as usize].op, SsaOp::Const(c, _) if c <= u32::MAX as u64);
                if l_ok && r_ok {
                    return Some(SsaOp::BinOp {
                        kind: *bk,
                        lhs: l_op,
                        rhs: r_op,
                        width: Width::B32,
                    });
                }
            }
            if let SsaOp::Const(c, _) = inner {
                return Some(SsaOp::Const(*c & w.mask(), w));
            }
            None
        }
        UnKind::Zext => {
            if let SsaOp::Const(c, ow) = inner {
                return Some(SsaOp::Const((*c & ow.mask()) & w.mask(), w));
            }
            if let SsaOp::UnaryOp {
                kind: UnKind::Zext,
                val: orig,
                ..
            } = inner
            {
                return Some(SsaOp::UnaryOp {
                    kind: UnKind::Zext,
                    val: ssa.resolve(*orig),
                    width: w,
                });
            }
            None
        }
        UnKind::Sext => {
            if let SsaOp::Const(c, ow) = inner {
                let sv = sign_extend_u64(*c & ow.mask(), ow.bits()) as u64;
                return Some(SsaOp::Const(sv & w.mask(), w));
            }
            None
        }
        UnKind::Not => {
            if let SsaOp::Const(c, _) = inner {
                return Some(SsaOp::Const((!c) & w.mask(), w));
            }
            None
        }
        UnKind::Neg => {
            if let SsaOp::Const(c, _) = inner {
                return Some(SsaOp::Const((0u64.wrapping_sub(*c)) & w.mask(), w));
            }
            None
        }
        UnKind::FNeg
        | UnKind::FAbs
        | UnKind::IntToFloat
        | UnKind::UintToFloat
        | UnKind::FloatToInt
        | UnKind::FloatToUint
        | UnKind::FloatCast
        | UnKind::Popcount => None,
    }
}

fn simplify_bitslice(ssa: &SsaFunc, v: ValueId, lsb: u8, w: Width) -> Option<SsaOp> {
    let v_op = &ssa.values[v.0 as usize].op;
    let v_w = ssa.values[v.0 as usize].width;
    if lsb == 0 && v_w == w {
        return Some(SsaOp::Copy(v));
    }
    if let SsaOp::Const(c, _) = v_op {
        return Some(SsaOp::Const((*c >> lsb) & w.mask(), w));
    }
    if lsb == 0
        && let SsaOp::UnaryOp {
            kind: UnKind::Zext,
            val: inner,
            ..
        } = v_op
    {
        let r = ssa.resolve(*inner);
        let rw = ssa.values[r.0 as usize].width;
        if rw == w {
            return Some(SsaOp::Copy(r));
        }
        if rw.bits() > w.bits() {
            return Some(SsaOp::BitSlice {
                val: r,
                lsb: 0,
                width: w,
            });
        }
    }
    if let SsaOp::BitSlice {
        val: inner,
        lsb: inner_lsb,
        width: inner_w,
    } = v_op
        && (lsb as u32) + w.bits() <= inner_w.bits()
    {
        return Some(SsaOp::BitSlice {
            val: ssa.resolve(*inner),
            lsb: lsb + *inner_lsb,
            width: w,
        });
    }
    if let SsaOp::BitInsert {
        base,
        val: ins_val,
        lsb: ilsb,
        width: iw,
    } = v_op
    {
        if *ilsb == lsb && *iw == w {
            return Some(SsaOp::Copy(ssa.resolve(*ins_val)));
        }
        // Reading non-overlapping slice -> forward to base!
        let end_read = lsb as u32 + w.bits();
        let end_ins = *ilsb as u32 + iw.bits();
        if end_read <= *ilsb as u32 || lsb as u32 >= end_ins {
            return Some(SsaOp::BitSlice {
                val: ssa.resolve(*base),
                lsb,
                width: w,
            });
        }
    }
    // A slice inside one lane of a vector reads the value put in that lane. A constant moved into
    // a floating-point register through an integer one (`mov x8, #...; fmov d1, x8`) is such a
    // lane. Only a constant is taken: the C output types it by its use. Any other value moved
    // that way changes how its bits are read (integer to floating point), which the C output has
    // no cast for, so it stays an opaque vector value.
    let (start, end) = (u32::from(lsb), u32::from(lsb) + w.bits());
    let const_bits = |v: ValueId, at: u32| match ssa.values[ssa.resolve(v).0 as usize].op {
        SsaOp::Const(c, cw) if at + w.bits() <= cw.bits() => {
            Some(SsaOp::Const((c >> at) & w.mask(), w))
        }
        _ => None,
    };
    if let SsaOp::VecInsertLane {
        vec,
        val: lane_val,
        lane,
        elem,
        ..
    } = v_op
    {
        let lane_start = u32::from(*lane) * elem.bits();
        let lane_end = lane_start + elem.bits();
        if start >= lane_start && end <= lane_end {
            return const_bits(*lane_val, start - lane_start);
        }
        if end <= lane_start || start >= lane_end {
            return Some(SsaOp::BitSlice {
                val: ssa.resolve(*vec),
                lsb,
                width: w,
            });
        }
    }
    if let SsaOp::VecSplat {
        val: lane_val,
        elem,
        ..
    } = v_op
    {
        let at = start % elem.bits();
        if at + w.bits() <= elem.bits() {
            return const_bits(*lane_val, at);
        }
        // Across lanes of a constant splat (`pxor xmm0, xmm0` read as a `double`): the lane repeats.
        if let SsaOp::Const(c, _) = ssa.values[ssa.resolve(*lane_val).0 as usize].op
            && w.bits() <= 64
            && elem.bits() <= 64
        {
            let lane = u128::from(c) & ((1u128 << elem.bits()) - 1);
            let pattern = (0..128)
                .step_by(elem.bits() as usize)
                .fold(0u128, |p, k| p | (lane << k));
            return Some(SsaOp::Const((pattern >> at) as u64 & w.mask(), w));
        }
    }
    None
}

fn simplify_bitinsert(
    ssa: &SsaFunc,
    base: ValueId,
    val: ValueId,
    lsb: u8,
    w: Width,
    out_w: Width,
) -> Option<SsaOp> {
    if lsb == 0 && matches!(ssa.values[base.0 as usize].op, SsaOp::Const(0, _)) {
        return Some(SsaOp::UnaryOp {
            kind: UnKind::Zext,
            val,
            width: out_w,
        });
    }
    if lsb == 0 && w == out_w {
        return Some(SsaOp::Copy(val));
    }
    if let (SsaOp::Const(b, _), SsaOp::Const(v, _)) = (
        &ssa.values[base.0 as usize].op,
        &ssa.values[val.0 as usize].op,
    ) {
        let field_mask = w.mask() << lsb;
        let combined = ((*b & !field_mask) | ((*v & w.mask()) << lsb)) & out_w.mask();
        return Some(SsaOp::Const(combined, out_w));
    }
    None
}

fn simplify_flag_cond(
    ssa: &mut SsaFunc,
    pred: CmpPred,
    flags: ValueId,
    flag_phi_cache: &mut FxHashMap<(ValueId, CmpPred), ValueId>,
) -> Option<SsaOp> {
    let fdef = ssa.values[flags.0 as usize].op.clone();
    let blk = ssa.values[flags.0 as usize].block;
    let addr = ssa.values[flags.0 as usize].addr;
    match fdef {
        SsaOp::SetFlags {
            kind: kind @ (FlagOpKind::Sub | FlagOpKind::Add),
            lhs,
            rhs,
            width,
            res,
        } => {
            let ops = (
                ssa.resolve(lhs),
                ssa.resolve(rhs),
                res.map(|v| ssa.resolve(v)),
            );
            arith_flag_cond(ssa, (blk, addr), kind == FlagOpKind::Add, pred, ops, width)
        }
        SsaOp::SetFlags {
            kind: FlagOpKind::FloatCmp,
            lhs,
            rhs,
            width,
            ..
        } => {
            let (l, r) = (ssa.resolve(lhs), ssa.resolve(rhs));
            let cmp = |pred| SsaOp::Cmp {
                pred,
                lhs: l,
                rhs: r,
                width,
            };
            let x86 = ssa.arch == BinaryArch::X86_64;
            Some(match pred {
                CmpPred::Eq => cmp(CmpPred::Eq),
                CmpPred::Ne => cmp(CmpPred::Ne),
                CmpPred::Ult | CmpPred::Slt => cmp(CmpPred::Slt),
                CmpPred::Ule | CmpPred::Sle => cmp(CmpPred::Sle),
                CmpPred::Ugt | CmpPred::Sgt => cmp(CmpPred::Sgt),
                CmpPred::Uge | CmpPred::Sge => cmp(CmpPred::Sge),
                // x86 `ucomisd` sets the parity flag, and arm64 `fcmp` the overflow flag, when the
                // operands are unordered (one is a NaN). x86 clears the overflow and sign flags.
                CmpPred::Parity | CmpPred::NoParity if x86 => {
                    unordered(ssa, (blk, addr), pred == CmpPred::Parity, l, r, width)
                }
                CmpPred::Overflow | CmpPred::NoOverflow if !x86 => {
                    unordered(ssa, (blk, addr), pred == CmpPred::Overflow, l, r, width)
                }
                CmpPred::Overflow | CmpPred::Negative if x86 => bool_const(false),
                CmpPred::NoOverflow | CmpPred::NonNegative if x86 => bool_const(true),
                // arm64 `mi`: less than.
                CmpPred::Negative => cmp(CmpPred::Slt),
                CmpPred::NonNegative => cmp(CmpPred::Sge),
                CmpPred::Overflow | CmpPred::NoOverflow | CmpPred::Parity | CmpPred::NoParity => {
                    return None;
                }
            })
        }
        SsaOp::SetFlags {
            kind: FlagOpKind::And,
            lhs,
            rhs,
            width,
            res,
        } => {
            // `test`, `and`, `tst` and `ands` clear the carry and overflow flags. x86 reads a clear
            // carry as `ae` (`Uge`) and arm64 as `lo` (`Ult`), so `be` and `a` read the zero flag
            // alone, and arm64 `ls` always holds.
            let x86 = ssa.arch == BinaryArch::X86_64;
            let pred = match pred {
                CmpPred::Negative => CmpPred::Slt,
                CmpPred::NonNegative => CmpPred::Sge,
                CmpPred::Overflow | CmpPred::NoOverflow => {
                    return Some(bool_const(pred == CmpPred::NoOverflow));
                }
                CmpPred::Parity | CmpPred::NoParity => return None,
                CmpPred::Ult | CmpPred::Uge => {
                    return Some(bool_const((pred == CmpPred::Uge) == x86));
                }
                CmpPred::Ule | CmpPred::Ugt if x86 => {
                    if pred == CmpPred::Ule {
                        CmpPred::Eq
                    } else {
                        CmpPred::Ne
                    }
                }
                CmpPred::Ule | CmpPred::Ugt => return Some(bool_const(pred == CmpPred::Ule)),
                p => p,
            };
            let l = ssa.resolve(lhs);
            let r = ssa.resolve(rhs);
            let zero = ssa.new_value(blk, addr, width, SsaOp::Const(0, width));
            if same_val_or_slice(ssa, l, r)
                && matches!(
                    pred,
                    CmpPred::Eq
                        | CmpPred::Ne
                        | CmpPred::Slt
                        | CmpPred::Sge
                        | CmpPred::Sle
                        | CmpPred::Sgt
                )
            {
                return Some(SsaOp::Cmp {
                    pred,
                    lhs: l,
                    rhs: zero,
                    width,
                });
            }
            if matches!(
                pred,
                CmpPred::Eq | CmpPred::Ne | CmpPred::Slt | CmpPred::Sge
            ) {
                let and_v = if let Some(rv) = res {
                    ssa.resolve(rv)
                } else {
                    ssa.new_value(
                        blk,
                        addr,
                        width,
                        SsaOp::BinOp {
                            kind: BinKind::And,
                            lhs: l,
                            rhs: r,
                            width,
                        },
                    )
                };
                return Some(SsaOp::Cmp {
                    pred,
                    lhs: and_v,
                    rhs: zero,
                    width,
                });
            }
            None
        }
        SsaOp::SetFlags {
            kind: FlagOpKind::Result,
            lhs,
            width,
            ..
        } => {
            // Flags from a result: `or` and `xor` clear the carry and overflow flags, so comparing
            // the result with 0 reads them too. The overflow and parity flags themselves are not
            // modeled (a shift sets the overflow flag from the bits it shifts out).
            let pred = match pred {
                CmpPred::Negative => CmpPred::Slt,
                CmpPred::NonNegative => CmpPred::Sge,
                p if p.is_flag_only() => return None,
                p => p,
            };
            let l = ssa.resolve(lhs);
            let zero = ssa.new_value(blk, addr, width, SsaOp::Const(0, width));
            Some(SsaOp::Cmp {
                pred,
                lhs: l,
                rhs: zero,
                width,
            })
        }
        SsaOp::SetFlags {
            kind: FlagOpKind::BitTest,
            lhs,
            rhs,
            width,
            ..
        } => {
            // arm64 `tbnz` reads the bit as `Ne`; x86 `bt` copies it into the carry flag, which
            // `b` (`Ult`) reads, and leaves the other flags undefined.
            let set = match pred {
                CmpPred::Ne | CmpPred::Ult => true,
                CmpPred::Eq | CmpPred::Uge => false,
                _ => return None,
            };
            let l = ssa.resolve(lhs);
            let r = ssa.resolve(rhs);
            let SsaOp::Const(bit, _) = ssa.values[r.0 as usize].op else {
                return None;
            };
            let zero = ssa.new_value(blk, addr, width, SsaOp::Const(0, width));
            if bit + 1 == u64::from(width.bits()) {
                return Some(SsaOp::Cmp {
                    pred: if set { CmpPred::Slt } else { CmpPred::Sge },
                    lhs: l,
                    rhs: zero,
                    width,
                });
            }
            let mask_v = ssa.new_value(blk, addr, width, SsaOp::Const(1u64 << bit, width));
            let and_v = ssa.new_value(
                blk,
                addr,
                width,
                SsaOp::BinOp {
                    kind: BinKind::And,
                    lhs: l,
                    rhs: mask_v,
                    width,
                },
            );
            Some(SsaOp::Cmp {
                pred: if set { CmpPred::Ne } else { CmpPred::Eq },
                lhs: and_v,
                rhs: zero,
                width,
            })
        }
        SsaOp::SetFlags {
            kind: FlagOpKind::MulOverflow,
            lhs,
            rhs,
            width,
            ..
        } => {
            // x86 `mul` and `imul` set the carry and overflow flags when the high half of the
            // product (`lhs`) is not the extension of the low half (`rhs`), and leave the other
            // flags undefined.
            let set = match pred {
                CmpPred::Overflow | CmpPred::Ult => true,
                CmpPred::NoOverflow | CmpPred::Uge => false,
                _ => return None,
            };
            Some(SsaOp::Cmp {
                pred: if set { CmpPred::Ne } else { CmpPred::Eq },
                lhs: ssa.resolve(lhs),
                rhs: ssa.resolve(rhs),
                width,
            })
        }
        SsaOp::Ccmp {
            prev_flags,
            cond: guard_pred,
            lhs,
            rhs,
            nzcv,
            width,
            is_add,
        } => {
            // `ccmp` (`ccmn`) sets the flags of `lhs - rhs` (`lhs + rhs`) when the guard holds, and
            // `nzcv` otherwise.
            let fallback_holds = nzcv_satisfies_pred(nzcv, pred)?;
            let ops = (ssa.resolve(lhs), ssa.resolve(rhs), None);
            let cur_op = arith_flag_cond(ssa, (blk, addr), is_add, pred, ops, width)?;
            let cur_val = ssa.new_value(blk, addr, Width::B8, cur_op);
            let pf = ssa.resolve(prev_flags);
            // If fallback NZCV causes `pred` to hold, guard failure means TRUE (`!guard || cur`),
            // else guard failure means FALSE (`guard && cur`).
            let (kind, guard) = if fallback_holds {
                (BinKind::Or, guard_pred.invert())
            } else {
                (BinKind::And, guard_pred)
            };
            let guard_eff = ssa.new_value(
                blk,
                addr,
                Width::B8,
                SsaOp::FlagCond {
                    pred: guard,
                    flags: pf,
                },
            );
            Some(SsaOp::BinOp {
                kind,
                lhs: guard_eff,
                rhs: cur_val,
                width: Width::B8,
            })
        }
        SsaOp::Phi { incoming, var_hint } => {
            if incoming.is_empty() {
                return None;
            }
            if let Some(&existing) = flag_phi_cache.get(&(flags, pred)) {
                return Some(SsaOp::Copy(existing));
            }
            let f_blk = ssa.values[flags.0 as usize].block;
            let f_addr = ssa.values[flags.0 as usize].addr;
            let new_phi = ssa.new_value(
                f_blk,
                f_addr,
                Width::B8,
                SsaOp::Phi {
                    var_hint: var_hint.saturating_add(500),
                    incoming: Vec::new(),
                },
            );
            flag_phi_cache.insert((flags, pred), new_phi);
            let mut folded_incoming = Vec::with_capacity(incoming.len());
            for (pred_bb, inc_flags) in incoming {
                let r_inc = ssa.resolve(inc_flags);
                let fc = if r_inc == flags {
                    new_phi
                } else if let Some(&cached) = flag_phi_cache.get(&(r_inc, pred)) {
                    cached
                } else {
                    let p_addr = ssa.blocks[pred_bb.0 as usize]
                        .end_va
                        .saturating_sub(4)
                        .max(ssa.blocks[pred_bb.0 as usize].start_va);
                    ssa.new_value(
                        pred_bb,
                        p_addr,
                        Width::B8,
                        SsaOp::FlagCond { pred, flags: r_inc },
                    )
                };
                folded_incoming.push((pred_bb, fc));
            }
            if let SsaOp::Phi {
                incoming: ref mut slot,
                ..
            } = ssa.values[new_phi.0 as usize].op
            {
                *slot = folded_incoming;
            }
            ssa.blocks[f_blk.0 as usize].phis.push(new_phi);
            Some(SsaOp::Copy(new_phi))
        }
        _ => None,
    }
}

fn bool_const(b: bool) -> SsaOp {
    SsaOp::Const(u64::from(b), Width::B8)
}

/// What `pred` reads from the flags of `l + r` (`is_add`) or `l - r`, `res` being the result when
/// the instruction kept it. Both architectures read a subtraction the same way; after an addition,
/// x86 sets the carry flag on a carry out and reads it set as `b` (`Ult`), arm64 sets C on a carry
/// out and reads it set as `hs` (`Uge`).
fn arith_flag_cond(
    ssa: &mut SsaFunc,
    (blk, addr): (BlockId, u64),
    is_add: bool,
    pred: CmpPred,
    (l, r, res): (ValueId, ValueId, Option<ValueId>),
    w: Width,
) -> Option<SsaOp> {
    let cmp = |pred, lhs, rhs| SsaOp::Cmp {
        pred,
        lhs,
        rhs,
        width: w,
    };
    let result = |ssa: &mut SsaFunc| {
        res.unwrap_or_else(|| {
            let kind = if is_add { BinKind::Add } else { BinKind::Sub };
            let op = SsaOp::BinOp {
                kind,
                lhs: l,
                rhs: r,
                width: w,
            };
            ssa.new_value(blk, addr, w, op)
        })
    };
    let zero = |ssa: &mut SsaFunc| ssa.new_value(blk, addr, w, SsaOp::Const(0, w));
    match pred {
        CmpPred::Eq | CmpPred::Ne if !is_add && res.is_none() => Some(cmp(pred, l, r)),
        CmpPred::Eq | CmpPred::Ne | CmpPred::Negative | CmpPred::NonNegative => {
            let pred = match pred {
                CmpPred::Negative => CmpPred::Slt,
                CmpPred::NonNegative => CmpPred::Sge,
                p => p,
            };
            let v = result(ssa);
            let z = zero(ssa);
            Some(cmp(pred, v, z))
        }
        CmpPred::Overflow | CmpPred::NoOverflow => {
            // Signed overflow: the sign of the result differs from that of both operands of an
            // addition, or from that of `l` when the operands of a subtraction differ in sign.
            let v = result(ssa);
            let mut xor = |a, b| {
                let op = SsaOp::BinOp {
                    kind: BinKind::Xor,
                    lhs: a,
                    rhs: b,
                    width: w,
                };
                ssa.new_value(blk, addr, w, op)
            };
            let a = xor(l, v);
            let b = if is_add { xor(r, v) } else { xor(l, r) };
            let both = SsaOp::BinOp {
                kind: BinKind::And,
                lhs: a,
                rhs: b,
                width: w,
            };
            let both = ssa.new_value(blk, addr, w, both);
            let z = zero(ssa);
            let pred = if pred == CmpPred::Overflow {
                CmpPred::Slt
            } else {
                CmpPred::Sge
            };
            Some(cmp(pred, both, z))
        }
        CmpPred::Parity | CmpPred::NoParity => None,
        _ if !is_add => Some(cmp(pred, l, r)),
        CmpPred::Slt | CmpPred::Sle | CmpPred::Sgt | CmpPred::Sge => {
            // `l + r` against 0, as `l` against `-r`.
            let neg_r = if let SsaOp::Const(c, cw) = ssa.values[r.0 as usize].op {
                let nc = 0u64.wrapping_sub(c) & cw.mask();
                ssa.new_value(blk, addr, w, SsaOp::Const(nc, w))
            } else {
                let op = SsaOp::UnaryOp {
                    kind: UnKind::Neg,
                    val: r,
                    width: w,
                };
                ssa.new_value(blk, addr, w, op)
            };
            Some(cmp(pred, l, neg_r))
        }
        _ => {
            // The carry, and for `be`/`a` (`ls`/`hi`) the zero flag: `Some(true)` is "or zero",
            // `Some(false)` "and not zero".
            let x86 = ssa.arch == BinaryArch::X86_64;
            let (carry, zf) = match (pred, x86) {
                (CmpPred::Ult, true) | (CmpPred::Uge, false) => (true, None),
                (CmpPred::Uge, true) | (CmpPred::Ult, false) => (false, None),
                (CmpPred::Ule, true) => (true, Some(true)),
                (CmpPred::Ugt, true) => (false, Some(false)),
                (CmpPred::Ugt, false) => (true, Some(false)),
                (CmpPred::Ule, false) => (false, Some(true)),
                _ => return None,
            };
            if let SsaOp::Const(k, _) = ssa.values[r.0 as usize].op
                && k & w.mask() != 0
            {
                // With `r` a constant other than 0, the carry is `l >= -r` and zero is `l == -r`.
                let n = 0u64.wrapping_sub(k) & w.mask();
                let n = ssa.new_value(blk, addr, w, SsaOp::Const(n, w));
                let pred = match (carry, zf) {
                    (true, None | Some(true)) => CmpPred::Uge,
                    (false, None | Some(false)) => CmpPred::Ult,
                    (true, Some(false)) => CmpPred::Ugt,
                    (false, Some(true)) => CmpPred::Ule,
                };
                return Some(cmp(pred, l, n));
            }
            if zf.is_some() {
                return None;
            }
            // Otherwise the carry is `l + r < l`.
            let v = result(ssa);
            let pred = if carry { CmpPred::Ult } else { CmpPred::Uge };
            Some(cmp(pred, v, l))
        }
    }
}

/// Whether the operands of a floating-point comparison are unordered (`l != l || r != r`), or,
/// with `set` false, ordered.
fn unordered(
    ssa: &mut SsaFunc,
    (blk, addr): (BlockId, u64),
    set: bool,
    l: ValueId,
    r: ValueId,
    w: Width,
) -> SsaOp {
    let pred = if set { CmpPred::Ne } else { CmpPred::Eq };
    let self_cmp = |v| SsaOp::Cmp {
        pred,
        lhs: v,
        rhs: v,
        width: w,
    };
    if l == r {
        return self_cmp(l);
    }
    let a = ssa.new_value(blk, addr, Width::B8, self_cmp(l));
    let b = ssa.new_value(blk, addr, Width::B8, self_cmp(r));
    SsaOp::BinOp {
        kind: if set { BinKind::Or } else { BinKind::And },
        lhs: a,
        rhs: b,
        width: Width::B8,
    }
}

/// Whether `pred` holds for the flags `nzcv` (`None` for the x86 parity flag).
fn nzcv_satisfies_pred(nzcv: u8, pred: CmpPred) -> Option<bool> {
    let n = (nzcv >> 3) & 1 != 0;
    let z = (nzcv >> 2) & 1 != 0;
    let c = (nzcv >> 1) & 1 != 0;
    let v = (nzcv & 1) != 0;
    Some(match pred {
        CmpPred::Eq => z,
        CmpPred::Ne => !z,
        CmpPred::Uge => c,
        CmpPred::Ult => !c,
        CmpPred::Ugt => c && !z,
        CmpPred::Ule => !c || z,
        CmpPred::Sge => n == v,
        CmpPred::Slt => n != v,
        CmpPred::Sgt => !z && (n == v),
        CmpPred::Sle => z || (n != v),
        CmpPred::Negative => n,
        CmpPred::NonNegative => !n,
        CmpPred::Overflow => v,
        CmpPred::NoOverflow => !v,
        CmpPred::Parity | CmpPred::NoParity => return None,
    })
}

fn simplify_cmp(
    ssa: &mut SsaFunc,
    pred: CmpPred,
    l: ValueId,
    r: ValueId,
    w: Width,
) -> Option<SsaOp> {
    if let (SsaOp::Const(lv, _), SsaOp::Const(rv, _)) =
        (&ssa.values[l.0 as usize].op, &ssa.values[r.0 as usize].op)
        && let Some(v) = eval_const_cmp(pred, *lv, *rv, w)
    {
        return Some(SsaOp::Const(u64::from(v), Width::B8));
    }
    if matches!(pred, CmpPred::Eq | CmpPred::Ne)
        && w == Width::B8
        && matches!(ssa.values[r.0 as usize].op, SsaOp::Const(0, _))
        && let SsaOp::BinOp {
            kind: BinKind::And,
            lhs: al,
            rhs: ar,
            ..
        } = &ssa.values[l.0 as usize].op
    {
        let al = *al;
        let ar = *ar;
        if let SsaOp::BitSlice {
            val: inner_x,
            lsb: 0,
            width: Width::B8,
        } = &ssa.values[ssa.resolve(al).0 as usize].op
        {
            let inner_x = *inner_x;
            if let SsaOp::Const(mask, _) = &ssa.values[ssa.resolve(ar).0 as usize].op {
                let mask = *mask;
                let xr = ssa.resolve(inner_x);
                if ssa.values[xr.0 as usize].width.bits() >= 32 {
                    let blk = ssa.values[l.0 as usize].block;
                    let addr = ssa.values[l.0 as usize].addr;
                    let x32 = if ssa.values[xr.0 as usize].width == Width::B32 {
                        xr
                    } else {
                        ssa.new_value(
                            blk,
                            addr,
                            Width::B32,
                            SsaOp::BitSlice {
                                val: xr,
                                lsb: 0,
                                width: Width::B32,
                            },
                        )
                    };
                    let mc =
                        ssa.new_value(blk, addr, Width::B32, SsaOp::Const(mask & 0xff, Width::B32));
                    let and32 = ssa.new_value(
                        blk,
                        addr,
                        Width::B32,
                        SsaOp::BinOp {
                            kind: BinKind::And,
                            lhs: x32,
                            rhs: mc,
                            width: Width::B32,
                        },
                    );
                    let z32 = ssa.new_value(blk, addr, Width::B32, SsaOp::Const(0, Width::B32));
                    return Some(SsaOp::Cmp {
                        pred,
                        lhs: and32,
                        rhs: z32,
                        width: Width::B32,
                    });
                }
            }
        }
    }

    // Fold `(select(cond, 1, 0) != 0)` -> `cond`, `(select(cond, 1, 0) == 0)` -> `!cond`.
    if let (
        SsaOp::Select {
            cond, t_val, f_val, ..
        },
        SsaOp::Const(0, _),
    ) = (&ssa.values[l.0 as usize].op, &ssa.values[r.0 as usize].op)
    {
        let t = ssa.resolve(*t_val);
        let f = ssa.resolve(*f_val);
        let c = ssa.resolve(*cond);
        if matches!(ssa.values[t.0 as usize].op, SsaOp::Const(1, _))
            && matches!(ssa.values[f.0 as usize].op, SsaOp::Const(0, _))
        {
            if pred == CmpPred::Ne {
                return Some(SsaOp::Copy(c));
            } else if pred == CmpPred::Eq
                && let SsaOp::Cmp {
                    pred: cp,
                    lhs,
                    rhs,
                    width: cw,
                } = &ssa.values[c.0 as usize].op
            {
                return Some(SsaOp::Cmp {
                    pred: cp.invert(),
                    lhs: *lhs,
                    rhs: *rhs,
                    width: *cw,
                });
            }
        }
    }
    None
}

// === Associative constant folding + Shift-Add multiplication + Granlund-Montgomery Magic Division ===

fn unwrap_to_32(ssa: &SsaFunc, mut v: ValueId) -> ValueId {
    for _ in 0..8 {
        v = ssa.resolve(v);
        match &ssa.values[v.0 as usize].op {
            SsaOp::BitSlice {
                val,
                lsb: 0,
                width: Width::B32,
            }
            | SsaOp::UnaryOp {
                kind: UnKind::Zext | UnKind::Sext | UnKind::Trunc,
                val,
                ..
            } => {
                v = *val;
            }
            _ => break,
        }
    }
    v
}

#[derive(Clone, Copy)]
struct MulHi32 {
    x: ValueId,
    magic: u64,
    signed_mul: bool,
    shift_from_32: u32,
    has_add_back: bool,
}

fn extract_mul_hi_32(ssa: &SsaFunc, v: ValueId) -> Option<MulHi32> {
    let mut cur = ssa.resolve(v);
    let mut extra_shift = 0u32;

    loop {
        cur = ssa.resolve(cur);
        match &ssa.values[cur.0 as usize].op {
            SsaOp::BitSlice {
                val,
                lsb: 0,
                width: Width::B32,
            }
            | SsaOp::UnaryOp {
                kind: UnKind::Trunc,
                val,
                ..
            } => {
                cur = *val;
            }
            SsaOp::BitSlice {
                val,
                lsb: 32,
                width: Width::B32,
            } => {
                extra_shift += 32;
                cur = *val;
            }
            SsaOp::BinOp {
                kind: BinKind::Ashr | BinKind::Lshr,
                lhs,
                rhs,
                ..
            } => {
                let lhs = *lhs;
                if let SsaOp::Const(sh, _) = &ssa.values[ssa.resolve(*rhs).0 as usize].op {
                    extra_shift += *sh as u32;
                    cur = lhs;
                } else {
                    return None;
                }
            }
            SsaOp::BinOp {
                kind: BinKind::Add,
                lhs,
                rhs,
                width: Width::B32,
            } => {
                // Handle `(u32)(mulhi + x) >> s` when M > 2^31 - 1 in signed magic div.
                let l = ssa.resolve(*lhs);
                let r = ssa.resolve(*rhs);
                if let Some(mut inner) = extract_mul_hi_32(ssa, l)
                    && unwrap_to_32(ssa, r) == unwrap_to_32(ssa, inner.x)
                    && inner.shift_from_32 == 0
                {
                    inner.has_add_back = true;
                    inner.shift_from_32 += extra_shift;
                    return Some(inner);
                }
                if let Some(mut inner) = extract_mul_hi_32(ssa, r)
                    && unwrap_to_32(ssa, l) == unwrap_to_32(ssa, inner.x)
                    && inner.shift_from_32 == 0
                {
                    inner.has_add_back = true;
                    inner.shift_from_32 += extra_shift;
                    return Some(inner);
                }
                return None;
            }
            SsaOp::BinOp {
                kind: BinKind::Mul,
                lhs,
                rhs,
                width: Width::B64,
            } => {
                if !(32..64).contains(&extra_shift) {
                    return None;
                }
                let l = ssa.resolve(*lhs);
                let r = ssa.resolve(*rhs);
                let (x_ext, magic_v) =
                    match (&ssa.values[l.0 as usize].op, &ssa.values[r.0 as usize].op) {
                        (_, SsaOp::Const(m, _)) => (l, *m),
                        (SsaOp::Const(m, _), _) => (r, *m),
                        (
                            _,
                            SsaOp::UnaryOp {
                                kind: UnKind::Sext | UnKind::Zext,
                                val: mv,
                                ..
                            },
                        ) => {
                            if let SsaOp::Const(m, _) = &ssa.values[ssa.resolve(*mv).0 as usize].op
                            {
                                (l, *m)
                            } else {
                                return None;
                            }
                        }
                        (
                            SsaOp::UnaryOp {
                                kind: UnKind::Sext | UnKind::Zext,
                                val: mv,
                                ..
                            },
                            _,
                        ) => {
                            if let SsaOp::Const(m, _) = &ssa.values[ssa.resolve(*mv).0 as usize].op
                            {
                                (r, *m)
                            } else {
                                return None;
                            }
                        }
                        _ => return None,
                    };
                let (x, signed_mul) = match &ssa.values[x_ext.0 as usize].op {
                    SsaOp::UnaryOp {
                        kind: UnKind::Sext,
                        val: xv,
                        ..
                    } => (ssa.resolve(*xv), true),
                    SsaOp::UnaryOp {
                        kind: UnKind::Zext,
                        val: xv,
                        ..
                    } => (ssa.resolve(*xv), false),
                    SsaOp::BitSlice {
                        val: xv,
                        lsb: 0,
                        width: Width::B32,
                    } => (ssa.resolve(*xv), false),
                    _ => return None,
                };
                return Some(MulHi32 {
                    x,
                    magic: magic_v,
                    signed_mul,
                    shift_from_32: extra_shift - 32,
                    has_add_back: false,
                });
            }
            _ => return None,
        }
    }
}

fn is_sign_bit_extract_32(
    ssa: &SsaFunc,
    v: ValueId,
    target_x: ValueId,
    mul_prod_opt: Option<&MulHi32>,
) -> Option<i32> {
    let r = ssa.resolve(v);
    match &ssa.values[r.0 as usize].op {
        // `Lshr(x, 31)` -> +1 when x < 0
        SsaOp::BinOp {
            kind: BinKind::Lshr,
            lhs,
            rhs,
            width: Width::B32,
        } => {
            if unwrap_to_32(ssa, *lhs) == unwrap_to_32(ssa, target_x)
                && matches!(
                    ssa.values[ssa.resolve(*rhs).0 as usize].op,
                    SsaOp::Const(31, _)
                )
            {
                return Some(1);
            }
        }
        // `Ashr(x, 31)` -> -1 when x < 0 (GCC emits `- (x >>s 31)`)
        SsaOp::BinOp {
            kind: BinKind::Ashr,
            lhs,
            rhs,
            width: Width::B32,
        } => {
            if unwrap_to_32(ssa, *lhs) == unwrap_to_32(ssa, target_x)
                && matches!(
                    ssa.values[ssa.resolve(*rhs).0 as usize].op,
                    SsaOp::Const(31, _)
                )
            {
                return Some(-1);
            }
        }
        // `Lshr(prod, 63)` -> +1 when prod < 0 (Clang ARM64 emits `+ (prod >>u 63)`)
        SsaOp::BitSlice {
            val,
            lsb: 0,
            width: Width::B32,
        } => {
            if let Some(SignProd::Yes(s)) = check_prod_sign_shift(ssa, *val, target_x, mul_prod_opt)
            {
                return Some(s);
            }
        }
        _ => {
            if let Some(SignProd::Yes(s)) = check_prod_sign_shift(ssa, r, target_x, mul_prod_opt) {
                return Some(s);
            }
        }
    }
    None
}

enum SignProd {
    Yes(i32),
}

fn check_prod_sign_shift(
    ssa: &SsaFunc,
    v: ValueId,
    target_x: ValueId,
    _mul_prod_opt: Option<&MulHi32>,
) -> Option<SignProd> {
    let r = ssa.resolve(v);
    if let SsaOp::BinOp {
        kind: BinKind::Lshr,
        lhs,
        rhs,
        width: Width::B64,
    } = &ssa.values[r.0 as usize].op
    {
        let lhs = *lhs;
        let rhs = *rhs;
        if matches!(
            ssa.values[ssa.resolve(rhs).0 as usize].op,
            SsaOp::Const(63, _)
        ) && let SsaOp::BinOp {
            kind: BinKind::Mul,
            lhs: ml,
            rhs: mr,
            ..
        } = &ssa.values[ssa.resolve(lhs).0 as usize].op
        {
            let ml_r = ssa.resolve(*ml);
            let mr_r = ssa.resolve(*mr);
            let tx = unwrap_to_32(ssa, target_x);
            if unwrap_to_32(ssa, ml_r) == tx || unwrap_to_32(ssa, mr_r) == tx {
                return Some(SignProd::Yes(1));
            }
        }
    }
    None
}

fn verify_signed_magic_div(magic: u64, shift: u32, add_back: bool) -> Option<i32> {
    let m_eff: i128 = if add_back {
        (magic as u32) as i128
    } else {
        (magic as i32) as i128
    };
    if m_eff <= 0 {
        return None;
    }
    let denom_pow = 1i128 << (32 + shift);
    let est = (denom_pow + m_eff - 1) / m_eff;
    for cand in [est - 1, est, est + 1] {
        if cand < 2 || cand > i32::MAX as i128 {
            continue;
        }
        let d = cand as i32;
        let tests: [i32; 16] = [
            0,
            1,
            2,
            -1,
            -2,
            d - 1,
            d,
            d + 1,
            -(d - 1),
            -d,
            -(d + 1),
            1000,
            -1000,
            i32::MAX,
            i32::MIN + 1,
            1234567,
        ];
        let mut ok = true;
        for &a in &tests {
            let mut prod = (a as i64) * ((magic as i32) as i64);
            let hi32 = (prod >> 32) as i32;
            let mut q = if add_back {
                hi32.wrapping_add(a) >> shift
            } else {
                prod >>= 32 + shift;
                prod as i32
            };
            if a < 0 {
                q = q.wrapping_add(1);
            }
            if q != a / d {
                ok = false;
                break;
            }
        }
        if ok {
            return Some(d);
        }
    }
    None
}

fn verify_unsigned_magic_div(magic: u64, shift: u32, add_back: bool) -> Option<u32> {
    let m = (magic as u32) as u128;
    if m == 0 {
        return None;
    }
    let est = if add_back {
        (1u128 << (33 + shift)) / ((1u128 << 32) + m)
    } else {
        (1u128 << (32 + shift)) / m
    };
    for cand in [est.saturating_sub(1), est, est + 1] {
        if cand < 2 || cand > u32::MAX as u128 {
            continue;
        }
        let d = cand as u32;
        let tests: [u32; 12] = [
            0,
            1,
            2,
            d - 1,
            d,
            d + 1,
            1000,
            u32::MAX,
            u32::MAX - 1,
            0x8000_0000,
            0x7fff_ffff,
            0x1234_5678,
        ];
        let mut ok = true;
        for &a in &tests {
            let t = (((a as u64) * (m as u64)) >> 32) as u32;
            let q = if add_back {
                (t.wrapping_add((a.wrapping_sub(t)) >> 1)) >> shift
            } else {
                t >> shift
            };
            if q != a / d {
                ok = false;
                break;
            }
        }
        if ok {
            return Some(d);
        }
    }
    None
}

fn simplify_binop_alloc(
    ssa: &mut SsaFunc,
    kind: BinKind,
    l: ValueId,
    r: ValueId,
    w: Width,
) -> Option<SsaOp> {
    // Associative constant folding across all widths (eliminates `(v + 4)[-1]`, `(x + 32) - 32`).
    if matches!(kind, BinKind::Add | BinKind::Sub)
        && let SsaOp::Const(c2, _) = &ssa.values[r.0 as usize].op
    {
        let c2 = *c2;
        if let SsaOp::BinOp {
            kind: inner_k @ (BinKind::Add | BinKind::Sub),
            lhs: x,
            rhs: c1_id,
            width: iw,
        } = &ssa.values[l.0 as usize].op
            && *iw == w
        {
            let inner_k = *inner_k;
            let x = *x;
            let c1_id = *c1_id;
            if let SsaOp::Const(c1, _) = &ssa.values[ssa.resolve(c1_id).0 as usize].op {
                let c1 = *c1;
                let mask = w.mask();
                let c1s = if inner_k == BinKind::Add {
                    c1 & mask
                } else {
                    0u64.wrapping_sub(c1) & mask
                };
                let c2s = if kind == BinKind::Add {
                    c2 & mask
                } else {
                    0u64.wrapping_sub(c2) & mask
                };
                let combined = c1s.wrapping_add(c2s) & mask;
                let xr = ssa.resolve(x);
                if combined == 0 {
                    return Some(SsaOp::Copy(xr));
                }
                let blk = ssa.values[l.0 as usize].block;
                let addr = ssa.values[l.0 as usize].addr;
                let nc = ssa.new_value(blk, addr, w, SsaOp::Const(combined, w));
                return Some(SsaOp::BinOp {
                    kind: BinKind::Add,
                    lhs: xr,
                    rhs: nc,
                    width: w,
                });
            }
        }
    }

    // Normalize `x - (-1)` (e.g. `pcmpeqd` `0xffff_ffff` subtract idiom) -> `x + 1`.
    if kind == BinKind::Sub
        && let SsaOp::Const(c, _) = &ssa.values[r.0 as usize].op
        && (*c & w.mask()) == w.mask()
    {
        let blk = ssa.values[l.0 as usize].block;
        let addr = ssa.values[l.0 as usize].addr;
        let one = ssa.new_value(blk, addr, w, SsaOp::Const(1, w));
        return Some(SsaOp::BinOp {
            kind: BinKind::Add,
            lhs: l,
            rhs: one,
            width: w,
        });
    }

    // Shift-add multiplication recovery: `x + (x << k)` -> `x * ((1 << k) + 1)`.
    if kind == BinKind::Add {
        for (a, b) in [(l, r), (r, l)] {
            if let SsaOp::BinOp {
                kind: BinKind::Shl,
                lhs: sl,
                rhs: sr,
                ..
            } = &ssa.values[b.0 as usize].op
            {
                let sl = *sl;
                let sr = *sr;
                if ssa.resolve(sl) == a
                    && let SsaOp::Const(sh, _) = &ssa.values[ssa.resolve(sr).0 as usize].op
                    && *sh <= 4
                {
                    let k = 1u64 + (1u64 << *sh);
                    let blk = ssa.values[a.0 as usize].block;
                    let addr = ssa.values[a.0 as usize].addr;
                    let kc = ssa.new_value(blk, addr, w, SsaOp::Const(k, w));
                    return Some(SsaOp::BinOp {
                        kind: BinKind::Mul,
                        lhs: a,
                        rhs: kc,
                        width: w,
                    });
                }
            }
        }
    }

    None
}

/// Division by a constant, which compilers emit as a high multiply and a shift, and the remainder
/// computed from it, for `N`-bit values (`N` up to 64):
/// - `umulh(x, m) >> s` is `x / d` for every `N`-bit `x` when `2^(N+s) <= m*d <= 2^(N+s) + 2^s`
///   (Granlund and Montgomery 1994, theorem 4.2); `d` is the only candidate near `2^(N+s) / m`.
/// - `(h >> s) - (x >> (N-1))` and `(h >> s) + (h >>> (N-1))`, with `h` the signed high product of
///   `x` and `m` (plus `x` when `m` needs all `N` bits), are `x / d`; see `signed_magic_divisor`.
/// - `x - (x / d) * d` is `x % d`.
fn try_recover_div_by_mul_hi(
    ssa: &mut SsaFunc,
    kind: BinKind,
    l: ValueId,
    r: ValueId,
    w: Width,
) -> Option<SsaOp> {
    let bits = w.bits();
    if bits > 64 {
        return None;
    }
    let const_of = |ssa: &SsaFunc, v: ValueId| match ssa.values[ssa.resolve(v).0 as usize].op {
        SsaOp::Const(c, _) => Some(c & w.mask()),
        _ => None,
    };
    match kind {
        BinKind::Lshr => {
            let s = const_of(ssa, r).filter(|&s| s < u64::from(bits))?;
            let SsaOp::BinOp {
                kind: BinKind::UMulHi,
                lhs,
                rhs,
                width,
            } = ssa.values[l.0 as usize].op
            else {
                return None;
            };
            if width != w {
                return None;
            }
            let (x, m) = match (const_of(ssa, lhs), const_of(ssa, rhs)) {
                (_, Some(m)) => (ssa.resolve(lhs), m),
                (Some(m), None) => (ssa.resolve(rhs), m),
                (None, None) => return None,
            };
            let n = 1u128 << (u64::from(bits) + s);
            let d0 = n / u128::from(m.max(1));
            let d = [d0, d0 + 1].into_iter().find(|&d| {
                let md = u128::from(m) * d;
                (2..=u128::from(w.mask())).contains(&d) && md >= n && md - n <= 1u128 << s
            })?;
            let (blk, addr) = (
                ssa.values[l.0 as usize].block,
                ssa.values[l.0 as usize].addr,
            );
            let dc = ssa.new_value(blk, addr, w, SsaOp::Const(d as u64, w));
            Some(SsaOp::BinOp {
                kind: BinKind::UDiv,
                lhs: x,
                rhs: dc,
                width: w,
            })
        }
        BinKind::Sub | BinKind::Add => {
            if let Some((x, d)) = signed_div_by_mul_hi(ssa, kind, l, r, w) {
                let (blk, addr) = (
                    ssa.values[l.0 as usize].block,
                    ssa.values[l.0 as usize].addr,
                );
                let dc = ssa.new_value(blk, addr, w, SsaOp::Const(d, w));
                return Some(SsaOp::BinOp {
                    kind: BinKind::SDiv,
                    lhs: x,
                    rhs: dc,
                    width: w,
                });
            }
            let SsaOp::BinOp {
                kind: BinKind::Mul,
                lhs: ml,
                rhs: mr,
                ..
            } = ssa.values[r.0 as usize].op
            else {
                return None;
            };
            if kind != BinKind::Sub {
                return None;
            }
            [(ml, mr), (mr, ml)].into_iter().find_map(|(q, dv)| {
                let d = const_of(ssa, dv)?;
                let SsaOp::BinOp {
                    kind: dk @ (BinKind::UDiv | BinKind::SDiv),
                    lhs: qx,
                    rhs: qd,
                    width: qw,
                } = ssa.values[ssa.resolve(q).0 as usize].op
                else {
                    return None;
                };
                (qw == w && ssa.resolve(qx) == l && const_of(ssa, qd) == Some(d)).then(|| {
                    SsaOp::BinOp {
                        kind: if dk == BinKind::UDiv {
                            BinKind::URem
                        } else {
                            BinKind::SRem
                        },
                        lhs: l,
                        rhs: ssa.resolve(dv),
                        width: w,
                    }
                })
            })
        }
        _ => None,
    }
}

/// `x` and `d` when `l kind r` is a signed `N`-bit division of `x` by the constant `d`:
/// `(h >> s) - (x >> (N-1))` (GCC) or `(h >> s) + (h >>> (N-1))` (clang, MSVC), where `h` is the
/// high half of the signed product of `x` and the magic number, and `s` may be 0. Both add one
/// when `x` is negative: `h` has the sign of `x`, and so does `h >> s`, which MSVC takes the sign
/// bit of.
fn signed_div_by_mul_hi(
    ssa: &SsaFunc,
    kind: BinKind,
    l: ValueId,
    r: ValueId,
    w: Width,
) -> Option<(ValueId, u64)> {
    let op = |v: ValueId| &ssa.values[ssa.resolve(v).0 as usize].op;
    let sign_shift = u64::from(w.bits()) - 1;
    let shift_sign = |v: ValueId, want: BinKind| match op(v) {
        SsaOp::BinOp {
            kind: k,
            lhs,
            rhs,
            width,
        } if *k == want
            && *width == w
            && matches!(op(*rhs), SsaOp::Const(c, _) if *c == sign_shift) =>
        {
            Some(ssa.resolve(*lhs))
        }
        _ => None,
    };
    let candidates = if kind == BinKind::Add {
        vec![(l, r), (r, l)]
    } else {
        vec![(l, r)]
    };
    for (est, sign) in candidates {
        let Some((x, m, s)) = signed_mul_hi_shift(ssa, est, w) else {
            continue;
        };
        let sign_ok = if kind == BinKind::Sub {
            shift_sign(sign, BinKind::Ashr).is_some_and(|x2| same_val_or_slice(ssa, x2, x))
        } else {
            // The sign bit of the high product, shifted or not, which may be a second copy of it.
            shift_sign(sign, BinKind::Lshr)
                .and_then(|h| signed_mul_hi_shift(ssa, h, w))
                .is_some_and(|(x2, m2, _)| same_val_or_slice(ssa, x2, x) && m2 == m)
        };
        if sign_ok && let Some(d) = signed_magic_divisor(m, s, w.bits()) {
            return Some((x, d));
        }
    }
    None
}

/// `(x, m, s)` for `v = h >> s` (or `v = h`, `s = 0`), where `h` is `smulh(x, m)` with `m` below
/// `2^(N-1)`, or `smulh(x, m) + x` with `m` from `2^(N-1)` (the multiplier is `m` read as
/// unsigned), all `N` bits wide.
fn signed_mul_hi_shift(ssa: &SsaFunc, v: ValueId, w: Width) -> Option<(ValueId, u64, u32)> {
    let op = |v: ValueId| &ssa.values[ssa.resolve(v).0 as usize].op;
    let bits = w.bits();
    let (h, s) = match op(v) {
        SsaOp::BinOp {
            kind: BinKind::Ashr,
            lhs,
            rhs,
            width,
        } if *width == w => match op(*rhs) {
            SsaOp::Const(s, _) if *s < u64::from(bits) => (ssa.resolve(*lhs), *s as u32),
            _ => return None,
        },
        _ => (ssa.resolve(v), 0),
    };
    let mul_hi = |v: ValueId| match op(v) {
        SsaOp::BinOp {
            kind: BinKind::SMulHi,
            lhs,
            rhs,
            width,
        } if *width == w => match (op(*lhs), op(*rhs)) {
            (_, SsaOp::Const(m, _)) => Some((ssa.resolve(*lhs), *m & w.mask())),
            (SsaOp::Const(m, _), _) => Some((ssa.resolve(*rhs), *m & w.mask())),
            _ => None,
        },
        _ => None,
    };
    let top = 1u64 << (bits - 1);
    if let Some((x, m)) = mul_hi(h) {
        return (m < top).then_some((x, m, s));
    }
    let SsaOp::BinOp {
        kind: BinKind::Add,
        lhs,
        rhs,
        width,
    } = op(h)
    else {
        return None;
    };
    if *width != w {
        return None;
    }
    let (lhs, rhs) = (ssa.resolve(*lhs), ssa.resolve(*rhs));
    [(lhs, rhs), (rhs, lhs)].into_iter().find_map(|(p, x)| {
        mul_hi(p)
            .and_then(|(px, m)| (same_val_or_slice(ssa, px, x) && m >= top).then_some((x, m, s)))
    })
}

/// The divisor `d` for which `floor(x * m / 2^(N+s))`, plus one when `x` is negative, is the
/// truncated quotient `x / d` for every signed `N`-bit `x`. With `e = m*d - 2^(N+s)`,
/// `x * m / 2^(N+s)` is `x/d + x*e / (d * 2^(N+s))`, and for `x` other than 0 the second term
/// moves `x/d` away from zero by more than 0 and at most `1/d` when `0 < e <= 2^(s+1)`, since
/// `|x| <= 2^(N-1)`. Only the `d` just above `2^(N+s) / m` can meet that.
fn signed_magic_divisor(m: u64, s: u32, bits: u32) -> Option<u64> {
    let n = 1u128 << (bits + s);
    let m = u128::from(m.max(1));
    let d = n / m + 1;
    let max_d = (1u128 << (bits - 1)) - 1;
    ((2..=max_d).contains(&d) && m * d - n <= 1u128 << (s + 1)).then_some(d as u64)
}

fn try_recover_magic_div_or_mod(
    ssa: &mut SsaFunc,
    kind: BinKind,
    l: ValueId,
    r: ValueId,
    w: Width,
) -> Option<SsaOp> {
    if w != Width::B32 {
        return None;
    }

    // Modulo recovery: `x - (SDiv(x, d) * d)` -> `SRem(x, d)` (or `UDiv` -> `URem`).
    let r_unwrapped = unwrap_to_32(ssa, r);
    if kind == BinKind::Sub
        && let SsaOp::BinOp {
            kind: BinKind::Mul,
            lhs: ml,
            rhs: mr,
            ..
        } = &ssa.values[r_unwrapped.0 as usize].op
    {
        let mlr = unwrap_to_32(ssa, *ml);
        let mrr = unwrap_to_32(ssa, *mr);
        for (qv, dv) in [(mlr, mrr), (mrr, mlr)] {
            if let SsaOp::Const(d_const, _) = &ssa.values[dv.0 as usize].op {
                let d_const = *d_const;
                if let SsaOp::BinOp {
                    kind: dk @ (BinKind::SDiv | BinKind::UDiv),
                    lhs: dx,
                    rhs: dc,
                    width: Width::B32,
                } = &ssa.values[qv.0 as usize].op
                {
                    let dk = *dk;
                    let dx = *dx;
                    let dc = *dc;
                    if unwrap_to_32(ssa, dx) == unwrap_to_32(ssa, l)
                        && matches!(ssa.values[ssa.resolve(dc).0 as usize].op, SsaOp::Const(dc_v, _) if dc_v == d_const)
                    {
                        let rk = if dk == BinKind::SDiv {
                            BinKind::SRem
                        } else {
                            BinKind::URem
                        };
                        return Some(SsaOp::BinOp {
                            kind: rk,
                            lhs: ssa.resolve(dx),
                            rhs: dv,
                            width: Width::B32,
                        });
                    }
                }
            }
        }
    }

    // Signed magic-number division: `mulhi_term + sign_bit` or `mulhi_term - (x >>s 31)`.
    if matches!(kind, BinKind::Add | BinKind::Sub) {
        let pairs = if kind == BinKind::Add {
            vec![(l, r), (r, l)]
        } else {
            vec![(l, r)]
        };
        for (m_cand, s_cand) in pairs {
            if let Some(mhi) = extract_mul_hi_32(ssa, m_cand)
                && mhi.signed_mul
                && let Some(sign_mul) = is_sign_bit_extract_32(ssa, s_cand, mhi.x, Some(&mhi))
                && ((kind == BinKind::Add && sign_mul == 1)
                    || (kind == BinKind::Sub && sign_mul == -1))
                && let Some(d) =
                    verify_signed_magic_div(mhi.magic, mhi.shift_from_32, mhi.has_add_back)
            {
                let blk = ssa.values[l.0 as usize].block;
                let addr = ssa.values[l.0 as usize].addr;
                let dc = ssa.new_value(blk, addr, Width::B32, SsaOp::Const(d as u64, Width::B32));
                return Some(SsaOp::BinOp {
                    kind: BinKind::SDiv,
                    lhs: mhi.x,
                    rhs: dc,
                    width: Width::B32,
                });
            }
        }
    }

    // Unsigned magic-number division (direct or add-back).
    if kind == BinKind::Lshr
        && let SsaOp::Const(sh, _) = &ssa.values[r.0 as usize].op
    {
        let sh = *sh;
        // Direct: `(Zext(x) * M) >> (32 + sh)`
        if let Some(mhi) = extract_mul_hi_32(ssa, l)
            && !mhi.signed_mul
            && let Some(d) =
                verify_unsigned_magic_div(mhi.magic, mhi.shift_from_32 + sh as u32, false)
        {
            let blk = ssa.values[l.0 as usize].block;
            let addr = ssa.values[l.0 as usize].addr;
            let dc = ssa.new_value(blk, addr, Width::B32, SsaOp::Const(d as u64, Width::B32));
            return Some(SsaOp::BinOp {
                kind: BinKind::UDiv,
                lhs: mhi.x,
                rhs: dc,
                width: Width::B32,
            });
        }
        // Add-back: `(t + ((x - t) >> 1)) >> sh`
        if let SsaOp::BinOp {
            kind: BinKind::Add,
            lhs: al,
            rhs: ar,
            width: Width::B32,
        } = &ssa.values[l.0 as usize].op
        {
            let alr = ssa.resolve(*al);
            let arr = ssa.resolve(*ar);
            for (t_cand, half_diff) in [(alr, arr), (arr, alr)] {
                if let Some(mhi) = extract_mul_hi_32(ssa, t_cand)
                    && !mhi.signed_mul
                    && mhi.shift_from_32 == 0
                    && let SsaOp::BinOp {
                        kind: BinKind::Lshr,
                        lhs: diff,
                        rhs: one_c,
                        width: Width::B32,
                    } = &ssa.values[half_diff.0 as usize].op
                {
                    let diff = *diff;
                    let one_c = *one_c;
                    if matches!(
                        ssa.values[ssa.resolve(one_c).0 as usize].op,
                        SsaOp::Const(1, _)
                    ) && let SsaOp::BinOp {
                        kind: BinKind::Sub,
                        lhs: dx,
                        rhs: dt,
                        width: Width::B32,
                    } = &ssa.values[ssa.resolve(diff).0 as usize].op
                    {
                        let dx = *dx;
                        let dt = *dt;
                        let dt_matches = unwrap_to_32(ssa, dt) == unwrap_to_32(ssa, t_cand)
                            || extract_mul_hi_32(ssa, dt).is_some_and(|m2| {
                                !m2.signed_mul
                                    && m2.magic == mhi.magic
                                    && m2.shift_from_32 == 0
                                    && unwrap_to_32(ssa, m2.x) == unwrap_to_32(ssa, mhi.x)
                            });
                        if unwrap_to_32(ssa, dx) == unwrap_to_32(ssa, mhi.x)
                            && dt_matches
                            && let Some(d) = verify_unsigned_magic_div(mhi.magic, sh as u32, true)
                        {
                            let blk = ssa.values[l.0 as usize].block;
                            let addr = ssa.values[l.0 as usize].addr;
                            let dc = ssa.new_value(
                                blk,
                                addr,
                                Width::B32,
                                SsaOp::Const(d as u64, Width::B32),
                            );
                            return Some(SsaOp::BinOp {
                                kind: BinKind::UDiv,
                                lhs: mhi.x,
                                rhs: dc,
                                width: Width::B32,
                            });
                        }
                    }
                }
            }
        }
    }

    None
}

// === Core 128-bit NEON Vector Scalarization & Horizontal Reduction Pass ===

/// Scalarizes NEON 64/128-bit vector stores (`movi`/`dup`/`add`/`orr`/`uzp1`/const-pool)
/// and horizontal vector reductions (`addv` + `fmov`) into pure scalar SSA operations.
pub fn scalarize_vectors(ssa: &mut SsaFunc, index: &BinaryIndex) {
    let mut ctx = VecScalarizer::default();

    // Pass 1: Scalarizing vector stores (`local_array_and_call`, `alloc_helper`).
    for bb_idx in 0..ssa.blocks.len() {
        let stmts = ssa.blocks[bb_idx].stmts.clone();
        let mut new_stmts = Vec::with_capacity(stmts.len());
        for sid in stmts {
            if let SsaOp::Store { addr, val, width } = ssa.values[sid.0 as usize].op.clone()
                && matches!(width, Width::B64 | Width::B128 | Width::B256)
                && let Some((elem, lanes)) = ctx.infer_vec_geometry(ssa, val, width)
                && lanes > 1
            {
                let blk = BlockId(bb_idx as u32);
                let insn_addr = ssa.values[sid.0 as usize].addr;
                let base_addr = ssa.resolve(addr);
                let step = elem.bytes() as u64;
                let mut scalar_stores = Vec::with_capacity(lanes as usize);
                let cp = ctx.checkpoint(ssa);
                let mut ok = true;
                for lane in 0..lanes {
                    let Some(lane_val) = ctx.extract_lane(ssa, index, val, lane, elem) else {
                        ok = false;
                        break;
                    };
                    let off = (lane as u64) * step;
                    let lane_addr = if off == 0 {
                        base_addr
                    } else {
                        let off_v = ssa.new_value(
                            blk,
                            insn_addr,
                            Width::B64,
                            SsaOp::Const(off, Width::B64),
                        );
                        ssa.new_value(
                            blk,
                            insn_addr,
                            Width::B64,
                            SsaOp::BinOp {
                                kind: BinKind::Add,
                                lhs: base_addr,
                                rhs: off_v,
                                width: Width::B64,
                            },
                        )
                    };
                    let st = ssa.new_value(
                        blk,
                        insn_addr,
                        elem,
                        SsaOp::Store {
                            addr: lane_addr,
                            val: lane_val,
                            width: elem,
                        },
                    );
                    scalar_stores.push(st);
                }
                if ok {
                    new_stmts.extend(scalar_stores);
                    continue;
                }
                ctx.rollback(ssa, cp);
            }
            new_stmts.push(sid);
        }
        ssa.blocks[bb_idx].stmts = new_stmts;
    }

    // Pass 2: Scalarizing horizontal reductions (`addv` / `fmov w, s`) (`sum_array`, `popcount`, `udot`).
    // Run 2 rounds so nested `VecExtractLane` inside `UnaryOp(Popcount, ...)` resolves first.
    for _ in 0..2 {
        let n_vals = ssa.values.len();
        for idx in 0..n_vals {
            let op = ssa.values[idx].op.clone();
            match op {
                SsaOp::VecExtractLane { vec, lane, elem } => {
                    let vr = ssa.resolve(vec);
                    if lane == 0
                        && let SsaOp::VecReduceAdd {
                            vec: inner_vec,
                            elem: relem,
                            lanes,
                        } = &ssa.values[vr.0 as usize].op
                    {
                        let inner_vec = *inner_vec;
                        let relem = *relem;
                        let lanes = *lanes;
                        let cp = ctx.checkpoint(ssa);
                        if let Some(sum_v) =
                            ctx.sum_vector_lanes(ssa, index, inner_vec, relem, lanes)
                        {
                            ssa.values[idx].op = SsaOp::Copy(sum_v);
                            continue;
                        }
                        ctx.rollback(ssa, cp);
                    }
                    let cp = ctx.checkpoint(ssa);
                    if let Some(lane_v) = ctx.extract_lane(ssa, index, vr, lane, elem) {
                        ssa.values[idx].op = SsaOp::Copy(lane_v);
                    } else {
                        ctx.rollback(ssa, cp);
                    }
                }
                SsaOp::VecReduceAdd { vec, elem, lanes } => {
                    let cp = ctx.checkpoint(ssa);
                    if let Some(sum_v) = ctx.sum_vector_lanes(ssa, index, vec, elem, lanes) {
                        ssa.values[idx].op = SsaOp::Copy(sum_v);
                    } else {
                        ctx.rollback(ssa, cp);
                    }
                }
                _ => {}
            }
        }
    }

    // Splice any newly materialized scalar Loads / Phis / helper statements into their owning blocks.
    ctx.commit_pending(ssa);
}

#[derive(Default)]
struct VecScalarizer {
    lane_phi_cache: FxHashMap<(ValueId, u8, Width), ValueId>,
    lane_phi_log: Vec<((ValueId, u8, Width), Option<ValueId>)>,
    sum_phi_cache: FxHashMap<(ValueId, Width, u8), ValueId>,
    sum_phi_log: Vec<((ValueId, Width, u8), Option<ValueId>)>,
    sum_expr_cache: FxHashMap<(ValueId, Width, u8), ValueId>,
    sum_expr_log: Vec<((ValueId, Width, u8), Option<ValueId>)>,
    load_lane_cache: FxHashMap<(ValueId, u8, Width), ValueId>,
    load_lane_log: Vec<((ValueId, u8, Width), Option<ValueId>)>,
    expr_lane_cache: FxHashMap<(ValueId, u8, Width), ValueId>,
    expr_lane_log: Vec<((ValueId, u8, Width), Option<ValueId>)>,
    insert_after: FxHashMap<ValueId, Vec<ValueId>>,
    insert_after_log: Vec<ValueId>,
    new_phis: Vec<(BlockId, ValueId)>,
}

#[derive(Clone, Copy)]
struct VecScalarizerCheckpoint {
    ssa_values_len: usize,
    lane_phi_log_len: usize,
    sum_phi_log_len: usize,
    sum_expr_log_len: usize,
    load_lane_log_len: usize,
    expr_lane_log_len: usize,
    insert_after_log_len: usize,
    new_phis_len: usize,
}

fn insert_logged<K: Copy + Eq + std::hash::Hash>(
    map: &mut FxHashMap<K, ValueId>,
    log: &mut Vec<(K, Option<ValueId>)>,
    key: K,
    val: ValueId,
) {
    let prev = map.insert(key, val);
    log.push((key, prev));
}

fn rollback_logged<K: Eq + std::hash::Hash>(
    map: &mut FxHashMap<K, ValueId>,
    log: &mut Vec<(K, Option<ValueId>)>,
    len: usize,
) {
    for (key, prev) in log.drain(len..).rev() {
        if let Some(old) = prev {
            map.insert(key, old);
        } else {
            map.remove(&key);
        }
    }
}

impl VecScalarizer {
    fn checkpoint(&self, ssa: &SsaFunc) -> VecScalarizerCheckpoint {
        VecScalarizerCheckpoint {
            ssa_values_len: ssa.values.len(),
            lane_phi_log_len: self.lane_phi_log.len(),
            sum_phi_log_len: self.sum_phi_log.len(),
            sum_expr_log_len: self.sum_expr_log.len(),
            load_lane_log_len: self.load_lane_log.len(),
            expr_lane_log_len: self.expr_lane_log.len(),
            insert_after_log_len: self.insert_after_log.len(),
            new_phis_len: self.new_phis.len(),
        }
    }

    fn rollback(&mut self, ssa: &mut SsaFunc, cp: VecScalarizerCheckpoint) {
        ssa.values.truncate(cp.ssa_values_len);
        rollback_logged(
            &mut self.lane_phi_cache,
            &mut self.lane_phi_log,
            cp.lane_phi_log_len,
        );
        rollback_logged(
            &mut self.sum_phi_cache,
            &mut self.sum_phi_log,
            cp.sum_phi_log_len,
        );
        rollback_logged(
            &mut self.sum_expr_cache,
            &mut self.sum_expr_log,
            cp.sum_expr_log_len,
        );
        rollback_logged(
            &mut self.load_lane_cache,
            &mut self.load_lane_log,
            cp.load_lane_log_len,
        );
        rollback_logged(
            &mut self.expr_lane_cache,
            &mut self.expr_lane_log,
            cp.expr_lane_log_len,
        );
        for key in self.insert_after_log.drain(cp.insert_after_log_len..).rev() {
            if let Some(extras) = self.insert_after.get_mut(&key) {
                extras.pop();
                if extras.is_empty() {
                    self.insert_after.remove(&key);
                }
            }
        }
        self.new_phis.truncate(cp.new_phis_len);
    }

    fn push_insert_after(&mut self, after: ValueId, val: ValueId) {
        self.insert_after.entry(after).or_default().push(val);
        self.insert_after_log.push(after);
    }

    fn infer_vec_geometry(
        &self,
        ssa: &SsaFunc,
        vid: ValueId,
        store_w: Width,
    ) -> Option<(Width, u8)> {
        let mut seen = FxHashSet::default();
        self.infer_vec_geometry_inner(ssa, vid, store_w, &mut seen)
    }

    fn infer_vec_geometry_inner(
        &self,
        ssa: &SsaFunc,
        vid: ValueId,
        store_w: Width,
        seen: &mut FxHashSet<ValueId>,
    ) -> Option<(Width, u8)> {
        let r = ssa.resolve(vid);
        if !seen.insert(r) {
            return None;
        }
        match &ssa.values[r.0 as usize].op {
            SsaOp::VecBinOp {
                kind: BinKind::And | BinKind::Or | BinKind::Xor,
                lhs,
                rhs,
                elem,
                lanes,
            } => {
                // Bitwise `.16b` ops inherit logical element geometry from operands when present.
                if let Some(g) = self
                    .infer_vec_geometry_inner(ssa, *lhs, store_w, seen)
                    .or_else(|| self.infer_vec_geometry_inner(ssa, *rhs, store_w, seen))
                {
                    return Some(g);
                }
                let total_lanes = (store_w.bits() / elem.bits()).min(*lanes as u32) as u8;
                Some((*elem, total_lanes.max(1)))
            }
            SsaOp::VecSplat { elem, lanes, .. }
            | SsaOp::VecBinOp { elem, lanes, .. }
            | SsaOp::VecUzp1 { elem, lanes, .. }
            | SsaOp::VecUzp2 { elem, lanes, .. }
            | SsaOp::VecShuffle { elem, lanes, .. }
            | SsaOp::VecInsertLane { elem, lanes, .. } => {
                let total_lanes = (store_w.bits() / elem.bits()).min(*lanes as u32) as u8;
                Some((*elem, total_lanes.max(1)))
            }
            SsaOp::VecDot { lanes, .. } => Some((Width::B32, *lanes)),
            SsaOp::Const128 { .. } => Some((Width::B32, (store_w.bits() / 32) as u8)),
            SsaOp::Load {
                width: Width::B128, ..
            } => Some((Width::B64, (store_w.bits() / 64).max(1) as u8)),
            SsaOp::Load {
                width: Width::B256, ..
            } => Some((Width::B32, (store_w.bits() / 32).max(1) as u8)),
            SsaOp::BitSlice { val, .. }
            | SsaOp::UnaryOp {
                kind: UnKind::Zext,
                val,
                ..
            } => self.infer_vec_geometry_inner(ssa, *val, store_w, seen),
            SsaOp::Phi { incoming, .. } => {
                let mut inferred = None;
                for &(_, inc) in incoming {
                    if self.has_scalar_source(ssa, inc, store_w) {
                        return None;
                    }
                    if inferred.is_none() {
                        inferred = self.infer_vec_geometry_inner(ssa, inc, store_w, seen);
                    }
                }
                inferred
            }
            _ => None,
        }
    }

    fn has_scalar_source(&self, ssa: &SsaFunc, vid: ValueId, store_w: Width) -> bool {
        let mut stack = vec![vid];
        let mut visited = FxHashSet::default();
        while let Some(cur) = stack.pop() {
            let r = ssa.resolve(cur);
            if !visited.insert(r) {
                continue;
            }
            let val = &ssa.values[r.0 as usize];
            match &val.op {
                SsaOp::BitSlice { val: inner, .. }
                | SsaOp::UnaryOp {
                    kind: UnKind::Zext,
                    val: inner,
                    ..
                } => stack.push(*inner),
                SsaOp::Phi { incoming, .. } => {
                    for &(_, inc) in incoming {
                        stack.push(inc);
                    }
                }
                SsaOp::FpParam(_)
                | SsaOp::Param(_)
                | SsaOp::BinOp { .. }
                | SsaOp::UnaryOp { .. }
                | SsaOp::Select { .. }
                | SsaOp::Call { .. }
                | SsaOp::Load {
                    width: Width::B64, ..
                } if val.width == store_w => return true,
                _ => {}
            }
        }
        false
    }

    fn extract_lane(
        &mut self,
        ssa: &mut SsaFunc,
        index: &BinaryIndex,
        vid: ValueId,
        lane: u8,
        req_elem: Width,
    ) -> Option<ValueId> {
        let r = ssa.resolve(vid);
        let blk = ssa.values[r.0 as usize].block;
        let addr = ssa.values[r.0 as usize].addr;
        let op = ssa.values[r.0 as usize].op.clone();

        match op {
            SsaOp::Const(c, Width::B64) => {
                let bit_off = (lane as u32) * req_elem.bits();
                if bit_off >= 64 {
                    return None;
                }
                Some(ssa.new_value(
                    blk,
                    addr,
                    req_elem,
                    SsaOp::Const((c >> bit_off) & req_elem.mask(), req_elem),
                ))
            }
            SsaOp::Const128 { lo, hi, .. } => {
                let bit_off = (lane as u32) * req_elem.bits();
                let word = if bit_off < 64 {
                    (lo >> bit_off) & req_elem.mask()
                } else {
                    (hi >> (bit_off - 64)) & req_elem.mask()
                };
                Some(ssa.new_value(blk, addr, req_elem, SsaOp::Const(word, req_elem)))
            }
            SsaOp::BitSlice {
                val,
                lsb: 0,
                width: bw,
            } => {
                if (lane as u32) * req_elem.bits() >= bw.bits() {
                    Some(ssa.new_value(blk, addr, req_elem, SsaOp::Const(0, req_elem)))
                } else {
                    self.extract_lane(ssa, index, val, lane, req_elem)
                }
            }
            SsaOp::UnaryOp {
                kind: UnKind::Zext,
                val,
                ..
            } => {
                let ir = ssa.resolve(val);
                let iw = ssa.values[ir.0 as usize].width;
                if (lane as u32) * req_elem.bits() >= iw.bits() {
                    Some(ssa.new_value(blk, addr, req_elem, SsaOp::Const(0, req_elem)))
                } else {
                    self.extract_lane(ssa, index, ir, lane, req_elem)
                }
            }
            SsaOp::VecSplat { val, elem, .. } => {
                let v = ssa.resolve(val);
                if elem == req_elem {
                    Some(v)
                } else if req_elem.bits() > elem.bits()
                    && let SsaOp::Const(c, _) = &ssa.values[v.0 as usize].op
                {
                    let c_masked = *c & elem.mask();
                    let mut acc = 0u64;
                    let reps = req_elem.bits() / elem.bits();
                    for k in 0..reps {
                        acc |= c_masked << (k * elem.bits());
                    }
                    Some(ssa.new_value(
                        blk,
                        addr,
                        req_elem,
                        SsaOp::Const(acc & req_elem.mask(), req_elem),
                    ))
                } else if req_elem.bits() < elem.bits() {
                    let bit_off = ((lane as u32 * req_elem.bits()) % elem.bits()) as u8;
                    if bit_off == 0 {
                        Some(ssa.new_value(
                            blk,
                            addr,
                            req_elem,
                            SsaOp::BitSlice {
                                val: v,
                                lsb: 0,
                                width: req_elem,
                            },
                        ))
                    } else {
                        Some(ssa.new_value(
                            blk,
                            addr,
                            req_elem,
                            SsaOp::BitSlice {
                                val: v,
                                lsb: bit_off,
                                width: req_elem,
                            },
                        ))
                    }
                } else {
                    None
                }
            }
            SsaOp::VecBinOp {
                kind,
                lhs,
                rhs,
                elem,
                ..
            } => {
                if let Some(&cached) = self.expr_lane_cache.get(&(r, lane, req_elem)) {
                    return Some(cached);
                }
                if req_elem == elem {
                    let lv = self.extract_lane(ssa, index, lhs, lane, elem)?;
                    let rv = self.extract_lane(ssa, index, rhs, lane, elem)?;
                    if let Some(&cached) = self.expr_lane_cache.get(&(r, lane, req_elem)) {
                        return Some(cached);
                    }
                    let out = ssa.new_value(
                        blk,
                        addr,
                        elem,
                        SsaOp::BinOp {
                            kind,
                            lhs: lv,
                            rhs: rv,
                            width: elem,
                        },
                    );
                    insert_logged(
                        &mut self.expr_lane_cache,
                        &mut self.expr_lane_log,
                        (r, lane, req_elem),
                        out,
                    );
                    return Some(out);
                }
                // Bitwise ops (`And`/`Or`/`Xor`) are lane-width invariant (`orr.16b` used over `.2d`!).
                if matches!(kind, BinKind::And | BinKind::Or | BinKind::Xor) {
                    let lv = self.extract_lane(ssa, index, lhs, lane, req_elem)?;
                    let rv = self.extract_lane(ssa, index, rhs, lane, req_elem)?;
                    if let Some(&cached) = self.expr_lane_cache.get(&(r, lane, req_elem)) {
                        return Some(cached);
                    }
                    let out = ssa.new_value(
                        blk,
                        addr,
                        req_elem,
                        SsaOp::BinOp {
                            kind,
                            lhs: lv,
                            rhs: rv,
                            width: req_elem,
                        },
                    );
                    insert_logged(
                        &mut self.expr_lane_cache,
                        &mut self.expr_lane_log,
                        (r, lane, req_elem),
                        out,
                    );
                    return Some(out);
                }
                // Narrowing read of a sub-lane from a wider `Add`/`Sub`/`Mul` (e.g. `uzp1.4s`/`shufps` reading `.2d`).
                if req_elem.bits() < elem.bits() {
                    let factor = (elem.bits() / req_elem.bits()) as u8;
                    let parent_lane = lane / factor;
                    let sub_lsb = ((lane % factor) as u32 * req_elem.bits()) as u8;
                    let pv = self.extract_lane(ssa, index, r, parent_lane, elem)?;
                    if let Some(&cached) = self.expr_lane_cache.get(&(r, lane, req_elem)) {
                        return Some(cached);
                    }
                    let out = ssa.new_value(
                        blk,
                        addr,
                        req_elem,
                        SsaOp::BitSlice {
                            val: pv,
                            lsb: sub_lsb,
                            width: req_elem,
                        },
                    );
                    insert_logged(
                        &mut self.expr_lane_cache,
                        &mut self.expr_lane_log,
                        (r, lane, req_elem),
                        out,
                    );
                    return Some(out);
                }
                None
            }
            SsaOp::VecUzp1 {
                lhs,
                rhs,
                elem,
                lanes,
            } => {
                if req_elem != elem {
                    return None;
                }
                let half = lanes / 2;
                let (src, src_lane) = if lane < half {
                    (lhs, lane * 2)
                } else {
                    (rhs, (lane - half) * 2)
                };
                self.extract_lane(ssa, index, src, src_lane, elem)
            }
            SsaOp::VecUzp2 {
                lhs,
                rhs,
                elem,
                lanes,
            } => {
                if req_elem != elem {
                    return None;
                }
                let half = lanes / 2;
                let (src, src_lane) = if lane < half {
                    (lhs, lane * 2 + 1)
                } else {
                    (rhs, (lane - half) * 2 + 1)
                };
                self.extract_lane(ssa, index, src, src_lane, elem)
            }
            SsaOp::VecDot {
                acc,
                lhs,
                rhs,
                signed,
                ..
            } => {
                if req_elem != Width::B32 {
                    return None;
                }
                if let Some(&cached) = self.expr_lane_cache.get(&(r, lane, req_elem)) {
                    return Some(cached);
                }
                let mut total = self.extract_lane(ssa, index, acc, lane, Width::B32)?;
                let ext_kind = if signed { UnKind::Sext } else { UnKind::Zext };
                for k in 0..4u8 {
                    let sub_lane = lane * 4 + k;
                    let lv = self.extract_lane(ssa, index, lhs, sub_lane, Width::B8)?;
                    let rv = self.extract_lane(ssa, index, rhs, sub_lane, Width::B8)?;
                    let le = ssa.new_value(
                        blk,
                        addr,
                        Width::B32,
                        SsaOp::UnaryOp {
                            kind: ext_kind,
                            val: lv,
                            width: Width::B32,
                        },
                    );
                    let re = ssa.new_value(
                        blk,
                        addr,
                        Width::B32,
                        SsaOp::UnaryOp {
                            kind: ext_kind,
                            val: rv,
                            width: Width::B32,
                        },
                    );
                    let prod = ssa.new_value(
                        blk,
                        addr,
                        Width::B32,
                        SsaOp::BinOp {
                            kind: BinKind::Mul,
                            lhs: le,
                            rhs: re,
                            width: Width::B32,
                        },
                    );
                    total = ssa.new_value(
                        blk,
                        addr,
                        Width::B32,
                        SsaOp::BinOp {
                            kind: BinKind::Add,
                            lhs: total,
                            rhs: prod,
                            width: Width::B32,
                        },
                    );
                }
                insert_logged(
                    &mut self.expr_lane_cache,
                    &mut self.expr_lane_log,
                    (r, lane, req_elem),
                    total,
                );
                Some(total)
            }
            SsaOp::VecShuffle {
                lhs,
                rhs,
                elem,
                perm,
                lanes,
            } => {
                if let Some(&cached) = self.expr_lane_cache.get(&(r, lane, req_elem)) {
                    return Some(cached);
                }
                let res = if req_elem == elem {
                    if lane >= lanes || (lane as usize) >= perm.len() {
                        Some(ssa.new_value(blk, addr, elem, SsaOp::Const(0, elem)))
                    } else {
                        let sel = perm[lane as usize];
                        if sel == 0xff {
                            Some(ssa.new_value(blk, addr, elem, SsaOp::Const(0, elem)))
                        } else if sel < 16 {
                            self.extract_lane(ssa, index, lhs, sel, elem)
                        } else {
                            let rhs_v = rhs?;
                            self.extract_lane(ssa, index, rhs_v, sel - 16, elem)
                        }
                    }
                } else if req_elem.bits() < elem.bits() {
                    let factor = (elem.bits() / req_elem.bits()) as u8;
                    let parent_lane = lane / factor;
                    let sub_lsb = ((lane % factor) as u32 * req_elem.bits()) as u8;
                    let pv = self.extract_lane(ssa, index, r, parent_lane, elem)?;
                    if let Some(&cached) = self.expr_lane_cache.get(&(r, lane, req_elem)) {
                        return Some(cached);
                    }
                    Some(ssa.new_value(
                        blk,
                        addr,
                        req_elem,
                        SsaOp::BitSlice {
                            val: pv,
                            lsb: sub_lsb,
                            width: req_elem,
                        },
                    ))
                } else {
                    None
                };
                if let Some(&cached) = self.expr_lane_cache.get(&(r, lane, req_elem)) {
                    return Some(cached);
                }
                if let Some(rv) = res {
                    insert_logged(
                        &mut self.expr_lane_cache,
                        &mut self.expr_lane_log,
                        (r, lane, req_elem),
                        rv,
                    );
                }
                res
            }
            SsaOp::VecInsertLane {
                vec,
                val,
                lane: ins_lane,
                elem,
                ..
            } => {
                if elem == req_elem && lane == ins_lane {
                    Some(ssa.resolve(val))
                } else {
                    self.extract_lane(ssa, index, vec, lane, req_elem)
                }
            }
            SsaOp::Load {
                addr: laddr,
                width: lw,
            } => {
                if lane == 0
                    && !matches!(lw, Width::B128 | Width::B256)
                    && req_elem.bits() <= lw.bits()
                {
                    if req_elem == lw {
                        return Some(r);
                    }
                    return Some(ssa.new_value(
                        blk,
                        addr,
                        req_elem,
                        SsaOp::BitSlice {
                            val: r,
                            lsb: 0,
                            width: req_elem,
                        },
                    ));
                }
                if let Some(&cached) = self.load_lane_cache.get(&(r, lane, req_elem)) {
                    return Some(cached);
                }
                let byte_off = (lane as u64) * (req_elem.bytes() as u64);
                if byte_off >= lw.bytes() as u64 {
                    return None;
                }
                let base_a = ssa.resolve(laddr);
                if let SsaOp::GlobalAddr(va) = ssa.values[base_a.0 as usize].op
                    && is_readonly_pool_va(index, va)
                    && let Some(const_op) =
                        fold_const_pool_load(index, va.wrapping_add(byte_off), req_elem)
                {
                    let cv = ssa.new_value(blk, addr, req_elem, const_op);
                    insert_logged(
                        &mut self.load_lane_cache,
                        &mut self.load_lane_log,
                        (r, lane, req_elem),
                        cv,
                    );
                    return Some(cv);
                }
                let eff_addr = if byte_off == 0 {
                    base_a
                } else {
                    let ov =
                        ssa.new_value(blk, addr, Width::B64, SsaOp::Const(byte_off, Width::B64));
                    ssa.new_value(
                        blk,
                        addr,
                        Width::B64,
                        SsaOp::BinOp {
                            kind: BinKind::Add,
                            lhs: base_a,
                            rhs: ov,
                            width: Width::B64,
                        },
                    )
                };
                let scalar_load = ssa.new_value(
                    blk,
                    addr,
                    req_elem,
                    SsaOp::Load {
                        addr: eff_addr,
                        width: req_elem,
                    },
                );
                insert_logged(
                    &mut self.load_lane_cache,
                    &mut self.load_lane_log,
                    (r, lane, req_elem),
                    scalar_load,
                );
                self.push_insert_after(r, scalar_load);
                Some(scalar_load)
            }
            SsaOp::Phi { incoming, var_hint } => {
                if let Some(&cached) = self.lane_phi_cache.get(&(r, lane, req_elem)) {
                    return Some(cached);
                }
                // Insert placeholder BEFORE recursing to handle self-cycles cleanly.
                let cp = self.checkpoint(ssa);
                let phi_id = ssa.new_value(
                    blk,
                    addr,
                    req_elem,
                    SsaOp::Phi {
                        var_hint: var_hint.saturating_add(100 + lane as u32),
                        incoming: Vec::new(),
                    },
                );
                insert_logged(
                    &mut self.lane_phi_cache,
                    &mut self.lane_phi_log,
                    (r, lane, req_elem),
                    phi_id,
                );
                self.new_phis.push((blk, phi_id));

                let mut scalar_inc = Vec::with_capacity(incoming.len());
                for (pred, inc_v) in incoming {
                    let Some(sv) = self.extract_lane(ssa, index, inc_v, lane, req_elem) else {
                        self.rollback(ssa, cp);
                        return None;
                    };
                    scalar_inc.push((pred, sv));
                }
                if let SsaOp::Phi {
                    incoming: ref mut slot,
                    ..
                } = ssa.values[phi_id.0 as usize].op
                {
                    *slot = scalar_inc;
                }
                Some(phi_id)
            }
            SsaOp::FpParam(_)
            | SsaOp::BinOp { .. }
            | SsaOp::UnaryOp { .. }
            | SsaOp::Select { .. }
            | SsaOp::Call { .. }
                if lane == 0
                    && !matches!(ssa.values[r.0 as usize].width, Width::B128 | Width::B256) =>
            {
                let rw = ssa.values[r.0 as usize].width;
                if req_elem == rw {
                    Some(r)
                } else if req_elem.bits() < rw.bits() {
                    Some(ssa.new_value(
                        blk,
                        addr,
                        req_elem,
                        SsaOp::BitSlice {
                            val: r,
                            lsb: 0,
                            width: req_elem,
                        },
                    ))
                } else {
                    Some(r)
                }
            }
            _ => None,
        }
    }

    fn sum_vector_lanes(
        &mut self,
        ssa: &mut SsaFunc,
        index: &BinaryIndex,
        vid: ValueId,
        elem: Width,
        lanes: u8,
    ) -> Option<ValueId> {
        let r = ssa.resolve(vid);
        let blk = ssa.values[r.0 as usize].block;
        let addr = ssa.values[r.0 as usize].addr;
        let op = ssa.values[r.0 as usize].op.clone();

        match op {
            SsaOp::VecBinOp {
                kind: BinKind::Add,
                lhs,
                rhs,
                elem: e,
                lanes: l,
            } if e == elem && l == lanes => {
                if let Some(&cached) = self.sum_expr_cache.get(&(r, elem, lanes)) {
                    return Some(cached);
                }
                let s1 = self.sum_vector_lanes(ssa, index, lhs, elem, lanes)?;
                let s2 = self.sum_vector_lanes(ssa, index, rhs, elem, lanes)?;
                if let Some(&cached) = self.sum_expr_cache.get(&(r, elem, lanes)) {
                    return Some(cached);
                }
                let out = ssa.new_value(
                    blk,
                    addr,
                    elem,
                    SsaOp::BinOp {
                        kind: BinKind::Add,
                        lhs: s1,
                        rhs: s2,
                        width: elem,
                    },
                );
                insert_logged(
                    &mut self.sum_expr_cache,
                    &mut self.sum_expr_log,
                    (r, elem, lanes),
                    out,
                );
                Some(out)
            }
            SsaOp::VecSplat {
                val,
                elem: e,
                lanes: _,
            } => {
                let vr = ssa.resolve(val);
                if matches!(ssa.values[vr.0 as usize].op, SsaOp::Const(0, _)) {
                    return Some(ssa.new_value(blk, addr, elem, SsaOp::Const(0, elem)));
                }
                if e == elem {
                    let k = ssa.new_value(blk, addr, elem, SsaOp::Const(lanes as u64, elem));
                    Some(ssa.new_value(
                        blk,
                        addr,
                        elem,
                        SsaOp::BinOp {
                            kind: BinKind::Mul,
                            lhs: vr,
                            rhs: k,
                            width: elem,
                        },
                    ))
                } else {
                    None
                }
            }
            SsaOp::VecInsertLane {
                vec,
                val,
                lane: _,
                elem: e,
                lanes: _,
            } if e == elem => {
                // e.g. `VecInsertLane(VecSplat(0), w8, 0)` -> `w8 + sum(vec except lane)`
                let vr = ssa.resolve(vec);
                if let SsaOp::VecSplat { val: base_v, .. } = ssa.values[vr.0 as usize].op
                    && matches!(
                        ssa.values[ssa.resolve(base_v).0 as usize].op,
                        SsaOp::Const(0, _)
                    )
                {
                    return Some(ssa.resolve(val));
                }
                let mut acc = self.extract_lane(ssa, index, r, 0, elem)?;
                for lane in 1..lanes {
                    let lv = self.extract_lane(ssa, index, r, lane, elem)?;
                    acc = ssa.new_value(
                        blk,
                        addr,
                        elem,
                        SsaOp::BinOp {
                            kind: BinKind::Add,
                            lhs: acc,
                            rhs: lv,
                            width: elem,
                        },
                    );
                }
                Some(acc)
            }
            SsaOp::Phi { incoming, var_hint } => {
                if let Some(&cached) = self.sum_phi_cache.get(&(r, elem, lanes)) {
                    return Some(cached);
                }
                let cp = self.checkpoint(ssa);
                let phi_id = ssa.new_value(
                    blk,
                    addr,
                    elem,
                    SsaOp::Phi {
                        var_hint: var_hint.saturating_add(200),
                        incoming: Vec::new(),
                    },
                );
                insert_logged(
                    &mut self.sum_phi_cache,
                    &mut self.sum_phi_log,
                    (r, elem, lanes),
                    phi_id,
                );
                self.new_phis.push((blk, phi_id));

                let mut scalar_inc = Vec::with_capacity(incoming.len());
                for (pred, inc_v) in incoming {
                    let Some(sv) = self.sum_vector_lanes(ssa, index, inc_v, elem, lanes) else {
                        self.rollback(ssa, cp);
                        return None;
                    };
                    scalar_inc.push((pred, sv));
                }
                if let SsaOp::Phi {
                    incoming: ref mut slot,
                    ..
                } = ssa.values[phi_id.0 as usize].op
                {
                    *slot = scalar_inc;
                }
                Some(phi_id)
            }
            SsaOp::UnaryOp {
                kind: UnKind::Popcount,
                val,
                width: w,
            } if elem == Width::B8 && lanes == 8 => {
                let vr = ssa.resolve(val);
                let scalar = if let SsaOp::VecExtractLane {
                    vec,
                    lane,
                    elem: le,
                } = ssa.values[vr.0 as usize].op
                {
                    self.extract_lane(ssa, index, vec, lane, le)?
                } else {
                    vr
                };
                Some(ssa.new_value(
                    blk,
                    addr,
                    Width::B32,
                    SsaOp::UnaryOp {
                        kind: UnKind::Popcount,
                        val: scalar,
                        width: w,
                    },
                ))
            }
            _ => {
                let mut acc = self.extract_lane(ssa, index, r, 0, elem)?;
                for lane in 1..lanes {
                    let lv = self.extract_lane(ssa, index, r, lane, elem)?;
                    acc = ssa.new_value(
                        blk,
                        addr,
                        elem,
                        SsaOp::BinOp {
                            kind: BinKind::Add,
                            lhs: acc,
                            rhs: lv,
                            width: elem,
                        },
                    );
                }
                Some(acc)
            }
        }
    }

    fn commit_pending(&self, ssa: &mut SsaFunc) {
        for &(bb, pid) in &self.new_phis {
            if matches!(
                &ssa.values[pid.0 as usize].op,
                SsaOp::Phi { incoming, .. } if !incoming.is_empty()
            ) {
                ssa.blocks[bb.0 as usize].phis.push(pid);
            }
        }
        if self.insert_after.is_empty() {
            return;
        }
        for bb in &mut ssa.blocks {
            let mut updated = Vec::with_capacity(bb.stmts.len());
            for &sid in &bb.stmts {
                updated.push(sid);
                if let Some(extras) = self.insert_after.get(&sid) {
                    updated.extend(extras);
                }
            }
            bb.stmts = updated;
        }
    }
}

#[inline]
pub(crate) fn sign_extend_u64(v: u64, bits: u32) -> i64 {
    if bits >= 64 {
        v as i64
    } else {
        let shift = 64 - bits;
        ((v << shift) as i64) >> shift
    }
}
