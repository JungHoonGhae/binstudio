//! Unified expression-tree backward-slicing indirect jump-table `switch` solver.
//!
//! Recovers ARM64 Mach-O (`ldrb`/`ldrh`/`ldrsw` + `lsl #2` + anchor), ARM64 ELF PIC/non-PIC,
//! and x86_64 ELF/PE PIC/non-PIC (`movslq`/`leaq`/`jmpq *`) jump tables.

use binstudio_loader::{BinaryArch, BinaryIndex};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::cfg_pass::{LowBlock, compute_low_dominators};
use crate::lift_x86_64::decode_x86_64_tail;
use crate::low::{LowCond, LowExpr, LowFlagOp, LowFunc, LowInsn, LowInsnKind};
use crate::types::{BinKind, CmpPred, REG_SWITCH_INDEX, UnKind, Width};

const MAX_SLICE_DEPTH: usize = 16;
const MAX_JUMP_TABLE_ENTRIES: usize = 2048;

/// Scans `blocks` for `LowInsnKind::IndirectJump`, solves any recoverable jump tables,
/// rewrites the corresponding `LowInsn` in `low.insns` to `LowInsnKind::Switch`, and
/// splices any un-decoded x86_64 target blocks. Returns `true` if `low` changed.
pub fn resolve_jump_tables(low: &mut LowFunc, blocks: &[LowBlock], index: &BinaryIndex) -> bool {
    let indirect_bbs: Vec<usize> = blocks
        .iter()
        .enumerate()
        .filter_map(|(i, b)| {
            matches!(
                b.term_insn.as_ref().map(|t| &t.kind),
                Some(LowInsnKind::IndirectJump(_))
            )
            .then_some(i)
        })
        .collect();

    if indirect_bbs.is_empty() {
        return false;
    }

    let idom = compute_low_dominators(blocks);
    let mut changed = false;
    let mut existing_vas: FxHashSet<u64> = low.insns.iter().map(|i| i.addr).collect();
    let mut extra_insns = Vec::new();

    for bb_idx in indirect_bbs {
        let Some(term) = &blocks[bb_idx].term_insn else {
            continue;
        };
        let LowInsnKind::IndirectJump(ref raw_target) = term.kind else {
            continue;
        };
        let term_addr = term.addr;

        let sliced = backward_slice_expr(raw_target, bb_idx, blocks, &idom, 0);
        let Some(pattern) = match_jump_table_pattern(&sliced, index) else {
            continue;
        };

        let (scrutinee_expr, low_bias) = strip_low_bias(&pattern.idx_expr);
        let (count_opt, default_va) =
            infer_bounds_and_default(&pattern.idx_expr, &scrutinee_expr, bb_idx, blocks, &idom);

        let cases = read_table_targets(low, index, &pattern, low_bias, count_opt);
        if cases.len() < 2 {
            continue;
        }

        if low.arch == BinaryArch::X86_64 {
            for &(_, target_va) in &cases {
                if !existing_vas.contains(&target_va) {
                    let decoded = decode_x86_64_tail(
                        index,
                        &low.name,
                        low.start_va,
                        low.end_va,
                        target_va,
                        &existing_vas,
                    );
                    for insn in decoded {
                        existing_vas.insert(insn.addr);
                        extra_insns.push(insn);
                    }
                }
            }
            if let Some(dva) = default_va
                && !existing_vas.contains(&dva)
            {
                let decoded = decode_x86_64_tail(
                    index,
                    &low.name,
                    low.start_va,
                    low.end_va,
                    dva,
                    &existing_vas,
                );
                for insn in decoded {
                    existing_vas.insert(insn.addr);
                    extra_insns.push(insn);
                }
            }
        }

        let mut rewritten = false;
        for insn in &mut low.insns {
            if insn.addr == term_addr && matches!(insn.kind, LowInsnKind::IndirectJump(_)) {
                insn.kind = LowInsnKind::Switch {
                    scrutinee: LowExpr::Reg(REG_SWITCH_INDEX, Width::B64),
                    cases: cases.clone(),
                    default: default_va,
                };
                rewritten = true;
                break;
            }
        }
        // The slice expresses the index in the registers at the start of the jump's block, so
        // compute it there, before the block overwrites them with the table entry and target.
        let block_start = blocks[bb_idx]
            .insns
            .first()
            .map_or(blocks[bb_idx].start_va, |i| i.addr);
        if rewritten && let Some(pos) = low.insns.iter().position(|i| i.addr == block_start) {
            low.insns.insert(
                pos,
                LowInsn {
                    addr: block_start,
                    kind: LowInsnKind::Assign {
                        dst: REG_SWITCH_INDEX,
                        expr: scrutinee_expr,
                    },
                },
            );
            changed = true;
        }
    }

    if !extra_insns.is_empty() {
        low.insns.extend(extra_insns);
    }

    changed
}

struct JumpTablePattern {
    base_va: u64,
    table_addr: u64,
    stride: u64,
    load_width: Width,
    shift: u32,
    signed_entry: bool,
    idx_expr: LowExpr,
}

fn collect_block_reg_map(block: &LowBlock) -> FxHashMap<u16, LowExpr> {
    let mut env = FxHashMap::default();
    for insn in &block.insns {
        match &insn.kind {
            LowInsnKind::Assign { dst, expr } => {
                let resolved = subst_local(expr, &env, 0);
                env.insert(*dst, resolved);
            }
            LowInsnKind::Call { .. } => {
                for r in 0..18u16 {
                    env.remove(&r);
                }
            }
            _ => {}
        }
    }
    env
}

fn subst_local(expr: &LowExpr, env: &FxHashMap<u16, LowExpr>, depth: usize) -> LowExpr {
    if depth >= MAX_SLICE_DEPTH {
        return expr.clone();
    }
    match expr {
        LowExpr::Reg(r, _) => env.get(r).cloned().unwrap_or_else(|| expr.clone()),
        LowExpr::BitSlice { base, lsb, width } => {
            let b = subst_local(base, env, depth + 1);
            simplify_slice(b, *lsb, *width)
        }
        LowExpr::BitInsert {
            base,
            val,
            lsb,
            width,
        } => {
            let b = subst_local(base, env, depth + 1);
            let v = subst_local(val, env, depth + 1);
            if *lsb == 0 && matches!(b, LowExpr::Const(0, _)) {
                LowExpr::UnaryOp(UnKind::Zext, Box::new(v), Width::B64)
            } else {
                LowExpr::BitInsert {
                    base: Box::new(b),
                    val: Box::new(v),
                    lsb: *lsb,
                    width: *width,
                }
            }
        }
        LowExpr::UnaryOp(k, inner, w) => {
            let i = subst_local(inner, env, depth + 1);
            if *k == UnKind::Zext
                && let LowExpr::UnaryOp(UnKind::Zext, inner2, _) = &i
            {
                return LowExpr::UnaryOp(UnKind::Zext, inner2.clone(), *w);
            }
            LowExpr::UnaryOp(*k, Box::new(i), *w)
        }
        LowExpr::BinOp(k, l, r, w) => {
            let lv = subst_local(l, env, depth + 1);
            let rv = subst_local(r, env, depth + 1);
            if *k == BinKind::Add
                && let (LowExpr::GlobalAddr(va), LowExpr::Const(c, _)) = (&lv, &rv)
            {
                return LowExpr::GlobalAddr(va.wrapping_add(*c));
            }
            LowExpr::BinOp(*k, Box::new(lv), Box::new(rv), *w)
        }
        LowExpr::Load(addr, w) => LowExpr::Load(Box::new(subst_local(addr, env, depth + 1)), *w),
        _ => expr.clone(),
    }
}

fn simplify_slice(base: LowExpr, lsb: u8, width: Width) -> LowExpr {
    if lsb == 0 {
        match base {
            LowExpr::UnaryOp(UnKind::Zext, inner, _) => {
                if matches!(
                    &*inner,
                    LowExpr::BitSlice {
                        width: iw,
                        lsb: 0,
                        ..
                    } if *iw == width
                ) && let LowExpr::BitSlice { base: orig, .. } = *inner
                {
                    return LowExpr::BitSlice {
                        base: orig,
                        lsb: 0,
                        width,
                    };
                }
                return LowExpr::BitSlice {
                    base: inner,
                    lsb: 0,
                    width,
                };
            }
            LowExpr::BitInsert {
                val,
                lsb: il,
                width: iw,
                ..
            } if il == 0 && iw == width => return *val,
            LowExpr::BitSlice {
                base: inner,
                lsb: il,
                width: iw,
            } if il == 0 && iw.bits() >= width.bits() => {
                return LowExpr::BitSlice {
                    base: inner,
                    lsb: 0,
                    width,
                };
            }
            _ => {}
        }
    }
    LowExpr::BitSlice {
        base: Box::new(base),
        lsb,
        width,
    }
}

fn backward_slice_expr(
    expr: &LowExpr,
    bb_idx: usize,
    blocks: &[LowBlock],
    idom: &[Option<usize>],
    depth: usize,
) -> LowExpr {
    if depth >= MAX_SLICE_DEPTH {
        return expr.clone();
    }
    let cur_env = collect_block_reg_map(&blocks[bb_idx]);
    let mut e = subst_local(expr, &cur_env, depth);

    // Walk up immediate dominators up to 4 hops to pick up hoisted `adrp` / `lea` / index moves.
    let mut dom = idom[bb_idx];
    for _ in 0..4 {
        let Some(d) = dom else {
            break;
        };
        if !contains_reg(&e) {
            break;
        }
        let d_env = collect_block_reg_map(&blocks[d]);
        let next_e = subst_if_unmodified(&e, &d_env, &cur_env, depth);
        e = next_e;
        if d == 0 || idom[d] == Some(d) {
            break;
        }
        dom = idom[d];
    }
    e
}

fn contains_reg(expr: &LowExpr) -> bool {
    match expr {
        LowExpr::Reg(_, _) => true,
        LowExpr::BitSlice { base, .. } | LowExpr::UnaryOp(_, base, _) | LowExpr::Load(base, _) => {
            contains_reg(base)
        }
        LowExpr::BitInsert { base, val, .. } | LowExpr::BinOp(_, base, val, _) => {
            contains_reg(base) || contains_reg(val)
        }
        _ => false,
    }
}

fn subst_if_unmodified(
    expr: &LowExpr,
    dom_env: &FxHashMap<u16, LowExpr>,
    blocked: &FxHashMap<u16, LowExpr>,
    depth: usize,
) -> LowExpr {
    let mut filtered = FxHashMap::default();
    for (&r, v) in dom_env {
        if !blocked.contains_key(&r) {
            filtered.insert(r, v.clone());
        }
    }
    if filtered.is_empty() {
        return expr.clone();
    }
    subst_local(expr, &filtered, depth + 1)
}

fn resolve_const_va(expr: &LowExpr, index: &BinaryIndex) -> Option<u64> {
    match expr {
        LowExpr::GlobalAddr(va) => Some(*va),
        LowExpr::Const(va, _) if *va != 0 && index.is_valid_va(*va) => Some(*va),
        LowExpr::BinOp(BinKind::Add, l, r, _) => {
            if let (Some(va), LowExpr::Const(c, _)) = (resolve_const_va(l, index), r.as_ref()) {
                return Some(va.wrapping_add(*c));
            }
            None
        }
        _ => None,
    }
}

fn unwrap_ext_and_shift(mut expr: &LowExpr) -> (&LowExpr, u32, bool) {
    let mut signed = false;
    let mut shift = 0u32;

    loop {
        match expr {
            LowExpr::UnaryOp(UnKind::Zext | UnKind::Trunc, inner, _) => {
                expr = inner;
            }
            LowExpr::UnaryOp(UnKind::Sext, inner, _) => {
                signed = true;
                expr = inner;
            }
            LowExpr::BitSlice { base, lsb: 0, .. } => {
                expr = base;
            }
            LowExpr::BinOp(BinKind::Shl, inner, rhs, _) => {
                if let LowExpr::Const(sh, _) = rhs.as_ref()
                    && *sh <= 4
                {
                    shift += *sh as u32;
                    expr = inner;
                } else {
                    break;
                }
            }
            LowExpr::BinOp(BinKind::Mul, inner, rhs, _) => {
                if let LowExpr::Const(k, _) = rhs.as_ref()
                    && k.is_power_of_two()
                    && *k <= 16
                {
                    shift += k.trailing_zeros();
                    expr = inner;
                } else {
                    break;
                }
            }
            _ => break,
        }
    }
    (expr, shift, signed)
}

fn match_jump_table_pattern(expr: &LowExpr, index: &BinaryIndex) -> Option<JumpTablePattern> {
    let (base_va, load_side) = match expr {
        LowExpr::BinOp(BinKind::Add, l, r, _) => {
            if let Some(va) = resolve_const_va(l, index) {
                (va, r.as_ref())
            } else if let Some(va) = resolve_const_va(r, index) {
                (va, l.as_ref())
            } else {
                (0u64, expr)
            }
        }
        _ => (0u64, expr),
    };

    let (load_expr, shift, signed_outer) = unwrap_ext_and_shift(load_side);
    let LowExpr::Load(addr_expr, load_width) = load_expr else {
        return None;
    };
    let signed_entry = signed_outer && (*load_width != Width::B64);

    let LowExpr::BinOp(BinKind::Add, a1, a2, _) = addr_expr.as_ref() else {
        return None;
    };
    let (table_addr, idx_side) = if let Some(va) = resolve_const_va(a1, index) {
        (va, a2.as_ref())
    } else if let Some(va) = resolve_const_va(a2, index) {
        (va, a1.as_ref())
    } else {
        return None;
    };

    let (idx_inner, stride_shift, _) = unwrap_ext_and_shift(idx_side);
    let stride = if stride_shift > 0 {
        1u64 << stride_shift
    } else {
        load_width.bytes() as u64
    };
    if !matches!(stride, 1 | 2 | 4 | 8) {
        return None;
    }

    Some(JumpTablePattern {
        base_va,
        table_addr,
        stride,
        load_width: *load_width,
        shift,
        signed_entry,
        idx_expr: idx_inner.clone(),
    })
}

fn strip_low_bias(idx_expr: &LowExpr) -> (LowExpr, i64) {
    match idx_expr {
        LowExpr::BinOp(BinKind::Sub, lhs, rhs, _) => {
            if let LowExpr::Const(c, w) = rhs.as_ref() {
                let signed_c = match w {
                    Width::B32 => (*c as i32) as i64,
                    _ => *c as i64,
                };
                return (lhs.as_ref().clone(), signed_c);
            }
        }
        LowExpr::BinOp(BinKind::Add, lhs, rhs, _) => {
            if let LowExpr::Const(c, _) = rhs.as_ref() {
                let signed_c = if *c > u32::MAX as u64 {
                    *c as i64
                } else {
                    (*c as i32) as i64
                };
                if signed_c < 0 {
                    return (lhs.as_ref().clone(), -signed_c);
                }
            }
        }
        _ => {}
    }
    (idx_expr.clone(), 0)
}

fn canonical_reg_id(expr: &LowExpr) -> Option<u16> {
    match expr {
        LowExpr::Reg(id, _) => Some(*id),
        LowExpr::BitSlice { base, lsb: 0, .. }
        | LowExpr::UnaryOp(_, base, _)
        | LowExpr::BinOp(BinKind::Add | BinKind::Sub, base, _, _) => canonical_reg_id(base),
        _ => None,
    }
}

fn infer_bounds_and_default(
    idx_expr: &LowExpr,
    scrutinee: &LowExpr,
    bb_idx: usize,
    blocks: &[LowBlock],
    idom: &[Option<usize>],
) -> (Option<usize>, Option<u64>) {
    // Check bitmask guard: `idx & ((1 << k) - 1)`
    if let LowExpr::BinOp(BinKind::And, _, mask_e, _) = idx_expr
        && let LowExpr::Const(mask, _) = mask_e.as_ref()
        && (*mask > 0 && (*mask + 1).is_power_of_two() && *mask < 1024)
    {
        return (Some((*mask + 1) as usize), None);
    }

    let idx_reg = canonical_reg_id(idx_expr);
    let scrut_reg = canonical_reg_id(scrutinee);

    // Walk up immediate dominator blocks looking for a dominating `cmp idx, #N; ja/b.hi default`.
    let mut cur = idom[bb_idx];
    for _ in 0..6 {
        let Some(d) = cur else {
            break;
        };
        if let Some(term) = &blocks[d].term_insn
            && let LowInsnKind::BranchCond {
                cond: LowCond::Flag(pred),
                ..
            } = term.kind
            && let Some((lhs, rhs)) = last_sub_flags(&blocks[d], blocks, idom, d)
            && let LowExpr::Const(limit, w) = rhs
        {
            let lhs_sliced = backward_slice_expr(&lhs, d, blocks, idom, 0);
            let lhs_reg = canonical_reg_id(&lhs_sliced).or_else(|| canonical_reg_id(&lhs));
            let reg_matches = lhs_reg.is_some() && (lhs_reg == idx_reg || lhs_reg == scrut_reg);
            if reg_matches {
                let t_arm = blocks[d].branch_target_bb;
                let f_arm = blocks[d].fallthrough_bb;
                let on_true = t_arm.is_some_and(|t| reaches_without(blocks, t, bb_idx, d));
                let on_false = f_arm.is_some_and(|f| reaches_without(blocks, f, bb_idx, d));
                if on_true != on_false {
                    let eff_pred = if on_true { pred } else { pred.invert() };
                    let other_bb = if on_true { f_arm } else { t_arm };
                    let default_va = other_bb.map(|b| blocks[b].start_va);
                    let masked_limit = limit & w.mask();
                    let count = match eff_pred {
                        CmpPred::Ule | CmpPred::Sle => masked_limit.saturating_add(1),
                        CmpPred::Ult | CmpPred::Slt => masked_limit,
                        _ => 0,
                    };
                    if (2..=MAX_JUMP_TABLE_ENTRIES as u64).contains(&count) {
                        return (Some(count as usize), default_va);
                    }
                }
            }
        }
        if d == 0 || idom[d] == Some(d) {
            break;
        }
        cur = idom[d];
    }

    (None, None)
}

fn last_sub_flags(
    block: &LowBlock,
    blocks: &[LowBlock],
    idom: &[Option<usize>],
    bb_idx: usize,
) -> Option<(LowExpr, LowExpr)> {
    for insn in block.insns.iter().rev() {
        if let LowInsnKind::SetFlags(LowFlagOp::Sub { lhs, rhs, .. }) = &insn.kind {
            return Some((*lhs.clone(), *rhs.clone()));
        }
    }
    if let Some(d) = idom[bb_idx]
        && d != bb_idx
    {
        for insn in blocks[d].insns.iter().rev() {
            if let LowInsnKind::SetFlags(LowFlagOp::Sub { lhs, rhs, .. }) = &insn.kind {
                return Some((*lhs.clone(), *rhs.clone()));
            }
        }
    }
    None
}

fn reaches_without(blocks: &[LowBlock], start: usize, goal: usize, avoid: usize) -> bool {
    if start == goal {
        return true;
    }
    let mut seen = FxHashSet::default();
    let mut stack = vec![start];
    while let Some(u) = stack.pop() {
        if u == goal {
            return true;
        }
        if u == avoid || !seen.insert(u) {
            continue;
        }
        for &s in &blocks[u].succs {
            if !seen.contains(&s) {
                stack.push(s);
            }
        }
    }
    false
}

fn read_table_targets(
    low: &LowFunc,
    index: &BinaryIndex,
    pat: &JumpTablePattern,
    low_bias: i64,
    count_opt: Option<usize>,
) -> Vec<(i64, u64)> {
    let max_entries = count_opt.unwrap_or(256).min(MAX_JUMP_TABLE_ENTRIES);
    let stride = pat.stride as usize;
    let Some(bytes) = index.read_bytes_at_va(pat.table_addr, max_entries * stride) else {
        return Vec::new();
    };
    let available = bytes.len() / stride;
    let limit = count_opt.map_or(available, |c| c.min(available));

    let cur_func_id = index.find_function(low.start_va);
    let mut cases = Vec::with_capacity(limit);

    for i in 0..limit {
        let off = i * stride;
        let entry_signed: i64 = match (pat.load_width, pat.signed_entry) {
            (Width::B8, false) => bytes[off] as i64,
            (Width::B8, true) => (bytes[off] as i8) as i64,
            (Width::B16, false) => u16::from_le_bytes([bytes[off], bytes[off + 1]]) as i64,
            (Width::B16, true) => i16::from_le_bytes([bytes[off], bytes[off + 1]]) as i64,
            (Width::B32, false) => {
                u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
                    as i64
            }
            (Width::B32, true) => {
                i32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
                    as i64
            }
            (Width::B64, _) => {
                if off + 8 > bytes.len() {
                    break;
                }
                let raw = u64::from_le_bytes([
                    bytes[off],
                    bytes[off + 1],
                    bytes[off + 2],
                    bytes[off + 3],
                    bytes[off + 4],
                    bytes[off + 5],
                    bytes[off + 6],
                    bytes[off + 7],
                ]);
                raw as i64
            }
            _ => break,
        };

        let target_va = pat
            .base_va
            .wrapping_add_signed(entry_signed.wrapping_shl(pat.shift));

        if !index.is_exec_va(target_va) {
            if count_opt.is_none() {
                break;
            }
            continue;
        }
        if low.arch == BinaryArch::Arm64 && (target_va & 3) != 0 {
            if count_opt.is_none() {
                break;
            }
            continue;
        }
        let target_in_range = target_va >= low.start_va && target_va < low.end_va;
        let target_same_fn = index.find_function(target_va) == cur_func_id;
        if !target_in_range && !target_same_fn {
            if count_opt.is_none() {
                break;
            }
            continue;
        }

        cases.push((low_bias + i as i64, target_va));
    }

    cases
}
