//! Stage 1 CFG passes: LowBlock construction, CHK dominators, cross-BB `ADRP`
//! page propagation, and controlled node splitting for irreducible loops.

use rustc_hash::{FxHashMap, FxHashSet};

use crate::low::{LowCond, LowExpr, LowFlagOp, LowFunc, LowInsn, LowInsnKind};

/// Pre-SSA basic block over `LowInsn`s using explicit block indices as edges.
#[derive(Clone, Debug)]
pub struct LowBlock {
    pub start_va: u64,
    pub end_va: u64,
    pub insns: Vec<LowInsn>,
    pub term_insn: Option<LowInsn>,
    pub preds: Vec<usize>,
    pub succs: Vec<usize>,
    pub branch_target_bb: Option<usize>,
    pub fallthrough_bb: Option<usize>,
    pub switch_targets: Vec<(i64, usize)>,
    pub switch_default_bb: Option<usize>,
}

/// Builds a `LowBlock` CFG from `low`, breaking fallthrough on `noreturn` calls
/// and recording explicit block-index edges.
pub fn build_low_cfg(low: &LowFunc, noreturn_vas: &FxHashSet<u64>) -> Vec<LowBlock> {
    if low.insns.is_empty() {
        return vec![LowBlock {
            start_va: low.start_va,
            end_va: low.end_va,
            insns: Vec::new(),
            term_insn: None,
            preds: Vec::new(),
            succs: Vec::new(),
            branch_target_bb: None,
            fallthrough_bb: None,
            switch_targets: Vec::new(),
            switch_default_bb: None,
        }];
    }

    let valid_vas: FxHashSet<u64> = low.insns.iter().map(|i| i.addr).collect();
    let mut leaders = FxHashSet::default();
    leaders.insert(low.insns[0].addr);

    for (idx, insn) in low.insns.iter().enumerate() {
        let is_term = match &insn.kind {
            LowInsnKind::Jump(t) => {
                if valid_vas.contains(t) {
                    leaders.insert(*t);
                }
                true
            }
            LowInsnKind::BranchCond { target, .. } => {
                if valid_vas.contains(target) {
                    leaders.insert(*target);
                }
                true
            }
            LowInsnKind::Switch { cases, default, .. } => {
                for &(_, t) in cases {
                    if valid_vas.contains(&t) {
                        leaders.insert(t);
                    }
                }
                if let Some(d) = default
                    && valid_vas.contains(d)
                {
                    leaders.insert(*d);
                }
                true
            }
            LowInsnKind::Ret
            | LowInsnKind::Trap
            | LowInsnKind::IndirectJump(_)
            | LowInsnKind::TailCall { .. } => true,
            LowInsnKind::Call {
                target,
                is_noreturn,
            } => {
                *is_noreturn
                    || matches!(target, crate::types::CallTarget::Direct(va) if noreturn_vas.contains(va))
            }
            _ => false,
        };
        if is_term
            && let Some(next) = low.insns.get(idx + 1)
            && next.addr != insn.addr
        {
            leaders.insert(next.addr);
        }
    }

    type RawBlock = (u64, u64, Vec<LowInsn>, Option<u64>, Option<LowInsn>);
    let mut raw_blocks: Vec<RawBlock> = Vec::new();
    let mut cur_insns: Vec<LowInsn> = Vec::new();
    let mut cur_start = low.insns[0].addr;

    for (idx, insn) in low.insns.iter().enumerate() {
        if idx > 0
            && insn.addr != low.insns[idx - 1].addr
            && leaders.contains(&insn.addr)
            && !cur_insns.is_empty()
        {
            raw_blocks.push(finalize_raw_block(
                cur_start,
                insn.addr,
                cur_insns,
                Some(insn.addr),
                noreturn_vas,
            ));
            cur_insns = Vec::new();
            cur_start = insn.addr;
        } else if cur_insns.is_empty() {
            cur_start = insn.addr;
        }
        cur_insns.push(insn.clone());
    }
    if !cur_insns.is_empty() {
        raw_blocks.push(finalize_raw_block(
            cur_start,
            low.end_va,
            cur_insns,
            None,
            noreturn_vas,
        ));
    }

    let va_to_bb: FxHashMap<u64, usize> = raw_blocks
        .iter()
        .enumerate()
        .map(|(i, (s, ..))| (*s, i))
        .collect();

    let mut blocks: Vec<LowBlock> = Vec::with_capacity(raw_blocks.len());
    for (start_va, end_va, insns, next_va, term_insn) in raw_blocks {
        let mut branch_target_bb = None;
        let mut fallthrough_bb = None;
        let mut switch_targets = Vec::new();
        let mut switch_default_bb = None;

        match term_insn.as_ref().map(|t| &t.kind) {
            Some(LowInsnKind::Jump(t)) => {
                branch_target_bb = va_to_bb.get(t).copied();
            }
            Some(LowInsnKind::BranchCond { target, .. }) => {
                branch_target_bb = va_to_bb.get(target).copied();
                fallthrough_bb = next_va.and_then(|ft| va_to_bb.get(&ft).copied());
            }
            Some(LowInsnKind::Switch { cases, default, .. }) => {
                for &(cval, tva) in cases {
                    if let Some(&tbb) = va_to_bb.get(&tva) {
                        switch_targets.push((cval, tbb));
                    }
                }
                switch_default_bb = default.and_then(|dva| va_to_bb.get(&dva).copied());
            }
            Some(
                LowInsnKind::Ret
                | LowInsnKind::Trap
                | LowInsnKind::TailCall { .. }
                | LowInsnKind::IndirectJump(_),
            ) => {}
            _ => {
                fallthrough_bb = next_va.and_then(|ft| va_to_bb.get(&ft).copied());
            }
        }

        blocks.push(LowBlock {
            start_va,
            end_va,
            insns,
            term_insn,
            preds: Vec::new(),
            succs: Vec::new(),
            branch_target_bb,
            fallthrough_bb,
            switch_targets,
            switch_default_bb,
        });
    }

    recompute_cfg_links(&mut blocks);
    blocks
}

fn finalize_raw_block(
    start_va: u64,
    end_va: u64,
    mut insns: Vec<LowInsn>,
    next_va: Option<u64>,
    noreturn_vas: &FxHashSet<u64>,
) -> (u64, u64, Vec<LowInsn>, Option<u64>, Option<LowInsn>) {
    let mut term_insn = None;
    if let Some(last) = insns.last().cloned() {
        match &last.kind {
            LowInsnKind::Jump(_)
            | LowInsnKind::BranchCond { .. }
            | LowInsnKind::Switch { .. }
            | LowInsnKind::IndirectJump(_)
            | LowInsnKind::Ret
            | LowInsnKind::Trap
            | LowInsnKind::TailCall { .. } => {
                term_insn = insns.pop();
            }
            LowInsnKind::Call {
                target,
                is_noreturn,
            } => {
                let nr = *is_noreturn
                    || matches!(target, crate::types::CallTarget::Direct(va) if noreturn_vas.contains(va));
                if nr {
                    if let Some(LowInsn {
                        kind: LowInsnKind::Call { is_noreturn: f, .. },
                        ..
                    }) = insns.last_mut()
                    {
                        *f = true;
                    }
                    term_insn = Some(LowInsn {
                        addr: last.addr,
                        kind: LowInsnKind::Trap,
                    });
                }
            }
            _ => {}
        }
    }
    (start_va, end_va.max(start_va), insns, next_va, term_insn)
}

/// Rebuilds `succs` and `preds` consistently from block terminator targets.
pub fn recompute_cfg_links(blocks: &mut [LowBlock]) {
    for b in blocks.iter_mut() {
        b.succs.clear();
        b.preds.clear();
    }
    let n = blocks.len();
    for block in blocks.iter_mut() {
        let mut succs = Vec::new();
        let mut push_s = |s: usize| {
            if s < n && !succs.contains(&s) {
                succs.push(s);
            }
        };
        if let Some(t) = block.branch_target_bb {
            push_s(t);
        }
        if let Some(f) = block.fallthrough_bb {
            push_s(f);
        }
        for &(_, t) in &block.switch_targets {
            push_s(t);
        }
        if let Some(d) = block.switch_default_bb {
            push_s(d);
        }
        block.succs = succs;
    }
    for i in 0..n {
        let succs = blocks[i].succs.clone();
        for s in succs {
            if !blocks[s].preds.contains(&i) {
                blocks[s].preds.push(i);
            }
        }
    }
}

/// Computes Reverse Post-Order over reachable `LowBlock`s starting at block `0`.
pub fn compute_low_rpo(blocks: &[LowBlock]) -> Vec<usize> {
    let mut visited = vec![false; blocks.len()];
    let mut postorder = Vec::with_capacity(blocks.len());
    if !blocks.is_empty() {
        let mut stack = vec![(0usize, 0usize)];
        visited[0] = true;
        while let Some(&(u, si)) = stack.last() {
            if si < blocks[u].succs.len() {
                if let Some(top) = stack.last_mut() {
                    top.1 = si + 1;
                }
                let s = blocks[u].succs[si];
                if s < blocks.len() && !visited[s] {
                    visited[s] = true;
                    stack.push((s, 0));
                }
            } else {
                stack.pop();
                postorder.push(u);
            }
        }
    }
    postorder.reverse();
    postorder
}

/// Computes immediate dominators (`idom[b]`) over `blocks` via Cooper-Harvey-Kennedy (2001).
pub fn compute_low_dominators(blocks: &[LowBlock]) -> Vec<Option<usize>> {
    let n = blocks.len();
    let rpo = compute_low_rpo(blocks);
    let mut rpo_num = vec![usize::MAX; n];
    for (idx, &bb) in rpo.iter().enumerate() {
        rpo_num[bb] = idx;
    }

    let mut doms = vec![None; n];
    if n > 0 {
        doms[0] = Some(0);
    }

    let intersect = |mut b1: usize, mut b2: usize, doms: &[Option<usize>]| -> usize {
        let mut guard = 0;
        while b1 != b2 && guard < n * 4 {
            while rpo_num[b1] > rpo_num[b2] {
                match doms[b1] {
                    Some(d) if d != b1 => b1 = d,
                    _ => break,
                }
                guard += 1;
                if guard >= n * 4 {
                    break;
                }
            }
            while rpo_num[b2] > rpo_num[b1] {
                match doms[b2] {
                    Some(d) if d != b2 => b2 = d,
                    _ => break,
                }
                guard += 1;
                if guard >= n * 4 {
                    break;
                }
            }
        }
        b1
    };

    let mut changed = true;
    while changed {
        changed = false;
        for &b in &rpo {
            if b == 0 {
                continue;
            }
            let mut new_idom: Option<usize> = None;
            for &p in &blocks[b].preds {
                if doms[p].is_some() {
                    new_idom = match new_idom {
                        None => Some(p),
                        Some(cur) => Some(intersect(p, cur, &doms)),
                    };
                }
            }
            if new_idom.is_some() && doms[b] != new_idom {
                doms[b] = new_idom;
                changed = true;
            }
        }
    }

    doms
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PageLattice {
    Top,
    Page { base: u64, origin_va: u64 },
    Bottom,
}

impl PageLattice {
    fn meet(self, other: Self) -> Self {
        match (self, other) {
            (PageLattice::Top, x) | (x, PageLattice::Top) => x,
            (
                PageLattice::Page {
                    base: a,
                    origin_va: oa,
                },
                PageLattice::Page { base: b, .. },
            ) if a == b => PageLattice::Page {
                base: a,
                origin_va: oa,
            },
            _ => PageLattice::Bottom,
        }
    }
}

/// Propagates ARM64 `ADRP` page bases across basic blocks using forward dataflow
/// (consistent with the dominator tree), rewriting hoisted `ADRP + ADD/LDR/STR` pairs
/// into resolved `LowExpr::GlobalAddr` values.
///
/// Returns `(total_adrp_count, resolved_adrp_count)`.
pub fn propagate_adrp_pages(blocks: &mut [LowBlock]) -> (usize, usize) {
    let n = blocks.len();
    if n == 0 {
        return (0, 0);
    }
    let rpo = compute_low_rpo(blocks);

    // Track every ADRP instruction by VA.
    let mut adrp_vas = FxHashSet::default();
    let mut pre_resolved_pages = FxHashSet::default();
    for b in blocks.iter() {
        for insn in &b.insns {
            if let LowInsnKind::Assign {
                expr: LowExpr::GlobalAddr(page),
                ..
            } = insn.kind
                && (page & 0xfff) == 0
                && page != 0
            {
                adrp_vas.insert(insn.addr);
            } else {
                collect_non_page_global_addrs(&insn.kind, &mut pre_resolved_pages);
            }
        }
    }
    if adrp_vas.is_empty() {
        return (0, 0);
    }

    let mut in_states = vec![[PageLattice::Top; 31]; n];
    let mut out_states = vec![[PageLattice::Top; 31]; n];

    // Fixed-point forward lattice dataflow in RPO order.
    for _ in 0..8 {
        let mut changed = false;
        for &bb in &rpo {
            let mut entry_state = [PageLattice::Top; 31];
            if bb == 0 {
                entry_state = [PageLattice::Bottom; 31];
            } else {
                let mut any_pred = false;
                for &p in &blocks[bb].preds {
                    if out_states[p].iter().any(|&s| s != PageLattice::Top) {
                        any_pred = true;
                        for r in 0..31 {
                            entry_state[r] = entry_state[r].meet(out_states[p][r]);
                        }
                    }
                }
                if !any_pred {
                    entry_state = [PageLattice::Bottom; 31];
                }
            }

            if entry_state != in_states[bb] {
                in_states[bb] = entry_state;
                changed = true;
            }

            let mut cur = entry_state;
            for insn in &blocks[bb].insns {
                transfer_adrp_state(insn, &mut cur);
            }
            if let Some(term) = &blocks[bb].term_insn {
                transfer_adrp_state(term, &mut cur);
            }
            if cur != out_states[bb] {
                out_states[bb] = cur;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // Apply resolved page bases in a single clean rewrite pass.
    let mut resolved_adrps = FxHashSet::default();
    for &bb in &rpo {
        let mut cur = in_states[bb];
        for insn in &mut blocks[bb].insns {
            if let LowInsnKind::Assign {
                expr: LowExpr::GlobalAddr(page),
                ..
            } = insn.kind
                && adrp_vas.contains(&insn.addr)
                && pre_resolved_pages.contains(&(page & !0xfff))
            {
                resolved_adrps.insert(insn.addr);
            }
            rewrite_adrp_uses(&mut insn.kind, &cur, &mut resolved_adrps);
            transfer_adrp_state(insn, &mut cur);
        }
        if let Some(term) = &mut blocks[bb].term_insn {
            rewrite_adrp_uses(&mut term.kind, &cur, &mut resolved_adrps);
        }
    }

    (adrp_vas.len(), resolved_adrps.len())
}

fn collect_non_page_global_addrs(kind: &LowInsnKind, pages: &mut FxHashSet<u64>) {
    fn walk(e: &LowExpr, pages: &mut FxHashSet<u64>) {
        match e {
            LowExpr::GlobalAddr(va) if (*va & 0xfff) != 0 => {
                pages.insert(*va & !0xfff);
            }
            LowExpr::BitSlice { base, .. }
            | LowExpr::UnaryOp(_, base, _)
            | LowExpr::Load(base, _)
            | LowExpr::VecSplat { val: base, .. }
            | LowExpr::VecReduceAdd { vec: base, .. }
            | LowExpr::VecExtractLane { vec: base, .. } => walk(base, pages),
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
                walk(base, pages);
                walk(val, pages);
            }
            LowExpr::VecDot { acc, lhs, rhs, .. } => {
                walk(acc, pages);
                walk(lhs, pages);
                walk(rhs, pages);
            }
            LowExpr::VecShuffle { lhs, rhs, .. } => {
                walk(lhs, pages);
                if let Some(r) = rhs {
                    walk(r, pages);
                }
            }
            LowExpr::Select { t_val, f_val, .. } => {
                walk(t_val, pages);
                walk(f_val, pages);
            }
            _ => {}
        }
    }

    match kind {
        LowInsnKind::Assign { expr, .. } => walk(expr, pages),
        LowInsnKind::Store { addr, val, .. } => {
            walk(addr, pages);
            walk(val, pages);
        }
        LowInsnKind::IndirectJump(e) => walk(e, pages),
        _ => {}
    }
}

fn transfer_adrp_state(insn: &LowInsn, state: &mut [PageLattice; 31]) {
    match &insn.kind {
        LowInsnKind::Assign { dst, expr } => {
            let d = *dst as usize;
            let next_val = match expr {
                LowExpr::GlobalAddr(page) if (page & 0xfff) == 0 && *page != 0 => {
                    PageLattice::Page {
                        base: *page,
                        origin_va: insn.addr,
                    }
                }
                LowExpr::Reg(src, _) if (*src as usize) < 31 => state[*src as usize],
                _ => PageLattice::Bottom,
            };
            if d < 31 {
                state[d] = next_val;
            }
        }
        LowInsnKind::Call { .. } => {
            for s in state.iter_mut().take(19) {
                *s = PageLattice::Bottom;
            }
        }
        _ => {}
    }
}

fn rewrite_adrp_uses(
    kind: &mut LowInsnKind,
    state: &[PageLattice; 31],
    resolved_adrps: &mut FxHashSet<u64>,
) {
    match kind {
        LowInsnKind::Assign { expr, .. } => {
            rewrite_adrp_expr(expr, state, resolved_adrps);
        }
        LowInsnKind::Store { addr, val, .. } => {
            rewrite_adrp_mem_expr(addr, state, resolved_adrps);
            rewrite_adrp_expr(val, state, resolved_adrps);
        }
        LowInsnKind::IndirectJump(e) => {
            rewrite_adrp_expr(e, state, resolved_adrps);
        }
        LowInsnKind::SetFlags(fop) => match fop {
            LowFlagOp::Sub { lhs, rhs, .. }
            | LowFlagOp::Add { lhs, rhs, .. }
            | LowFlagOp::And { lhs, rhs, .. }
            | LowFlagOp::Ccmp { lhs, rhs, .. }
            | LowFlagOp::FloatCmp { lhs, rhs, .. }
            | LowFlagOp::MulOverflow { lhs, rhs, .. } => {
                rewrite_adrp_expr(lhs, state, resolved_adrps);
                rewrite_adrp_expr(rhs, state, resolved_adrps);
            }
            LowFlagOp::Result { val, .. } | LowFlagOp::BitTest { val, .. } => {
                rewrite_adrp_expr(val, state, resolved_adrps);
            }
        },
        _ => {}
    }
}

fn rewrite_adrp_expr(
    expr: &mut LowExpr,
    state: &[PageLattice; 31],
    resolved_adrps: &mut FxHashSet<u64>,
) {
    match expr {
        LowExpr::BinOp(crate::types::BinKind::Add, lhs, rhs, _) => {
            if let LowExpr::Reg(r, _) = **lhs
                && (r as usize) < 31
                && let PageLattice::Page { base, origin_va } = state[r as usize]
                && let LowExpr::Const(off, _) = **rhs
            {
                let target = base.wrapping_add_signed(off as i64);
                *expr = LowExpr::GlobalAddr(target);
                resolved_adrps.insert(origin_va);
                return;
            }
            rewrite_adrp_expr(lhs, state, resolved_adrps);
            rewrite_adrp_expr(rhs, state, resolved_adrps);
        }
        LowExpr::Load(addr, _) => {
            rewrite_adrp_mem_expr(addr, state, resolved_adrps);
        }
        LowExpr::BitSlice { base, .. }
        | LowExpr::UnaryOp(_, base, _)
        | LowExpr::VecSplat { val: base, .. }
        | LowExpr::VecReduceAdd { vec: base, .. }
        | LowExpr::VecExtractLane { vec: base, .. } => {
            rewrite_adrp_expr(base, state, resolved_adrps);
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
            rewrite_adrp_expr(base, state, resolved_adrps);
            rewrite_adrp_expr(val, state, resolved_adrps);
        }
        LowExpr::VecDot { acc, lhs, rhs, .. } => {
            rewrite_adrp_expr(acc, state, resolved_adrps);
            rewrite_adrp_expr(lhs, state, resolved_adrps);
            rewrite_adrp_expr(rhs, state, resolved_adrps);
        }
        LowExpr::VecShuffle { lhs, rhs, .. } => {
            rewrite_adrp_expr(lhs, state, resolved_adrps);
            if let Some(r) = rhs {
                rewrite_adrp_expr(r, state, resolved_adrps);
            }
        }
        LowExpr::Select {
            cond, t_val, f_val, ..
        } => {
            match cond {
                LowCond::Zero { val, .. } | LowCond::Bit { val, .. } => {
                    rewrite_adrp_expr(val, state, resolved_adrps);
                }
                LowCond::Flag(_) => {}
            }
            rewrite_adrp_expr(t_val, state, resolved_adrps);
            rewrite_adrp_expr(f_val, state, resolved_adrps);
        }
        _ => {}
    }
}

fn rewrite_adrp_mem_expr(
    addr: &mut LowExpr,
    state: &[PageLattice; 31],
    resolved_adrps: &mut FxHashSet<u64>,
) {
    if let LowExpr::Reg(r, _) = *addr
        && (r as usize) < 31
        && let PageLattice::Page { base, origin_va } = state[r as usize]
    {
        *addr = LowExpr::GlobalAddr(base);
        resolved_adrps.insert(origin_va);
        return;
    }
    rewrite_adrp_expr(addr, state, resolved_adrps);
}

/// Detects multi-entry irreducible loops (SCCs with >= 2 distinct entry blocks) and
/// applies controlled node splitting (SAILR-style, bounded to <= 16 cloned blocks) so
/// every resulting loop is single-entry reducible.
pub fn split_irreducible_loops(blocks: &mut Vec<LowBlock>) {
    let max_total = blocks.len() + 16;
    for _ in 0..8 {
        if blocks.len() >= max_total {
            break;
        }
        let rpo = compute_low_rpo(blocks);
        let mut rpo_pos = vec![usize::MAX; blocks.len()];
        for (i, &b) in rpo.iter().enumerate() {
            rpo_pos[b] = i;
        }
        let sccs = low_tarjan_sccs(blocks, &rpo);

        let mut did_split = false;
        for scc in sccs {
            if scc.len() < 2 {
                continue;
            }
            let scc_set: FxHashSet<usize> = scc.iter().copied().collect();
            let mut entries: Vec<usize> = scc
                .iter()
                .copied()
                .filter(|&b| b == 0 || blocks[b].preds.iter().any(|p| !scc_set.contains(p)))
                .collect();
            if entries.len() < 2 {
                continue;
            }
            entries.sort_by_key(|&b| rpo_pos[b]);
            let primary = entries[0];
            let sec_entry = entries[1];

            // Collect nodes inside `scc \ {primary}` reachable from `sec_entry`.
            let mut sub = Vec::new();
            let mut sub_set = FxHashSet::default();
            let mut stack = vec![sec_entry];
            while let Some(u) = stack.pop() {
                if u == primary || !scc_set.contains(&u) || !sub_set.insert(u) {
                    continue;
                }
                sub.push(u);
                for &s in &blocks[u].succs {
                    if s != primary && scc_set.contains(&s) && !sub_set.contains(&s) {
                        stack.push(s);
                    }
                }
            }
            if sub.is_empty() || blocks.len() + sub.len() > max_total {
                continue;
            }

            let mut clone_map = FxHashMap::default();
            let base_idx = blocks.len();
            for (offset, &orig) in sub.iter().enumerate() {
                clone_map.insert(orig, base_idx + offset);
            }

            let remap =
                |target: usize| -> usize { clone_map.get(&target).copied().unwrap_or(target) };

            for &orig in &sub {
                let mut cloned = blocks[orig].clone();
                cloned.preds.clear();
                cloned.succs.clear();
                cloned.branch_target_bb = cloned.branch_target_bb.map(remap);
                cloned.fallthrough_bb = cloned.fallthrough_bb.map(remap);
                for (_, t) in &mut cloned.switch_targets {
                    *t = remap(*t);
                }
                cloned.switch_default_bb = cloned.switch_default_bb.map(remap);
                blocks.push(cloned);
            }

            let clone_entry = clone_map[&sec_entry];
            let outside_preds: Vec<usize> = blocks[sec_entry]
                .preds
                .iter()
                .copied()
                .filter(|p| !scc_set.contains(p))
                .collect();
            for p in outside_preds {
                if blocks[p].branch_target_bb == Some(sec_entry) {
                    blocks[p].branch_target_bb = Some(clone_entry);
                }
                if blocks[p].fallthrough_bb == Some(sec_entry) {
                    blocks[p].fallthrough_bb = Some(clone_entry);
                }
                for (_, t) in &mut blocks[p].switch_targets {
                    if *t == sec_entry {
                        *t = clone_entry;
                    }
                }
                if blocks[p].switch_default_bb == Some(sec_entry) {
                    blocks[p].switch_default_bb = Some(clone_entry);
                }
            }

            recompute_cfg_links(blocks);
            did_split = true;
            break;
        }
        if !did_split {
            break;
        }
    }
}

fn low_tarjan_sccs(blocks: &[LowBlock], rpo: &[usize]) -> Vec<Vec<usize>> {
    struct State {
        next_idx: usize,
        indices: Vec<usize>,
        lowlink: Vec<usize>,
        on_stack: Vec<bool>,
        stack: Vec<usize>,
    }

    fn strongconnect(start: usize, blocks: &[LowBlock], st: &mut State, out: &mut Vec<Vec<usize>>) {
        let mut frames: Vec<(usize, usize)> = Vec::new();
        let idx = st.next_idx;
        st.next_idx += 1;
        st.indices[start] = idx;
        st.lowlink[start] = idx;
        st.stack.push(start);
        st.on_stack[start] = true;
        frames.push((start, 0));

        while let Some(&(v, si)) = frames.last() {
            if si < blocks[v].succs.len() {
                if let Some(top) = frames.last_mut() {
                    top.1 = si + 1;
                }
                let w = blocks[v].succs[si];
                if st.indices[w] == usize::MAX {
                    let w_idx = st.next_idx;
                    st.next_idx += 1;
                    st.indices[w] = w_idx;
                    st.lowlink[w] = w_idx;
                    st.stack.push(w);
                    st.on_stack[w] = true;
                    frames.push((w, 0));
                } else if st.on_stack[w] {
                    st.lowlink[v] = st.lowlink[v].min(st.indices[w]);
                }
            } else {
                frames.pop();
                if st.lowlink[v] == st.indices[v] {
                    let mut comp = Vec::new();
                    while let Some(w) = st.stack.pop() {
                        st.on_stack[w] = false;
                        comp.push(w);
                        if w == v {
                            break;
                        }
                    }
                    out.push(comp);
                }
                if let Some(&(parent, _)) = frames.last() {
                    st.lowlink[parent] = st.lowlink[parent].min(st.lowlink[v]);
                }
            }
        }
    }

    let n = blocks.len();
    let mut st = State {
        next_idx: 0,
        indices: vec![usize::MAX; n],
        lowlink: vec![0; n],
        on_stack: vec![false; n],
        stack: Vec::new(),
    };
    let mut out = Vec::new();
    for &b in rpo {
        if st.indices[b] == usize::MAX {
            strongconnect(b, blocks, &mut st, &mut out);
        }
    }
    out
}
