//! Braun et al. (CC 2013) demand-driven SSA builder, CHK dominators, stack promotion, and ABI recovery.

use std::collections::VecDeque;

use binstudio_loader::{BinaryArch, BinaryFormat, BinaryIndex};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::abi::lookup_stdlib_sig;
use crate::callgraph::{self, CalleeSummary};
use crate::cfg_pass::{self, LowBlock};
use crate::jump_table;
use crate::low::{LowCond, LowExpr, LowFlagOp, LowFunc, LowInsnKind};
use crate::simplify;
use crate::types::{
    AbiProfile, BinKind, BlockId, CallTarget, CmpPred, FlagOpKind, REG_CALL_TARGET, REG_FLAGS,
    REG_SWITCH_INDEX, REG_VEC_BASE, UnKind, ValueId, Width, X64_R12,
};

#[derive(Clone, Debug)]
pub enum SsaOp {
    Param(u16),
    FpParam(u16),
    InitialSaved(u16),
    /// The value a general-purpose register has on entry when the calling convention gives it no
    /// meaning (it is not a parameter and not callee-saved), read before the function writes it:
    /// for example `al` in a SysV variadic function, or `x8`, the indirect result pointer on
    /// arm64. Unknown, but not undefined.
    EntryValue(u16),
    /// The value of register `reg` after a call that does not preserve it; the value's `addr` is
    /// the call's. The call's result is in the return registers; a callee may change any
    /// caller-saved register (on arm64 and SysV this includes the register that holds the second
    /// half of a two-register result), and Swift's error register when the caller zeroed it for
    /// the call. Unknown, but not undefined.
    AfterCall(u16),
    Const(u64, Width),
    Const128 {
        lo: u64,
        hi: u64,
        width: Width,
    },
    StackAddr(i64),
    GlobalAddr(u64),
    BinOp {
        kind: BinKind,
        lhs: ValueId,
        rhs: ValueId,
        width: Width,
    },
    UnaryOp {
        kind: UnKind,
        val: ValueId,
        width: Width,
    },
    BitSlice {
        val: ValueId,
        lsb: u8,
        width: Width,
    },
    BitInsert {
        base: ValueId,
        val: ValueId,
        lsb: u8,
        width: Width,
    },
    SetFlags {
        kind: FlagOpKind,
        lhs: ValueId,
        rhs: ValueId,
        width: Width,
        res: Option<ValueId>,
    },
    Ccmp {
        prev_flags: ValueId,
        cond: CmpPred,
        lhs: ValueId,
        rhs: ValueId,
        nzcv: u8,
        width: Width,
        is_add: bool,
    },
    FlagCond {
        pred: CmpPred,
        flags: ValueId,
    },
    Cmp {
        pred: CmpPred,
        lhs: ValueId,
        rhs: ValueId,
        width: Width,
    },
    Select {
        cond: ValueId,
        t_val: ValueId,
        f_val: ValueId,
        width: Width,
    },
    VecSplat {
        val: ValueId,
        elem: Width,
        lanes: u8,
    },
    VecBinOp {
        kind: BinKind,
        lhs: ValueId,
        rhs: ValueId,
        elem: Width,
        lanes: u8,
    },
    VecReduceAdd {
        vec: ValueId,
        elem: Width,
        lanes: u8,
    },
    VecUzp1 {
        lhs: ValueId,
        rhs: ValueId,
        elem: Width,
        lanes: u8,
    },
    VecUzp2 {
        lhs: ValueId,
        rhs: ValueId,
        elem: Width,
        lanes: u8,
    },
    VecDot {
        acc: ValueId,
        lhs: ValueId,
        rhs: ValueId,
        signed: bool,
        lanes: u8,
    },
    VecShuffle {
        lhs: ValueId,
        rhs: Option<ValueId>,
        elem: Width,
        perm: [u8; 8],
        lanes: u8,
    },
    VecInsertLane {
        vec: ValueId,
        val: ValueId,
        lane: u8,
        elem: Width,
        lanes: u8,
    },
    VecExtractLane {
        vec: ValueId,
        lane: u8,
        elem: Width,
    },
    Load {
        addr: ValueId,
        width: Width,
    },
    Store {
        addr: ValueId,
        val: ValueId,
        width: Width,
    },
    Call {
        target: CallTarget,
        /// What an indirect call calls (`CallTarget::Indirect`), as a value; `None` for direct calls.
        callee: Option<ValueId>,
        args: Vec<ValueId>,
        ret_width: Option<Width>,
    },
    Phi {
        var_hint: u32,
        incoming: Vec<(BlockId, ValueId)>,
    },
    Copy(ValueId),
    Intrinsic(String),
    Undef,
}

impl SsaOp {
    /// Calls `f` with each value the operation reads, the incoming values of a phi included.
    pub fn for_each_operand(&self, mut f: impl FnMut(ValueId)) {
        match self {
            Self::BinOp { lhs, rhs, .. }
            | Self::Cmp { lhs, rhs, .. }
            | Self::VecBinOp { lhs, rhs, .. }
            | Self::VecUzp1 { lhs, rhs, .. }
            | Self::VecUzp2 { lhs, rhs, .. } => {
                f(*lhs);
                f(*rhs);
            }
            Self::VecDot { acc, lhs, rhs, .. } => {
                f(*acc);
                f(*lhs);
                f(*rhs);
            }
            Self::VecShuffle { lhs, rhs, .. } => {
                f(*lhs);
                if let Some(r) = rhs {
                    f(*r);
                }
            }
            Self::SetFlags { lhs, rhs, res, .. } => {
                f(*lhs);
                f(*rhs);
                if let Some(rv) = res {
                    f(*rv);
                }
            }
            Self::Ccmp {
                prev_flags,
                lhs,
                rhs,
                ..
            } => {
                f(*prev_flags);
                f(*lhs);
                f(*rhs);
            }
            Self::UnaryOp { val, .. }
            | Self::BitSlice { val, .. }
            | Self::VecSplat { val, .. }
            | Self::VecReduceAdd { vec: val, .. }
            | Self::VecExtractLane { vec: val, .. }
            | Self::Load { addr: val, .. }
            | Self::Copy(val) => f(*val),
            Self::BitInsert { base, val, .. } | Self::VecInsertLane { vec: base, val, .. } => {
                f(*base);
                f(*val);
            }
            Self::FlagCond { flags, .. } => f(*flags),
            Self::Select {
                cond, t_val, f_val, ..
            } => {
                f(*cond);
                f(*t_val);
                f(*f_val);
            }
            Self::Store { addr, val, .. } => {
                f(*addr);
                f(*val);
            }
            Self::Call { callee, args, .. } => {
                for &a in args.iter().chain(callee) {
                    f(a);
                }
            }
            Self::Phi { incoming, .. } => {
                for &(_, v) in incoming {
                    f(v);
                }
            }
            Self::Param(_)
            | Self::FpParam(_)
            | Self::InitialSaved(_)
            | Self::Const(_, _)
            | Self::Const128 { .. }
            | Self::StackAddr(_)
            | Self::GlobalAddr(_)
            | Self::Intrinsic(_)
            | Self::Undef
            | Self::EntryValue(_)
            | Self::AfterCall(_) => {}
        }
    }
}

#[derive(Clone, Debug)]
pub struct ValueDef {
    pub id: ValueId,
    pub op: SsaOp,
    pub block: BlockId,
    pub addr: u64,
    pub width: Width,
}

#[derive(Clone, Debug)]
pub enum Terminator {
    Jump(BlockId),
    Branch {
        cond: ValueId,
        t_bb: BlockId,
        f_bb: BlockId,
    },
    Switch {
        val: ValueId,
        cases: Vec<(i64, BlockId)>,
        default: Option<BlockId>,
    },
    Ret(Option<ValueId>),
    Trap,
    /// An indirect jump at `addr` whose targets were not recovered (for example a jump table the
    /// jump-table pass could not read) and that is not a tail call. Control leaves the decompiled
    /// code here; `target` is the jump target.
    IndirectJump {
        target: ValueId,
        addr: u64,
    },
}

#[derive(Clone, Debug)]
pub struct BasicBlock {
    pub id: BlockId,
    pub start_va: u64,
    pub end_va: u64,
    pub stmts: Vec<ValueId>,
    pub phis: Vec<ValueId>,
    pub term: Terminator,
    pub preds: Vec<BlockId>,
    pub succs: Vec<BlockId>,
}

#[derive(Clone, Debug)]
pub struct SsaFunc {
    pub arch: BinaryArch,
    pub format: BinaryFormat,
    pub name: String,
    pub start_va: u64,
    pub end_va: u64,
    pub blocks: Vec<BasicBlock>,
    pub values: Vec<ValueDef>,
    pub rpo: Vec<BlockId>,
    pub idom: Vec<Option<BlockId>>,
    pub ipdom: Vec<Option<BlockId>>,
    pub escaping_stack_bases: Vec<i64>,
    pub stack_array_sizes: FxHashMap<i64, usize>,
    pub max_param_used: Option<u16>,
    pub fp_param_count: usize,
    pub param_slots: Vec<(bool, u16)>,
    pub has_return_value: bool,
    pub return_is_fp: bool,
    pub live_values: FxHashSet<ValueId>,
    pub adrp_total: usize,
    pub adrp_resolved: usize,
}

impl SsaFunc {
    #[inline]
    pub fn resolve(&self, mut v: ValueId) -> ValueId {
        let mut steps = 0;
        while let SsaOp::Copy(inner) = self.values[v.0 as usize].op {
            if inner == v || steps > 4096 {
                break;
            }
            v = inner;
            steps += 1;
        }
        v
    }

    pub fn new_value(&mut self, block: BlockId, addr: u64, width: Width, op: SsaOp) -> ValueId {
        let id = ValueId(self.values.len() as u32);
        self.values.push(ValueDef {
            id,
            op,
            block,
            addr,
            width,
        });
        id
    }

    pub fn emit_stmt(&mut self, block: BlockId, addr: u64, width: Width, op: SsaOp) -> ValueId {
        let id = self.new_value(block, addr, width, op);
        self.blocks[block.0 as usize].stmts.push(id);
        id
    }

    pub fn dominates(&self, a: BlockId, b: BlockId) -> bool {
        let mut cur = Some(b);
        let mut guard = 0;
        while let Some(c) = cur {
            if c == a {
                return true;
            }
            let next = self.idom[c.0 as usize];
            if next == Some(c) || guard > self.blocks.len() + 2 {
                break;
            }
            cur = next;
            guard += 1;
        }
        false
    }

    pub fn post_dominates(&self, a: BlockId, b: BlockId) -> bool {
        let mut cur = Some(b);
        let mut guard = 0;
        while let Some(c) = cur {
            if c == a {
                return true;
            }
            let next = self.ipdom[c.0 as usize];
            if next == Some(c) || guard > self.blocks.len() + 2 {
                break;
            }
            cur = next;
            guard += 1;
        }
        false
    }
}

/// Lowers `LowFunc` through Stage 1 CFG passes, Braun SSA, vector scalarization,
/// stack promotion, ABI recovery, and CHK dominator/post-dominator trees.
pub fn lower_to_ssa(mut low: LowFunc, index: &BinaryIndex) -> SsaFunc {
    let abi = AbiProfile::for_binary(low.arch, low.format);
    let noreturn_vas = callgraph::compute_noreturn_set_from_va(index, low.start_va);

    let mut low_blocks = cfg_pass::build_low_cfg(&low, &noreturn_vas);
    let (mut adrp_total, mut adrp_resolved) = (0usize, 0usize);
    if low.arch == BinaryArch::Arm64 {
        (adrp_total, adrp_resolved) = cfg_pass::propagate_adrp_pages(&mut low_blocks);
    }

    if jump_table::resolve_jump_tables(&mut low, &low_blocks, index) {
        low_blocks = cfg_pass::build_low_cfg(&low, &noreturn_vas);
        if low.arch == BinaryArch::Arm64 {
            (adrp_total, adrp_resolved) = cfg_pass::propagate_adrp_pages(&mut low_blocks);
        }
    }

    cfg_pass::split_irreducible_loops(&mut low_blocks);

    let mut ssa = SsaFunc {
        arch: low.arch,
        format: low.format,
        name: low.name,
        start_va: low.start_va,
        end_va: low.end_va,
        blocks: Vec::with_capacity(low_blocks.len()),
        values: Vec::with_capacity(low.insns.len() * 2 + 16),
        rpo: Vec::new(),
        idom: Vec::new(),
        ipdom: Vec::new(),
        escaping_stack_bases: Vec::new(),
        stack_array_sizes: FxHashMap::default(),
        max_param_used: None,
        fp_param_count: 0,
        param_slots: Vec::new(),
        has_return_value: false,
        return_is_fp: false,
        live_values: FxHashSet::default(),
        adrp_total,
        adrp_resolved,
    };

    for (idx, lb) in low_blocks.iter().enumerate() {
        ssa.blocks.push(BasicBlock {
            id: BlockId(idx as u32),
            start_va: lb.start_va,
            end_va: lb.end_va,
            stmts: Vec::new(),
            phis: Vec::new(),
            term: Terminator::Trap,
            preds: lb.preds.iter().map(|&p| BlockId(p as u32)).collect(),
            succs: lb.succs.iter().map(|&s| BlockId(s as u32)).collect(),
        });
    }

    compute_rpo(&mut ssa);
    prune_unreachable(&mut ssa);
    compute_rpo(&mut ssa);

    let lift_out = braun_lift_blocks(&mut ssa, &low_blocks, &abi, index, &noreturn_vas);
    let mut flag_phi_cache = FxHashMap::default();

    strip_stack_canary(&mut ssa, index);
    simplify::run_simplification_passes_with_cache(&mut ssa, &abi, index, &mut flag_phi_cache);

    simplify::scalarize_vectors(&mut ssa, index);
    simplify::run_simplification_passes_with_cache(&mut ssa, &abi, index, &mut flag_phi_cache);

    resolve_constant_callees(&mut ssa, index);
    let call_sp_offsets = resolve_call_sp_offsets(&ssa, &lift_out.call_sp_vals);
    classify_indirect_jumps(
        &mut ssa,
        &lift_out.indirect_jump_calls,
        &call_sp_offsets,
        index,
    );
    promote_stack_slots(&mut ssa, &abi, index, &call_sp_offsets);

    simplify::run_simplification_passes_with_cache(&mut ssa, &abi, index, &mut flag_phi_cache);

    recover_calls_and_abi(
        &mut ssa,
        &abi,
        index,
        &call_sp_offsets,
        &lift_out.call_fp_args,
        &lift_out.ret_fp_vals,
        &noreturn_vas,
    );

    simplify::run_simplification_passes_with_cache(&mut ssa, &abi, index, &mut flag_phi_cache);

    compute_dominators(&mut ssa);
    compute_post_dominators(&mut ssa);

    mark_live_values(&mut ssa);

    ssa
}

pub(crate) fn compute_rpo(ssa: &mut SsaFunc) {
    let mut visited = vec![false; ssa.blocks.len()];
    let mut postorder = Vec::with_capacity(ssa.blocks.len());
    if !ssa.blocks.is_empty() {
        let mut stack = vec![(0usize, 0usize)];
        visited[0] = true;
        while let Some(&(idx, si)) = stack.last() {
            if si < ssa.blocks[idx].succs.len() {
                if let Some(top) = stack.last_mut() {
                    top.1 = si + 1;
                }
                let succ = ssa.blocks[idx].succs[si].0 as usize;
                if succ < visited.len() && !visited[succ] {
                    visited[succ] = true;
                    stack.push((succ, 0));
                }
            } else {
                stack.pop();
                postorder.push(BlockId(idx as u32));
            }
        }
    }
    postorder.reverse();
    ssa.rpo = postorder;
}

pub(crate) fn prune_unreachable(ssa: &mut SsaFunc) {
    let reachable: FxHashSet<BlockId> = ssa.rpo.iter().copied().collect();
    for bb in &mut ssa.blocks {
        if !reachable.contains(&bb.id) {
            bb.succs.clear();
            bb.preds.clear();
        } else {
            bb.preds.retain(|p| reachable.contains(p));
            bb.succs.retain(|s| reachable.contains(s));
        }
    }
}

struct BraunBuilder {
    current_def: FxHashMap<(BlockId, u32), ValueId>,
    immutable_defs: FxHashMap<u32, ValueId>,
    sealed: FxHashSet<BlockId>,
    incomplete_phis: FxHashMap<BlockId, Vec<(u32, ValueId)>>,
    phi_users: FxHashMap<ValueId, FxHashSet<ValueId>>,
}

enum ReadFrame {
    AddPhi {
        bb: BlockId,
        phi: ValueId,
        preds: Vec<BlockId>,
        next_idx: usize,
        incoming: Vec<(BlockId, ValueId)>,
        chain: Vec<BlockId>,
    },
}

impl BraunBuilder {
    fn new() -> Self {
        Self {
            current_def: FxHashMap::default(),
            immutable_defs: FxHashMap::default(),
            sealed: FxHashSet::default(),
            incomplete_phis: FxHashMap::default(),
            phi_users: FxHashMap::default(),
        }
    }

    #[inline]
    fn canonical_width(var: u32, req: Width) -> Width {
        if var < 32 || var == REG_FLAGS as u32 {
            Width::B64
        } else if (var as u16) >= REG_VEC_BASE && var < 10_000 {
            Width::B256
        } else {
            req
        }
    }

    fn write_var(&mut self, var: u32, bb: BlockId, val: ValueId) {
        self.current_def.insert((bb, var), val);
    }

    fn record_phi_users(&mut self, phi: ValueId, incoming: &[(BlockId, ValueId)], ssa: &SsaFunc) {
        for &(_, v) in incoming {
            let rv = ssa.resolve(v);
            if rv != phi && matches!(ssa.values[rv.0 as usize].op, SsaOp::Phi { .. }) {
                self.phi_users.entry(rv).or_default().insert(phi);
            }
        }
    }

    fn read_var(&mut self, var: u32, bb: BlockId, ssa: &mut SsaFunc, width: Width) -> ValueId {
        if let Some(&val) = self.immutable_defs.get(&var) {
            return ssa.resolve(val);
        }
        if let Some(&val) = self.current_def.get(&(bb, var)) {
            return ssa.resolve(val);
        }
        let cw = Self::canonical_width(var, width);
        self.read_var_iterative(var, bb, ssa, cw)
    }

    fn read_var_iterative(
        &mut self,
        var: u32,
        start_bb: BlockId,
        ssa: &mut SsaFunc,
        width: Width,
    ) -> ValueId {
        let mut frames: Vec<ReadFrame> = Vec::new();
        let mut cur_bb = start_bb;

        'outer: loop {
            let mut chain: Vec<BlockId> = Vec::new();
            let mut chain_set: FxHashSet<BlockId> = FxHashSet::default();
            let mut val = loop {
                if let Some(&v) = self.current_def.get(&(cur_bb, var)) {
                    break ssa.resolve(v);
                }
                if !self.sealed.contains(&cur_bb) {
                    let addr = ssa.blocks[cur_bb.0 as usize].start_va;
                    let phi = ssa.new_value(
                        cur_bb,
                        addr,
                        width,
                        SsaOp::Phi {
                            var_hint: var,
                            incoming: Vec::new(),
                        },
                    );
                    ssa.blocks[cur_bb.0 as usize].phis.push(phi);
                    self.incomplete_phis
                        .entry(cur_bb)
                        .or_default()
                        .push((var, phi));
                    self.write_var(var, cur_bb, phi);
                    break phi;
                }
                let preds = &ssa.blocks[cur_bb.0 as usize].preds;
                if preds.is_empty() {
                    let addr = ssa.blocks[cur_bb.0 as usize].start_va;
                    // Read before any write on the way from the function's entry: the register's
                    // value on entry. Parameters and callee-saved registers are bound there already.
                    let op = if cur_bb == BlockId(0) && var < REG_FLAGS as u32 {
                        SsaOp::EntryValue(var as u16)
                    } else {
                        SsaOp::Undef
                    };
                    let undef = ssa.new_value(cur_bb, addr, width, op);
                    self.write_var(var, cur_bb, undef);
                    break undef;
                }
                if preds.len() == 1 {
                    if !chain_set.insert(cur_bb) {
                        let addr = ssa.blocks[cur_bb.0 as usize].start_va;
                        let undef = ssa.new_value(cur_bb, addr, width, SsaOp::Undef);
                        self.write_var(var, cur_bb, undef);
                        break undef;
                    }
                    chain.push(cur_bb);
                    cur_bb = preds[0];
                    continue;
                }
                let preds_owned = preds.clone();
                let addr = ssa.blocks[cur_bb.0 as usize].start_va;
                let phi = ssa.new_value(
                    cur_bb,
                    addr,
                    width,
                    SsaOp::Phi {
                        var_hint: var,
                        incoming: Vec::new(),
                    },
                );
                ssa.blocks[cur_bb.0 as usize].phis.push(phi);
                self.write_var(var, cur_bb, phi);
                for &b in &chain {
                    self.write_var(var, b, phi);
                }
                let first_pred = preds_owned[0];
                frames.push(ReadFrame::AddPhi {
                    bb: cur_bb,
                    phi,
                    preds: preds_owned,
                    next_idx: 0,
                    incoming: Vec::new(),
                    chain,
                });
                cur_bb = first_pred;
                continue 'outer;
            };

            for b in chain {
                self.write_var(var, b, val);
            }

            loop {
                val = ssa.resolve(val);
                let Some(top) = frames.last_mut() else {
                    return val;
                };
                match top {
                    ReadFrame::AddPhi {
                        preds,
                        next_idx,
                        incoming,
                        ..
                    } => {
                        let done_pred = preds[*next_idx];
                        incoming.push((done_pred, val));
                        *next_idx += 1;
                        if *next_idx < preds.len() {
                            cur_bb = preds[*next_idx];
                            break;
                        }
                        let ReadFrame::AddPhi {
                            bb,
                            phi,
                            incoming,
                            chain: frame_chain,
                            ..
                        } = frames.pop().unwrap();
                        if let SsaOp::Phi {
                            incoming: ref mut inc,
                            ..
                        } = ssa.values[phi.0 as usize].op
                        {
                            *inc = incoming.clone();
                        }
                        self.record_phi_users(phi, &incoming, ssa);
                        val = self.try_remove_trivial_phi(phi, ssa);
                        self.write_var(var, bb, val);
                        for b in frame_chain {
                            self.write_var(var, b, val);
                        }
                    }
                }
            }
        }
    }

    fn add_phi_operands(
        &mut self,
        var: u32,
        phi: ValueId,
        bb: BlockId,
        ssa: &mut SsaFunc,
        width: Width,
    ) -> ValueId {
        let preds = ssa.blocks[bb.0 as usize].preds.clone();
        let mut incoming = Vec::with_capacity(preds.len());
        for p in preds {
            let v = self.read_var(var, p, ssa, width);
            incoming.push((p, v));
        }
        if let SsaOp::Phi {
            incoming: ref mut inc,
            ..
        } = ssa.values[phi.0 as usize].op
        {
            *inc = incoming.clone();
        }
        self.record_phi_users(phi, &incoming, ssa);
        self.try_remove_trivial_phi(phi, ssa)
    }

    fn try_remove_trivial_phi(&mut self, root_phi: ValueId, ssa: &mut SsaFunc) -> ValueId {
        let mut wl = vec![root_phi];
        let mut root_rep = None;

        while let Some(phi) = wl.pop() {
            let incoming = match &ssa.values[phi.0 as usize].op {
                SsaOp::Phi { incoming, .. } => incoming.clone(),
                _ => {
                    if phi == root_phi && root_rep.is_none() {
                        root_rep = Some(ssa.resolve(phi));
                    }
                    continue;
                }
            };
            let mut same: Option<ValueId> = None;
            let mut non_trivial = false;
            for &(_, op) in &incoming {
                let r = ssa.resolve(op);
                if Some(r) == same || r == phi {
                    continue;
                }
                if same.is_some() {
                    non_trivial = true;
                    break;
                }
                same = Some(r);
            }
            if non_trivial {
                if phi == root_phi && root_rep.is_none() {
                    root_rep = Some(phi);
                }
                continue;
            }
            let rep_raw = match same {
                Some(v) => v,
                None => ssa.new_value(
                    ssa.values[phi.0 as usize].block,
                    ssa.values[phi.0 as usize].addr,
                    ssa.values[phi.0 as usize].width,
                    SsaOp::Undef,
                ),
            };
            let replacement = ssa.resolve(rep_raw);
            ssa.values[phi.0 as usize].op = SsaOp::Copy(replacement);
            let bb = ssa.values[phi.0 as usize].block;
            ssa.blocks[bb.0 as usize].phis.retain(|&p| p != phi);
            if phi == root_phi {
                root_rep = Some(replacement);
            }
            if let Some(users) = self.phi_users.remove(&phi) {
                let rep_is_phi = matches!(ssa.values[replacement.0 as usize].op, SsaOp::Phi { .. });
                for user in users {
                    if user != phi && matches!(ssa.values[user.0 as usize].op, SsaOp::Phi { .. }) {
                        if rep_is_phi {
                            self.phi_users.entry(replacement).or_default().insert(user);
                        }
                        wl.push(user);
                    }
                }
            }
        }
        ssa.resolve(root_rep.unwrap_or(root_phi))
    }

    fn seal_block(&mut self, bb: BlockId, ssa: &mut SsaFunc) {
        if !self.sealed.insert(bb) {
            return;
        }
        if let Some(inc) = self.incomplete_phis.remove(&bb) {
            for (var, phi) in inc {
                let width = ssa.values[phi.0 as usize].width;
                self.add_phi_operands(var, phi, bb, ssa, width);
            }
        }
    }
}

/// The registers a call does not preserve besides its return registers: every general-purpose
/// and vector register the calling convention does not make callee-saved, except the stack
/// pointer and a reserved register. Vector registers the convention saves in part (the low half of
/// `v8` to `v15` on arm64) are taken as saved.
fn call_clobbered_regs(abi: &AbiProfile, arch: BinaryArch) -> Vec<u16> {
    let (gprs, vecs) = match arch {
        BinaryArch::Arm64 => (31, 32),
        BinaryArch::X86_64 => (16, 16),
    };
    (0..gprs)
        .filter(|&r| {
            r != abi.ret_reg && r != abi.sp_reg && !abi.is_callee_saved(r) && !abi.is_reserved(r)
        })
        .chain(
            (0..vecs)
                .map(|i| REG_VEC_BASE + i)
                .filter(|&r| r != abi.fp_ret_reg && !abi.is_callee_saved(r)),
        )
        .collect()
}

/// Whether a call is to a stack probe (`___chkstk_darwin`, `__chkstk`, `___chkstk_ms`). A compiler
/// calls one in the prologue of a function with a large frame, with the frame size in a register,
/// and keeps values in the other registers across it, the arguments included: the probe writes no
/// register its caller reads after it, not even the return register.
fn is_stack_probe(
    ssa: &SsaFunc,
    index: &BinaryIndex,
    target: &CallTarget,
    callee: Option<ValueId>,
) -> bool {
    let name = match target {
        CallTarget::Direct(va) => index.resolve_symbol(*va),
        CallTarget::Named(name) => Some(std::borrow::Cow::Borrowed(name.as_str())),
        CallTarget::Indirect => callee.and_then(|c| {
            let SsaOp::Load {
                addr,
                width: Width::B64,
            } = ssa.values[ssa.resolve(c).0 as usize].op
            else {
                return None;
            };
            let SsaOp::GlobalAddr(slot) = ssa.values[ssa.resolve(addr).0 as usize].op else {
                return None;
            };
            simplify::readonly_bound_import(index, slot).map(std::borrow::Cow::Borrowed)
        }),
    };
    name.is_some_and(|n| {
        matches!(
            n.trim_start_matches('_'),
            "chkstk_darwin" | "chkstk" | "chkstk_ms"
        )
    })
}

/// Swift's error register (`x21`, `r12`): callee-saved in C, but a throwing Swift function sets
/// it, and its caller zeroes it for the call and tests it after.
pub fn swift_error_reg(arch: BinaryArch) -> u16 {
    match arch {
        BinaryArch::Arm64 => 21,
        BinaryArch::X86_64 => X64_R12,
    }
}

/// Whether `v` is zero by construction: the constant 0, or `x ^ x` or `x - x` (the x86 zeroing
/// idioms), possibly extended or cut to a narrower width.
fn is_zeroed(ssa: &SsaFunc, v: ValueId, depth: u8) -> bool {
    if depth > 4 {
        return false;
    }
    match ssa.values[ssa.resolve(v).0 as usize].op {
        SsaOp::Const(0, _) => true,
        SsaOp::BinOp {
            kind: BinKind::Xor | BinKind::Sub,
            lhs,
            rhs,
            ..
        } => ssa.resolve(lhs) == ssa.resolve(rhs),
        SsaOp::UnaryOp {
            kind: UnKind::Zext | UnKind::Sext | UnKind::Trunc,
            val,
            ..
        }
        | SsaOp::BitSlice { val, lsb: 0, .. } => is_zeroed(ssa, val, depth + 1),
        _ => false,
    }
}

fn resolve_call_target(target: &CallTarget, index: &BinaryIndex) -> CallTarget {
    match target {
        CallTarget::Direct(va) => {
            if index.function_by_va(*va).is_some() {
                CallTarget::Direct(*va)
            } else if let Some(name) = index.resolve_symbol(*va) {
                CallTarget::Named(name.into_owned())
            } else {
                CallTarget::Direct(*va)
            }
        }
        other => other.clone(),
    }
}

struct LiftOutputs {
    call_sp_vals: FxHashMap<ValueId, ValueId>,
    call_fp_args: FxHashMap<ValueId, Vec<ValueId>>,
    ret_fp_vals: FxHashMap<BlockId, ValueId>,
    /// Indirect jumps not resolved before SSA, lowered as tail calls through their target until
    /// `classify_indirect_jumps` decides which of them really are tail calls.
    indirect_jump_calls: Vec<(BlockId, ValueId)>,
}

fn braun_lift_blocks(
    ssa: &mut SsaFunc,
    low_blocks: &[LowBlock],
    abi: &AbiProfile,
    index: &BinaryIndex,
    noreturn_vas: &FxHashSet<u64>,
) -> LiftOutputs {
    let mut builder = BraunBuilder::new();
    let mut call_sp_vals = FxHashMap::default();
    let mut call_fp_args: FxHashMap<ValueId, Vec<ValueId>> = FxHashMap::default();
    let mut indirect_jump_calls = Vec::new();
    let mut ret_fp_vals: FxHashMap<BlockId, ValueId> = FxHashMap::default();
    let entry_bb = BlockId(0);
    let entry_va = ssa.start_va;

    // Identify registers that are never written in any reachable LowBlock so `read_var`
    // can resolve them in O(1) directly to their entry definition without walking huge CFGs.
    let mut writable_vars: FxHashSet<u32> = FxHashSet::default();
    let mut has_calls = false;
    for &bb in &ssa.rpo {
        let lb = &low_blocks[bb.0 as usize];
        for insn in &lb.insns {
            match &insn.kind {
                LowInsnKind::Assign { dst, .. } => {
                    writable_vars.insert(*dst as u32);
                }
                LowInsnKind::SetFlags(_) => {
                    writable_vars.insert(REG_FLAGS as u32);
                }
                LowInsnKind::Call { .. } => {
                    has_calls = true;
                }
                _ => {}
            }
        }
    }
    let clobbered = call_clobbered_regs(abi, index.arch);
    if has_calls {
        writable_vars.insert(abi.ret_reg as u32);
        writable_vars.insert(abi.fp_ret_reg as u32);
        writable_vars.extend(clobbered.iter().map(|&r| r as u32));
    }

    let mut bind_entry = |var: u32, val: ValueId| {
        if !writable_vars.contains(&var) {
            builder.immutable_defs.insert(var, val);
        } else {
            builder.write_var(var, entry_bb, val);
        }
    };

    let sp_val = ssa.new_value(entry_bb, entry_va, Width::B64, SsaOp::StackAddr(0));
    bind_entry(abi.sp_reg as u32, sp_val);

    for (idx, &reg) in abi.arg_regs.iter().enumerate() {
        let p = ssa.new_value(entry_bb, entry_va, Width::B64, SsaOp::Param(idx as u16));
        bind_entry(reg as u32, p);
    }
    for (idx, &freg) in abi.fp_arg_regs.iter().enumerate() {
        let fp = ssa.new_value(entry_bb, entry_va, Width::B64, SsaOp::FpParam(idx as u16));
        bind_entry(freg as u32, fp);
    }
    for &reg in abi.callee_saved {
        let s = ssa.new_value(entry_bb, entry_va, Width::B64, SsaOp::InitialSaved(reg));
        bind_entry(reg as u32, s);
    }
    for &reg in abi.callee_saved_vec {
        let s = ssa.new_value(entry_bb, entry_va, Width::B128, SsaOp::InitialSaved(reg));
        bind_entry(reg as u32, s);
    }

    let rpo = ssa.rpo.clone();
    let mut visited = FxHashSet::default();

    for &bb in &rpo {
        let preds = ssa.blocks[bb.0 as usize].preds.clone();
        if preds.iter().all(|p| visited.contains(p)) {
            builder.seal_block(bb, ssa);
        }
        let lb = &low_blocks[bb.0 as usize];
        let mut terminated_early = false;

        let mut insn_idx = 0usize;
        while insn_idx < lb.insns.len() {
            let insn = &lb.insns[insn_idx];
            // An instruction that writes a value and flags lifts to an `Assign` and a `SetFlags` at
            // the same address. The `switch` index assignment shares its address with the block's
            // first instruction instead, so it never takes that instruction's flags.
            let next_flags = lb
                .insns
                .get(insn_idx + 1)
                .filter(|next| next.addr == insn.addr)
                .filter(|_| {
                    !matches!(
                        insn.kind,
                        LowInsnKind::Assign {
                            dst: REG_SWITCH_INDEX,
                            ..
                        }
                    )
                })
                .and_then(|next| match &next.kind {
                    LowInsnKind::SetFlags(fop) => Some(fop),
                    _ => None,
                });
            match &insn.kind {
                LowInsnKind::Nop => {}
                LowInsnKind::Assign { dst, expr } => {
                    let v = emit_low_expr(&mut builder, ssa, bb, insn.addr, expr);
                    if let Some(fop) = next_flags {
                        emit_assign_with_flags(&mut builder, ssa, bb, insn.addr, *dst, v, fop);
                        insn_idx += 2;
                        continue;
                    }
                    builder.write_var(*dst as u32, bb, v);
                }
                LowInsnKind::SetFlags(fop) => {
                    let fv = emit_low_flag_op(&mut builder, ssa, bb, insn.addr, fop);
                    builder.write_var(REG_FLAGS as u32, bb, fv);
                }
                LowInsnKind::Store { addr, val, width } => {
                    let av = emit_low_expr(&mut builder, ssa, bb, insn.addr, addr);
                    let vv = emit_low_expr(&mut builder, ssa, bb, insn.addr, val);
                    if let Some(fop) = next_flags {
                        emit_store_with_flags(
                            &mut builder,
                            ssa,
                            (bb, insn.addr),
                            av,
                            vv,
                            *width,
                            fop,
                        );
                        insn_idx += 2;
                        continue;
                    }
                    ssa.emit_stmt(
                        bb,
                        insn.addr,
                        *width,
                        SsaOp::Store {
                            addr: av,
                            val: vv,
                            width: *width,
                        },
                    );
                }
                LowInsnKind::Call {
                    target,
                    is_noreturn,
                } => {
                    let sp_at_call = builder.read_var(abi.sp_reg as u32, bb, ssa, Width::B64);
                    let mut args = Vec::with_capacity(abi.arg_regs.len());
                    for &areg in abi.arg_regs {
                        args.push(builder.read_var(areg as u32, bb, ssa, Width::B64));
                    }
                    let mut fp_args = Vec::with_capacity(abi.fp_arg_regs.len());
                    for &freg in abi.fp_arg_regs {
                        fp_args.push(builder.read_var(freg as u32, bb, ssa, Width::B256));
                    }
                    let resolved_target = resolve_call_target(target, index);
                    let callee = matches!(target, CallTarget::Indirect)
                        .then(|| builder.read_var(REG_CALL_TARGET as u32, bb, ssa, Width::B64));
                    let call_val = ssa.emit_stmt(
                        bb,
                        insn.addr,
                        Width::B64,
                        SsaOp::Call {
                            target: resolved_target,
                            callee,
                            args,
                            ret_width: Some(Width::B64),
                        },
                    );
                    call_sp_vals.insert(call_val, sp_at_call);
                    call_fp_args.insert(call_val, fp_args);
                    if !is_stack_probe(ssa, index, target, callee) {
                        builder.write_var(abi.ret_reg as u32, bb, call_val);
                        builder.write_var(abi.fp_ret_reg as u32, bb, call_val);
                        // A call can set Swift's error register when the caller zeroed it for the
                        // call, or left it as an earlier throwing call set it: on the path where
                        // that call threw nothing it is still zero.
                        let err_reg = swift_error_reg(index.arch);
                        let err_before = builder.read_var(err_reg as u32, bb, ssa, Width::B64);
                        let sets_swift_error = is_zeroed(ssa, err_before, 0)
                            || matches!(ssa.values[err_before.0 as usize].op, SsaOp::AfterCall(r) if r == err_reg);
                        for &reg in clobbered.iter().chain(sets_swift_error.then_some(&err_reg)) {
                            let width = if reg >= REG_VEC_BASE {
                                Width::B256
                            } else {
                                Width::B64
                            };
                            let after = ssa.new_value(bb, insn.addr, width, SsaOp::AfterCall(reg));
                            builder.write_var(reg as u32, bb, after);
                        }
                    }
                    let nr = *is_noreturn
                        || matches!(target, CallTarget::Direct(va) if noreturn_vas.contains(va));
                    if nr {
                        ssa.blocks[bb.0 as usize].term = Terminator::Trap;
                        terminated_early = true;
                        break;
                    }
                }
                LowInsnKind::Intrinsic(s) => {
                    ssa.emit_stmt(bb, insn.addr, Width::B64, SsaOp::Intrinsic(s.clone()));
                }
                LowInsnKind::Jump(_)
                | LowInsnKind::BranchCond { .. }
                | LowInsnKind::Switch { .. }
                | LowInsnKind::IndirectJump(_)
                | LowInsnKind::TailCall { .. }
                | LowInsnKind::Ret
                | LowInsnKind::Trap => {}
            }
            insn_idx += 1;
        }

        if !terminated_early {
            if let Some(term) = &lb.term_insn {
                match &term.kind {
                    LowInsnKind::Jump(_) => {
                        if let Some(tbb) = lb.branch_target_bb {
                            ssa.blocks[bb.0 as usize].term = Terminator::Jump(BlockId(tbb as u32));
                        } else {
                            ssa.blocks[bb.0 as usize].term = Terminator::Trap;
                        }
                    }
                    LowInsnKind::TailCall {
                        target,
                        is_noreturn,
                    } => {
                        let sp_at_call = builder.read_var(abi.sp_reg as u32, bb, ssa, Width::B64);
                        let mut args = Vec::with_capacity(abi.arg_regs.len());
                        for &areg in abi.arg_regs {
                            args.push(builder.read_var(areg as u32, bb, ssa, Width::B64));
                        }
                        let mut fp_args = Vec::with_capacity(abi.fp_arg_regs.len());
                        for &freg in abi.fp_arg_regs {
                            fp_args.push(builder.read_var(freg as u32, bb, ssa, Width::B256));
                        }
                        let resolved_target = resolve_call_target(target, index);
                        let callee = matches!(target, CallTarget::Indirect)
                            .then(|| builder.read_var(REG_CALL_TARGET as u32, bb, ssa, Width::B64));
                        let call_v = ssa.emit_stmt(
                            bb,
                            term.addr,
                            Width::B64,
                            SsaOp::Call {
                                target: resolved_target,
                                callee,
                                args,
                                ret_width: Some(Width::B64),
                            },
                        );
                        call_sp_vals.insert(call_v, sp_at_call);
                        call_fp_args.insert(call_v, fp_args);
                        let nr = *is_noreturn
                            || matches!(target, CallTarget::Direct(va) if noreturn_vas.contains(va));
                        ssa.blocks[bb.0 as usize].term = if nr {
                            Terminator::Trap
                        } else {
                            Terminator::Ret(Some(call_v))
                        };
                    }
                    LowInsnKind::BranchCond { cond, .. } => {
                        let cv = emit_low_cond(&mut builder, ssa, bb, term.addr, cond);
                        match (lb.branch_target_bb, lb.fallthrough_bb) {
                            (Some(t), Some(f)) if t != f => {
                                ssa.blocks[bb.0 as usize].term = Terminator::Branch {
                                    cond: cv,
                                    t_bb: BlockId(t as u32),
                                    f_bb: BlockId(f as u32),
                                };
                            }
                            (Some(t), _) | (_, Some(t)) => {
                                ssa.blocks[bb.0 as usize].term =
                                    Terminator::Jump(BlockId(t as u32));
                            }
                            (None, None) => {
                                ssa.blocks[bb.0 as usize].term = Terminator::Trap;
                            }
                        }
                    }
                    LowInsnKind::Switch { scrutinee, .. } => {
                        let sv = emit_low_expr(&mut builder, ssa, bb, term.addr, scrutinee);
                        let cases = lb
                            .switch_targets
                            .iter()
                            .map(|&(k, b)| (k, BlockId(b as u32)))
                            .collect();
                        let default = lb.switch_default_bb.map(|d| BlockId(d as u32));
                        ssa.blocks[bb.0 as usize].term = Terminator::Switch {
                            val: sv,
                            cases,
                            default,
                        };
                    }
                    LowInsnKind::Ret => {
                        let rv = builder.read_var(abi.ret_reg as u32, bb, ssa, Width::B64);
                        let fp_rv = builder.read_var(abi.fp_ret_reg as u32, bb, ssa, Width::B256);
                        ret_fp_vals.insert(bb, fp_rv);
                        ssa.blocks[bb.0 as usize].term = Terminator::Ret(Some(rv));
                    }
                    LowInsnKind::IndirectJump(target_expr) => {
                        // Lowered as a tail call through the target for now: whether it is one
                        // depends on the stack pointer here, which is known only after
                        // simplification (`classify_indirect_jumps`).
                        let callee = emit_low_expr(&mut builder, ssa, bb, term.addr, target_expr);
                        let sp_at_jump = builder.read_var(abi.sp_reg as u32, bb, ssa, Width::B64);
                        let mut args = Vec::with_capacity(abi.arg_regs.len());
                        for &areg in abi.arg_regs {
                            args.push(builder.read_var(areg as u32, bb, ssa, Width::B64));
                        }
                        let mut fp_args = Vec::with_capacity(abi.fp_arg_regs.len());
                        for &freg in abi.fp_arg_regs {
                            fp_args.push(builder.read_var(freg as u32, bb, ssa, Width::B256));
                        }
                        let call_v = ssa.emit_stmt(
                            bb,
                            term.addr,
                            Width::B64,
                            SsaOp::Call {
                                target: CallTarget::Indirect,
                                callee: Some(callee),
                                args,
                                ret_width: Some(Width::B64),
                            },
                        );
                        call_sp_vals.insert(call_v, sp_at_jump);
                        call_fp_args.insert(call_v, fp_args);
                        indirect_jump_calls.push((bb, call_v));
                        ssa.blocks[bb.0 as usize].term = Terminator::Ret(Some(call_v));
                    }
                    LowInsnKind::Trap => {
                        ssa.blocks[bb.0 as usize].term = Terminator::Trap;
                    }
                    _ => {}
                }
            } else if let Some(ft) = lb.fallthrough_bb {
                ssa.blocks[bb.0 as usize].term = Terminator::Jump(BlockId(ft as u32));
            }
        }

        visited.insert(bb);
    }

    for &bb in &rpo {
        builder.seal_block(bb, ssa);
    }

    LiftOutputs {
        call_sp_vals,
        call_fp_args,
        ret_fp_vals,
        indirect_jump_calls,
    }
}

fn emit_low_expr(
    builder: &mut BraunBuilder,
    ssa: &mut SsaFunc,
    bb: BlockId,
    addr: u64,
    expr: &LowExpr,
) -> ValueId {
    match expr {
        LowExpr::Const(v, w) => ssa.new_value(bb, addr, *w, SsaOp::Const(*v, *w)),
        LowExpr::Reg(r, w) => {
            if *r >= REG_VEC_BASE {
                let v = builder.read_var(*r as u32, bb, ssa, Width::B256);
                let vw = ssa.values[v.0 as usize].width;
                if *w != vw && *w != Width::B256 {
                    ssa.new_value(
                        bb,
                        addr,
                        *w,
                        SsaOp::BitSlice {
                            val: v,
                            lsb: 0,
                            width: *w,
                        },
                    )
                } else {
                    v
                }
            } else {
                let v = builder.read_var(*r as u32, bb, ssa, Width::B64);
                if *w != Width::B64 && w.bits() < 64 {
                    ssa.new_value(
                        bb,
                        addr,
                        *w,
                        SsaOp::BitSlice {
                            val: v,
                            lsb: 0,
                            width: *w,
                        },
                    )
                } else {
                    v
                }
            }
        }
        LowExpr::BitSlice { base, lsb, width } => {
            let bv = emit_low_expr(builder, ssa, bb, addr, base);
            ssa.new_value(
                bb,
                addr,
                *width,
                SsaOp::BitSlice {
                    val: bv,
                    lsb: *lsb,
                    width: *width,
                },
            )
        }
        LowExpr::BitInsert {
            base,
            val,
            lsb,
            width,
        } => {
            let bv = emit_low_expr(builder, ssa, bb, addr, base);
            let vv = emit_low_expr(builder, ssa, bb, addr, val);
            let out_w = ssa.values[bv.0 as usize].width;
            ssa.new_value(
                bb,
                addr,
                out_w,
                SsaOp::BitInsert {
                    base: bv,
                    val: vv,
                    lsb: *lsb,
                    width: *width,
                },
            )
        }
        LowExpr::GlobalAddr(va) => ssa.new_value(bb, addr, Width::B64, SsaOp::GlobalAddr(*va)),
        LowExpr::BinOp(kind, l, r, w) => {
            let lv = emit_low_expr(builder, ssa, bb, addr, l);
            let rv = emit_low_expr(builder, ssa, bb, addr, r);
            ssa.new_value(
                bb,
                addr,
                *w,
                SsaOp::BinOp {
                    kind: *kind,
                    lhs: lv,
                    rhs: rv,
                    width: *w,
                },
            )
        }
        LowExpr::UnaryOp(kind, inner, w) => {
            let iv = emit_low_expr(builder, ssa, bb, addr, inner);
            ssa.new_value(
                bb,
                addr,
                *w,
                SsaOp::UnaryOp {
                    kind: *kind,
                    val: iv,
                    width: *w,
                },
            )
        }
        LowExpr::Load(addr_expr, w) => {
            let av = emit_low_expr(builder, ssa, bb, addr, addr_expr);
            ssa.emit_stmt(
                bb,
                addr,
                *w,
                SsaOp::Load {
                    addr: av,
                    width: *w,
                },
            )
        }
        LowExpr::Select {
            cond,
            t_val,
            f_val,
            width,
        } => {
            let cv = emit_low_cond(builder, ssa, bb, addr, cond);
            let tv = emit_low_expr(builder, ssa, bb, addr, t_val);
            let fv = emit_low_expr(builder, ssa, bb, addr, f_val);
            ssa.new_value(
                bb,
                addr,
                *width,
                SsaOp::Select {
                    cond: cv,
                    t_val: tv,
                    f_val: fv,
                    width: *width,
                },
            )
        }
        LowExpr::VecSplat { val, elem, lanes } => {
            let vv = emit_low_expr(builder, ssa, bb, addr, val);
            let total_bits = (*lanes as u32) * elem.bits();
            let vw = if total_bits <= 64 {
                Width::B64
            } else if total_bits <= 128 {
                Width::B128
            } else {
                Width::B256
            };
            ssa.new_value(
                bb,
                addr,
                vw,
                SsaOp::VecSplat {
                    val: vv,
                    elem: *elem,
                    lanes: *lanes,
                },
            )
        }
        LowExpr::VecBinOp {
            kind,
            lhs,
            rhs,
            elem,
            lanes,
        } => {
            let lv = emit_low_expr(builder, ssa, bb, addr, lhs);
            let rv = emit_low_expr(builder, ssa, bb, addr, rhs);
            let total_bits = (*lanes as u32) * elem.bits();
            let vw = if total_bits <= 64 {
                Width::B64
            } else if total_bits <= 128 {
                Width::B128
            } else {
                Width::B256
            };
            ssa.new_value(
                bb,
                addr,
                vw,
                SsaOp::VecBinOp {
                    kind: *kind,
                    lhs: lv,
                    rhs: rv,
                    elem: *elem,
                    lanes: *lanes,
                },
            )
        }
        LowExpr::VecReduceAdd { vec, elem, lanes } => {
            let vv = emit_low_expr(builder, ssa, bb, addr, vec);
            ssa.new_value(
                bb,
                addr,
                *elem,
                SsaOp::VecReduceAdd {
                    vec: vv,
                    elem: *elem,
                    lanes: *lanes,
                },
            )
        }
        LowExpr::VecUzp1 {
            lhs,
            rhs,
            elem,
            lanes,
        } => {
            let lv = emit_low_expr(builder, ssa, bb, addr, lhs);
            let rv = emit_low_expr(builder, ssa, bb, addr, rhs);
            let total_bits = (*lanes as u32) * elem.bits();
            let vw = if total_bits <= 64 {
                Width::B64
            } else if total_bits <= 128 {
                Width::B128
            } else {
                Width::B256
            };
            ssa.new_value(
                bb,
                addr,
                vw,
                SsaOp::VecUzp1 {
                    lhs: lv,
                    rhs: rv,
                    elem: *elem,
                    lanes: *lanes,
                },
            )
        }
        LowExpr::VecUzp2 {
            lhs,
            rhs,
            elem,
            lanes,
        } => {
            let lv = emit_low_expr(builder, ssa, bb, addr, lhs);
            let rv = emit_low_expr(builder, ssa, bb, addr, rhs);
            let total_bits = (*lanes as u32) * elem.bits();
            let vw = if total_bits <= 64 {
                Width::B64
            } else if total_bits <= 128 {
                Width::B128
            } else {
                Width::B256
            };
            ssa.new_value(
                bb,
                addr,
                vw,
                SsaOp::VecUzp2 {
                    lhs: lv,
                    rhs: rv,
                    elem: *elem,
                    lanes: *lanes,
                },
            )
        }
        LowExpr::VecDot {
            acc,
            lhs,
            rhs,
            signed,
            lanes,
        } => {
            let av = emit_low_expr(builder, ssa, bb, addr, acc);
            let lv = emit_low_expr(builder, ssa, bb, addr, lhs);
            let rv = emit_low_expr(builder, ssa, bb, addr, rhs);
            let vw = if *lanes <= 2 { Width::B64 } else { Width::B128 };
            ssa.new_value(
                bb,
                addr,
                vw,
                SsaOp::VecDot {
                    acc: av,
                    lhs: lv,
                    rhs: rv,
                    signed: *signed,
                    lanes: *lanes,
                },
            )
        }
        LowExpr::VecShuffle {
            lhs,
            rhs,
            elem,
            perm,
            lanes,
        } => {
            let lv = emit_low_expr(builder, ssa, bb, addr, lhs);
            let rv = rhs
                .as_ref()
                .map(|r| emit_low_expr(builder, ssa, bb, addr, r));
            let total_bits = (*lanes as u32) * elem.bits();
            let vw = if total_bits <= 64 {
                Width::B64
            } else if total_bits <= 128 {
                Width::B128
            } else {
                Width::B256
            };
            ssa.new_value(
                bb,
                addr,
                vw,
                SsaOp::VecShuffle {
                    lhs: lv,
                    rhs: rv,
                    elem: *elem,
                    perm: *perm,
                    lanes: *lanes,
                },
            )
        }
        LowExpr::VecInsertLane {
            vec,
            val,
            lane,
            elem,
            lanes,
        } => {
            let v = emit_low_expr(builder, ssa, bb, addr, vec);
            let ev = emit_low_expr(builder, ssa, bb, addr, val);
            let total_bits = (*lanes as u32) * elem.bits();
            let vw = if total_bits <= 64 {
                Width::B64
            } else if total_bits <= 128 {
                Width::B128
            } else {
                Width::B256
            };
            ssa.new_value(
                bb,
                addr,
                vw,
                SsaOp::VecInsertLane {
                    vec: v,
                    val: ev,
                    lane: *lane,
                    elem: *elem,
                    lanes: *lanes,
                },
            )
        }
        LowExpr::VecExtractLane { vec, lane, elem } => {
            let v = emit_low_expr(builder, ssa, bb, addr, vec);
            ssa.new_value(
                bb,
                addr,
                *elem,
                SsaOp::VecExtractLane {
                    vec: v,
                    lane: *lane,
                    elem: *elem,
                },
            )
        }
        LowExpr::Intrinsic(s) => ssa.new_value(bb, addr, Width::B64, SsaOp::Intrinsic(s.clone())),
    }
}

fn read_res_reg(
    builder: &mut BraunBuilder,
    ssa: &mut SsaFunc,
    bb: BlockId,
    addr: u64,
    reg_opt: Option<u16>,
    w: Width,
) -> Option<ValueId> {
    let r = reg_opt?;
    let raw = builder.read_var(r as u32, bb, ssa, Width::B64);
    if r < 32 && w.bits() < 64 {
        Some(ssa.new_value(
            bb,
            addr,
            w,
            SsaOp::BitSlice {
                val: raw,
                lsb: 0,
                width: w,
            },
        ))
    } else {
        Some(raw)
    }
}

/// Evaluates `Assign` followed by a same-address `SetFlags` so flag inputs read
/// pre-write registers (`rd == rn` never clobbers `lhs`) while `res_reg` reads post-write.
fn emit_assign_with_flags(
    builder: &mut BraunBuilder,
    ssa: &mut SsaFunc,
    bb: BlockId,
    addr: u64,
    dst: u16,
    assigned_val: ValueId,
    fop: &LowFlagOp,
) {
    let fv = match fop {
        LowFlagOp::Sub {
            lhs,
            rhs,
            width,
            res_reg,
        }
        | LowFlagOp::Add {
            lhs,
            rhs,
            width,
            res_reg,
        }
        | LowFlagOp::And {
            lhs,
            rhs,
            width,
            res_reg,
        } => {
            let kind = match fop {
                LowFlagOp::Sub { .. } => FlagOpKind::Sub,
                LowFlagOp::Add { .. } => FlagOpKind::Add,
                LowFlagOp::And { .. } => FlagOpKind::And,
                _ => unreachable!(),
            };
            let lv = emit_low_expr(builder, ssa, bb, addr, lhs);
            let rv = emit_low_expr(builder, ssa, bb, addr, rhs);
            builder.write_var(dst as u32, bb, assigned_val);
            let res = read_res_reg(builder, ssa, bb, addr, *res_reg, *width);
            ssa.new_value(
                bb,
                addr,
                *width,
                SsaOp::SetFlags {
                    kind,
                    lhs: lv,
                    rhs: rv,
                    width: *width,
                    res,
                },
            )
        }
        LowFlagOp::Result { .. } => {
            builder.write_var(dst as u32, bb, assigned_val);
            emit_low_flag_op(builder, ssa, bb, addr, fop)
        }
        LowFlagOp::BitTest { .. }
        | LowFlagOp::Ccmp { .. }
        | LowFlagOp::FloatCmp { .. }
        | LowFlagOp::MulOverflow { .. } => {
            let fv = emit_low_flag_op(builder, ssa, bb, addr, fop);
            builder.write_var(dst as u32, bb, assigned_val);
            fv
        }
    };
    builder.write_var(REG_FLAGS as u32, bb, fv);
}

/// Evaluates `Store` followed by a same-address `SetFlags` so flag computation
/// reuses pre-store RMW operands instead of emitting a duplicate post-store `Load`.
fn emit_store_with_flags(
    builder: &mut BraunBuilder,
    ssa: &mut SsaFunc,
    (bb, addr): (BlockId, u64),
    av: ValueId,
    vv: ValueId,
    store_width: Width,
    fop: &LowFlagOp,
) {
    let vr = ssa.resolve(vv);
    let fv = match (fop, ssa.values[vr.0 as usize].op.clone()) {
        (
            LowFlagOp::Sub {
                width,
                res_reg: None,
                ..
            },
            SsaOp::BinOp {
                kind: BinKind::Sub,
                lhs,
                rhs,
                ..
            },
        ) => ssa.new_value(
            bb,
            addr,
            *width,
            SsaOp::SetFlags {
                kind: FlagOpKind::Sub,
                lhs,
                rhs,
                width: *width,
                res: Some(vv),
            },
        ),
        (
            LowFlagOp::Add {
                width,
                res_reg: None,
                ..
            },
            SsaOp::BinOp {
                kind: BinKind::Add,
                lhs,
                rhs,
                ..
            },
        ) => ssa.new_value(
            bb,
            addr,
            *width,
            SsaOp::SetFlags {
                kind: FlagOpKind::Add,
                lhs,
                rhs,
                width: *width,
                res: Some(vv),
            },
        ),
        (
            LowFlagOp::And {
                width,
                res_reg: None,
                ..
            },
            SsaOp::BinOp {
                kind: BinKind::And,
                lhs,
                rhs,
                ..
            },
        ) => ssa.new_value(
            bb,
            addr,
            *width,
            SsaOp::SetFlags {
                kind: FlagOpKind::And,
                lhs,
                rhs,
                width: *width,
                res: Some(vv),
            },
        ),
        (
            LowFlagOp::Sub {
                width,
                res_reg: None,
                ..
            },
            SsaOp::UnaryOp {
                kind: UnKind::Neg,
                val,
                ..
            },
        ) => {
            let zero = ssa.new_value(bb, addr, *width, SsaOp::Const(0, *width));
            ssa.new_value(
                bb,
                addr,
                *width,
                SsaOp::SetFlags {
                    kind: FlagOpKind::Sub,
                    lhs: zero,
                    rhs: val,
                    width: *width,
                    res: Some(vv),
                },
            )
        }
        (LowFlagOp::Result { width, .. }, _) => {
            let zero = ssa.new_value(bb, addr, *width, SsaOp::Const(0, *width));
            let fv = ssa.new_value(
                bb,
                addr,
                *width,
                SsaOp::SetFlags {
                    kind: FlagOpKind::Result,
                    lhs: vv,
                    rhs: zero,
                    width: *width,
                    res: Some(vv),
                },
            );
            ssa.emit_stmt(
                bb,
                addr,
                store_width,
                SsaOp::Store {
                    addr: av,
                    val: vv,
                    width: store_width,
                },
            );
            builder.write_var(REG_FLAGS as u32, bb, fv);
            return;
        }
        _ => emit_low_flag_op(builder, ssa, bb, addr, fop),
    };
    ssa.emit_stmt(
        bb,
        addr,
        store_width,
        SsaOp::Store {
            addr: av,
            val: vv,
            width: store_width,
        },
    );
    builder.write_var(REG_FLAGS as u32, bb, fv);
}

fn emit_low_flag_op(
    builder: &mut BraunBuilder,
    ssa: &mut SsaFunc,
    bb: BlockId,
    addr: u64,
    fop: &LowFlagOp,
) -> ValueId {
    match fop {
        LowFlagOp::Sub {
            lhs,
            rhs,
            width,
            res_reg,
        } => {
            let lv = emit_low_expr(builder, ssa, bb, addr, lhs);
            let rv = emit_low_expr(builder, ssa, bb, addr, rhs);
            let res = read_res_reg(builder, ssa, bb, addr, *res_reg, *width);
            ssa.new_value(
                bb,
                addr,
                *width,
                SsaOp::SetFlags {
                    kind: FlagOpKind::Sub,
                    lhs: lv,
                    rhs: rv,
                    width: *width,
                    res,
                },
            )
        }
        LowFlagOp::Add {
            lhs,
            rhs,
            width,
            res_reg,
        } => {
            let lv = emit_low_expr(builder, ssa, bb, addr, lhs);
            let rv = emit_low_expr(builder, ssa, bb, addr, rhs);
            let res = read_res_reg(builder, ssa, bb, addr, *res_reg, *width);
            ssa.new_value(
                bb,
                addr,
                *width,
                SsaOp::SetFlags {
                    kind: FlagOpKind::Add,
                    lhs: lv,
                    rhs: rv,
                    width: *width,
                    res,
                },
            )
        }
        LowFlagOp::And {
            lhs,
            rhs,
            width,
            res_reg,
        } => {
            let lv = emit_low_expr(builder, ssa, bb, addr, lhs);
            let rv = emit_low_expr(builder, ssa, bb, addr, rhs);
            let res = read_res_reg(builder, ssa, bb, addr, *res_reg, *width);
            ssa.new_value(
                bb,
                addr,
                *width,
                SsaOp::SetFlags {
                    kind: FlagOpKind::And,
                    lhs: lv,
                    rhs: rv,
                    width: *width,
                    res,
                },
            )
        }
        LowFlagOp::Result { val, width } => {
            let vv = emit_low_expr(builder, ssa, bb, addr, val);
            let z = ssa.new_value(bb, addr, *width, SsaOp::Const(0, *width));
            ssa.new_value(
                bb,
                addr,
                *width,
                SsaOp::SetFlags {
                    kind: FlagOpKind::Result,
                    lhs: vv,
                    rhs: z,
                    width: *width,
                    res: Some(vv),
                },
            )
        }
        LowFlagOp::BitTest { val, bit, width } => {
            let vv = emit_low_expr(builder, ssa, bb, addr, val);
            let bv = ssa.new_value(bb, addr, *width, SsaOp::Const(*bit as u64, *width));
            ssa.new_value(
                bb,
                addr,
                *width,
                SsaOp::SetFlags {
                    kind: FlagOpKind::BitTest,
                    lhs: vv,
                    rhs: bv,
                    width: *width,
                    res: None,
                },
            )
        }
        LowFlagOp::Ccmp {
            cond,
            lhs,
            rhs,
            nzcv,
            width,
            is_add,
        } => {
            let pf = builder.read_var(REG_FLAGS as u32, bb, ssa, Width::B64);
            let lv = emit_low_expr(builder, ssa, bb, addr, lhs);
            let rv = emit_low_expr(builder, ssa, bb, addr, rhs);
            ssa.new_value(
                bb,
                addr,
                *width,
                SsaOp::Ccmp {
                    prev_flags: pf,
                    cond: *cond,
                    lhs: lv,
                    rhs: rv,
                    nzcv: *nzcv,
                    width: *width,
                    is_add: *is_add,
                },
            )
        }
        LowFlagOp::FloatCmp { lhs, rhs, width } | LowFlagOp::MulOverflow { lhs, rhs, width } => {
            let kind = if matches!(fop, LowFlagOp::FloatCmp { .. }) {
                FlagOpKind::FloatCmp
            } else {
                FlagOpKind::MulOverflow
            };
            let lv = emit_low_expr(builder, ssa, bb, addr, lhs);
            let rv = emit_low_expr(builder, ssa, bb, addr, rhs);
            ssa.new_value(
                bb,
                addr,
                *width,
                SsaOp::SetFlags {
                    kind,
                    lhs: lv,
                    rhs: rv,
                    width: *width,
                    res: None,
                },
            )
        }
    }
}

fn emit_low_cond(
    builder: &mut BraunBuilder,
    ssa: &mut SsaFunc,
    bb: BlockId,
    addr: u64,
    cond: &LowCond,
) -> ValueId {
    match cond {
        LowCond::Flag(pred) => {
            let fv = builder.read_var(REG_FLAGS as u32, bb, ssa, Width::B64);
            ssa.new_value(
                bb,
                addr,
                Width::B8,
                SsaOp::FlagCond {
                    pred: *pred,
                    flags: fv,
                },
            )
        }
        LowCond::Zero {
            val,
            width,
            not_zero,
        } => {
            let vv = emit_low_expr(builder, ssa, bb, addr, val);
            let z = ssa.new_value(bb, addr, *width, SsaOp::Const(0, *width));
            let pred = if *not_zero { CmpPred::Ne } else { CmpPred::Eq };
            ssa.new_value(
                bb,
                addr,
                Width::B8,
                SsaOp::Cmp {
                    pred,
                    lhs: vv,
                    rhs: z,
                    width: *width,
                },
            )
        }
        LowCond::Bit {
            val,
            bit,
            width,
            not_zero,
        } => {
            let vv = emit_low_expr(builder, ssa, bb, addr, val);
            let bv = ssa.new_value(bb, addr, *width, SsaOp::Const(*bit as u64, *width));
            let fv = ssa.new_value(
                bb,
                addr,
                *width,
                SsaOp::SetFlags {
                    kind: FlagOpKind::BitTest,
                    lhs: vv,
                    rhs: bv,
                    width: *width,
                    res: None,
                },
            );
            let pred = if *not_zero { CmpPred::Ne } else { CmpPred::Eq };
            ssa.new_value(bb, addr, Width::B8, SsaOp::FlagCond { pred, flags: fv })
        }
    }
}

fn strip_stack_canary(ssa: &mut SsaFunc, index: &BinaryIndex) {
    let mut fail_bbs = FxHashSet::default();
    for bb in &ssa.blocks {
        let calls_chk_fail = bb.stmts.iter().any(|&sid| {
            matches!(
                &ssa.values[sid.0 as usize].op,
                SsaOp::Call { target: CallTarget::Named(n), .. }
                    if n.contains("stack_chk_fail")
            )
        });
        if calls_chk_fail {
            fail_bbs.insert(bb.id);
        }
    }
    loop {
        let mut added = false;
        for bb in &ssa.blocks {
            if !fail_bbs.contains(&bb.id)
                && let Terminator::Jump(t) = bb.term
                && fail_bbs.contains(&t)
            {
                fail_bbs.insert(bb.id);
                added = true;
            }
        }
        if !added {
            break;
        }
    }
    if fail_bbs.is_empty() {
        return;
    }

    let mut changed = false;
    for idx in 0..ssa.blocks.len() {
        if let Terminator::Branch { t_bb, f_bb, .. } = ssa.blocks[idx].term {
            let (safe_bb, dead_bb) = if fail_bbs.contains(&t_bb) {
                (f_bb, t_bb)
            } else if fail_bbs.contains(&f_bb) {
                (t_bb, f_bb)
            } else {
                continue;
            };
            ssa.blocks[idx].term = Terminator::Jump(safe_bb);
            ssa.blocks[idx].succs = vec![safe_bb];
            ssa.blocks[dead_bb.0 as usize]
                .preds
                .retain(|&p| p.0 as usize != idx);
            changed = true;
        }
    }

    let mut guard_vals = FxHashSet::default();
    for vd in &ssa.values {
        if let SsaOp::GlobalAddr(va) = vd.op
            && let Some(sym) = index.resolve_symbol(va)
            && sym.contains("stack_chk_guard")
        {
            guard_vals.insert(vd.id);
        }
    }
    if !guard_vals.is_empty() {
        for _ in 0..3 {
            for vd in &ssa.values {
                match &vd.op {
                    SsaOp::Load { addr, .. } => {
                        let a = ssa.resolve(*addr);
                        if guard_vals.contains(&a) {
                            guard_vals.insert(vd.id);
                        }
                    }
                    SsaOp::BinOp { lhs, rhs, .. }
                        if guard_vals.contains(&ssa.resolve(*lhs))
                            || guard_vals.contains(&ssa.resolve(*rhs)) =>
                    {
                        guard_vals.insert(vd.id);
                    }
                    _ => {}
                }
            }
        }
        let mut drop_stores = FxHashSet::default();
        for bb in &ssa.blocks {
            for &sid in &bb.stmts {
                if let SsaOp::Store { val, .. } = ssa.values[sid.0 as usize].op {
                    let v = ssa.resolve(val);
                    if guard_vals.contains(&v) {
                        drop_stores.insert(sid);
                    }
                }
            }
        }
        for bb in &mut ssa.blocks {
            bb.stmts.retain(|sid| !drop_stores.contains(sid));
        }
    }

    if changed {
        compute_rpo(ssa);
        prune_unreachable(ssa);
        compute_rpo(ssa);
    }
}

/// Makes an indirect call or jump direct when its target is known once loads are folded: the
/// start of a function (a Mach-O rebased pointer folds to its target), or the import a read-only
/// Mach-O slot is bound to (called as the lifters call through a GOT slot they see).
fn resolve_constant_callees(ssa: &mut SsaFunc, index: &BinaryIndex) {
    for bi in 0..ssa.blocks.len() {
        for si in 0..ssa.blocks[bi].stmts.len() {
            let sid = ssa.blocks[bi].stmts[si];
            let SsaOp::Call {
                target: CallTarget::Indirect,
                callee: Some(c),
                ..
            } = ssa.values[sid.0 as usize].op
            else {
                continue;
            };
            let direct = match ssa.values[ssa.resolve(c).0 as usize].op {
                SsaOp::GlobalAddr(va) if index.function_by_va(va).is_some() => Some(va),
                SsaOp::Load {
                    addr,
                    width: Width::B64,
                } => match ssa.values[ssa.resolve(addr).0 as usize].op {
                    SsaOp::GlobalAddr(slot)
                        if simplify::readonly_bound_import(index, slot).is_some() =>
                    {
                        Some(slot)
                    }
                    _ => None,
                },
                _ => None,
            };
            if let Some(va) = direct
                && let SsaOp::Call { target, callee, .. } = &mut ssa.values[sid.0 as usize].op
            {
                *target = resolve_call_target(&CallTarget::Direct(va), index);
                *callee = None;
            }
        }
    }
}

/// Keeps an unresolved indirect jump as a tail call only where it is one: the stack pointer is
/// back at its entry value (the frame is gone, so the target returns to this function's caller),
/// the target is not read from a table indexed by a computed value (a `switch` whose jump table
/// was not recovered), and the target is neither computed from an address inside this function
/// nor from constants only (a computed `goto`). A tail call's target is a function pointer read
/// from data or passed in. Every other unresolved indirect jump becomes
/// `Terminator::IndirectJump`, which the decompiler prints as an explicit marker with a warning.
fn classify_indirect_jumps(
    ssa: &mut SsaFunc,
    jump_calls: &[(BlockId, ValueId)],
    call_sp_offsets: &FxHashMap<ValueId, i64>,
    index: &BinaryIndex,
) {
    for &(bb, call_v) in jump_calls {
        let SsaOp::Call {
            callee: Some(target),
            ..
        } = ssa.values[call_v.0 as usize].op
        else {
            continue;
        };
        let at_entry_sp = call_sp_offsets.get(&call_v) == Some(&0);
        if at_entry_sp
            && !reads_indexed_table(ssa, target, index, 0)
            && !mentions_own_code(ssa, target, 0)
            && !is_constant_derived(ssa, target, 0)
        {
            continue;
        }
        let addr = ssa.values[call_v.0 as usize].addr;
        let block = &mut ssa.blocks[bb.0 as usize];
        block.stmts.retain(|&sid| sid != call_v);
        block.term = Terminator::IndirectJump { target, addr };
    }
}

/// Whether `v` is computed from a load at `table + index`, where `table` is an address in the
/// binary and `index` is not a constant: the shape of a jump-table dispatch.
fn reads_indexed_table(ssa: &SsaFunc, v: ValueId, index: &BinaryIndex, depth: u8) -> bool {
    if depth > 6 {
        return false;
    }
    let r = ssa.resolve(v);
    match &ssa.values[r.0 as usize].op {
        SsaOp::Load { addr, .. } => {
            is_table_plus_index(ssa, *addr, index)
                || reads_indexed_table(ssa, *addr, index, depth + 1)
        }
        SsaOp::BinOp { lhs, rhs, .. } => {
            reads_indexed_table(ssa, *lhs, index, depth + 1)
                || reads_indexed_table(ssa, *rhs, index, depth + 1)
        }
        SsaOp::UnaryOp { val, .. } | SsaOp::BitSlice { val, .. } => {
            reads_indexed_table(ssa, *val, index, depth + 1)
        }
        _ => false,
    }
}

/// Whether `v` is computed from a constant address inside this function's own code.
fn mentions_own_code(ssa: &SsaFunc, v: ValueId, depth: u8) -> bool {
    if depth > 6 {
        return false;
    }
    let r = ssa.resolve(v);
    match &ssa.values[r.0 as usize].op {
        SsaOp::Const(c, _) | SsaOp::GlobalAddr(c) => (ssa.start_va..ssa.end_va).contains(c),
        SsaOp::Load { addr: x, .. }
        | SsaOp::UnaryOp { val: x, .. }
        | SsaOp::BitSlice { val: x, .. } => mentions_own_code(ssa, *x, depth + 1),
        SsaOp::BinOp { lhs, rhs, .. } => {
            mentions_own_code(ssa, *lhs, depth + 1) || mentions_own_code(ssa, *rhs, depth + 1)
        }
        _ => false,
    }
}

/// Whether every value `v` can take comes from constants (through arithmetic and selects).
fn is_constant_derived(ssa: &SsaFunc, v: ValueId, depth: u8) -> bool {
    if depth > 6 {
        return false;
    }
    let r = ssa.resolve(v);
    match &ssa.values[r.0 as usize].op {
        SsaOp::Const(..) | SsaOp::GlobalAddr(_) => true,
        SsaOp::BinOp { lhs, rhs, .. } => {
            is_constant_derived(ssa, *lhs, depth + 1) && is_constant_derived(ssa, *rhs, depth + 1)
        }
        SsaOp::Select { t_val, f_val, .. } => {
            is_constant_derived(ssa, *t_val, depth + 1)
                && is_constant_derived(ssa, *f_val, depth + 1)
        }
        SsaOp::UnaryOp { val, .. } | SsaOp::BitSlice { val, .. } => {
            is_constant_derived(ssa, *val, depth + 1)
        }
        _ => false,
    }
}

fn is_table_plus_index(ssa: &SsaFunc, addr: ValueId, index: &BinaryIndex) -> bool {
    let r = ssa.resolve(addr);
    let SsaOp::BinOp {
        kind: BinKind::Add,
        lhs,
        rhs,
        ..
    } = &ssa.values[r.0 as usize].op
    else {
        return false;
    };
    let is_table = |v: ValueId| match ssa.values[ssa.resolve(v).0 as usize].op {
        SsaOp::GlobalAddr(_) => true,
        SsaOp::Const(c, _) => index.read_bytes_at_va(c, 1).is_some(),
        _ => false,
    };
    let is_const = |v: ValueId| {
        matches!(
            ssa.values[ssa.resolve(v).0 as usize].op,
            SsaOp::Const(..) | SsaOp::GlobalAddr(_)
        )
    };
    (is_table(*lhs) && !is_const(*rhs)) || (is_table(*rhs) && !is_const(*lhs))
}

fn resolve_call_sp_offsets(
    ssa: &SsaFunc,
    call_sp_vals: &FxHashMap<ValueId, ValueId>,
) -> FxHashMap<ValueId, i64> {
    let mut out = FxHashMap::default();
    for (&cid, &spv) in call_sp_vals {
        let r = ssa.resolve(spv);
        match &ssa.values[r.0 as usize].op {
            SsaOp::StackAddr(off) => {
                out.insert(cid, *off);
            }
            SsaOp::BinOp {
                kind: BinKind::Add,
                lhs,
                rhs,
                ..
            } => {
                let l = ssa.resolve(*lhs);
                let rr = ssa.resolve(*rhs);
                if let (SsaOp::StackAddr(off), SsaOp::Const(c, _)) =
                    (&ssa.values[l.0 as usize].op, &ssa.values[rr.0 as usize].op)
                {
                    out.insert(cid, off.wrapping_add(*c as i64));
                }
            }
            SsaOp::BinOp {
                kind: BinKind::Sub,
                lhs,
                rhs,
                ..
            } => {
                let l = ssa.resolve(*lhs);
                let rr = ssa.resolve(*rhs);
                if let (SsaOp::StackAddr(off), SsaOp::Const(c, _)) =
                    (&ssa.values[l.0 as usize].op, &ssa.values[rr.0 as usize].op)
                {
                    out.insert(cid, off.wrapping_sub(*c as i64));
                }
            }
            _ => {}
        }
    }
    out
}

fn resolved_call_name(target: &CallTarget, index: &BinaryIndex) -> String {
    match target {
        CallTarget::Named(n) => n.clone(),
        CallTarget::Direct(va) => index
            .function_by_va(*va)
            .map(|(fid, _)| index.raw_function_name(fid).to_string())
            .or_else(|| index.resolve_symbol(*va).map(|s| s.into_owned()))
            .unwrap_or_default(),
        CallTarget::Indirect => String::new(),
    }
}

fn format_spec_count_for_call(
    ssa: &SsaFunc,
    args: &[ValueId],
    fmt_idx: usize,
    index: &BinaryIndex,
) -> Option<usize> {
    let fmt_id = *args.get(fmt_idx)?;
    let fmt_r = ssa.resolve(fmt_id);
    let fmt_va = match ssa.values[fmt_r.0 as usize].op {
        SsaOp::GlobalAddr(va) => Some(va),
        SsaOp::Const(va, _) if va > 0x1000 => Some(va),
        _ => None,
    }?;
    let s = index.read_cstring_at_va(fmt_va)?;
    Some(count_printf_specifiers(&s))
}

fn promote_stack_slots(
    ssa: &mut SsaFunc,
    abi: &AbiProfile,
    index: &BinaryIndex,
    call_sp_offsets: &FxHashMap<ValueId, i64>,
) {
    let mut callee_spill_stores = FxHashSet::default();
    let mut entry_value_stores = Vec::new();
    let mut escaping_bases = FxHashSet::default();
    let mut loaded_stack_offs = FxHashSet::default();
    let mut touched_stack_slots: Vec<(i64, usize)> = Vec::new();

    for bb in &ssa.blocks {
        for &sid in &bb.stmts {
            let op = ssa.values[sid.0 as usize].op.clone();
            match op {
                SsaOp::Store { addr, val, width } => {
                    let a = ssa.resolve(addr);
                    let v = ssa.resolve(val);
                    if let SsaOp::StackAddr(off) = ssa.values[a.0 as usize].op {
                        let saves_entry_value = match ssa.values[v.0 as usize].op {
                            SsaOp::InitialSaved(_) => true,
                            // arm64 saves only the low 64 bits of `v8` to `v15` (`stp d9, d8`),
                            // a slice of the 128-bit value the register held on entry (#64).
                            SsaOp::BitSlice { val, lsb: 0, .. } => matches!(
                                ssa.values[ssa.resolve(val).0 as usize].op,
                                SsaOp::InitialSaved(reg) if reg >= REG_VEC_BASE
                            ),
                            _ => false,
                        };
                        if saves_entry_value {
                            entry_value_stores.push((sid, off, width.bytes() as usize));
                        } else {
                            touched_stack_slots.push((off, width.bytes() as usize));
                        }
                        if let SsaOp::StackAddr(val_off) = ssa.values[v.0 as usize].op {
                            escaping_bases.insert(val_off);
                        }
                    } else if let SsaOp::StackAddr(base_off) = ssa.values[v.0 as usize].op {
                        escaping_bases.insert(base_off);
                    }
                }
                SsaOp::Load { addr, width } => {
                    let a = ssa.resolve(addr);
                    if let SsaOp::StackAddr(off) = ssa.values[a.0 as usize].op {
                        loaded_stack_offs.insert(off);
                        touched_stack_slots.push((off, width.bytes() as usize));
                    }
                }
                SsaOp::Call { callee, args, .. } => {
                    for arg in args.into_iter().chain(callee) {
                        let a = ssa.resolve(arg);
                        if let SsaOp::StackAddr(off) = ssa.values[a.0 as usize].op {
                            escaping_bases.insert(off);
                        }
                    }
                }
                SsaOp::BinOp {
                    kind: BinKind::Add | BinKind::Sub,
                    lhs,
                    rhs,
                    ..
                } => {
                    let l = ssa.resolve(lhs);
                    let r = ssa.resolve(rhs);
                    if let SsaOp::StackAddr(off) = ssa.values[l.0 as usize].op
                        && !matches!(ssa.values[r.0 as usize].op, SsaOp::Const(_, _))
                    {
                        escaping_bases.insert(off);
                    }
                }
                _ => {}
            }
        }
    }

    for vd in &ssa.values {
        if let SsaOp::BinOp {
            kind: BinKind::Add | BinKind::Sub,
            lhs,
            rhs,
            ..
        } = vd.op
        {
            let l = ssa.resolve(lhs);
            let r = ssa.resolve(rhs);
            if let SsaOp::StackAddr(off) = ssa.values[l.0 as usize].op
                && !matches!(ssa.values[r.0 as usize].op, SsaOp::Const(_, _))
            {
                escaping_bases.insert(off);
            }
        }
    }

    // A register the calling convention preserves is saved to a slot whose address the function
    // never passes on. A store of such a register's entry value to the start of a buffer whose
    // address it passes on, and that it never loads back to restore the register, stores the
    // value itself: Swift passes `self`, the error and the async context in these registers,
    // and a method stores `self` into the `objc_super` of a call to its superclass (#57).
    for (sid, off, bytes) in entry_value_stores {
        if escaping_bases.contains(&off) && !loaded_stack_offs.contains(&off) {
            touched_stack_slots.push((off, bytes));
        } else {
            callee_spill_stores.insert((sid, off));
        }
    }

    let spill_offs: FxHashSet<i64> = callee_spill_stores.iter().map(|&(_, off)| off).collect();

    ssa.escaping_stack_bases = escaping_bases.iter().copied().collect();
    ssa.escaping_stack_bases.sort_unstable();
    ssa.stack_array_sizes.clear();

    let mut escaping_ranges: Vec<(i64, i64)> = Vec::with_capacity(ssa.escaping_stack_bases.len());
    for (idx, &base) in ssa.escaping_stack_bases.iter().enumerate() {
        let next_base = ssa
            .escaping_stack_bases
            .get(idx + 1)
            .copied()
            .unwrap_or(i64::MAX);
        let next_spill = spill_offs
            .iter()
            .copied()
            .filter(|&s| s > base)
            .min()
            .unwrap_or(i64::MAX);
        let hard_upper = next_base.min(next_spill).min(0).min(base + 256);

        let mut max_span = 16i64;
        for &(off, bytes) in &touched_stack_slots {
            if off >= base && off < hard_upper {
                let end = off - base + bytes as i64;
                if end > max_span {
                    max_span = end;
                }
            }
        }
        let aligned = ((max_span + 3) / 4) * 4;
        ssa.stack_array_sizes.insert(base, aligned as usize);
        escaping_ranges.push((base, base + aligned));
    }

    let is_escaping = |off: i64| -> bool {
        escaping_ranges
            .iter()
            .any(|&(lo, hi)| off >= lo && off < hi)
    };

    // Identify outgoing stack argument stores (Darwin variadic varargs, SysV overflow varargs,
    // and Win64 post-shadow stack args) using exact `sp_at_call` tracking so caller locals like
    // ARM64 `-O0` `main` `stack_36` (`off = -36`, `sp_call = -48`) are never misclassified.
    let mut call_arg_stores = FxHashSet::default();
    for bb in &ssa.blocks {
        for (idx, &sid) in bb.stmts.iter().enumerate() {
            let SsaOp::Call { target, args, .. } = &ssa.values[sid.0 as usize].op else {
                continue;
            };
            let Some(&sp_call) = call_sp_offsets.get(&sid) else {
                continue;
            };
            let cname = resolved_call_name(target, index);
            let sig_opt = lookup_stdlib_sig(&cname);

            let (arg_base, max_slots) =
                if abi.variadic_on_stack && sig_opt.is_some_and(|s| s.is_variadic) {
                    let max_s = sig_opt
                        .and_then(|s| s.fmt_arg_idx)
                        .and_then(|fi| format_spec_count_for_call(ssa, args, fi, index))
                        .unwrap_or(6);
                    (sp_call, max_s)
                } else if let Some(sig) = sig_opt
                    && sig.is_variadic
                {
                    let spec = sig
                        .fmt_arg_idx
                        .and_then(|fi| format_spec_count_for_call(ssa, args, fi, index))
                        .unwrap_or(0);
                    let total = sig.fixed_arity + spec;
                    let overflow = total.saturating_sub(abi.arg_regs.len());
                    (sp_call + abi.shadow_space_bytes as i64, overflow)
                } else if abi.shadow_space_bytes > 0 {
                    let overflow = sig_opt
                        .map(|s| s.fixed_arity.saturating_sub(abi.arg_regs.len()))
                        .unwrap_or(4);
                    (sp_call + abi.shadow_space_bytes as i64, overflow)
                } else {
                    continue;
                };

            if max_slots == 0 {
                continue;
            }
            for &prev in bb.stmts[..idx].iter().rev() {
                if matches!(ssa.values[prev.0 as usize].op, SsaOp::Call { .. }) {
                    break;
                }
                if let SsaOp::Store { addr, .. } = ssa.values[prev.0 as usize].op {
                    let a = ssa.resolve(addr);
                    if let SsaOp::StackAddr(off) = ssa.values[a.0 as usize].op
                        && off >= arg_base
                        && (off - arg_base) % 8 == 0
                        && ((off - arg_base) / 8) < max_slots as i64
                        && !loaded_stack_offs.contains(&off)
                    {
                        call_arg_stores.insert(prev);
                    }
                }
            }
        }
    }

    let spill_ids: FxHashSet<ValueId> = callee_spill_stores.iter().map(|&(id, _)| id).collect();
    for bb in &mut ssa.blocks {
        bb.stmts.retain(|sid| !spill_ids.contains(sid));
    }

    let mut promotable_offs = FxHashSet::default();
    let mut store_blocks: FxHashMap<i64, FxHashSet<BlockId>> = FxHashMap::default();
    let mut load_blocks: FxHashMap<i64, FxHashSet<BlockId>> = FxHashMap::default();
    for bb in &ssa.blocks {
        for &sid in &bb.stmts {
            if call_arg_stores.contains(&sid) {
                continue;
            }
            match ssa.values[sid.0 as usize].op {
                SsaOp::Store { addr, .. } => {
                    let a = ssa.resolve(addr);
                    if let SsaOp::StackAddr(off) = ssa.values[a.0 as usize].op
                        && !is_escaping(off)
                        && !spill_offs.contains(&off)
                    {
                        promotable_offs.insert(off);
                        store_blocks.entry(off).or_default().insert(bb.id);
                    }
                }
                SsaOp::Load { addr, .. } => {
                    let a = ssa.resolve(addr);
                    if let SsaOp::StackAddr(off) = ssa.values[a.0 as usize].op
                        && !is_escaping(off)
                        && !spill_offs.contains(&off)
                    {
                        promotable_offs.insert(off);
                        load_blocks.entry(off).or_default().insert(bb.id);
                    }
                }
                _ => {}
            }
        }
    }

    if promotable_offs.is_empty() {
        return;
    }

    // Partition stack slots into:
    // (1) never-stored offsets (every load reads Undef directly without CFG walking),
    // (2) single-block local offsets (every load reads prior in-block store),
    // (3) genuine cross-block / multi-block slots handled via BraunBuilder.
    let mut never_stored_offs = FxHashSet::default();
    let mut local_only_offs = FxHashSet::default();
    let mut cross_block_offs = Vec::new();
    for &off in &promotable_offs {
        let Some(sb) = store_blocks.get(&off) else {
            never_stored_offs.insert(off);
            continue;
        };
        let lb_opt = load_blocks.get(&off);
        if sb.len() == 1 && lb_opt.is_none_or(|lb| lb.is_empty() || (lb.len() == 1 && lb == sb)) {
            let the_bb = *sb.iter().next().unwrap();
            let mut safe_local = true;
            if lb_opt.is_some_and(|lb| !lb.is_empty())
                && !ssa.blocks[the_bb.0 as usize].preds.is_empty()
            {
                // Verify no Load precedes the first Store in this single block when preds exist.
                let mut seen_store = false;
                for &sid in &ssa.blocks[the_bb.0 as usize].stmts {
                    if call_arg_stores.contains(&sid) {
                        continue;
                    }
                    match ssa.values[sid.0 as usize].op {
                        SsaOp::Store { addr, .. } => {
                            let a = ssa.resolve(addr);
                            if matches!(ssa.values[a.0 as usize].op, SsaOp::StackAddr(o) if o == off)
                            {
                                seen_store = true;
                            }
                        }
                        SsaOp::Load { addr, .. } => {
                            let a = ssa.resolve(addr);
                            if matches!(ssa.values[a.0 as usize].op, SsaOp::StackAddr(o) if o == off)
                                && !seen_store
                            {
                                safe_local = false;
                                break;
                            }
                        }
                        _ => {}
                    }
                }
            }
            if safe_local {
                local_only_offs.insert(off);
                continue;
            }
        }
        cross_block_offs.push(off);
    }
    cross_block_offs.sort_unstable();

    let mut off_to_var: FxHashMap<i64, u32> = FxHashMap::default();
    for (i, off) in cross_block_offs.iter().enumerate() {
        off_to_var.insert(*off, 10_000 + i as u32);
    }

    let mut builder = BraunBuilder::new();
    let rpo = ssa.rpo.clone();
    let mut visited = FxHashSet::default();

    // A slot in the caller's argument area holds, until this function writes it, an argument
    // passed on the stack.
    let mut stack_params: FxHashMap<i64, ValueId> = FxHashMap::default();
    for (&off, &var) in &off_to_var {
        if let Some(p) = incoming_stack_param(ssa, abi, &mut stack_params, off) {
            builder.write_var(var, BlockId(0), p);
        }
    }

    for &bb in &rpo {
        if !off_to_var.is_empty() {
            let preds = ssa.blocks[bb.0 as usize].preds.clone();
            if preds.iter().all(|p| visited.contains(p)) {
                builder.seal_block(bb, ssa);
            }
        }

        let mut local_vals: FxHashMap<i64, ValueId> = FxHashMap::default();
        let stmts = ssa.blocks[bb.0 as usize].stmts.clone();
        let mut kept = Vec::with_capacity(stmts.len());
        for sid in stmts {
            if call_arg_stores.contains(&sid) {
                kept.push(sid);
                continue;
            }
            let op = ssa.values[sid.0 as usize].op.clone();
            let width = ssa.values[sid.0 as usize].width;
            match op {
                SsaOp::Store { addr, val, .. } => {
                    let a = ssa.resolve(addr);
                    if let SsaOp::StackAddr(off) = ssa.values[a.0 as usize].op {
                        if let Some(&var) = off_to_var.get(&off) {
                            let vv = ssa.resolve(val);
                            builder.write_var(var, bb, vv);
                            continue;
                        }
                        if local_only_offs.contains(&off) {
                            local_vals.insert(off, ssa.resolve(val));
                            continue;
                        }
                    }
                    kept.push(sid);
                }
                SsaOp::Load { addr, .. } => {
                    let a = ssa.resolve(addr);
                    if let SsaOp::StackAddr(off) = ssa.values[a.0 as usize].op {
                        if let Some(&var) = off_to_var.get(&off) {
                            let loaded_val = builder.read_var(var, bb, ssa, width);
                            ssa.values[sid.0 as usize].op = SsaOp::Copy(loaded_val);
                            continue;
                        }
                        let local = local_only_offs.contains(&off);
                        if local || never_stored_offs.contains(&off) {
                            let loaded = match local_vals.get(&off) {
                                Some(&v) => v,
                                None => {
                                    // Not written yet: the caller's value, if this is the entry
                                    // block or the function never writes the slot.
                                    let from_caller = (!local || bb == BlockId(0))
                                        .then(|| {
                                            incoming_stack_param(ssa, abi, &mut stack_params, off)
                                        })
                                        .flatten();
                                    from_caller.unwrap_or_else(|| {
                                        let insn_addr = ssa.values[sid.0 as usize].addr;
                                        ssa.new_value(bb, insn_addr, width, SsaOp::Undef)
                                    })
                                }
                            };
                            ssa.values[sid.0 as usize].op = SsaOp::Copy(loaded);
                            continue;
                        }
                    }
                    kept.push(sid);
                }
                _ => kept.push(sid),
            }
        }
        ssa.blocks[bb.0 as usize].stmts = kept;
        visited.insert(bb);
    }

    if !off_to_var.is_empty() {
        for &bb in &rpo {
            builder.seal_block(bb, ssa);
        }
    }
}

/// The `Param` for the stack argument at `off`, created once per slot in the entry block.
fn incoming_stack_param(
    ssa: &mut SsaFunc,
    abi: &AbiProfile,
    made: &mut FxHashMap<i64, ValueId>,
    off: i64,
) -> Option<ValueId> {
    let idx = abi.stack_param_index(off)?;
    let start = ssa.start_va;
    Some(
        *made
            .entry(off)
            .or_insert_with(|| ssa.new_value(BlockId(0), start, Width::B64, SsaOp::Param(idx))),
    )
}

fn collect_pre_call_stack_args(
    ssa: &SsaFunc,
    stmts: &[ValueId],
    pos: usize,
    arg_base: i64,
    take_n: usize,
    out_args: &mut Vec<ValueId>,
    consumed: &mut FxHashSet<ValueId>,
) {
    let mut stack_stores: Vec<(i64, ValueId, ValueId)> = Vec::new();
    for &prev in stmts[..pos].iter().rev() {
        if matches!(ssa.values[prev.0 as usize].op, SsaOp::Call { .. }) {
            break;
        }
        if let SsaOp::Store { addr, val, .. } = ssa.values[prev.0 as usize].op {
            let a = ssa.resolve(addr);
            if let SsaOp::StackAddr(off) = ssa.values[a.0 as usize].op
                && off >= arg_base
                && (off - arg_base) % 8 == 0
                && ((off - arg_base) / 8) < take_n as i64
            {
                stack_stores.push((off, ssa.resolve(val), prev));
            }
        }
    }
    stack_stores.sort_by_key(|x| x.0);
    for &(_, v, store_id) in stack_stores.iter().take(take_n) {
        out_args.push(v);
        consumed.insert(store_id);
    }
}

fn recover_calls_and_abi(
    ssa: &mut SsaFunc,
    abi: &AbiProfile,
    index: &BinaryIndex,
    call_sp_offsets: &FxHashMap<ValueId, i64>,
    call_fp_args: &FxHashMap<ValueId, Vec<ValueId>>,
    ret_fp_vals: &FxHashMap<BlockId, ValueId>,
    noreturn_vas: &FxHashSet<u64>,
) {
    let mut callee_cache: FxHashMap<u64, Option<CalleeSummary>> = FxHashMap::default();
    let mut objc_stub_cache: FxHashMap<u64, Option<ObjcMsgStub>> = FxHashMap::default();
    let mut void_calls: FxHashSet<ValueId> = FxHashSet::default();
    let mut fp_calls: FxHashSet<ValueId> = FxHashSet::default();

    for bb_idx in 0..ssa.blocks.len() {
        let stmts = ssa.blocks[bb_idx].stmts.clone();
        let mut consumed_store_ids = FxHashSet::default();

        for (pos, &sid) in stmts.iter().enumerate() {
            let SsaOp::Call { target, args, .. } = ssa.values[sid.0 as usize].op.clone() else {
                continue;
            };
            let cname = resolved_call_name(&target, index);
            let sp_call = call_sp_offsets.get(&sid).copied();
            let fp_args = call_fp_args.get(&sid).map(Vec::as_slice).unwrap_or(&[]);
            let mut recovered_args = Vec::new();
            let mut returns_value = true;
            let mut returns_fp = false;
            let mut rewritten_target: Option<CallTarget> = None;

            if let CallTarget::Direct(va) = target
                && let Some(stub) = objc_stub_cache
                    .entry(va)
                    .or_insert_with(|| resolve_objc_msg_stub(index, va))
                    .clone()
            {
                let n_sel_args = stub.selector.bytes().filter(|&b| b == b':').count();
                if let Some(&recv) = args.first() {
                    recovered_args.push(ssa.resolve(recv));
                }
                let call_addr = ssa.values[sid.0 as usize].addr;
                let sel_v = ssa.new_value(
                    BlockId(bb_idx as u32),
                    call_addr,
                    Width::B64,
                    SsaOp::GlobalAddr(stub.sel_str_va),
                );
                recovered_args.push(sel_v);
                let reg_avail = abi.arg_regs.len().saturating_sub(2);
                let from_regs = n_sel_args.min(reg_avail);
                for &arg in args.iter().skip(2).take(from_regs) {
                    recovered_args.push(ssa.resolve(arg));
                }
                let on_stack = n_sel_args.saturating_sub(reg_avail);
                if on_stack > 0
                    && let Some(sp) = sp_call
                {
                    collect_pre_call_stack_args(
                        ssa,
                        &stmts,
                        pos,
                        sp + abi.shadow_space_bytes as i64,
                        on_stack,
                        &mut recovered_args,
                        &mut consumed_store_ids,
                    );
                }
                returns_value = true;
                returns_fp = false;
                rewritten_target = Some(CallTarget::Named(stub.target_name));
            } else if let Some(sig) = lookup_stdlib_sig(&cname) {
                returns_value =
                    sig.ret_type != crate::abi::StdlibTypeHint::Void && !sig.is_noreturn;
                if sig.is_variadic {
                    for &arg in args.iter().take(sig.fixed_arity) {
                        recovered_args.push(ssa.resolve(arg));
                    }
                    let fmt_spec_count = sig
                        .fmt_arg_idx
                        .and_then(|fi| format_spec_count_for_call(ssa, &args, fi, index));
                    if abi.variadic_on_stack {
                        let take_n = fmt_spec_count.unwrap_or(4);
                        if let Some(base) = sp_call {
                            collect_pre_call_stack_args(
                                ssa,
                                &stmts,
                                pos,
                                base,
                                take_n,
                                &mut recovered_args,
                                &mut consumed_store_ids,
                            );
                        }
                    } else if let Some(spec) = fmt_spec_count {
                        let reg_extra = abi.arg_regs.len().saturating_sub(sig.fixed_arity);
                        let from_regs = spec.min(reg_extra);
                        for &arg in args.iter().skip(sig.fixed_arity).take(from_regs) {
                            recovered_args.push(ssa.resolve(arg));
                        }
                        let on_stack = spec.saturating_sub(reg_extra);
                        if on_stack > 0
                            && let Some(sp) = sp_call
                        {
                            collect_pre_call_stack_args(
                                ssa,
                                &stmts,
                                pos,
                                sp + abi.shadow_space_bytes as i64,
                                on_stack,
                                &mut recovered_args,
                                &mut consumed_store_ids,
                            );
                        }
                    }
                } else {
                    let from_regs = sig.fixed_arity.min(abi.arg_regs.len());
                    for &arg in args.iter().take(from_regs) {
                        recovered_args.push(ssa.resolve(arg));
                    }
                    let on_stack = sig.fixed_arity.saturating_sub(abi.arg_regs.len());
                    if on_stack > 0
                        && let Some(sp) = sp_call
                    {
                        collect_pre_call_stack_args(
                            ssa,
                            &stmts,
                            pos,
                            sp + abi.shadow_space_bytes as i64,
                            on_stack,
                            &mut recovered_args,
                            &mut consumed_store_ids,
                        );
                    }
                }
            } else if let CallTarget::Direct(va) = target
                && let Some(summary) = callee_cache
                    .entry(va)
                    .or_insert_with(|| callgraph::summarize_callee(index, va, abi, noreturn_vas))
                    .clone()
            {
                returns_value = summary.returns_value;
                returns_fp = summary.returns_fp;
                if abi.positional_fp_slots {
                    let total_slots = summary.arg_count.max(summary.fp_arg_count);
                    let reg_slots = total_slots.min(abi.arg_regs.len());
                    for slot in 0..reg_slots {
                        if summary.fp_arg_slots.contains(&slot)
                            && let Some(&fp_a) = fp_args.get(slot)
                        {
                            recovered_args.push(ssa.resolve(fp_a));
                        } else if let Some(&gp_a) = args.get(slot) {
                            recovered_args.push(ssa.resolve(gp_a));
                        }
                    }
                    let on_stack = total_slots.saturating_sub(abi.arg_regs.len());
                    if on_stack > 0
                        && let Some(sp) = sp_call
                    {
                        collect_pre_call_stack_args(
                            ssa,
                            &stmts,
                            pos,
                            sp + abi.shadow_space_bytes as i64,
                            on_stack,
                            &mut recovered_args,
                            &mut consumed_store_ids,
                        );
                    }
                } else {
                    let from_regs = summary.arg_count.min(abi.arg_regs.len());
                    for &arg in args.iter().take(from_regs) {
                        recovered_args.push(ssa.resolve(arg));
                    }
                    let on_stack = summary.arg_count.saturating_sub(abi.arg_regs.len());
                    if on_stack > 0
                        && let Some(sp) = sp_call
                    {
                        collect_pre_call_stack_args(
                            ssa,
                            &stmts,
                            pos,
                            sp + abi.shadow_space_bytes as i64,
                            on_stack,
                            &mut recovered_args,
                            &mut consumed_store_ids,
                        );
                    }
                    let from_fp = summary.fp_arg_count.min(fp_args.len());
                    for &farg in fp_args.iter().take(from_fp) {
                        recovered_args.push(ssa.resolve(farg));
                    }
                }
            } else {
                // Caller-side register-def fallback for unknown external / indirect calls.
                for (i, &a) in args.iter().enumerate() {
                    let r = ssa.resolve(a);
                    if i >= 1 && is_unset_arg(ssa, abi, r, i) {
                        break;
                    }
                    recovered_args.push(r);
                }
                while let Some(&last) = recovered_args.last() {
                    let idx = recovered_args.len() - 1;
                    if is_unset_arg(ssa, abi, last, idx) {
                        recovered_args.pop();
                    } else {
                        break;
                    }
                }
            }

            if !returns_value {
                void_calls.insert(sid);
            }
            if returns_fp {
                fp_calls.insert(sid);
            }
            if let SsaOp::Call {
                target: ref mut old_target,
                args: ref mut old_args,
                ret_width: ref mut rw,
                ..
            } = ssa.values[sid.0 as usize].op
            {
                if let Some(new_t) = rewritten_target {
                    *old_target = new_t;
                }
                *old_args = recovered_args;
                *rw = returns_value.then_some(Width::B64);
            }
        }

        if !consumed_store_ids.is_empty() {
            ssa.blocks[bb_idx]
                .stmts
                .retain(|id| !consumed_store_ids.contains(id));
        }
    }

    // Also inspect TailCall return terminators so call args are recovered cleanly.
    for bb_idx in 0..ssa.blocks.len() {
        if let Terminator::Ret(Some(rv)) = ssa.blocks[bb_idx].term
            && let r = ssa.resolve(rv)
            && matches!(ssa.values[r.0 as usize].op, SsaOp::Call { .. })
            && let Some(last_id) = ssa.blocks[bb_idx].stmts.last().copied()
            && ssa.resolve(last_id) == r
            && void_calls.contains(&r)
        {
            ssa.blocks[bb_idx].term = Terminator::Ret(None);
        }
    }

    // Collect non-Ret uses and stored values so we recognize scratch store-address or partial
    // undef-Phi return registers (`void_store_out`).
    let mut non_ret_uses = FxHashSet::default();
    let mut non_store_addr_uses = FxHashSet::default();
    let mut stored_vals = FxHashSet::default();
    for bb in &ssa.blocks {
        for &sid in &bb.stmts {
            match &ssa.values[sid.0 as usize].op {
                SsaOp::Store { addr, val, .. } => {
                    non_ret_uses.insert(ssa.resolve(*addr));
                    non_ret_uses.insert(ssa.resolve(*val));
                    non_store_addr_uses.insert(ssa.resolve(*val));
                    stored_vals.insert(ssa.resolve(*val));
                }
                SsaOp::Call { callee, args, .. } => {
                    for &a in args.iter().chain(callee) {
                        let ar = ssa.resolve(a);
                        non_ret_uses.insert(ar);
                        non_store_addr_uses.insert(ar);
                    }
                }
                SsaOp::BinOp { lhs, rhs, .. }
                | SsaOp::Cmp { lhs, rhs, .. }
                | SsaOp::SetFlags { lhs, rhs, .. } => {
                    for u in [*lhs, *rhs] {
                        let ur = ssa.resolve(u);
                        non_ret_uses.insert(ur);
                        non_store_addr_uses.insert(ur);
                    }
                }
                SsaOp::UnaryOp { val, .. }
                | SsaOp::BitSlice { val, .. }
                | SsaOp::Load { addr: val, .. } => {
                    let ur = ssa.resolve(*val);
                    non_ret_uses.insert(ur);
                    non_store_addr_uses.insert(ur);
                }
                SsaOp::Select {
                    cond, t_val, f_val, ..
                } => {
                    for u in [*cond, *t_val, *f_val] {
                        let ur = ssa.resolve(u);
                        non_ret_uses.insert(ur);
                        non_store_addr_uses.insert(ur);
                    }
                }
                SsaOp::FlagCond { flags, .. } => {
                    let ur = ssa.resolve(*flags);
                    non_ret_uses.insert(ur);
                    non_store_addr_uses.insert(ur);
                }
                _ => {}
            }
        }
        match &bb.term {
            Terminator::Branch { cond, .. } => {
                let ur = ssa.resolve(*cond);
                non_ret_uses.insert(ur);
                non_store_addr_uses.insert(ur);
            }
            Terminator::Switch { val: ur, .. } | Terminator::IndirectJump { target: ur, .. } => {
                let ur = ssa.resolve(*ur);
                non_ret_uses.insert(ur);
                non_store_addr_uses.insert(ur);
            }
            _ => {}
        }
    }

    let (gp_caller_ok, fp_caller_ok) = index
        .function_by_va(ssa.start_va)
        .map(|(fid, _)| callgraph::any_caller_reads_gp_fp_return(index, fid, abi))
        .unwrap_or((None, None));

    let mut gp_ret_defined = false;
    let mut fp_ret_defined = false;
    let mut fp_explicit_found = false;
    let mut gp_explicit_found = false;
    let mut chosen_fp_blocks: Vec<(BlockId, ValueId)> = Vec::new();

    for bb in &ssa.blocks {
        let Terminator::Ret(Some(rv)) = bb.term else {
            continue;
        };
        let gp_r = ssa.resolve(rv);
        let gp_is_explicit = !void_calls.contains(&gp_r)
            && !matches!(
                ssa.values[gp_r.0 as usize].op,
                SsaOp::Undef | SsaOp::EntryValue(_) | SsaOp::InitialSaved(_) | SsaOp::Param(_)
            )
            && (!non_ret_uses.contains(&gp_r) || non_store_addr_uses.contains(&gp_r))
            && !is_undef_plus_stored_phi(ssa, gp_r, &stored_vals);

        let gp_param_only =
            matches!(ssa.values[gp_r.0 as usize].op, SsaOp::Param(_)) && gp_caller_ok == Some(true);
        let gp_ok = gp_is_explicit || gp_param_only;

        if let Some(&fp_raw) = ret_fp_vals.get(&bb.id) {
            let fp_r = ssa.resolve(fp_raw);
            let fp_is_explicit = !void_calls.contains(&fp_r)
                && !matches!(
                    ssa.values[fp_r.0 as usize].op,
                    SsaOp::Undef | SsaOp::EntryValue(_) | SsaOp::InitialSaved(_)
                )
                && (!matches!(ssa.values[fp_r.0 as usize].op, SsaOp::FpParam(0))
                    || fp_caller_ok == Some(true))
                && is_fp_ssa_value(ssa, fp_r, &fp_calls);

            if fp_is_explicit
                && (!gp_is_explicit
                    || (non_ret_uses.contains(&gp_r) && !non_ret_uses.contains(&fp_r)))
            {
                chosen_fp_blocks.push((bb.id, fp_r));
                fp_ret_defined = true;
                fp_explicit_found = true;
                continue;
            }
        }

        if gp_is_explicit {
            gp_explicit_found = true;
        }
        if gp_ok {
            gp_ret_defined = true;
        }
    }

    if fp_ret_defined && (!gp_ret_defined || (fp_explicit_found && !gp_explicit_found)) {
        for (bid, fp_r) in chosen_fp_blocks {
            ssa.blocks[bid.0 as usize].term = Terminator::Ret(Some(fp_r));
        }
        ssa.return_is_fp = true;
        ssa.has_return_value = fp_caller_ok != Some(false);
    } else {
        ssa.return_is_fp = false;
        ssa.has_return_value = gp_ret_defined && gp_caller_ok != Some(false);
    }

    mark_live_values(ssa);

    let mut gp_live = std::collections::BTreeSet::new();
    let mut fp_live = std::collections::BTreeSet::new();
    for &vid in &ssa.live_values {
        match ssa.values[vid.0 as usize].op {
            SsaOp::Param(p) => {
                gp_live.insert(p);
            }
            SsaOp::FpParam(fp) => {
                fp_live.insert(fp);
            }
            _ => {}
        }
    }

    let mut param_slots = Vec::new();
    if abi.positional_fp_slots {
        let max_slot = gp_live.iter().chain(fp_live.iter()).copied().max();
        if let Some(m) = max_slot {
            for slot in 0..=m {
                if fp_live.contains(&slot) && !gp_live.contains(&slot) {
                    param_slots.push((true, slot));
                } else {
                    param_slots.push((false, slot));
                }
            }
        }
    } else {
        if let Some(&mgp) = gp_live.iter().max() {
            for slot in 0..=mgp {
                param_slots.push((false, slot));
            }
        }
        if let Some(&mfp) = fp_live.iter().max() {
            for slot in 0..=mfp {
                param_slots.push((true, slot));
            }
        }
    }

    ssa.fp_param_count = fp_live.iter().max().map_or(0, |&m| m as usize + 1);
    ssa.max_param_used = (!param_slots.is_empty()).then(|| (param_slots.len() - 1) as u16);
    ssa.param_slots = param_slots;
}

#[derive(Clone, Debug)]
struct ObjcMsgStub {
    target_name: String,
    selector: String,
    sel_str_va: u64,
}

/// Resolves an arm64 Mach-O `__objc_stubs` entry (`_objc_msgSend$<selector>` or its stripped
/// `sub_<va>` form) into the target `objc_msgSend*` symbol and the selector string VA loaded into
/// `x1` (#81).
fn resolve_objc_msg_stub(index: &BinaryIndex, va: u64) -> Option<ObjcMsgStub> {
    if index.format != BinaryFormat::MachO || index.arch != BinaryArch::Arm64 {
        return None;
    }
    let in_objc_stubs = index.sections.iter().any(|s| {
        s.name == "__objc_stubs"
            && va >= s.va
            && va < s.va.saturating_add(s.virtual_size.max(s.file_size as u64))
    });
    let has_stub_name = index.function_by_va(va).is_some_and(|(fid, _)| {
        let raw = index.raw_function_name(fid);
        raw.starts_with("_objc_msgSend$") || raw.starts_with("objc_msgSend$")
    });
    if !in_objc_stubs && !has_stub_name {
        return None;
    }

    let bytes = index.read_bytes_at_va(va, 32)?;
    let mut pages = [None::<u64>; 31];
    let mut loaded_va = [None::<u64>; 31];
    let mut direct_target: Option<u64> = None;
    let mut indirect_reg: Option<usize> = None;

    for (i, w) in bytes.chunks_exact(4).take(8).enumerate() {
        let insn_va = va + (i * 4) as u64;
        let word = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        let Ok(insn) = exarmo_aarch64::decode_word(word) else {
            break;
        };
        let br = insn.at(insn_va).branch();
        let ops = insn.operands();
        match br.kind {
            exarmo_aarch64::BranchKind::Indirect => {
                if let Some(exarmo_aarch64::Operand::Reg(r)) = ops.first() {
                    let idx = r.reg.num() as usize;
                    if idx < 31 {
                        indirect_reg = Some(idx);
                    }
                }
                break;
            }
            exarmo_aarch64::BranchKind::Direct if !br.conditional => {
                direct_target = br.target;
                break;
            }
            exarmo_aarch64::BranchKind::Direct
            | exarmo_aarch64::BranchKind::DirectCall
            | exarmo_aarch64::BranchKind::IndirectCall
            | exarmo_aarch64::BranchKind::Return
            | exarmo_aarch64::BranchKind::Exception
            | exarmo_aarch64::BranchKind::Halt => break,
            _ => {}
        }

        match insn.mnemonic() {
            exarmo_aarch64::Mnemonic::Adrp | exarmo_aarch64::Mnemonic::Adr => {
                if let (
                    Some(exarmo_aarch64::Operand::Reg(rd)),
                    Some(exarmo_aarch64::Operand::Label { offset, pc }),
                ) = (ops.first(), ops.get(1))
                {
                    let idx = rd.reg.num() as usize;
                    if idx < 31 {
                        pages[idx] = Some(pc.target(insn_va, *offset, 64));
                    }
                }
            }
            exarmo_aarch64::Mnemonic::Add => {
                if let (
                    Some(exarmo_aarch64::Operand::Reg(rd)),
                    Some(exarmo_aarch64::Operand::Reg(rn)),
                    Some(exarmo_aarch64::Operand::Imm { value, .. }),
                ) = (ops.first(), ops.get(1), ops.get(2))
                {
                    let rni = rn.reg.num() as usize;
                    let rdi = rd.reg.num() as usize;
                    if rni < 31
                        && rdi < 31
                        && let Some(base) = pages[rni]
                    {
                        pages[rdi] = Some(base.wrapping_add_signed(*value));
                    }
                }
            }
            exarmo_aarch64::Mnemonic::Ldr => {
                if let Some(exarmo_aarch64::Operand::Reg(rd)) = ops.first() {
                    let rdi = rd.reg.num() as usize;
                    if rdi < 31 {
                        match ops.get(1) {
                            Some(exarmo_aarch64::Operand::Mem(m)) => {
                                let bi = m.base.num() as usize;
                                if bi < 31
                                    && let Some(base) = pages[bi]
                                {
                                    let off = match m.offset {
                                        exarmo_aarch64::Offset::Imm { value, .. } => value,
                                        exarmo_aarch64::Offset::None => 0,
                                        _ => continue,
                                    };
                                    loaded_va[rdi] = Some(base.wrapping_add_signed(off));
                                }
                            }
                            Some(exarmo_aarch64::Operand::Label { offset, pc }) => {
                                loaded_va[rdi] = Some(pc.target(insn_va, *offset, 64));
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let target_name = if let Some(reg_idx) = indirect_reg {
        loaded_va[reg_idx]
            .and_then(|g| index.imports_by_got_va.get(&g))
            .cloned()?
    } else if let Some(tva) = direct_target {
        index
            .import_stubs
            .get(&tva)
            .map(|s| s.symbol_name.clone())?
    } else {
        return None;
    };
    let bare = target_name.strip_prefix('_').unwrap_or(&target_name);
    if !bare.starts_with("objc_msgSend") || bare.contains('$') {
        return None;
    }

    let selref_va = loaded_va[1]?;
    let sel_str_va = index.rebases_by_va.get(&selref_va).copied().or_else(|| {
        let raw = index.read_bytes_at_va(selref_va, 8)?;
        (raw.len() == 8).then(|| u64::from_le_bytes(raw.try_into().unwrap()))
    })?;
    let selector = index.read_cstring_at_va(sel_str_va)?;
    if selector.is_empty() {
        return None;
    }

    Some(ObjcMsgStub {
        target_name,
        selector,
        sel_str_va,
    })
}

/// Whether the value an argument register holds at a call of unknown signature is one the
/// function did not set for that call: undefined, the value the register itself held on entry or
/// after an earlier call, the function's own parameter in the same slot, or a phi of only such
/// values. Such a register is not an argument of the call. A value from another register was moved
/// there, so it is one, as when a call's second return value is passed on as the first argument
/// of the next (#75). `false` when the phis to look through are too many.
fn is_unset_arg(ssa: &SsaFunc, abi: &AbiProfile, v: ValueId, slot: usize) -> bool {
    let reg = abi.arg_regs[slot];
    let mut stack = vec![v];
    let mut seen_phis = FxHashSet::default();
    while let Some(cur) = stack.pop() {
        let r = ssa.resolve(cur);
        match &ssa.values[r.0 as usize].op {
            SsaOp::Undef => {}
            SsaOp::EntryValue(from) | SsaOp::AfterCall(from) if *from == reg => {}
            SsaOp::Param(p) if *p as usize == slot && slot > 0 => {}
            SsaOp::Phi { incoming, .. } => {
                if seen_phis.insert(r) {
                    if seen_phis.len() > 64 {
                        return false;
                    }
                    stack.extend(incoming.iter().map(|&(_, iv)| iv));
                }
            }
            _ => return false,
        }
    }
    true
}

fn is_undef_plus_stored_phi(ssa: &SsaFunc, v: ValueId, stored_vals: &FxHashSet<ValueId>) -> bool {
    if let SsaOp::Phi { incoming, .. } = &ssa.values[v.0 as usize].op {
        let has_undef = incoming.iter().any(|&(_, iv)| {
            matches!(
                ssa.values[ssa.resolve(iv).0 as usize].op,
                SsaOp::Undef | SsaOp::EntryValue(_)
            )
        });
        let all_def_stored = incoming.iter().all(|&(_, iv)| {
            let r = ssa.resolve(iv);
            matches!(
                ssa.values[r.0 as usize].op,
                SsaOp::Undef | SsaOp::EntryValue(_)
            ) || stored_vals.contains(&r)
        });
        return has_undef && all_def_stored;
    }
    false
}

fn is_fp_ssa_value(ssa: &SsaFunc, v: ValueId, fp_calls: &FxHashSet<ValueId>) -> bool {
    let mut stack = vec![v];
    let mut seen = FxHashSet::default();
    while let Some(cur) = stack.pop() {
        let r = ssa.resolve(cur);
        if !seen.insert(r) {
            continue;
        }
        match &ssa.values[r.0 as usize].op {
            SsaOp::FpParam(_) => return true,
            SsaOp::BinOp {
                kind: BinKind::FAdd | BinKind::FSub | BinKind::FMul | BinKind::FDiv,
                ..
            } => return true,
            SsaOp::UnaryOp {
                kind:
                    UnKind::FNeg
                    | UnKind::FAbs
                    | UnKind::IntToFloat
                    | UnKind::UintToFloat
                    | UnKind::FloatCast,
                ..
            } => return true,
            SsaOp::Call { .. } if fp_calls.contains(&r) => return true,
            SsaOp::Phi { incoming, .. } => {
                for &(_, iv) in incoming {
                    stack.push(iv);
                }
            }
            SsaOp::Select { t_val, f_val, .. } => {
                stack.push(*t_val);
                stack.push(*f_val);
            }
            SsaOp::Copy(inner) | SsaOp::BitSlice { val: inner, .. } => stack.push(*inner),
            _ => {}
        }
    }
    false
}

fn count_printf_specifiers(fmt: &str) -> usize {
    let bytes = fmt.as_bytes();
    let mut i = 0;
    let mut count = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'%' {
                i += 2;
                continue;
            }
            i += 1;
            while i < bytes.len()
                && !matches!(
                    bytes[i],
                    b'd' | b'i'
                        | b'u'
                        | b'x'
                        | b'X'
                        | b'o'
                        | b's'
                        | b'c'
                        | b'p'
                        | b'f'
                        | b'g'
                        | b'e'
                        | b'F'
                        | b'G'
                        | b'E'
                        | b'a'
                        | b'A'
                        | b'n'
                )
            {
                if bytes[i] == b'*' {
                    count += 1;
                }
                i += 1;
            }
            if i < bytes.len() {
                count += 1;
            }
        }
        i += 1;
    }
    count
}

fn mark_live_values(ssa: &mut SsaFunc) {
    let mut live = FxHashSet::default();
    let mut wl = VecDeque::new();

    for bb in &ssa.blocks {
        for &sid in &bb.stmts {
            match ssa.values[sid.0 as usize].op {
                SsaOp::Store { .. } | SsaOp::Call { .. } | SsaOp::Intrinsic(_)
                    if live.insert(sid) =>
                {
                    wl.push_back(sid);
                }
                _ => {}
            }
        }
        match &bb.term {
            Terminator::Branch { cond, .. } => {
                let c = ssa.resolve(*cond);
                if live.insert(c) {
                    wl.push_back(c);
                }
            }
            Terminator::Switch { val, .. } | Terminator::IndirectJump { target: val, .. } => {
                let v = ssa.resolve(*val);
                if live.insert(v) {
                    wl.push_back(v);
                }
            }
            Terminator::Ret(Some(rv)) if ssa.has_return_value => {
                let r = ssa.resolve(*rv);
                if live.insert(r) {
                    wl.push_back(r);
                }
            }
            _ => {}
        }
    }

    while let Some(vid) = wl.pop_front() {
        ssa.values[vid.0 as usize].op.for_each_operand(|d| {
            let r = ssa.resolve(d);
            if live.insert(r) {
                wl.push_back(r);
            }
        });
    }

    ssa.live_values = live.clone();
    for bb in &mut ssa.blocks {
        bb.stmts.retain(|sid| {
            matches!(
                ssa.values[sid.0 as usize].op,
                SsaOp::Store { .. } | SsaOp::Call { .. } | SsaOp::Intrinsic(_)
            ) || live.contains(sid)
        });
        bb.phis.retain(|pid| live.contains(pid));
    }
}

fn compute_dominators(ssa: &mut SsaFunc) {
    let n = ssa.blocks.len();
    let mut rpo_num = vec![usize::MAX; n];
    for (idx, bb) in ssa.rpo.iter().enumerate() {
        rpo_num[bb.0 as usize] = idx;
    }

    let mut doms: Vec<Option<BlockId>> = vec![None; n];
    if !ssa.blocks.is_empty() {
        doms[0] = Some(BlockId(0));
    }

    let intersect = |mut b1: BlockId, mut b2: BlockId, doms: &[Option<BlockId>]| -> BlockId {
        let mut guard = 0;
        while b1 != b2 && guard < n * 4 {
            while rpo_num[b1.0 as usize] > rpo_num[b2.0 as usize] {
                if let Some(d) = doms[b1.0 as usize] {
                    if d == b1 {
                        break;
                    }
                    b1 = d;
                } else {
                    break;
                }
                guard += 1;
                if guard >= n * 4 {
                    break;
                }
            }
            while rpo_num[b2.0 as usize] > rpo_num[b1.0 as usize] {
                if let Some(d) = doms[b2.0 as usize] {
                    if d == b2 {
                        break;
                    }
                    b2 = d;
                } else {
                    break;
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
        for &b in &ssa.rpo {
            if b.0 == 0 {
                continue;
            }
            let preds = &ssa.blocks[b.0 as usize].preds;
            let mut new_idom: Option<BlockId> = None;
            for &p in preds {
                if doms[p.0 as usize].is_some() {
                    new_idom = match new_idom {
                        None => Some(p),
                        Some(cur) => Some(intersect(p, cur, &doms)),
                    };
                }
            }
            if new_idom.is_some() && doms[b.0 as usize] != new_idom {
                doms[b.0 as usize] = new_idom;
                changed = true;
            }
        }
    }

    ssa.idom = doms;
}

fn compute_post_dominators(ssa: &mut SsaFunc) {
    let n = ssa.blocks.len();
    let mut in_rpo = vec![false; n];
    for &b in &ssa.rpo {
        in_rpo[b.0 as usize] = true;
    }
    let mut exit_nodes: Vec<BlockId> = ssa
        .blocks
        .iter()
        .filter(|b| b.succs.is_empty() && in_rpo[b.id.0 as usize])
        .map(|b| b.id)
        .collect();
    if exit_nodes.is_empty() {
        ssa.ipdom = vec![None; n];
        return;
    }

    let v_exit = n;
    let mut rev_succs = vec![Vec::<usize>::new(); n + 1];
    for b in &ssa.blocks {
        if !in_rpo[b.id.0 as usize] {
            continue;
        }
        for &s in &b.succs {
            rev_succs[s.0 as usize].push(b.id.0 as usize);
        }
    }
    for e in exit_nodes.drain(..) {
        rev_succs[v_exit].push(e.0 as usize);
    }

    let mut visited = vec![false; n + 1];
    let mut rev_postorder = Vec::with_capacity(n + 1);
    let mut stack = vec![(v_exit, 0usize)];
    visited[v_exit] = true;
    while let Some(&(u, si)) = stack.last() {
        if si < rev_succs[u].len() {
            if let Some(top) = stack.last_mut() {
                top.1 = si + 1;
            }
            let v = rev_succs[u][si];
            if !visited[v] {
                visited[v] = true;
                stack.push((v, 0));
            }
        } else {
            stack.pop();
            rev_postorder.push(u);
        }
    }
    rev_postorder.reverse();

    let mut rpo_num = vec![usize::MAX; n + 1];
    for (i, &node) in rev_postorder.iter().enumerate() {
        rpo_num[node] = i;
    }

    let mut rev_preds = vec![Vec::<usize>::new(); n + 1];
    for (u, list) in rev_succs.iter().enumerate() {
        for &v in list {
            rev_preds[v].push(u);
        }
    }

    let mut pdoms: Vec<Option<usize>> = vec![None; n + 1];
    pdoms[v_exit] = Some(v_exit);

    let intersect = |mut b1: usize, mut b2: usize, pdoms: &[Option<usize>]| -> usize {
        let mut guard = 0;
        while b1 != b2 && guard < (n + 1) * 4 {
            while rpo_num[b1] > rpo_num[b2] {
                if let Some(d) = pdoms[b1] {
                    if d == b1 {
                        break;
                    }
                    b1 = d;
                } else {
                    break;
                }
                guard += 1;
                if guard >= (n + 1) * 4 {
                    break;
                }
            }
            while rpo_num[b2] > rpo_num[b1] {
                if let Some(d) = pdoms[b2] {
                    if d == b2 {
                        break;
                    }
                    b2 = d;
                } else {
                    break;
                }
                guard += 1;
                if guard >= (n + 1) * 4 {
                    break;
                }
            }
        }
        b1
    };

    let mut changed = true;
    while changed {
        changed = false;
        for &b in &rev_postorder {
            if b == v_exit {
                continue;
            }
            let mut new_id: Option<usize> = None;
            for &p in &rev_preds[b] {
                if pdoms[p].is_some() {
                    new_id = match new_id {
                        None => Some(p),
                        Some(cur) => Some(intersect(p, cur, &pdoms)),
                    };
                }
            }
            if new_id.is_some() && pdoms[b] != new_id {
                pdoms[b] = new_id;
                changed = true;
            }
        }
    }

    ssa.ipdom = pdoms[..n]
        .iter()
        .map(|opt| opt.and_then(|v| if v < n { Some(BlockId(v as u32)) } else { None }))
        .collect();
}
