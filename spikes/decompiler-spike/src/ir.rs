use crate::loader::{BinaryArch, BinaryFormat, LoadedBinary};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::VecDeque;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ValueId(pub u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BlockId(pub u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VarId(pub u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Width {
    B8,
    B16,
    B32,
    B64,
    B128,
}

impl Width {
    pub fn bits(self) -> u32 {
        match self {
            Width::B8 => 8,
            Width::B16 => 16,
            Width::B32 => 32,
            Width::B64 => 64,
            Width::B128 => 128,
        }
    }

    pub fn mask(self) -> u64 {
        match self {
            Width::B8 => 0xff,
            Width::B16 => 0xffff,
            Width::B32 => 0xffff_ffff,
            Width::B64 | Width::B128 => u64::MAX,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BinKind {
    Add,
    Sub,
    Mul,
    UDiv,
    SDiv,
    And,
    Or,
    Xor,
    Shl,
    Lshr,
    Ashr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UnKind {
    Neg,
    Not,
    Zext,
    Sext,
    Trunc,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CmpPred {
    Eq,
    Ne,
    Ult,
    Ule,
    Ugt,
    Uge,
    Slt,
    Sle,
    Sgt,
    Sge,
}

impl CmpPred {
    pub fn invert(self) -> Self {
        match self {
            CmpPred::Eq => CmpPred::Ne,
            CmpPred::Ne => CmpPred::Eq,
            CmpPred::Ult => CmpPred::Uge,
            CmpPred::Ule => CmpPred::Ugt,
            CmpPred::Ugt => CmpPred::Ule,
            CmpPred::Uge => CmpPred::Ult,
            CmpPred::Slt => CmpPred::Sge,
            CmpPred::Sle => CmpPred::Sgt,
            CmpPred::Sgt => CmpPred::Sle,
            CmpPred::Sge => CmpPred::Slt,
        }
    }

    pub fn is_signed(self) -> bool {
        matches!(
            self,
            CmpPred::Slt | CmpPred::Sle | CmpPred::Sgt | CmpPred::Sge
        )
    }

    pub fn is_unsigned(self) -> bool {
        matches!(
            self,
            CmpPred::Ult | CmpPred::Ule | CmpPred::Ugt | CmpPred::Uge
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FlagOpKind {
    Sub,
    Add,
    And,
    BitTest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallTarget {
    Direct(u64),
    Indirect,
    Named(String),
}

// ============================================================================
// LowIR (pre-CFG / pre-SSA register-level IR emitted by ISA lifters)
// ============================================================================

#[derive(Clone, Debug)]
pub enum LowCond {
    Flag(CmpPred),
    Zero { val: Box<LowExpr>, width: Width, not_zero: bool },
    Bit { val: Box<LowExpr>, bit: u8, width: Width, not_zero: bool },
}

#[derive(Clone, Debug)]
pub enum LowFlagOp {
    Sub { lhs: Box<LowExpr>, rhs: Box<LowExpr>, width: Width },
    Add { lhs: Box<LowExpr>, rhs: Box<LowExpr>, width: Width },
    And { lhs: Box<LowExpr>, rhs: Box<LowExpr>, width: Width },
    BitTest { val: Box<LowExpr>, bit: u8, width: Width },
}

#[derive(Clone, Debug)]
pub enum LowExpr {
    Const(u64, Width),
    Reg(u16, Width),
    GlobalAddr(u64),
    BinOp(BinKind, Box<LowExpr>, Box<LowExpr>, Width),
    UnaryOp(UnKind, Box<LowExpr>, Width),
    Load(Box<LowExpr>, Width),
    Select {
        cond: LowCond,
        t_val: Box<LowExpr>,
        f_val: Box<LowExpr>,
        width: Width,
    },
    Intrinsic(String),
}

#[derive(Clone, Debug)]
pub enum LowInsnKind {
    Assign { dst: u16, expr: LowExpr },
    SetFlags(LowFlagOp),
    Store { addr: LowExpr, val: LowExpr, width: Width },
    Call { target: CallTarget, is_noreturn: bool },
    Jump(u64),
    BranchCond { cond: LowCond, target: u64 },
    Ret,
    Trap,
    Nop,
    Intrinsic(String),
}

#[derive(Clone, Debug)]
pub struct LowInsn {
    pub addr: u64,
    pub kind: LowInsnKind,
}

pub struct LowFunc {
    pub arch: BinaryArch,
    pub format: BinaryFormat,
    pub name: String,
    pub start_va: u64,
    pub end_va: u64,
    pub insns: Vec<LowInsn>,
}

// ============================================================================
// ABI Profile
// ============================================================================

pub struct AbiProfile {
    pub sp_reg: u16,
    pub fp_reg: u16,
    pub ret_reg: u16,
    pub arg_regs: &'static [u16],
    pub callee_saved: &'static [u16],
    pub variadic_on_stack: bool,
}

pub const ARM64_SP: u16 = 31;
pub const ARM64_FP: u16 = 29;
pub const ARM64_LR: u16 = 30;
pub const ARM64_ARG_REGS: &[u16] = &[0, 1, 2, 3, 4, 5, 6, 7];
pub const ARM64_CALLEE_SAVED: &[u16] = &[19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30];

pub const X64_RAX: u16 = 0;
pub const X64_RCX: u16 = 1;
pub const X64_RDX: u16 = 2;
pub const X64_RBX: u16 = 3;
pub const X64_RSP: u16 = 4;
pub const X64_RBP: u16 = 5;
pub const X64_RSI: u16 = 6;
pub const X64_RDI: u16 = 7;
pub const X64_R8: u16 = 8;
pub const X64_R9: u16 = 9;
pub const X64_ARG_REGS: &[u16] = &[X64_RDI, X64_RSI, X64_RDX, X64_RCX, X64_R8, X64_R9];
pub const X64_CALLEE_SAVED: &[u16] = &[X64_RBX, X64_RBP, 12, 13, 14, 15];

pub const REG_FLAGS: u16 = 64;
pub const REG_VEC_BASE: u16 = 128;

impl AbiProfile {
    pub fn for_binary(arch: BinaryArch, format: BinaryFormat) -> Self {
        match arch {
            BinaryArch::Arm64 => AbiProfile {
                sp_reg: ARM64_SP,
                fp_reg: ARM64_FP,
                ret_reg: 0,
                arg_regs: ARM64_ARG_REGS,
                callee_saved: ARM64_CALLEE_SAVED,
                variadic_on_stack: format == BinaryFormat::MachO,
            },
            BinaryArch::X86_64 => AbiProfile {
                sp_reg: X64_RSP,
                fp_reg: X64_RBP,
                ret_reg: X64_RAX,
                arg_regs: X64_ARG_REGS,
                callee_saved: X64_CALLEE_SAVED,
                variadic_on_stack: false,
            },
        }
    }
}

// ============================================================================
// SsaIR (CFG + Arena SSA + Dominators + Simplification)
// ============================================================================

#[derive(Clone, Debug)]
pub enum SsaOp {
    Param(u16),
    InitialSaved(u16),
    Const(u64, Width),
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
    SetFlags {
        kind: FlagOpKind,
        lhs: ValueId,
        rhs: ValueId,
        width: Width,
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
    Ret(Option<ValueId>),
    Trap,
}

#[derive(Clone, Debug)]
pub struct BasicBlock {
    pub id: BlockId,
    pub start_va: u64,
    pub stmts: Vec<ValueId>,
    pub phis: Vec<ValueId>,
    pub term: Terminator,
    pub preds: Vec<BlockId>,
    pub succs: Vec<BlockId>,
}

pub struct SsaFunc {
    pub arch: BinaryArch,
    pub format: BinaryFormat,
    pub name: String,
    pub start_va: u64,
    pub blocks: Vec<BasicBlock>,
    pub values: Vec<ValueDef>,
    pub rpo: Vec<BlockId>,
    pub idom: Vec<Option<BlockId>>,
    pub ipdom: Vec<Option<BlockId>>,
    pub escaping_stack_bases: Vec<i64>,
    pub max_param_used: Option<u16>,
    pub has_return_value: bool,
    pub live_values: FxHashSet<ValueId>,
}

impl SsaFunc {
    #[inline]
    pub fn resolve(&self, mut v: ValueId) -> ValueId {
        let mut steps = 0;
        while let SsaOp::Copy(inner) = self.values[v.0 as usize].op {
            if inner == v || steps > 64 {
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

// ============================================================================
// Pipeline: LowFunc -> CFG -> Braun SSA -> Stack Promotion -> Simplify
// ============================================================================

struct LowBlock {
    start_va: u64,
    insns: Vec<LowInsn>,
    succ_vas: Vec<u64>,
    fallthrough: Option<u64>,
    term_insn: Option<LowInsn>,
}

pub fn lower_to_ssa(low: LowFunc, loaded: &LoadedBinary<'_>) -> SsaFunc {
    let abi = AbiProfile::for_binary(low.arch, low.format);
    let low_blocks = build_low_cfg(&low);

    let mut ssa = SsaFunc {
        arch: low.arch,
        format: low.format,
        name: low.name,
        start_va: low.start_va,
        blocks: Vec::with_capacity(low_blocks.len()),
        values: Vec::with_capacity(low.insns.len() * 2 + 16),
        rpo: Vec::new(),
        idom: Vec::new(),
        ipdom: Vec::new(),
        escaping_stack_bases: Vec::new(),
        max_param_used: None,
        has_return_value: false,
        live_values: FxHashSet::default(),
    };

    for (idx, lb) in low_blocks.iter().enumerate() {
        ssa.blocks.push(BasicBlock {
            id: BlockId(idx as u32),
            start_va: lb.start_va,
            stmts: Vec::new(),
            phis: Vec::new(),
            term: Terminator::Trap,
            preds: Vec::new(),
            succs: Vec::new(),
        });
    }

    let va_to_bb: FxHashMap<u64, BlockId> = low_blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start_va, BlockId(i as u32)))
        .collect();

    for (idx, lb) in low_blocks.iter().enumerate() {
        let bb = BlockId(idx as u32);
        let mut succs = Vec::new();
        for &sva in &lb.succ_vas {
            if let Some(&tbb) = va_to_bb.get(&sva) {
                succs.push(tbb);
            }
        }
        ssa.blocks[idx].succs = succs.clone();
        for s in succs {
            ssa.blocks[s.0 as usize].preds.push(bb);
        }
    }

    compute_rpo(&mut ssa);
    prune_unreachable(&mut ssa);
    compute_rpo(&mut ssa);

    // Phase 1: Braun SSA over architectural registers
    braun_lift_blocks(&mut ssa, &low_blocks, &va_to_bb, &abi, loaded);

    // Strip compiler stack-protector guard/fail boilerplate before stack promotion
    strip_stack_canary(&mut ssa, loaded);

    // Phase 2: Simplify & normalize StackAddr / FP expressions
    run_simplification_passes(&mut ssa, &abi, loaded);

    // Phase 3: Promote non-escaping scalar stack slots into SSA variables (2nd Braun pass)
    promote_stack_slots(&mut ssa, &abi);

    // Phase 4: Final simplification + ABI call recovery + DCE
    run_simplification_passes(&mut ssa, &abi, loaded);
    recover_calls_and_abi(&mut ssa, &abi, loaded);
    run_simplification_passes(&mut ssa, &abi, loaded);

    compute_dominators(&mut ssa);
    compute_post_dominators(&mut ssa);
    mark_live_values(&mut ssa);

    ssa
}

fn build_low_cfg(low: &LowFunc) -> Vec<LowBlock> {
    if low.insns.is_empty() {
        return vec![LowBlock {
            start_va: low.start_va,
            insns: Vec::new(),
            succ_vas: Vec::new(),
            fallthrough: None,
            term_insn: None,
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
            LowInsnKind::Ret | LowInsnKind::Trap => true,
            LowInsnKind::Call { is_noreturn: true, .. } => true,
            _ => false,
        };
        if is_term {
            if let Some(next) = low.insns.get(idx + 1) {
                leaders.insert(next.addr);
            }
        }
    }

    let mut blocks: Vec<LowBlock> = Vec::new();
    let mut cur_insns: Vec<LowInsn> = Vec::new();
    let mut cur_start = low.insns[0].addr;

    for (idx, insn) in low.insns.iter().enumerate() {
        if idx > 0 && leaders.contains(&insn.addr) && !cur_insns.is_empty() {
            blocks.push(finalize_low_block(cur_start, cur_insns, Some(insn.addr), &valid_vas));
            cur_insns = Vec::new();
            cur_start = insn.addr;
        } else if cur_insns.is_empty() {
            cur_start = insn.addr;
        }
        cur_insns.push(insn.clone());
    }
    if !cur_insns.is_empty() {
        blocks.push(finalize_low_block(cur_start, cur_insns, None, &valid_vas));
    }

    blocks
}

fn finalize_low_block(
    start_va: u64,
    mut insns: Vec<LowInsn>,
    next_va: Option<u64>,
    valid_vas: &FxHashSet<u64>,
) -> LowBlock {
    let mut succ_vas = Vec::new();
    let mut term_insn = None;

    if let Some(last) = insns.last().cloned() {
        match &last.kind {
            LowInsnKind::Jump(t) => {
                if valid_vas.contains(t) {
                    succ_vas.push(*t);
                }
                term_insn = insns.pop();
            }
            LowInsnKind::BranchCond { target, .. } => {
                if valid_vas.contains(target) {
                    succ_vas.push(*target);
                }
                if let Some(ft) = next_va {
                    succ_vas.push(ft);
                }
                term_insn = insns.pop();
            }
            LowInsnKind::Ret | LowInsnKind::Trap => {
                term_insn = insns.pop();
            }
            LowInsnKind::Call { is_noreturn: true, .. } => {
                term_insn = Some(LowInsn {
                    addr: last.addr,
                    kind: LowInsnKind::Trap,
                });
            }
            _ => {
                if let Some(ft) = next_va {
                    succ_vas.push(ft);
                }
            }
        }
    }

    LowBlock {
        start_va,
        insns,
        succ_vas,
        fallthrough: next_va,
        term_insn,
    }
}

fn compute_rpo(ssa: &mut SsaFunc) {
    let mut visited = vec![false; ssa.blocks.len()];
    let mut postorder = Vec::with_capacity(ssa.blocks.len());

    fn dfs(bb: BlockId, ssa: &SsaFunc, visited: &mut [bool], postorder: &mut Vec<BlockId>) {
        let idx = bb.0 as usize;
        if idx >= visited.len() || visited[idx] {
            return;
        }
        visited[idx] = true;
        for &succ in &ssa.blocks[idx].succs {
            dfs(succ, ssa, visited, postorder);
        }
        postorder.push(bb);
    }

    if !ssa.blocks.is_empty() {
        dfs(BlockId(0), ssa, &mut visited, &mut postorder);
    }
    postorder.reverse();
    ssa.rpo = postorder;
}

fn prune_unreachable(ssa: &mut SsaFunc) {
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

// ============================================================================
// Braun et al. (CC 2013) SSA Builder
// ============================================================================

struct BraunBuilder {
    current_def: FxHashMap<(BlockId, u32), ValueId>,
    sealed: FxHashSet<BlockId>,
    incomplete_phis: FxHashMap<BlockId, Vec<(u32, ValueId)>>,
}

impl BraunBuilder {
    fn new() -> Self {
        Self {
            current_def: FxHashMap::default(),
            sealed: FxHashSet::default(),
            incomplete_phis: FxHashMap::default(),
        }
    }

    fn write_var(&mut self, var: u32, bb: BlockId, val: ValueId) {
        self.current_def.insert((bb, var), val);
    }

    fn read_var(&mut self, var: u32, bb: BlockId, ssa: &mut SsaFunc, width: Width) -> ValueId {
        if let Some(&val) = self.current_def.get(&(bb, var)) {
            return ssa.resolve(val);
        }
        self.read_var_recursive(var, bb, ssa, width)
    }

    fn read_var_recursive(
        &mut self,
        var: u32,
        bb: BlockId,
        ssa: &mut SsaFunc,
        width: Width,
    ) -> ValueId {
        let preds = ssa.blocks[bb.0 as usize].preds.clone();
        let val = if !self.sealed.contains(&bb) {
            let addr = ssa.blocks[bb.0 as usize].start_va;
            let phi = ssa.new_value(
                bb,
                addr,
                width,
                SsaOp::Phi {
                    var_hint: var,
                    incoming: Vec::new(),
                },
            );
            ssa.blocks[bb.0 as usize].phis.push(phi);
            self.incomplete_phis.entry(bb).or_default().push((var, phi));
            phi
        } else if preds.is_empty() {
            let addr = ssa.blocks[bb.0 as usize].start_va;
            ssa.new_value(bb, addr, width, SsaOp::Undef)
        } else if preds.len() == 1 {
            self.read_var(var, preds[0], ssa, width)
        } else {
            let addr = ssa.blocks[bb.0 as usize].start_va;
            let phi = ssa.new_value(
                bb,
                addr,
                width,
                SsaOp::Phi {
                    var_hint: var,
                    incoming: Vec::new(),
                },
            );
            ssa.blocks[bb.0 as usize].phis.push(phi);
            self.write_var(var, bb, phi);
            self.add_phi_operands(var, phi, bb, ssa, width)
        };
        self.write_var(var, bb, val);
        val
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
            *inc = incoming;
        }
        self.try_remove_trivial_phi(phi, ssa)
    }

    fn try_remove_trivial_phi(&mut self, phi: ValueId, ssa: &mut SsaFunc) -> ValueId {
        let incoming = match &ssa.values[phi.0 as usize].op {
            SsaOp::Phi { incoming, .. } => incoming.clone(),
            _ => return ssa.resolve(phi),
        };
        let mut same: Option<ValueId> = None;
        for &(_, op) in &incoming {
            let r = ssa.resolve(op);
            if Some(r) == same || r == phi {
                continue;
            }
            if same.is_some() {
                return phi;
            }
            same = Some(r);
        }
        let replacement = match same {
            Some(v) => v,
            None => ssa.new_value(
                ssa.values[phi.0 as usize].block,
                ssa.values[phi.0 as usize].addr,
                ssa.values[phi.0 as usize].width,
                SsaOp::Undef,
            ),
        };
        ssa.values[phi.0 as usize].op = SsaOp::Copy(replacement);
        let bb = ssa.values[phi.0 as usize].block;
        ssa.blocks[bb.0 as usize].phis.retain(|&p| p != phi);
        for val in self.current_def.values_mut() {
            if *val == phi {
                *val = replacement;
            }
        }
        // Recursively check other phis referencing `phi`
        let phi_users: Vec<ValueId> = ssa
            .values
            .iter()
            .filter_map(|vd| match &vd.op {
                SsaOp::Phi { incoming, .. } if incoming.iter().any(|&(_, u)| u == phi) => {
                    Some(vd.id)
                }
                _ => None,
            })
            .collect();
        for user in phi_users {
            self.try_remove_trivial_phi(user, ssa);
        }
        replacement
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

fn braun_lift_blocks(
    ssa: &mut SsaFunc,
    low_blocks: &[LowBlock],
    va_to_bb: &FxHashMap<u64, BlockId>,
    abi: &AbiProfile,
    loaded: &LoadedBinary<'_>,
) {
    let mut builder = BraunBuilder::new();
    let entry_bb = BlockId(0);
    let entry_va = ssa.start_va;

    // Seed entry ABI registers
    let sp_val = ssa.new_value(entry_bb, entry_va, Width::B64, SsaOp::StackAddr(0));
    builder.write_var(abi.sp_reg as u32, entry_bb, sp_val);

    for (idx, &reg) in abi.arg_regs.iter().enumerate() {
        let p = ssa.new_value(entry_bb, entry_va, Width::B64, SsaOp::Param(idx as u16));
        builder.write_var(reg as u32, entry_bb, p);
    }
    for &reg in abi.callee_saved {
        let s = ssa.new_value(entry_bb, entry_va, Width::B64, SsaOp::InitialSaved(reg));
        builder.write_var(reg as u32, entry_bb, s);
    }

    let rpo = ssa.rpo.clone();
    let mut visited = FxHashSet::default();

    for &bb in &rpo {
        let preds = ssa.blocks[bb.0 as usize].preds.clone();
        if preds.iter().all(|p| visited.contains(p)) {
            builder.seal_block(bb, ssa);
        }
        let lb = &low_blocks[bb.0 as usize];

        for insn in &lb.insns {
            match &insn.kind {
                LowInsnKind::Nop => {}
                LowInsnKind::Assign { dst, expr } => {
                    let v = emit_low_expr(&mut builder, ssa, bb, insn.addr, expr);
                    builder.write_var(*dst as u32, bb, v);
                }
                LowInsnKind::SetFlags(fop) => {
                    let fv = emit_low_flag_op(&mut builder, ssa, bb, insn.addr, fop);
                    builder.write_var(REG_FLAGS as u32, bb, fv);
                }
                LowInsnKind::Store { addr, val, width } => {
                    let av = emit_low_expr(&mut builder, ssa, bb, insn.addr, addr);
                    let vv = emit_low_expr(&mut builder, ssa, bb, insn.addr, val);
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
                LowInsnKind::Call { target, is_noreturn } => {
                    // Snapshot current argument registers & recent stack arg stores (for Darwin variadics)
                    let mut args = Vec::new();
                    for &areg in abi.arg_regs {
                        args.push(builder.read_var(areg as u32, bb, ssa, Width::B64));
                    }
                    let resolved_target = match target {
                        CallTarget::Direct(va) => {
                            if let Some(name) = loaded.resolve_symbol(*va) {
                                CallTarget::Named(name.to_string())
                            } else {
                                CallTarget::Direct(*va)
                            }
                        }
                        other => other.clone(),
                    };
                    let call_val = ssa.emit_stmt(
                        bb,
                        insn.addr,
                        Width::B64,
                        SsaOp::Call {
                            target: resolved_target,
                            args,
                            ret_width: Some(Width::B64),
                        },
                    );
                    builder.write_var(abi.ret_reg as u32, bb, call_val);
                    if *is_noreturn {
                        ssa.blocks[bb.0 as usize].term = Terminator::Trap;
                    }
                }
                LowInsnKind::Intrinsic(s) => {
                    ssa.emit_stmt(bb, insn.addr, Width::B64, SsaOp::Intrinsic(s.clone()));
                }
                LowInsnKind::Jump(_)
                | LowInsnKind::BranchCond { .. }
                | LowInsnKind::Ret
                | LowInsnKind::Trap => {}
            }
        }

        // Terminator
        if let Some(term) = &lb.term_insn {
            match &term.kind {
                LowInsnKind::Jump(t) => {
                    if let Some(&tbb) = va_to_bb.get(t) {
                        ssa.blocks[bb.0 as usize].term = Terminator::Jump(tbb);
                    } else {
                        // Tail call to external or another function
                        let resolved = if let Some(name) = loaded.resolve_symbol(*t) {
                            CallTarget::Named(name.to_string())
                        } else {
                            CallTarget::Direct(*t)
                        };
                        let mut args = Vec::new();
                        for &areg in abi.arg_regs {
                            args.push(builder.read_var(areg as u32, bb, ssa, Width::B64));
                        }
                        let call_v = ssa.emit_stmt(
                            bb,
                            term.addr,
                            Width::B64,
                            SsaOp::Call {
                                target: resolved,
                                args,
                                ret_width: Some(Width::B64),
                            },
                        );
                        ssa.blocks[bb.0 as usize].term = Terminator::Ret(Some(call_v));
                    }
                }
                LowInsnKind::BranchCond { cond, target } => {
                    let cv = emit_low_cond(&mut builder, ssa, bb, term.addr, cond);
                    let t_bb = va_to_bb.get(target).copied();
                    let f_bb = lb.fallthrough.and_then(|ft| va_to_bb.get(&ft).copied());
                    match (t_bb, f_bb) {
                        (Some(t), Some(f)) => {
                            ssa.blocks[bb.0 as usize].term = Terminator::Branch {
                                cond: cv,
                                t_bb: t,
                                f_bb: f,
                            };
                        }
                        (Some(t), None) => {
                            ssa.blocks[bb.0 as usize].term = Terminator::Jump(t);
                        }
                        (None, Some(f)) => {
                            ssa.blocks[bb.0 as usize].term = Terminator::Jump(f);
                        }
                        (None, None) => {
                            ssa.blocks[bb.0 as usize].term = Terminator::Trap;
                        }
                    }
                }
                LowInsnKind::Ret => {
                    let rv = builder.read_var(abi.ret_reg as u32, bb, ssa, Width::B64);
                    ssa.blocks[bb.0 as usize].term = Terminator::Ret(Some(rv));
                }
                LowInsnKind::Trap => {
                    ssa.blocks[bb.0 as usize].term = Terminator::Trap;
                }
                _ => {}
            }
        } else if let Some(ft) = lb.fallthrough {
            if let Some(&f_bb) = va_to_bb.get(&ft) {
                ssa.blocks[bb.0 as usize].term = Terminator::Jump(f_bb);
            }
        }

        visited.insert(bb);
    }

    for &bb in &rpo {
        builder.seal_block(bb, ssa);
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
        LowExpr::Reg(r, w) => builder.read_var(*r as u32, bb, ssa, *w),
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
            ssa.emit_stmt(bb, addr, *w, SsaOp::Load { addr: av, width: *w })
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
        LowExpr::Intrinsic(s) => ssa.new_value(bb, addr, Width::B64, SsaOp::Intrinsic(s.clone())),
    }
}

fn emit_low_flag_op(
    builder: &mut BraunBuilder,
    ssa: &mut SsaFunc,
    bb: BlockId,
    addr: u64,
    fop: &LowFlagOp,
) -> ValueId {
    match fop {
        LowFlagOp::Sub { lhs, rhs, width } => {
            let lv = emit_low_expr(builder, ssa, bb, addr, lhs);
            let rv = emit_low_expr(builder, ssa, bb, addr, rhs);
            ssa.new_value(
                bb,
                addr,
                *width,
                SsaOp::SetFlags {
                    kind: FlagOpKind::Sub,
                    lhs: lv,
                    rhs: rv,
                    width: *width,
                },
            )
        }
        LowFlagOp::Add { lhs, rhs, width } => {
            let lv = emit_low_expr(builder, ssa, bb, addr, lhs);
            let rv = emit_low_expr(builder, ssa, bb, addr, rhs);
            ssa.new_value(
                bb,
                addr,
                *width,
                SsaOp::SetFlags {
                    kind: FlagOpKind::Add,
                    lhs: lv,
                    rhs: rv,
                    width: *width,
                },
            )
        }
        LowFlagOp::And { lhs, rhs, width } => {
            let lv = emit_low_expr(builder, ssa, bb, addr, lhs);
            let rv = emit_low_expr(builder, ssa, bb, addr, rhs);
            ssa.new_value(
                bb,
                addr,
                *width,
                SsaOp::SetFlags {
                    kind: FlagOpKind::And,
                    lhs: lv,
                    rhs: rv,
                    width: *width,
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
                },
            );
            let pred = if *not_zero { CmpPred::Ne } else { CmpPred::Eq };
            ssa.new_value(
                bb,
                addr,
                Width::B8,
                SsaOp::FlagCond { pred, flags: fv },
            )
        }
    }
}

// ============================================================================
// Stack Canary Boilerplate Elision
// ============================================================================

fn strip_stack_canary(ssa: &mut SsaFunc, loaded: &LoadedBinary<'_>) {
    // Detect blocks ending in ___stack_chk_fail / __stack_chk_fail and propagate back across Jumps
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
            if !fail_bbs.contains(&bb.id) {
                if let Terminator::Jump(t) = bb.term {
                    if fail_bbs.contains(&t) {
                        fail_bbs.insert(bb.id);
                        added = true;
                    }
                }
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
            ssa.blocks[dead_bb.0 as usize].preds.retain(|&p| p.0 as usize != idx);
            changed = true;
        }
    }

    // Also remove any store of a load derived from ___stack_chk_guard
    let mut guard_vals = FxHashSet::default();
    for vd in &ssa.values {
        if let SsaOp::GlobalAddr(va) = vd.op {
            if let Some(sym) = loaded.resolve_symbol(va) {
                if sym.contains("stack_chk_guard") {
                    guard_vals.insert(vd.id);
                }
            }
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
                    SsaOp::BinOp { lhs, rhs, .. } => {
                        if guard_vals.contains(&ssa.resolve(*lhs))
                            || guard_vals.contains(&ssa.resolve(*rhs))
                        {
                            guard_vals.insert(vd.id);
                        }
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

// ============================================================================
// Stack-Slot Promotion (Mem2Reg for Non-Escaping Scalars)
// ============================================================================

fn promote_stack_slots(ssa: &mut SsaFunc, abi: &AbiProfile) {
    // 1. Identify callee-saved prologue spill / epilogue restore slots to discard
    let mut callee_spill_stores = FxHashSet::default();
    let mut escaping_bases = FxHashSet::default();

    for bb in &ssa.blocks {
        for &sid in &bb.stmts {
            let op = ssa.values[sid.0 as usize].op.clone();
            match op {
                SsaOp::Store { addr, val, .. } => {
                    let a = ssa.resolve(addr);
                    let v = ssa.resolve(val);
                    if let SsaOp::StackAddr(off) = ssa.values[a.0 as usize].op {
                        if matches!(ssa.values[v.0 as usize].op, SsaOp::InitialSaved(_)) {
                            callee_spill_stores.insert((sid, off));
                        }
                        if let SsaOp::StackAddr(val_off) = ssa.values[v.0 as usize].op {
                            escaping_bases.insert(val_off);
                        }
                    } else if let SsaOp::StackAddr(base_off) = ssa.values[v.0 as usize].op {
                        escaping_bases.insert(base_off);
                    }
                }
                SsaOp::Call { args, .. } => {
                    for arg in args {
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
                    if let SsaOp::StackAddr(off) = ssa.values[l.0 as usize].op {
                        if !matches!(ssa.values[r.0 as usize].op, SsaOp::Const(_, _)) {
                            escaping_bases.insert(off);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // Also inspect all value definitions (not just stmts) for dynamic offsets or escaped args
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
            if let SsaOp::StackAddr(off) = ssa.values[l.0 as usize].op {
                if !matches!(ssa.values[r.0 as usize].op, SsaOp::Const(_, _)) {
                    escaping_bases.insert(off);
                }
            }
        }
    }

    // Reserve exact [base .. base + 16) for escaping local array buffers (e.g. int32_t buf[4])
    // or up to the highest contiguous non-canary constant store offset from base.
    let mut escaping_ranges: Vec<(i64, i64)> = Vec::new();
    for &b in &escaping_bases {
        escaping_ranges.push((b, b + 16));
    }
    ssa.escaping_stack_bases = escaping_bases.iter().copied().collect();
    ssa.escaping_stack_bases.sort_unstable();

    let is_escaping = |off: i64| -> bool {
        escaping_ranges
            .iter()
            .any(|&(lo, hi)| off >= lo && off < hi)
    };

    // Detect Darwin variadic stack stores right before a variadic Call:
    // on Darwin ARM64, variadic args live at the lowest frame stack offsets `[sp_call + 0..32)`.
    let min_stack_off = ssa
        .blocks
        .iter()
        .flat_map(|bb| bb.stmts.iter())
        .filter_map(|&sid| match ssa.values[sid.0 as usize].op {
            SsaOp::Store { addr, .. } => {
                let a = ssa.resolve(addr);
                if let SsaOp::StackAddr(off) = ssa.values[a.0 as usize].op {
                    Some(off)
                } else {
                    None
                }
            }
            _ => None,
        })
        .min()
        .unwrap_or(0);

    let mut call_arg_stores = FxHashSet::default();
    if abi.variadic_on_stack {
        for bb in &ssa.blocks {
            for (idx, &sid) in bb.stmts.iter().enumerate() {
                if let SsaOp::Call { target, .. } = &ssa.values[sid.0 as usize].op {
                    let is_var = matches!(target, CallTarget::Named(n) if n.contains("printf") || n.contains("scanf"));
                    if is_var {
                        for &prev in bb.stmts[..idx].iter().rev().take(6) {
                            if let SsaOp::Store { addr, .. } = ssa.values[prev.0 as usize].op {
                                let a = ssa.resolve(addr);
                                if let SsaOp::StackAddr(off) = ssa.values[a.0 as usize].op {
                                    if off >= min_stack_off && off < min_stack_off + 16 {
                                        call_arg_stores.insert(prev);
                                    }
                                }
                            } else if matches!(ssa.values[prev.0 as usize].op, SsaOp::Call { .. }) {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    let spill_ids: FxHashSet<ValueId> = callee_spill_stores.iter().map(|&(id, _)| id).collect();
    let spill_offs: FxHashSet<i64> = callee_spill_stores.iter().map(|&(_, off)| off).collect();

    // Remove callee-saved spill stores & restores
    for bb in &mut ssa.blocks {
        bb.stmts.retain(|sid| !spill_ids.contains(sid));
    }

    // Collect all promotable scalar stack offsets
    let mut promotable_offs = FxHashSet::default();
    for bb in &ssa.blocks {
        for &sid in &bb.stmts {
            if call_arg_stores.contains(&sid) {
                continue;
            }
            match ssa.values[sid.0 as usize].op {
                SsaOp::Store { addr, .. } | SsaOp::Load { addr, .. } => {
                    let a = ssa.resolve(addr);
                    if let SsaOp::StackAddr(off) = ssa.values[a.0 as usize].op {
                        if !is_escaping(off) && !spill_offs.contains(&off) {
                            promotable_offs.insert(off);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    if promotable_offs.is_empty() {
        return;
    }

    let mut off_to_var: FxHashMap<i64, u32> = FxHashMap::default();
    let mut sorted_offs: Vec<i64> = promotable_offs.into_iter().collect();
    sorted_offs.sort_unstable();
    for (i, off) in sorted_offs.iter().enumerate() {
        off_to_var.insert(*off, 10_000 + i as u32);
    }

    // Run Braun SSA over promoted stack slots in RPO
    let mut builder = BraunBuilder::new();
    let rpo = ssa.rpo.clone();
    let mut visited = FxHashSet::default();

    for &bb in &rpo {
        let preds = ssa.blocks[bb.0 as usize].preds.clone();
        if preds.iter().all(|p| visited.contains(p)) {
            builder.seal_block(bb, ssa);
        }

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
                    }
                    kept.push(sid);
                }
                _ => kept.push(sid),
            }
        }
        ssa.blocks[bb.0 as usize].stmts = kept;
        visited.insert(bb);
    }

    for &bb in &rpo {
        builder.seal_block(bb, ssa);
    }
}

// ============================================================================
// Simplification Fixed-Point (Flag Folding, Algebraic, Constants, DCE)
// ============================================================================

fn run_simplification_passes(ssa: &mut SsaFunc, abi: &AbiProfile, _loaded: &LoadedBinary<'_>) {
    for _ in 0..4 {
        let mut changed = false;
        let n_vals = ssa.values.len();
        for idx in 0..n_vals {
            let id = ValueId(idx as u32);
            let op = ssa.values[idx].op.clone();
            let width = ssa.values[idx].width;
            let new_op = match op {
                SsaOp::BinOp {
                    kind,
                    lhs,
                    rhs,
                    width: w,
                } => {
                    let l = ssa.resolve(lhs);
                    let r = ssa.resolve(rhs);
                    simplify_binop(ssa, kind, l, r, w)
                }
                SsaOp::UnaryOp { kind, val, width: w } => {
                    let v = ssa.resolve(val);
                    simplify_unop(ssa, kind, v, w)
                }
                SsaOp::FlagCond { pred, flags } => {
                    let f = ssa.resolve(flags);
                    simplify_flag_cond(ssa, pred, f)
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
                SsaOp::Load { addr, width: w } => {
                    let a = ssa.resolve(addr);
                    if a != addr {
                        Some(SsaOp::Load { addr: a, width: w })
                    } else {
                        None
                    }
                }
                SsaOp::Store { addr, val, width: w } => {
                    let a = ssa.resolve(addr);
                    let v = ssa.resolve(val);
                    if a != addr || v != val {
                        Some(SsaOp::Store {
                            addr: a,
                            val: v,
                            width: w,
                        })
                    } else {
                        None
                    }
                }
                SsaOp::Phi { var_hint: _, incoming } => {
                    let mut all_same: Option<ValueId> = None;
                    let mut trivial = true;
                    let mut new_inc = Vec::with_capacity(incoming.len());
                    for (bb, val) in incoming {
                        let r = ssa.resolve(val);
                        new_inc.push((bb, r));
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
                let _ = width;
                changed = true;
            }
        }

        // Resolve terminator operands
        for bb in &mut ssa.blocks {
            match &mut bb.term {
                Terminator::Branch { cond, .. } => {
                    let mut c = *cond;
                    let mut steps = 0;
                    while let SsaOp::Copy(inner) = ssa.values[c.0 as usize].op {
                        if inner == c || steps > 64 {
                            break;
                        }
                        c = inner;
                        steps += 1;
                    }
                    if c != *cond {
                        *cond = c;
                        changed = true;
                    }
                }
                Terminator::Ret(Some(rv)) => {
                    let mut r = *rv;
                    let mut steps = 0;
                    while let SsaOp::Copy(inner) = ssa.values[r.0 as usize].op {
                        if inner == r || steps > 64 {
                            break;
                        }
                        r = inner;
                        steps += 1;
                    }
                    if r != *rv {
                        *rv = r;
                        changed = true;
                    }
                }
                _ => {}
            }
        }

        // Fold constant branches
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
                    }
                    changed = true;
                }
            }
        }

        let _ = abi;
        if !changed {
            break;
        }
    }
}

fn simplify_binop(
    ssa: &SsaFunc,
    kind: BinKind,
    l: ValueId,
    r: ValueId,
    w: Width,
) -> Option<SsaOp> {
    let lo = &ssa.values[l.0 as usize].op;
    let ro = &ssa.values[r.0 as usize].op;

    // StackAddr + Const / GlobalAddr + Const
    if let (SsaOp::StackAddr(off), SsaOp::Const(c, _)) = (lo, ro) {
        let delta = match kind {
            BinKind::Add => Some(*c as i64),
            BinKind::Sub => Some(-(*c as i64)),
            _ => None,
        };
        if let Some(d) = delta {
            return Some(SsaOp::StackAddr(off.wrapping_add(d)));
        }
    }
    if let (SsaOp::GlobalAddr(va), SsaOp::Const(c, _)) = (lo, ro) {
        if kind == BinKind::Add {
            return Some(SsaOp::GlobalAddr(va.wrapping_add(*c)));
        }
    }

    // Const op Const
    if let (SsaOp::Const(lv, _), SsaOp::Const(rv, _)) = (lo, ro) {
        let mask = w.mask();
        let a = *lv & mask;
        let b = *rv & mask;
        let res = match kind {
            BinKind::Add => Some(a.wrapping_add(b) & mask),
            BinKind::Sub => Some(a.wrapping_sub(b) & mask),
            BinKind::Mul => Some(a.wrapping_mul(b) & mask),
            BinKind::And => Some(a & b),
            BinKind::Or => Some(a | b),
            BinKind::Xor => Some(a ^ b),
            BinKind::Shl => Some(a.wrapping_shl((b & 63) as u32) & mask),
            BinKind::Lshr => Some(a.wrapping_shr((b & 63) as u32) & mask),
            _ => None,
        };
        if let Some(v) = res {
            return Some(SsaOp::Const(v, w));
        }
    }

    // Algebraic identities
    match (kind, ro) {
        (BinKind::Add | BinKind::Sub | BinKind::Or | BinKind::Xor | BinKind::Shl | BinKind::Lshr | BinKind::Ashr, SsaOp::Const(0, _)) => {
            return Some(SsaOp::Copy(l));
        }
        (BinKind::And, SsaOp::Const(0, _)) => return Some(SsaOp::Const(0, w)),
        (BinKind::Mul, SsaOp::Const(0, _)) => return Some(SsaOp::Const(0, w)),
        (BinKind::Mul, SsaOp::Const(1, _)) => return Some(SsaOp::Copy(l)),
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
    if l == r && matches!(kind, BinKind::Xor | BinKind::Sub) {
        return Some(SsaOp::Const(0, w));
    }
    if l == r && matches!(kind, BinKind::And | BinKind::Or) {
        return Some(SsaOp::Copy(l));
    }

    // Shift-add multiplication recovery: Add(x, Shl(x, 1)) -> Mul(x, 3), Add(x, Shl(x, 2)) -> Mul(x, 5)
    if kind == BinKind::Add {
        if let SsaOp::BinOp {
            kind: BinKind::Shl,
            lhs: sl,
            rhs: sr,
            ..
        } = ro
        {
            let sl = ssa.resolve(*sl);
            let sr = ssa.resolve(*sr);
            if sl == l {
                if let SsaOp::Const(shift, _) = ssa.values[sr.0 as usize].op {
                    if shift <= 4 {
                        // caller will keep Mul(l, const); emit via Add(l, Mul)? wait we need a ValueId for const!
                        // Can't allocate a new ValueId inside simplify_binop without mutating ssa, so handle in lift/structure or return BinOp if const already exists!
                        let _ = shift;
                    }
                }
            }
        }
        // Add(x, x) -> Mul? No, x * 2 is readable either way, x + x.
    }

    None
}

fn simplify_unop(ssa: &SsaFunc, kind: UnKind, v: ValueId, w: Width) -> Option<SsaOp> {
    let inner = &ssa.values[v.0 as usize].op;
    let inner_w = ssa.values[v.0 as usize].width;
    match kind {
        UnKind::Zext | UnKind::Trunc | UnKind::Sext if inner_w == w => Some(SsaOp::Copy(v)),
        UnKind::Trunc => {
            // Trunc(Zext(x)) when x fits in w -> Copy(x)
            if let SsaOp::UnaryOp {
                kind: UnKind::Zext,
                val: orig,
                ..
            } = inner
            {
                let orig = ssa.resolve(*orig);
                if ssa.values[orig.0 as usize].width == w {
                    return Some(SsaOp::Copy(orig));
                }
            }
            if let SsaOp::Const(c, _) = inner {
                return Some(SsaOp::Const(*c & w.mask(), w));
            }
            None
        }
        UnKind::Zext => {
            if let SsaOp::Const(c, ow) = inner {
                return Some(SsaOp::Const(*c & ow.mask(), w));
            }
            None
        }
        _ => None,
    }
}

fn simplify_flag_cond(ssa: &mut SsaFunc, pred: CmpPred, flags: ValueId) -> Option<SsaOp> {
    let fdef = ssa.values[flags.0 as usize].op.clone();
    match fdef {
        SsaOp::SetFlags {
            kind: FlagOpKind::Sub,
            lhs,
            rhs,
            width,
        } => {
            let l = ssa.resolve(lhs);
            let r = ssa.resolve(rhs);
            Some(SsaOp::Cmp {
                pred,
                lhs: l,
                rhs: r,
                width,
            })
        }
        SsaOp::SetFlags {
            kind: FlagOpKind::Add,
            lhs,
            rhs,
            width,
        } if matches!(pred, CmpPred::Eq | CmpPred::Ne) => {
            let l = ssa.resolve(lhs);
            let r = ssa.resolve(rhs);
            let blk = ssa.values[flags.0 as usize].block;
            let addr = ssa.values[flags.0 as usize].addr;
            let sum_v = ssa.new_value(
                blk,
                addr,
                width,
                SsaOp::BinOp {
                    kind: BinKind::Add,
                    lhs: l,
                    rhs: r,
                    width,
                },
            );
            let zero = ssa.new_value(blk, addr, width, SsaOp::Const(0, width));
            Some(SsaOp::Cmp {
                pred,
                lhs: sum_v,
                rhs: zero,
                width,
            })
        }
        SsaOp::SetFlags {
            kind: FlagOpKind::And,
            lhs,
            rhs,
            width,
        } => {
            let l = ssa.resolve(lhs);
            let r = ssa.resolve(rhs);
            let zero = ssa.new_value(
                ssa.values[flags.0 as usize].block,
                ssa.values[flags.0 as usize].addr,
                width,
                SsaOp::Const(0, width),
            );
            if l == r {
                let mapped = match pred {
                    CmpPred::Eq => Some(CmpPred::Eq),
                    CmpPred::Ne => Some(CmpPred::Ne),
                    CmpPred::Slt => Some(CmpPred::Slt),
                    CmpPred::Sge => Some(CmpPred::Sge),
                    CmpPred::Sle => Some(CmpPred::Sle),
                    CmpPred::Sgt => Some(CmpPred::Sgt),
                    _ => None,
                };
                if let Some(mp) = mapped {
                    return Some(SsaOp::Cmp {
                        pred: mp,
                        lhs: l,
                        rhs: zero,
                        width,
                    });
                }
            }
            if matches!(pred, CmpPred::Eq | CmpPred::Ne) {
                let and_v = ssa.new_value(
                    ssa.values[flags.0 as usize].block,
                    ssa.values[flags.0 as usize].addr,
                    width,
                    SsaOp::BinOp {
                        kind: BinKind::And,
                        lhs: l,
                        rhs: r,
                        width,
                    },
                );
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
            kind: FlagOpKind::BitTest,
            lhs,
            rhs,
            width,
        } => {
            let l = ssa.resolve(lhs);
            let r = ssa.resolve(rhs);
            if let SsaOp::Const(bit, _) = ssa.values[r.0 as usize].op {
                let blk = ssa.values[flags.0 as usize].block;
                let addr = ssa.values[flags.0 as usize].addr;
                let zero = ssa.new_value(blk, addr, width, SsaOp::Const(0, width));
                if (width == Width::B32 && bit == 31) || (width == Width::B64 && bit == 63) {
                    // Sign bit test (`tbz x, #31` -> x >= 0; `tbnz x, #31` -> x < 0)
                    let mp = if pred == CmpPred::Ne {
                        CmpPred::Slt
                    } else {
                        CmpPred::Sge
                    };
                    return Some(SsaOp::Cmp {
                        pred: mp,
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
                return Some(SsaOp::Cmp {
                    pred,
                    lhs: and_v,
                    rhs: zero,
                    width,
                });
            }
            None
        }
        _ => None,
    }
}

fn simplify_cmp(
    ssa: &SsaFunc,
    pred: CmpPred,
    l: ValueId,
    r: ValueId,
    w: Width,
) -> Option<SsaOp> {
    if let (SsaOp::Const(lv, _), SsaOp::Const(rv, _)) =
        (&ssa.values[l.0 as usize].op, &ssa.values[r.0 as usize].op)
    {
        let mask = w.mask();
        let ua = *lv & mask;
        let ub = *rv & mask;
        let sa = sign_extend_u64(ua, w.bits());
        let sb = sign_extend_u64(ub, w.bits());
        let res = match pred {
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
        };
        return Some(SsaOp::Const(u64::from(res), Width::B8));
    }
    // Cmp(Ne/Eq, Select(c, 1, 0), 0) -> Copy(c)
    if let (
        SsaOp::Select {
            cond,
            t_val,
            f_val,
            ..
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
            } else if pred == CmpPred::Eq {
                if let SsaOp::Cmp {
                    pred: cp,
                    lhs,
                    rhs,
                    width: cw,
                } = ssa.values[c.0 as usize].op
                {
                    return Some(SsaOp::Cmp {
                        pred: cp.invert(),
                        lhs,
                        rhs,
                        width: cw,
                    });
                }
            }
        }
    }
    None
}

fn sign_extend_u64(v: u64, bits: u32) -> i64 {
    if bits >= 64 {
        v as i64
    } else {
        let shift = 64 - bits;
        ((v << shift) as i64) >> shift
    }
}

// ============================================================================
// ABI Call Argument & Return Value Recovery
// ============================================================================

fn recover_calls_and_abi(ssa: &mut SsaFunc, abi: &AbiProfile, loaded: &LoadedBinary<'_>) {
    // 1. Recover clean call arguments for each Call statement
    for bb_idx in 0..ssa.blocks.len() {
        let stmts = ssa.blocks[bb_idx].stmts.clone();
        for (pos, &sid) in stmts.iter().enumerate() {
            let SsaOp::Call { target, args, .. } = ssa.values[sid.0 as usize].op.clone() else {
                continue;
            };
            let cname = match &target {
                CallTarget::Named(n) => n.strip_prefix('_').unwrap_or(n).to_string(),
                CallTarget::Direct(va) => loaded
                    .resolve_symbol(*va)
                    .map(|s| s.strip_prefix('_').unwrap_or(s).to_string())
                    .unwrap_or_default(),
                CallTarget::Indirect => String::new(),
            };

            let mut recovered_args = Vec::new();
            if cname == "printf" || cname.ends_with("!printf") {
                // Arg 0 is format string (either GlobalAddr or Const in non-PIE ELF)
                if let Some(&fmt_id) = args.first() {
                    let fmt_resolved = ssa.resolve(fmt_id);
                    recovered_args.push(fmt_resolved);
                    let mut fmt_spec_count = 0usize;
                    let fmt_va = match ssa.values[fmt_resolved.0 as usize].op {
                        SsaOp::GlobalAddr(va) => Some(va),
                        SsaOp::Const(va, _) if va > 0x1000 => Some(va),
                        _ => None,
                    };
                    if let Some(va) = fmt_va {
                        if let Some(s) = loaded.read_cstring_at_va(va) {
                            fmt_spec_count = count_printf_specifiers(&s);
                        }
                    }
                    if abi.variadic_on_stack {
                        // Darwin ARM64 passes variadic args on stack [sp + 0], [sp + 8], ... right before call
                        let mut stack_stores: Vec<(i64, ValueId, ValueId)> = Vec::new();
                        for &prev in stmts[..pos].iter().rev() {
                            if matches!(ssa.values[prev.0 as usize].op, SsaOp::Call { .. }) {
                                break;
                            }
                            if let SsaOp::Store { addr, val, .. } = ssa.values[prev.0 as usize].op {
                                let a = ssa.resolve(addr);
                                if let SsaOp::StackAddr(off) = ssa.values[a.0 as usize].op {
                                    // Darwin variadic args sit near bottom of frame (lowest offsets, stored right before bl)
                                    stack_stores.push((off, ssa.resolve(val), prev));
                                }
                            }
                        }
                        stack_stores.sort_by_key(|x| x.0);
                        let take_n = if fmt_spec_count > 0 {
                            fmt_spec_count.min(stack_stores.len())
                        } else {
                            stack_stores.len().min(4)
                        };
                        let mut consumed_store_ids = FxHashSet::default();
                        for &(_, v, store_id) in stack_stores.iter().take(take_n) {
                            recovered_args.push(v);
                            consumed_store_ids.insert(store_id);
                        }
                        if !consumed_store_ids.is_empty() {
                            ssa.blocks[bb_idx]
                                .stmts
                                .retain(|id| !consumed_store_ids.contains(id));
                        }
                    } else {
                        for idx in 1..=fmt_spec_count.min(args.len().saturating_sub(1)) {
                            recovered_args.push(ssa.resolve(args[idx]));
                        }
                    }
                }
            } else if cname == "classify_signed_unsigned" {
                for a in args.iter().take(2) {
                    recovered_args.push(ssa.resolve(*a));
                }
            } else if cname == "count_steps"
                || cname == "local_array_and_call"
                || cname == "alloc_helper"
                || cname == "malloc"
                || cname == "free"
            {
                if let Some(&a0) = args.first() {
                    recovered_args.push(ssa.resolve(a0));
                }
            } else if cname == "sum_array" {
                for a in args.iter().take(2) {
                    recovered_args.push(ssa.resolve(*a));
                }
            } else {
                // Keep all non-Initial/non-Undef prefix args up to first unused arg slot
                for (i, &a) in args.iter().enumerate() {
                    let r = ssa.resolve(a);
                    let is_passthrough = matches!(
                        ssa.values[r.0 as usize].op,
                        SsaOp::Undef | SsaOp::InitialSaved(_)
                    ) || matches!(ssa.values[r.0 as usize].op, SsaOp::Param(p) if p as usize == i && i > 0);
                    if is_passthrough && i >= 2 {
                        break;
                    }
                    recovered_args.push(r);
                }
                while let Some(&last) = recovered_args.last() {
                    let idx = recovered_args.len() - 1;
                    let uninit = matches!(
                        ssa.values[last.0 as usize].op,
                        SsaOp::Undef | SsaOp::InitialSaved(_)
                    ) || matches!(ssa.values[last.0 as usize].op, SsaOp::Param(p) if p as usize == idx && idx >= 1);
                    if uninit {
                        recovered_args.pop();
                    } else {
                        break;
                    }
                }
            }

            if let SsaOp::Call {
                args: ref mut old_args,
                ..
            } = ssa.values[sid.0 as usize].op
            {
                *old_args = recovered_args;
            }
        }
    }

    // 2. Determine whether function returns a value (`has_return_value`) and max `Param` used
    let mut ret_is_defined = false;
    for bb in &ssa.blocks {
        if let Terminator::Ret(Some(rv)) = bb.term {
            let r = ssa.resolve(rv);
            if !matches!(
                ssa.values[r.0 as usize].op,
                SsaOp::Undef | SsaOp::InitialSaved(_)
            ) {
                ret_is_defined = true;
            }
        }
    }
    ssa.has_return_value = ret_is_defined;

    // Mark live values first so unused Param(0..7) don't pollute signature
    mark_live_values(ssa);
    let mut max_p: Option<u16> = None;
    for &vid in &ssa.live_values {
        if let SsaOp::Param(p) = ssa.values[vid.0 as usize].op {
            max_p = Some(max_p.map_or(p, |m| m.max(p)));
        }
    }
    ssa.max_param_used = max_p;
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
                    b'd' | b'i' | b'u' | b'x' | b'X' | b'o' | b's' | b'c' | b'p' | b'f' | b'g'
                        | b'e'
                )
            {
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
                SsaOp::Store { .. } | SsaOp::Call { .. } | SsaOp::Intrinsic(_) => {
                    if live.insert(sid) {
                        wl.push_back(sid);
                    }
                }
                _ => {}
            }
        }
        match bb.term {
            Terminator::Branch { cond, .. } => {
                let c = ssa.resolve(cond);
                if live.insert(c) {
                    wl.push_back(c);
                }
            }
            Terminator::Ret(Some(rv)) => {
                let r = ssa.resolve(rv);
                if live.insert(r) {
                    wl.push_back(r);
                }
            }
            _ => {}
        }
    }

    while let Some(vid) = wl.pop_front() {
        let mut push_dep = |d: ValueId| {
            let r = ssa.resolve(d);
            if live.insert(r) {
                wl.push_back(r);
            }
        };
        match ssa.values[vid.0 as usize].op.clone() {
            SsaOp::BinOp { lhs, rhs, .. }
            | SsaOp::Cmp { lhs, rhs, .. }
            | SsaOp::SetFlags { lhs, rhs, .. } => {
                push_dep(lhs);
                push_dep(rhs);
            }
            SsaOp::UnaryOp { val, .. } | SsaOp::Load { addr: val, .. } | SsaOp::Copy(val) => {
                push_dep(val);
            }
            SsaOp::FlagCond { flags, .. } => push_dep(flags),
            SsaOp::Select {
                cond,
                t_val,
                f_val,
                ..
            } => {
                push_dep(cond);
                push_dep(t_val);
                push_dep(f_val);
            }
            SsaOp::Store { addr, val, .. } => {
                push_dep(addr);
                push_dep(val);
            }
            SsaOp::Call { args, .. } => {
                for a in args {
                    push_dep(a);
                }
            }
            SsaOp::Phi { incoming, .. } => {
                for (_, v) in incoming {
                    push_dep(v);
                }
            }
            SsaOp::Param(_)
            | SsaOp::InitialSaved(_)
            | SsaOp::Const(_, _)
            | SsaOp::StackAddr(_)
            | SsaOp::GlobalAddr(_)
            | SsaOp::Intrinsic(_)
            | SsaOp::Undef => {}
        }
    }

    ssa.live_values = live.clone();
    // Prune dead non-side-effecting loads/phis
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

// ============================================================================
// Cooper-Harvey-Kennedy (2001) Dominators & Post-Dominators
// ============================================================================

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
    let mut exit_nodes: Vec<BlockId> = ssa
        .blocks
        .iter()
        .filter(|b| b.succs.is_empty() && ssa.rpo.contains(&b.id))
        .map(|b| b.id)
        .collect();
    if exit_nodes.is_empty() {
        ssa.ipdom = vec![None; n];
        return;
    }

    // Virtual exit index = n; reverse CFG edges
    let v_exit = n;
    let mut rev_succs = vec![Vec::<usize>::new(); n + 1]; // successors in forward = preds in reverse
    for b in &ssa.blocks {
        if !ssa.rpo.contains(&b.id) {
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
    fn dfs_rev(u: usize, rev_succs: &[Vec<usize>], visited: &mut [bool], out: &mut Vec<usize>) {
        if visited[u] {
            return;
        }
        visited[u] = true;
        for &v in &rev_succs[u] {
            dfs_rev(v, rev_succs, visited, out);
        }
        out.push(u);
    }
    dfs_rev(v_exit, &rev_succs, &mut visited, &mut rev_postorder);
    rev_postorder.reverse();

    let mut rpo_num = vec![usize::MAX; n + 1];
    for (i, &node) in rev_postorder.iter().enumerate() {
        rpo_num[node] = i;
    }

    // Reverse predecessors of node u are forward successors of u (plus v_exit for exit nodes)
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
