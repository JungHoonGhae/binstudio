//! Structured C AST, precedence-aware printer, byte-stride pointer
//! normalization, cycle-safe Phi copies, and expression complexity bounding.

use std::collections::VecDeque;

use rustc_hash::{FxHashMap, FxHashSet};

use crate::DecompiledLine;

pub const MAX_EXPR_DEPTH: usize = 4;
pub const MAX_LINE_CHARS: usize = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CUnOp {
    Neg,
    BitNot,
    LogNot,
    Deref,
    AddrOf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CBinOp {
    Mul,
    Div,
    Mod,
    Add,
    Sub,
    Shl,
    Shr,
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
    Ne,
    BitAnd,
    BitXor,
    BitOr,
    LogAnd,
    LogOr,
}

impl CBinOp {
    #[inline]
    pub fn prec(self) -> u8 {
        match self {
            Self::Mul | Self::Div | Self::Mod => 12,
            Self::Add | Self::Sub => 11,
            Self::Shl | Self::Shr => 10,
            Self::Lt | Self::Le | Self::Gt | Self::Ge => 9,
            Self::Eq | Self::Ne => 8,
            Self::BitAnd => 7,
            Self::BitXor => 6,
            Self::BitOr => 5,
            Self::LogAnd => 4,
            Self::LogOr => 3,
        }
    }

    #[inline]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mul => "*",
            Self::Div => "/",
            Self::Mod => "%",
            Self::Add => "+",
            Self::Sub => "-",
            Self::Shl => "<<",
            Self::Shr => ">>",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::BitAnd => "&",
            Self::BitXor => "^",
            Self::BitOr => "|",
            Self::LogAnd => "&&",
            Self::LogOr => "||",
        }
    }

    #[inline]
    fn is_bitwise(self) -> bool {
        matches!(self, Self::BitAnd | Self::BitXor | Self::BitOr)
    }

    #[inline]
    fn is_shift(self) -> bool {
        matches!(self, Self::Shl | Self::Shr)
    }

    #[inline]
    pub(crate) fn is_cmp(self) -> bool {
        matches!(
            self,
            Self::Lt | Self::Le | Self::Gt | Self::Ge | Self::Eq | Self::Ne
        )
    }

    #[inline]
    fn invert_cmp(self) -> Option<Self> {
        Some(match self {
            Self::Eq => Self::Ne,
            Self::Ne => Self::Eq,
            Self::Lt => Self::Ge,
            Self::Ge => Self::Lt,
            Self::Le => Self::Gt,
            Self::Gt => Self::Le,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CExpr {
    Var(String),
    IntLit(i64),
    UintLit(u64),
    FloatLit(String),
    StrLit(String),
    Call {
        func: String,
        args: Vec<CExpr>,
    },
    /// A call through a function pointer. `target` is the called address as an expression: a
    /// register value, a function-pointer field, or a vtable slot.
    CallPtr {
        target: Box<CExpr>,
        args: Vec<CExpr>,
    },
    Index {
        base: Box<CExpr>,
        idx: Box<CExpr>,
    },
    Member {
        ptr: Box<CExpr>,
        field: String,
    },
    Unary {
        op: CUnOp,
        inner: Box<CExpr>,
    },
    Cast {
        c_type: String,
        inner: Box<CExpr>,
    },
    Binary {
        op: CBinOp,
        lhs: Box<CExpr>,
        rhs: Box<CExpr>,
    },
    Cond {
        cond: Box<CExpr>,
        t_val: Box<CExpr>,
        f_val: Box<CExpr>,
    },
}

impl CExpr {
    #[inline]
    pub fn prec(&self) -> u8 {
        match self {
            Self::Var(_)
            | Self::IntLit(_)
            | Self::UintLit(_)
            | Self::FloatLit(_)
            | Self::StrLit(_)
            | Self::Call { .. }
            | Self::CallPtr { .. }
            | Self::Index { .. }
            | Self::Member { .. } => 14,
            Self::Unary { .. } | Self::Cast { .. } => 13,
            Self::Binary { op, .. } => op.prec(),
            Self::Cond { .. } => 2,
        }
    }

    pub fn depth(&self) -> usize {
        match self {
            Self::Var(_)
            | Self::IntLit(_)
            | Self::UintLit(_)
            | Self::FloatLit(_)
            | Self::StrLit(_) => 1,
            Self::Call { args, .. } => 1 + args.iter().map(CExpr::depth).max().unwrap_or(0),
            Self::CallPtr { target, args } => {
                1 + args
                    .iter()
                    .map(CExpr::depth)
                    .fold(target.depth(), usize::max)
            }
            Self::Index { base, idx } => 1 + base.depth().max(idx.depth()),
            Self::Member { ptr, .. } => 1 + ptr.depth(),
            Self::Unary { inner, .. } | Self::Cast { inner, .. } => 1 + inner.depth(),
            Self::Binary { lhs, rhs, .. } => 1 + lhs.depth().max(rhs.depth()),
            Self::Cond { cond, t_val, f_val } => {
                1 + cond.depth().max(t_val.depth()).max(f_val.depth())
            }
        }
    }

    pub fn negate(self) -> Self {
        match self {
            Self::Unary {
                op: CUnOp::LogNot,
                inner,
            } => *inner,
            Self::Binary { op, lhs, rhs } if op.is_cmp() => Self::Binary {
                op: op.invert_cmp().expect("checked cmp"),
                lhs,
                rhs,
            },
            other => Self::Unary {
                op: CUnOp::LogNot,
                inner: Box::new(other),
            },
        }
    }

    pub fn collect_vars(&self, out: &mut FxHashSet<String>) {
        match self {
            Self::Var(name) => {
                out.insert(name.clone());
            }
            Self::Call { func, args } => {
                out.insert(func.clone());
                for a in args {
                    a.collect_vars(out);
                }
            }
            Self::CallPtr { target, args } => {
                target.collect_vars(out);
                for a in args {
                    a.collect_vars(out);
                }
            }
            Self::Index { base, idx } => {
                base.collect_vars(out);
                idx.collect_vars(out);
            }
            Self::Member { ptr, .. } => ptr.collect_vars(out),
            Self::Unary { inner, .. } | Self::Cast { inner, .. } => inner.collect_vars(out),
            Self::Binary { lhs, rhs, .. } => {
                lhs.collect_vars(out);
                rhs.collect_vars(out);
            }
            Self::Cond { cond, t_val, f_val } => {
                cond.collect_vars(out);
                t_val.collect_vars(out);
                f_val.collect_vars(out);
            }
            Self::IntLit(_) | Self::UintLit(_) | Self::FloatLit(_) | Self::StrLit(_) => {}
        }
    }

    pub fn substitute_var(&mut self, from: &str, to: &CExpr) {
        match self {
            Self::Var(name) if name == from => {
                *self = to.clone();
            }
            Self::Call { args, .. } => {
                for a in args {
                    a.substitute_var(from, to);
                }
            }
            Self::CallPtr { target, args } => {
                target.substitute_var(from, to);
                for a in args {
                    a.substitute_var(from, to);
                }
            }
            Self::Index { base, idx } => {
                base.substitute_var(from, to);
                idx.substitute_var(from, to);
            }
            Self::Member { ptr, .. } => ptr.substitute_var(from, to),
            Self::Unary { inner, .. } | Self::Cast { inner, .. } => {
                inner.substitute_var(from, to);
            }
            Self::Binary { lhs, rhs, .. } => {
                lhs.substitute_var(from, to);
                rhs.substitute_var(from, to);
            }
            Self::Cond { cond, t_val, f_val } => {
                cond.substitute_var(from, to);
                t_val.substitute_var(from, to);
                f_val.substitute_var(from, to);
            }
            _ => {}
        }
    }

    pub fn render(&self) -> String {
        match self {
            Self::Var(n) => n.clone(),
            Self::IntLit(v) => {
                if *v == i64::MIN {
                    "(-9223372036854775807LL - 1)".to_string()
                } else {
                    format!("{v}")
                }
            }
            Self::UintLit(v) => format!("{v}u"),
            Self::FloatLit(s) => s.clone(),
            Self::StrLit(s) => format!("\"{}\"", escape_c_string(s)),
            Self::Call { func, args } => {
                let rendered: Vec<String> = args.iter().map(CExpr::render).collect();
                format!("{func}({})", rendered.join(", "))
            }
            Self::CallPtr { target, args } => {
                let rendered: Vec<String> = args.iter().map(CExpr::render).collect();
                let ts = match &**target {
                    Self::Var(_)
                    | Self::Index { .. }
                    | Self::Member { .. }
                    | Self::Call { .. }
                    | Self::CallPtr { .. } => target.render(),
                    _ => format!("({})", target.render()),
                };
                format!("((int64_t (*)()){ts})({})", rendered.join(", "))
            }
            Self::Index { base, idx } => {
                let bs = match &**base {
                    Self::Var(_)
                    | Self::Index { .. }
                    | Self::Member { .. }
                    | Self::Call { .. }
                    | Self::CallPtr { .. } => base.render(),
                    _ => format!("({})", base.render()),
                };
                format!("{bs}[{}]", idx.render())
            }
            Self::Member { ptr, field } => {
                let ps = match &**ptr {
                    Self::Var(_) | Self::Index { .. } | Self::Member { .. } => ptr.render(),
                    _ => format!("({})", ptr.render()),
                };
                format!("{ps}->{field}")
            }
            Self::Unary { op, inner } => {
                let prefix = match op {
                    CUnOp::Neg => "-",
                    CUnOp::BitNot => "~",
                    CUnOp::LogNot => "!",
                    CUnOp::Deref => "*",
                    CUnOp::AddrOf => "&",
                };
                let need_paren = inner.prec() < self.prec()
                    || matches!(inner.as_ref(), Self::IntLit(v) if *v < 0)
                    || matches!(inner.as_ref(), Self::Unary { .. });
                if need_paren {
                    format!("{prefix}({})", inner.render())
                } else {
                    format!("{prefix}{}", inner.render())
                }
            }
            Self::Cast { c_type, inner } => {
                if inner.prec() < 13 {
                    format!("({c_type})({})", inner.render())
                } else {
                    format!("({c_type}){}", inner.render())
                }
            }
            Self::Binary { op, lhs, rhs } => {
                let p = op.prec();
                let need_l = lhs.prec() < p
                    || needs_clarifying_parens(*op, lhs)
                    || matches!(
                        (&**lhs, *op),
                        (
                            Self::Binary {
                                op: CBinOp::LogOr,
                                ..
                            },
                            CBinOp::LogAnd
                        )
                    );
                let need_r = rhs.prec() <= p || needs_clarifying_parens(*op, rhs);
                let ls = if need_l {
                    format!("({})", lhs.render())
                } else {
                    lhs.render()
                };
                let rs = if need_r {
                    format!("({})", rhs.render())
                } else {
                    rhs.render()
                };
                format!("{ls} {} {rs}", op.as_str())
            }
            Self::Cond { cond, t_val, f_val } => {
                let cs = if cond.prec() <= 2 {
                    format!("({})", cond.render())
                } else {
                    cond.render()
                };
                format!("{cs} ? {} : {}", t_val.render(), f_val.render())
            }
        }
    }
}

fn needs_clarifying_parens(parent: CBinOp, child: &CExpr) -> bool {
    if let CExpr::Binary { op: cop, .. } = child {
        if parent.is_bitwise()
            && (cop.is_cmp() || cop.is_shift() || matches!(cop, CBinOp::Add | CBinOp::Sub))
        {
            return true;
        }
        if matches!(parent, CBinOp::Add | CBinOp::Sub) && cop.is_bitwise() {
            return true;
        }
        if parent.is_shift() && (matches!(cop, CBinOp::Add | CBinOp::Sub) || cop.is_bitwise()) {
            return true;
        }
        if matches!(parent, CBinOp::LogAnd | CBinOp::LogOr) && *cop != parent && cop.prec() <= 4 {
            return true;
        }
    }
    false
}

#[derive(Clone, Debug)]
pub struct SwitchArm {
    pub cases: Vec<i64>,
    pub has_default: bool,
    pub body: Vec<CStmt>,
    pub rva: Option<u64>,
}

#[derive(Clone, Debug)]
pub enum CStmt {
    Label {
        name: String,
        rva: Option<u64>,
    },
    Goto {
        label: String,
        rva: Option<u64>,
    },
    Assign {
        lhs: CExpr,
        rhs: CExpr,
        rva: Option<u64>,
    },
    Expr {
        expr: CExpr,
        rva: Option<u64>,
    },
    If {
        cond: CExpr,
        then_body: Vec<CStmt>,
        else_body: Vec<CStmt>,
        rva: Option<u64>,
    },
    While {
        cond: CExpr,
        body: Vec<CStmt>,
        rva: Option<u64>,
    },
    DoWhile {
        body: Vec<CStmt>,
        cond: CExpr,
        rva: Option<u64>,
    },
    Switch {
        scrutinee: CExpr,
        arms: Vec<SwitchArm>,
        rva: Option<u64>,
    },
    Break {
        rva: Option<u64>,
    },
    Continue {
        rva: Option<u64>,
    },
    Return {
        expr: Option<CExpr>,
        rva: Option<u64>,
    },
    Comment {
        text: String,
        rva: Option<u64>,
    },
}

impl CStmt {
    pub fn substitute_var(&mut self, from: &str, to: &CExpr) {
        match self {
            Self::Assign { lhs, rhs, .. } => {
                lhs.substitute_var(from, to);
                rhs.substitute_var(from, to);
            }
            Self::Expr { expr, .. }
            | Self::Return {
                expr: Some(expr), ..
            } => {
                expr.substitute_var(from, to);
            }
            Self::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                cond.substitute_var(from, to);
                for s in then_body {
                    s.substitute_var(from, to);
                }
                for s in else_body {
                    s.substitute_var(from, to);
                }
            }
            Self::While { cond, body, .. } | Self::DoWhile { body, cond, .. } => {
                cond.substitute_var(from, to);
                for s in body {
                    s.substitute_var(from, to);
                }
            }
            Self::Switch {
                scrutinee, arms, ..
            } => {
                scrutinee.substitute_var(from, to);
                for arm in arms {
                    for s in &mut arm.body {
                        s.substitute_var(from, to);
                    }
                }
            }
            _ => {}
        }
    }
}

#[derive(Clone, Debug)]
pub struct LocalDecl {
    pub c_type: String,
    pub name: String,
    pub init: Option<String>,
    pub array_len: Option<usize>,
    pub rva: Option<u64>,
}

/// Emits parallel Phi copies in cycle-safe topological order (`O(M)`), breaking true
/// swap cycles via a fresh temporary variable declared in `temp_decls`.
pub fn emit_parallel_phi_copies(
    mut moves: Vec<(String, CExpr, String)>,
    rva: Option<u64>,
    temp_decls: &mut Vec<LocalDecl>,
    next_temp: &mut usize,
    out: &mut Vec<CStmt>,
) {
    moves.retain(|(dst, rhs, _)| !matches!(rhs, CExpr::Var(s) if s == dst));
    let m = moves.len();
    if m == 0 {
        return;
    }

    let mut rhs_vars: Vec<FxHashSet<String>> = Vec::with_capacity(m);
    let mut dst_to_indices: FxHashMap<String, Vec<usize>> = FxHashMap::default();
    let mut var_readers: FxHashMap<String, Vec<usize>> = FxHashMap::default();
    let mut other_read_count: FxHashMap<String, usize> = FxHashMap::default();

    for (i, (dst, rhs, _)) in moves.iter().enumerate() {
        dst_to_indices.entry(dst.clone()).or_default().push(i);
        let mut vars = FxHashSet::default();
        rhs.collect_vars(&mut vars);
        vars.remove(dst);
        for v in &vars {
            var_readers.entry(v.clone()).or_default().push(i);
            *other_read_count.entry(v.clone()).or_default() += 1;
        }
        rhs_vars.push(vars);
    }

    let mut slots: Vec<Option<(String, CExpr, String)>> = moves.into_iter().map(Some).collect();
    let mut in_ready = vec![false; m];
    let mut ready = VecDeque::new();
    for (i, slot) in slots.iter().enumerate() {
        let dst = &slot.as_ref().unwrap().0;
        if other_read_count.get(dst).copied().unwrap_or(0) == 0 {
            ready.push_back(i);
            in_ready[i] = true;
        }
    }

    let unblock_reads = |idx: usize,
                         rhs_vars: &[FxHashSet<String>],
                         other_read_count: &mut FxHashMap<String, usize>,
                         dst_to_indices: &FxHashMap<String, Vec<usize>>,
                         slots: &[Option<(String, CExpr, String)>],
                         in_ready: &mut [bool],
                         ready: &mut VecDeque<usize>| {
        for v in &rhs_vars[idx] {
            if let Some(cnt) = other_read_count.get_mut(v) {
                if *cnt > 0 {
                    *cnt -= 1;
                }
                if *cnt == 0
                    && let Some(cands) = dst_to_indices.get(v)
                {
                    for &k in cands {
                        if slots[k].is_some() && !in_ready[k] {
                            in_ready[k] = true;
                            ready.push_back(k);
                        }
                    }
                }
            }
        }
    };

    let mut remaining = m;
    let mut scan = 0usize;
    while remaining > 0 {
        if let Some(i) = ready.pop_front() {
            let Some((dst, rhs, _)) = slots[i].take() else {
                continue;
            };
            remaining -= 1;
            out.push(CStmt::Assign {
                lhs: CExpr::Var(dst),
                rhs,
                rva,
            });
            unblock_reads(
                i,
                &rhs_vars,
                &mut other_read_count,
                &dst_to_indices,
                &slots,
                &mut in_ready,
                &mut ready,
            );
            continue;
        }

        while scan < m && slots[scan].is_none() {
            scan += 1;
        }
        let i = scan;
        let (dst, rhs, ty) = slots[i].take().unwrap();
        remaining -= 1;

        let tmp_name = format!("phi_tmp_{}", *next_temp);
        *next_temp += 1;
        temp_decls.push(LocalDecl {
            c_type: ty,
            name: tmp_name.clone(),
            init: None,
            array_len: None,
            rva,
        });
        out.push(CStmt::Assign {
            lhs: CExpr::Var(tmp_name.clone()),
            rhs: CExpr::Var(dst.clone()),
            rva,
        });
        let repl = CExpr::Var(tmp_name);
        if let Some(readers) = var_readers.get(&dst) {
            for &j in readers {
                if j != i
                    && let Some((_, ref mut other_rhs, _)) = slots[j]
                {
                    other_rhs.substitute_var(&dst, &repl);
                    rhs_vars[j].remove(&dst);
                }
            }
        }
        other_read_count.insert(dst.clone(), 0);
        if let Some(cands) = dst_to_indices.get(&dst) {
            for &k in cands {
                if k != i && slots[k].is_some() && !in_ready[k] {
                    in_ready[k] = true;
                    ready.push_back(k);
                }
            }
        }
        out.push(CStmt::Assign {
            lhs: CExpr::Var(dst),
            rhs,
            rva,
        });
        unblock_reads(
            i,
            &rhs_vars,
            &mut other_read_count,
            &dst_to_indices,
            &slots,
            &mut in_ready,
            &mut ready,
        );
    }
}

/// Enforces `MAX_EXPR_DEPTH` and `MAX_LINE_CHARS` by hoisting deep/long compound
/// subexpressions into typed temporaries `t0`, `t1`, ... cleanly before each statement.
pub fn enforce_complexity_budgets_with_types(
    stmts: &mut Vec<CStmt>,
    indent: usize,
    temp_decls: &mut Vec<LocalDecl>,
    next_temp: &mut usize,
    var_types: &mut FxHashMap<String, String>,
) {
    let mut rewritten = Vec::with_capacity(stmts.len());
    for mut stmt in stmts.drain(..) {
        match &mut stmt {
            CStmt::If {
                cond,
                then_body,
                else_body,
                rva,
            } => {
                let mut pre = Vec::new();
                hoist_expr_if_needed(
                    cond,
                    indent * 4 + 6,
                    *rva,
                    temp_decls,
                    next_temp,
                    var_types,
                    &mut pre,
                );
                rewritten.extend(pre);
                enforce_complexity_budgets_with_types(
                    then_body,
                    indent + 1,
                    temp_decls,
                    next_temp,
                    var_types,
                );
                enforce_complexity_budgets_with_types(
                    else_body,
                    indent + 1,
                    temp_decls,
                    next_temp,
                    var_types,
                );
                rewritten.push(stmt);
            }
            CStmt::While { body, .. } | CStmt::DoWhile { body, .. } => {
                enforce_complexity_budgets_with_types(
                    body,
                    indent + 1,
                    temp_decls,
                    next_temp,
                    var_types,
                );
                rewritten.push(stmt);
            }
            CStmt::Switch {
                scrutinee,
                arms,
                rva,
            } => {
                let mut pre = Vec::new();
                hoist_expr_if_needed(
                    scrutinee,
                    indent * 4 + 10,
                    *rva,
                    temp_decls,
                    next_temp,
                    var_types,
                    &mut pre,
                );
                rewritten.extend(pre);
                for arm in arms {
                    enforce_complexity_budgets_with_types(
                        &mut arm.body,
                        indent + 2,
                        temp_decls,
                        next_temp,
                        var_types,
                    );
                }
                rewritten.push(stmt);
            }
            CStmt::Assign { lhs, rhs, rva } => {
                let mut pre = Vec::new();
                let prefix_len = indent * 4 + lhs.render().len() + 4;
                hoist_expr_if_needed(
                    rhs, prefix_len, *rva, temp_decls, next_temp, var_types, &mut pre,
                );
                rewritten.extend(pre);
                rewritten.push(stmt);
            }
            CStmt::Expr { expr, rva } => {
                let mut pre = Vec::new();
                hoist_expr_if_needed(
                    expr,
                    indent * 4 + 1,
                    *rva,
                    temp_decls,
                    next_temp,
                    var_types,
                    &mut pre,
                );
                rewritten.extend(pre);
                rewritten.push(stmt);
            }
            CStmt::Return {
                expr: Some(expr),
                rva,
            } => {
                let mut pre = Vec::new();
                hoist_expr_if_needed(
                    expr,
                    indent * 4 + 8,
                    *rva,
                    temp_decls,
                    next_temp,
                    var_types,
                    &mut pre,
                );
                rewritten.extend(pre);
                rewritten.push(stmt);
            }
            _ => rewritten.push(stmt),
        }
    }
    *stmts = rewritten;
}

fn hoist_expr_if_needed(
    expr: &mut CExpr,
    line_overhead: usize,
    rva: Option<u64>,
    temp_decls: &mut Vec<LocalDecl>,
    next_temp: &mut usize,
    var_types: &mut FxHashMap<String, String>,
    pre: &mut Vec<CStmt>,
) {
    for _ in 0..16 {
        let too_deep = expr.depth() > MAX_EXPR_DEPTH;
        let too_long = line_overhead + expr.render().len() > MAX_LINE_CHARS;
        if !too_deep && !too_long {
            break;
        }
        let Some(sub) = extract_longest_compound_child(expr, next_temp) else {
            break;
        };
        let (tmp_name, sub_expr) = sub;
        let ty = infer_temp_c_type(&sub_expr, var_types);
        // A later temporary computed from this one reads its type from here.
        var_types.insert(tmp_name.clone(), ty.clone());
        temp_decls.push(LocalDecl {
            c_type: ty,
            name: tmp_name.clone(),
            init: None,
            array_len: None,
            rva,
        });
        pre.push(CStmt::Assign {
            lhs: CExpr::Var(tmp_name),
            rhs: sub_expr,
            rva,
        });
    }
}

fn is_hoistable_compound(e: &CExpr) -> bool {
    matches!(
        e,
        CExpr::Binary { .. }
            | CExpr::Unary { .. }
            | CExpr::Call { .. }
            | CExpr::CallPtr { .. }
            | CExpr::Cond { .. }
            | CExpr::Cast { .. }
            | CExpr::Index { .. }
    ) && e.depth() >= 2
}

fn extract_longest_compound_child(
    expr: &mut CExpr,
    next_temp: &mut usize,
) -> Option<(String, CExpr)> {
    let mut best: Option<(Vec<usize>, usize)> = None;
    let mut path = Vec::new();
    collect_candidate_children(expr, &mut path, &mut best);
    let (best_path, _) = best?;
    let slot = get_child_mut_by_path(expr, &best_path)?;
    let tmp_name = format!("t{}", *next_temp);
    *next_temp += 1;
    let extracted = std::mem::replace(slot, CExpr::Var(tmp_name.clone()));
    Some((tmp_name, extracted))
}

fn collect_candidate_children(
    expr: &CExpr,
    path: &mut Vec<usize>,
    best: &mut Option<(Vec<usize>, usize)>,
) {
    let consider =
        |slot: &CExpr, child_path: Vec<usize>, best: &mut Option<(Vec<usize>, usize)>| {
            if is_hoistable_compound(slot) {
                let capped_bonus = usize::from(slot.depth() <= MAX_EXPR_DEPTH) * 1000;
                let score = capped_bonus + slot.depth() * 100 + slot.render().len();
                if best.as_ref().is_none_or(|(_, bs)| score > *bs) {
                    *best = Some((child_path, score));
                }
            }
        };

    let visit = |child: &CExpr,
                 idx: usize,
                 path: &mut Vec<usize>,
                 best: &mut Option<(Vec<usize>, usize)>| {
        path.push(idx);
        consider(child, path.clone(), best);
        collect_candidate_children(child, path, best);
        path.pop();
    };

    match expr {
        CExpr::Binary { lhs, rhs, .. } => {
            visit(lhs, 0, path, best);
            visit(rhs, 1, path, best);
        }
        CExpr::Unary { inner, .. } | CExpr::Cast { inner, .. } => {
            visit(inner, 0, path, best);
        }
        CExpr::Call { args, .. } | CExpr::CallPtr { args, .. } => {
            for (i, a) in args.iter().enumerate() {
                visit(a, i, path, best);
            }
        }
        CExpr::Cond { cond, t_val, f_val } => {
            visit(cond, 0, path, best);
            visit(t_val, 1, path, best);
            visit(f_val, 2, path, best);
        }
        CExpr::Index { base, idx } => {
            visit(idx, 1, path, best);
            visit(base, 0, path, best);
        }
        _ => {}
    }
}

fn get_child_mut_by_path<'a>(expr: &'a mut CExpr, path: &[usize]) -> Option<&'a mut CExpr> {
    let mut cur = expr;
    for &step in path {
        cur = match (cur, step) {
            (CExpr::Binary { lhs, .. }, 0) => lhs,
            (CExpr::Binary { rhs, .. }, 1) => rhs,
            (CExpr::Unary { inner, .. } | CExpr::Cast { inner, .. }, 0) => inner,
            (CExpr::Call { args, .. } | CExpr::CallPtr { args, .. }, i) => args.get_mut(i)?,
            (CExpr::Cond { cond, .. }, 0) => cond,
            (CExpr::Cond { t_val, .. }, 1) => t_val,
            (CExpr::Cond { f_val, .. }, 2) => f_val,
            (CExpr::Index { base, .. }, 0) => base,
            (CExpr::Index { idx, .. }, 1) => idx,
            _ => return None,
        };
    }
    Some(cur)
}

/// The C type a temporary needs to hold `e`. Each operand's type is inferred once, so the time is
/// linear in the size of `e`, which can be a deep tree (a chain of selects in an unrolled loop).
fn infer_temp_c_type(e: &CExpr, var_types: &FxHashMap<String, String>) -> String {
    let int64 = || "int64_t".to_string();
    // A pointer among `ptr_tys` makes a pointer; else `double` or `float` among `fp_tys` makes
    // that type.
    let ptr_or_fp = |ptr_tys: &[&String], fp_tys: &[&String]| -> Option<String> {
        ptr_tys
            .iter()
            .find(|ty| ty.ends_with('*'))
            .map(|ty| (*ty).clone())
            .or_else(|| {
                ["double", "float"]
                    .into_iter()
                    .find(|fp| fp_tys.iter().any(|ty| ty == fp))
                    .map(str::to_string)
            })
    };
    match e {
        CExpr::Var(name) => var_types.get(name).cloned().unwrap_or_else(int64),
        CExpr::FloatLit(s) => {
            if s.ends_with('f') {
                "float".to_string()
            } else {
                "double".to_string()
            }
        }
        CExpr::StrLit(_) => "const char *".to_string(),
        CExpr::Cast { c_type, .. } => c_type.clone(),
        CExpr::Binary { op, lhs, rhs } => {
            let lt = infer_temp_c_type(lhs, var_types);
            let rt = infer_temp_c_type(rhs, var_types);
            if let Some(ty) = int128_result_type(*op, &lt, &rt) {
                return ty;
            }
            match op {
                CBinOp::Add => ptr_or_fp(&[&lt, &rt], &[&lt, &rt]),
                CBinOp::Sub => ptr_or_fp(&[&lt], &[&lt, &rt]),
                CBinOp::Mul | CBinOp::Div => ptr_or_fp(&[], &[&lt, &rt]),
                _ => None,
            }
            .unwrap_or_else(int64)
        }
        CExpr::Cond { t_val, f_val, .. } => {
            let tt = infer_temp_c_type(t_val, var_types);
            let ft = infer_temp_c_type(f_val, var_types);
            ptr_or_fp(&[&tt, &ft], &[&tt, &ft]).unwrap_or_else(int64)
        }
        CExpr::Unary {
            op: CUnOp::Neg,
            inner,
        } => {
            let it = infer_temp_c_type(inner, var_types);
            if it == "float" || it == "double" {
                it
            } else {
                int64()
            }
        }
        CExpr::Unary {
            op: CUnOp::AddrOf, ..
        } => "void *".to_string(),
        _ => int64(),
    }
}

/// The type of `lhs op rhs`, of operand types `lt` and `rt`, when an operand is a 128-bit
/// integer, as in the product inside a high multiply: the usual arithmetic conversions make the
/// result that type (for a shift, the left operand's). A temporary declared narrower would drop
/// the high half.
fn int128_result_type(op: CBinOp, lt: &str, rt: &str) -> Option<String> {
    let is_int128 = |ty: &&str| ty.ends_with("__int128");
    match op {
        CBinOp::Shl | CBinOp::Shr => is_int128(&lt).then(|| lt.to_string()),
        CBinOp::Add
        | CBinOp::Sub
        | CBinOp::Mul
        | CBinOp::Div
        | CBinOp::Mod
        | CBinOp::BitAnd
        | CBinOp::BitOr
        | CBinOp::BitXor => [lt, rt]
            .into_iter()
            .filter(is_int128)
            .max_by_key(|ty| ty.starts_with("unsigned"))
            .map(str::to_string),
        _ => None,
    }
}

pub fn collect_referenced_labels(stmts: &[CStmt], out: &mut FxHashSet<String>) {
    for s in stmts {
        match s {
            CStmt::Goto { label, .. } => {
                out.insert(label.clone());
            }
            CStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_referenced_labels(then_body, out);
                collect_referenced_labels(else_body, out);
            }
            CStmt::While { body, .. } | CStmt::DoWhile { body, .. } => {
                collect_referenced_labels(body, out);
            }
            CStmt::Switch { arms, .. } => {
                for arm in arms {
                    collect_referenced_labels(&arm.body, out);
                }
            }
            _ => {}
        }
    }
}

pub fn collect_referenced_vars(stmts: &[CStmt], out: &mut FxHashSet<String>) {
    for s in stmts {
        match s {
            CStmt::Assign { lhs, rhs, .. } => {
                lhs.collect_vars(out);
                rhs.collect_vars(out);
            }
            CStmt::Expr { expr, .. }
            | CStmt::Return {
                expr: Some(expr), ..
            } => {
                expr.collect_vars(out);
            }
            CStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                cond.collect_vars(out);
                collect_referenced_vars(then_body, out);
                collect_referenced_vars(else_body, out);
            }
            CStmt::While { cond, body, .. } | CStmt::DoWhile { body, cond, .. } => {
                cond.collect_vars(out);
                collect_referenced_vars(body, out);
            }
            CStmt::Switch {
                scrutinee, arms, ..
            } => {
                scrutinee.collect_vars(out);
                for arm in arms {
                    collect_referenced_vars(&arm.body, out);
                }
            }
            _ => {}
        }
    }
}

/// Renders structured `CStmt`s into `DecompiledLine`s while honoring comment overlay hooks
/// and keeping every body line within `MAX_LINE_CHARS`.
pub fn render_stmts<F>(
    stmts: &[CStmt],
    indent: usize,
    needed_labels: &FxHashSet<String>,
    overlay_comment: &mut F,
    out: &mut Vec<DecompiledLine>,
) where
    F: FnMut(u64) -> Option<String>,
{
    let pad = "    ".repeat(indent);
    for stmt in stmts {
        match stmt {
            CStmt::Label { name, rva } => {
                if needed_labels.contains(name) {
                    out.push(DecompiledLine {
                        text: format!("{name}:"),
                        rva: *rva,
                    });
                }
            }
            CStmt::Goto { label, rva } => {
                push_commented_line(out, format!("{pad}goto {label};"), *rva, overlay_comment);
            }
            CStmt::Assign { lhs, rhs, rva } => {
                let text = format!("{pad}{} = {};", lhs.render(), rhs.render());
                push_commented_line(out, text, *rva, overlay_comment);
            }
            CStmt::Expr { expr, rva } => {
                let rendered = expr.render();
                let single = format!("{pad}{rendered};");
                if single.len() <= MAX_LINE_CHARS {
                    push_commented_line(out, single, *rva, overlay_comment);
                } else if let CExpr::Call { func, args } = expr
                    && args.len() > 1
                {
                    let inner_pad = "    ".repeat(indent + 1);
                    out.push(DecompiledLine {
                        text: format!("{pad}{func}("),
                        rva: *rva,
                    });
                    for (idx, arg) in args.iter().enumerate() {
                        let sep = if idx + 1 < args.len() { "," } else { "" };
                        out.push(DecompiledLine {
                            text: format!("{inner_pad}{}{sep}", arg.render()),
                            rva: *rva,
                        });
                    }
                    push_commented_line(out, format!("{pad});"), *rva, overlay_comment);
                } else {
                    push_commented_line(out, single, *rva, overlay_comment);
                }
            }
            CStmt::If {
                cond,
                then_body,
                else_body,
                rva,
            } => {
                push_commented_line(
                    out,
                    format!("{pad}if ({}) {{", cond.render()),
                    *rva,
                    overlay_comment,
                );
                render_stmts(then_body, indent + 1, needed_labels, overlay_comment, out);
                if else_body.is_empty() {
                    out.push(DecompiledLine {
                        text: format!("{pad}}}"),
                        rva: None,
                    });
                } else {
                    out.push(DecompiledLine {
                        text: format!("{pad}}} else {{"),
                        rva: None,
                    });
                    render_stmts(else_body, indent + 1, needed_labels, overlay_comment, out);
                    out.push(DecompiledLine {
                        text: format!("{pad}}}"),
                        rva: None,
                    });
                }
            }
            CStmt::While { cond, body, rva } => {
                push_commented_line(
                    out,
                    format!("{pad}while ({}) {{", cond.render()),
                    *rva,
                    overlay_comment,
                );
                render_stmts(body, indent + 1, needed_labels, overlay_comment, out);
                out.push(DecompiledLine {
                    text: format!("{pad}}}"),
                    rva: None,
                });
            }
            CStmt::DoWhile { body, cond, rva } => {
                push_commented_line(out, format!("{pad}do {{"), *rva, overlay_comment);
                render_stmts(body, indent + 1, needed_labels, overlay_comment, out);
                push_commented_line(
                    out,
                    format!("{pad}}} while ({});", cond.render()),
                    *rva,
                    overlay_comment,
                );
            }
            CStmt::Switch {
                scrutinee,
                arms,
                rva,
            } => {
                push_commented_line(
                    out,
                    format!("{pad}switch ({}) {{", scrutinee.render()),
                    *rva,
                    overlay_comment,
                );
                let arm_pad = "    ".repeat(indent + 1);
                for arm in arms {
                    for &cval in &arm.cases {
                        out.push(DecompiledLine {
                            text: format!("{arm_pad}case {cval}:"),
                            rva: arm.rva,
                        });
                    }
                    if arm.has_default {
                        out.push(DecompiledLine {
                            text: format!("{arm_pad}default:"),
                            rva: arm.rva,
                        });
                    }
                    render_stmts(&arm.body, indent + 2, needed_labels, overlay_comment, out);
                }
                out.push(DecompiledLine {
                    text: format!("{pad}}}"),
                    rva: None,
                });
            }
            CStmt::Break { rva } => {
                push_commented_line(out, format!("{pad}break;"), *rva, overlay_comment);
            }
            CStmt::Continue { rva } => {
                push_commented_line(out, format!("{pad}continue;"), *rva, overlay_comment);
            }
            CStmt::Return { expr, rva } => {
                let text = match expr {
                    Some(e) => format!("{pad}return {};", e.render()),
                    None => format!("{pad}return;"),
                };
                push_commented_line(out, text, *rva, overlay_comment);
            }
            CStmt::Comment { text, rva } => {
                push_commented_line(out, format!("{pad}{text}"), *rva, overlay_comment);
            }
        }
    }
}

fn push_commented_line<F>(
    out: &mut Vec<DecompiledLine>,
    mut text: String,
    rva: Option<u64>,
    overlay_comment: &mut F,
) where
    F: FnMut(u64) -> Option<String>,
{
    if let Some(va) = rva
        && let Some(cmt) = overlay_comment(va)
    {
        text.push_str(&format!(" // {cmt}"));
    }
    out.push(DecompiledLine { text, rva });
}

/// Checks if a map already contains a key when formatting strings; escapes C string literals.
pub fn escape_c_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c if c.is_control() => {
                use std::fmt::Write;
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A chain of selects, as an unrolled loop of `csel` makes, gets the type of its operands in
    /// time linear in its depth. Inferring each operand twice per level made it exponential.
    #[test]
    fn test_temp_type_of_deep_select_chain_is_linear() {
        let mut var_types = FxHashMap::default();
        var_types.insert("p".to_string(), "uint8_t *".to_string());
        var_types.insert("x".to_string(), "double".to_string());
        let mut ptr_chain = CExpr::Var("p".into());
        let mut fp_chain = CExpr::Var("x".into());
        for i in 0..64 {
            let cond = Box::new(CExpr::Var(format!("c{i}")));
            ptr_chain = CExpr::Cond {
                cond: cond.clone(),
                t_val: Box::new(ptr_chain),
                f_val: Box::new(CExpr::IntLit(0)),
            };
            fp_chain = CExpr::Binary {
                op: CBinOp::Add,
                lhs: Box::new(CExpr::Cond {
                    cond,
                    t_val: Box::new(fp_chain),
                    f_val: Box::new(CExpr::Var(format!("y{i}"))),
                }),
                rhs: Box::new(CExpr::IntLit(1)),
            };
        }
        assert_eq!(infer_temp_c_type(&ptr_chain, &var_types), "uint8_t *");
        assert_eq!(infer_temp_c_type(&fp_chain, &var_types), "double");
    }

    #[test]
    fn test_parallel_phi_copy_cycle_uses_tmp() {
        let mut decls = Vec::new();
        let mut next_t = 0;
        let mut out = Vec::new();
        emit_parallel_phi_copies(
            vec![
                ("v0".into(), CExpr::Var("v1".into()), "int32_t".into()),
                ("v1".into(), CExpr::Var("v0".into()), "int32_t".into()),
            ],
            Some(0x1000),
            &mut decls,
            &mut next_t,
            &mut out,
        );
        assert_eq!(decls.len(), 1);
        assert_eq!(decls[0].name, "phi_tmp_0");
        assert_eq!(out.len(), 3);
    }

    #[test]
    fn test_complexity_budget_hoists_deep_and_long_exprs() {
        let mut deep = CExpr::Var("arg0".into());
        for i in 0..8 {
            deep = CExpr::Binary {
                op: CBinOp::Add,
                lhs: Box::new(deep),
                rhs: Box::new(CExpr::Binary {
                    op: CBinOp::Mul,
                    lhs: Box::new(CExpr::Var(format!("very_long_variable_{i}"))),
                    rhs: Box::new(CExpr::IntLit(3)),
                }),
            };
        }
        let mut stmts = vec![CStmt::Assign {
            lhs: CExpr::Var("result".into()),
            rhs: deep,
            rva: Some(0x1000),
        }];
        let mut decls = Vec::new();
        let mut next_t = 0;
        enforce_complexity_budgets_with_types(
            &mut stmts,
            1,
            &mut decls,
            &mut next_t,
            &mut FxHashMap::default(),
        );
        assert!(
            !decls.is_empty(),
            "must hoist oversized expression into t0.."
        );
        let mut lines = Vec::new();
        render_stmts(&stmts, 1, &FxHashSet::default(), &mut |_| None, &mut lines);
        for line in &lines {
            assert!(
                line.text.len() <= MAX_LINE_CHARS,
                "rendered line exceeded {MAX_LINE_CHARS} chars ({}): {}",
                line.text.len(),
                line.text
            );
        }
    }
}
