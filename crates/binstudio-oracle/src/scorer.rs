//! Automated regression scorer, C syntax/AST checker (`clang -fsyntax-only`),
//! and `oracle-report.v1.json` generator + baseline comparator.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use binstudio_decompile::{DecompiledFunction, decompile_function, recover_function_cfg};
use binstudio_ir::{SsaFunc, SsaOp, Terminator, build_ssa_function};
use binstudio_loader::{BinaryIndex, FuncId, LoadOptions, XrefKind};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ground_truth::{
    BinaryGroundTruth, BranchSignKind, CorpusManifest, CorpusTarget, FuncGroundTruth,
    count_ast_gotos_and_decisions, find_clang_binary,
};
use crate::{
    OptLevel, OracleError, OracleGateFailure, OracleGateThresholds, OracleMetrics,
    SCHEMA_VERSION_V1, count_placeholders, evaluate_gates,
};

/// Single worst-performing function entry emitted in `oracle-report.v1.json`
/// for AI convergence hill-climbing.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WorstFunctionReport {
    pub binary: String,
    pub target: CorpusTarget,
    pub opt_level: OptLevel,
    pub func: String,
    pub addr: String,
    pub spurious_gotos: usize,
    pub missing_blocks: usize,
    pub missing_edges: usize,
    pub abi_ok: bool,
    pub c_syntax_ok: bool,
    pub placeholders: usize,
    pub cyclomatic_ratio: f64,
    pub reason: String,
    pub detail: Option<String>,
}

/// Regression detected by `binstudio-oracle compare`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RegressionEntry {
    pub opt_level: OptLevel,
    pub metric: String,
    pub baseline: f64,
    pub current: f64,
    pub max_allowed_drop: f64,
}

/// Per-binary summary inside [`CorpusOracleReportV1`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BinaryReportSummary {
    pub id: String,
    pub target: CorpusTarget,
    pub opt_level: OptLevel,
    pub stripped_sha256: String,
    pub gt_functions: usize,
    pub recovered_functions: usize,
    pub matched_functions: usize,
    pub metrics: OracleMetrics,
}

/// Per-optimization-level aggregates (`O0`, `O2`) inside [`OracleAggregates`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OptLevelAggregates {
    #[serde(rename = "O0")]
    pub o0: OracleMetrics,
    #[serde(rename = "O2")]
    pub o2: OracleMetrics,
}

/// Corpus-wide aggregates inside [`CorpusOracleReportV1`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OracleAggregates {
    pub total_binaries: usize,
    pub total_functions: usize,
    pub by_opt_level: OptLevelAggregates,
    pub by_target: FxHashMap<String, OracleMetrics>,
}

/// Full `oracle-report.v1` JSON report across `-O0` and `-O2` corpus binaries.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CorpusOracleReportV1 {
    pub schema_version: String,
    pub commit: String,
    pub timestamp_utc: String,
    pub host_arch: String,
    pub passed: bool,
    pub aggregates: OracleAggregates,
    pub failures_o0: Vec<OracleGateFailure>,
    pub failures_o2: Vec<OracleGateFailure>,
    pub regressions: Vec<RegressionEntry>,
    pub worst_functions: Vec<WorstFunctionReport>,
    pub binaries: Vec<BinaryReportSummary>,
}

struct BinaryEvalAccum {
    summary: BinaryReportSummary,
    fn_boundary_tp: usize,
    fn_boundary_fp: usize,
    fn_boundary_fn: usize,
    blk_hit: usize,
    blk_total: usize,
    edge_hit: usize,
    edge_total: usize,
    cg_tp: usize,
    cg_fp: usize,
    cg_fn: usize,
    abi_hit: usize,
    abi_total: usize,
    br_hit: usize,
    br_total: usize,
    spurious_goto_sum: usize,
    spurious_goto_fns: usize,
    cyclomatic_ratios: Vec<f64>,
    syntax_ok: usize,
    syntax_total: usize,
    placeholders: usize,
    worst: Vec<WorstFunctionReport>,
}

/// Evaluates an entire oracle corpus manifest against stripped binaries and v0.1 gates.
pub fn run_corpus_oracle(manifest_path: &Path) -> Result<CorpusOracleReportV1, OracleError> {
    let manifest_bytes = std::fs::read(manifest_path)
        .map_err(|e| OracleError::Io(manifest_path.to_path_buf(), e))?;
    let manifest: CorpusManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| OracleError::BuildFailed(format!("parse manifest: {e}")))?;

    let clang = find_clang_binary();
    let evals: Vec<Result<BinaryEvalAccum, OracleError>> = manifest
        .entries
        .par_iter()
        .map(|entry| evaluate_manifest_entry(entry, &clang))
        .collect();

    let mut accums = Vec::with_capacity(evals.len());
    for res in evals {
        accums.push(res?);
    }

    let mut o0_list = Vec::new();
    let mut o2_list = Vec::new();
    let mut by_target_map: FxHashMap<String, Vec<&BinaryEvalAccum>> = FxHashMap::default();
    let mut summaries = Vec::with_capacity(accums.len());
    let mut all_worst = Vec::new();
    let mut total_functions = 0usize;

    for a in &accums {
        summaries.push(a.summary.clone());
        total_functions += a.summary.gt_functions;
        all_worst.extend(a.worst.clone());
        match a.summary.opt_level {
            OptLevel::O0 => o0_list.push(a),
            OptLevel::O2 => o2_list.push(a),
        }
        let key = format!("{}_{:?}", a.summary.target.as_str(), a.summary.opt_level);
        by_target_map.entry(key).or_default().push(a);
    }

    let o0_metrics = aggregate_metrics(&o0_list);
    let o2_metrics = aggregate_metrics(&o2_list);
    let mut by_target = FxHashMap::default();
    for (k, list) in by_target_map {
        by_target.insert(k, aggregate_metrics(&list));
    }

    let failures_o0 = if o0_list.is_empty() {
        Vec::new()
    } else {
        evaluate_gates(
            &o0_metrics,
            &OracleGateThresholds::for_opt_level(OptLevel::O0),
        )
    };
    let failures_o2 = if o2_list.is_empty() {
        Vec::new()
    } else {
        evaluate_gates(
            &o2_metrics,
            &OracleGateThresholds::for_opt_level(OptLevel::O2),
        )
    };

    all_worst.sort_by(|a, b| {
        worst_severity(b)
            .partial_cmp(&worst_severity(a))
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.binary.cmp(&b.binary))
            .then_with(|| a.func.cmp(&b.func))
    });
    all_worst.truncate(25);

    let passed = failures_o0.is_empty() && failures_o2.is_empty();

    Ok(CorpusOracleReportV1 {
        schema_version: SCHEMA_VERSION_V1.to_string(),
        commit: git_short_commit(),
        timestamp_utc: utc_timestamp_iso8601(),
        host_arch: format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
        passed,
        aggregates: OracleAggregates {
            total_binaries: summaries.len(),
            total_functions,
            by_opt_level: OptLevelAggregates {
                o0: o0_metrics,
                o2: o2_metrics,
            },
            by_target,
        },
        failures_o0,
        failures_o2,
        regressions: Vec::new(),
        worst_functions: all_worst,
        binaries: summaries,
    })
}

fn worst_severity(w: &WorstFunctionReport) -> f64 {
    let mut s = 0.0;
    if !w.c_syntax_ok {
        s += 1000.0;
    }
    s += (w.placeholders as f64) * 500.0;
    s += (w.missing_blocks as f64) * 50.0;
    s += (w.missing_edges as f64) * 20.0;
    if !w.abi_ok {
        s += 15.0;
    }
    s += (w.spurious_gotos as f64) * 10.0;
    if w.cyclomatic_ratio > 1.35 || w.cyclomatic_ratio < 0.85 {
        s += 5.0 + (w.cyclomatic_ratio - 1.0).abs();
    }
    s
}

fn evaluate_manifest_entry(
    entry: &crate::ground_truth::CorpusManifestEntry,
    clang: &str,
) -> Result<BinaryEvalAccum, OracleError> {
    let gt_bytes = std::fs::read(&entry.ground_truth_path)
        .map_err(|e| OracleError::Io(entry.ground_truth_path.clone().into(), e))?;
    let gt: BinaryGroundTruth = serde_json::from_slice(&gt_bytes)
        .map_err(|e| OracleError::BuildFailed(format!("parse gt {}: {e}", entry.id)))?;

    let stripped_path = Path::new(&gt.stripped_path);
    let index = BinaryIndex::open(stripped_path, &LoadOptions::default())?;

    let min_gt_start = gt.functions.iter().map(|f| f.start_va).min().unwrap_or(0);
    let max_gt_end = gt.functions.iter().map(|f| f.end_va).max().unwrap_or(0);

    // Map ground-truth start_va -> FuncGroundTruth.
    let mut gt_by_va: FxHashMap<u64, &FuncGroundTruth> = FxHashMap::default();
    for f in &gt.functions {
        gt_by_va.insert(f.start_va, f);
    }

    // Also store next GT function start VA so we verify end_va doesn't swallow the next function.
    let mut next_gt_start_by_va: FxHashMap<u64, u64> = FxHashMap::default();
    for pair in gt.functions.windows(2) {
        next_gt_start_by_va.insert(pair[0].start_va, pair[1].start_va);
    }

    let non_corpus: FxHashSet<u64> = gt.non_corpus_sym_vas.iter().copied().collect();
    let mut recovered_in_span: Vec<(FuncId, u64, u64)> = Vec::new();
    for (i, rec) in index.functions.iter().enumerate() {
        if rec.start_va >= min_gt_start
            && rec.start_va < max_gt_end
            && !non_corpus.contains(&rec.start_va)
        {
            recovered_in_span.push((i as FuncId, rec.start_va, rec.end_va));
        }
    }

    let mut matched: Vec<(&FuncGroundTruth, FuncId)> = Vec::new();
    let mut fn_boundary_tp = 0usize;
    let mut fn_boundary_fp = 0usize;
    let mut matched_gt_vas = FxHashSet::default();

    for &(fid, rec_start, rec_end) in &recovered_in_span {
        if let Some(&gt_fn) = gt_by_va.get(&rec_start) {
            matched_gt_vas.insert(rec_start);
            matched.push((gt_fn, fid));
            let next_start = next_gt_start_by_va
                .get(&gt_fn.start_va)
                .copied()
                .unwrap_or(gt_fn.end_va + 32);
            let max_allowed_end = next_start.max(gt_fn.end_va + 32);
            if rec_end >= gt_fn.end_va && rec_end <= max_allowed_end {
                fn_boundary_tp += 1;
            } else {
                fn_boundary_fp += 1;
            }
        } else {
            fn_boundary_fp += 1;
        }
    }
    let fn_boundary_fn = gt
        .functions
        .iter()
        .filter(|f| !matched_gt_vas.contains(&f.start_va))
        .count();

    // Decompile matched functions once so we can inspect signatures, syntax, AST, CFG, SSA.
    struct DecData {
        gt_idx: usize,
        fid: FuncId,
        dec: DecompiledFunction,
        ssa: SsaFunc,
        block_vas: FxHashSet<u64>,
        edge_vas: FxHashSet<(u64, u64)>,
    }

    let mut dec_items: Vec<DecData> = Vec::with_capacity(matched.len());
    for (gt_idx, &(gt_fn, fid)) in matched.iter().enumerate() {
        let dec = decompile_function(&index, fid)?;
        let ssa = build_ssa_function(&index, fid).ok_or_else(|| {
            OracleError::BuildFailed(format!(
                "missing SSA for {}@0x{:x}",
                gt_fn.name, gt_fn.start_va
            ))
        })?;
        let cfg = recover_function_cfg(&index, fid)?;
        let mut id_to_va: FxHashMap<u32, u64> = FxHashMap::default();
        let mut block_vas = FxHashSet::default();
        for b in &cfg.blocks {
            id_to_va.insert(b.id, b.start_va);
            block_vas.insert(b.start_va);
        }
        let mut edge_vas = FxHashSet::default();
        for e in &cfg.edges {
            if let (Some(&u), Some(&v)) = (id_to_va.get(&e.from), id_to_va.get(&e.to)) {
                edge_vas.insert((u, v));
            }
        }
        dec_items.push(DecData {
            gt_idx,
            fid,
            dec,
            ssa,
            block_vas,
            edge_vas,
        });
    }

    // Build shared forward declarations for sibling recovered functions in this binary.
    let mut sibling_sigs: Vec<(String, String)> = Vec::with_capacity(dec_items.len());
    for item in &dec_items {
        let ret_ty = extract_return_type(&item.dec.signature, &item.dec.name);
        let safe_ret = if ret_ty.contains("struct ") {
            "void *".to_string()
        } else {
            ret_ty
        };
        sibling_sigs.push((item.dec.name.clone(), safe_ret));
    }
    // Also map stripped call targets to GT names so callgraph checks exact callees.
    let mut worst = Vec::new();
    for gt_fn in &gt.functions {
        if !matched_gt_vas.contains(&gt_fn.start_va) {
            worst.push(WorstFunctionReport {
                binary: gt.id.clone(),
                target: gt.target,
                opt_level: gt.opt_level,
                func: gt_fn.name.clone(),
                addr: format!("{:#x}", gt_fn.start_va),
                spurious_gotos: 0,
                missing_blocks: gt_fn.ref_block_vas.len(),
                missing_edges: gt_fn.ref_edges.len(),
                abi_ok: false,
                c_syntax_ok: true,
                placeholders: 0,
                cyclomatic_ratio: 0.0,
                reason: "missing_function_boundary".to_string(),
                detail: Some("stripped function entry not discovered in BinaryIndex".to_string()),
            });
        }
    }

    let mut blk_hit = 0usize;
    let mut blk_total = 0usize;
    let mut edge_hit = 0usize;
    let mut edge_total = 0usize;
    let mut abi_hit = 0usize;
    let mut abi_total = 0usize;
    let mut br_hit = 0usize;
    let mut br_total = 0usize;
    let mut spurious_goto_sum = 0usize;
    let mut spurious_goto_fns = 0usize;
    let mut cyclomatic_ratios = Vec::new();
    let mut syntax_ok = 0usize;
    let mut syntax_total = 0usize;
    let mut placeholders_total = 0usize;

    let mut gt_cg_edges: FxHashSet<(u64, u64)> = FxHashSet::default();
    let mut rec_cg_edges: FxHashSet<(u64, u64)> = FxHashSet::default();

    for item in &dec_items {
        let gt_fn = matched[item.gt_idx].0;

        // 1. CFG blocks & edges
        let miss_blocks = gt_fn
            .ref_block_vas
            .iter()
            .filter(|va| !item.block_vas.contains(va))
            .count();
        blk_hit += gt_fn.ref_block_vas.len() - miss_blocks;
        blk_total += gt_fn.ref_block_vas.len();

        let miss_edges = gt_fn
            .ref_edges
            .iter()
            .filter(|e| !item.edge_vas.contains(e))
            .count();
        edge_hit += gt_fn.ref_edges.len() - miss_edges;
        edge_total += gt_fn.ref_edges.len();

        // 2. Callgraph edges
        for c in &gt_fn.ref_calls {
            gt_cg_edges.insert((gt_fn.start_va, c.callee_va));
        }
        for x in index.scan_function_xrefs(item.fid) {
            if x.kind() == Some(XrefKind::Call) {
                rec_cg_edges.insert((gt_fn.start_va, x.to_va));
            }
        }

        // 3. ABI arity & void/non-void return
        let rec_arity = item
            .dec
            .vars
            .iter()
            .filter(|v| v.id.starts_with("arg"))
            .count();
        let rec_void = item.dec.signature.trim_start().starts_with("void ");
        let abi_ok = rec_arity == gt_fn.param_count && rec_void == gt_fn.returns_void;
        if abi_ok {
            abi_hit += 1;
        }
        abi_total += 1;

        // 4. Branch condition signedness & width
        let (b_hit, b_tot) = score_branch_conditions(&item.ssa, gt_fn);
        br_hit += b_hit;
        br_total += b_tot;

        // 5. Placeholders
        let ph = count_oracle_placeholders(&item.dec.c_code);
        placeholders_total += ph;

        // 6. C syntax check + Clang AST decomp goto/cyclomatic extraction
        let preamble = build_c_preamble(&item.dec.name, &sibling_sigs, &item.dec.c_code);
        let (c_syntax_ok, g_decomp, m_decomp, clang_err) =
            check_c_syntax_and_ast(clang, &preamble, &item.dec.c_code, &item.dec.name)?;
        if c_syntax_ok {
            syntax_ok += 1;
        }
        syntax_total += 1;

        let spurious = g_decomp.saturating_sub(gt_fn.source_gotos);
        spurious_goto_sum += spurious;
        spurious_goto_fns += 1;

        let cyc_ratio = if c_syntax_ok {
            (m_decomp as f64) / (gt_fn.source_cyclomatic.max(1) as f64)
        } else {
            1.0
        };
        if c_syntax_ok {
            cyclomatic_ratios.push(cyc_ratio);
        }

        if !c_syntax_ok
            || ph > 0
            || miss_blocks > 0
            || miss_edges > 0
            || !abi_ok
            || b_hit < b_tot
            || spurious > 0
            || cyc_ratio > 1.35
        {
            let reason = if !c_syntax_ok {
                "c_syntax_error"
            } else if ph > 0 {
                "placeholder_token"
            } else if miss_blocks > 0 || miss_edges > 0 {
                "missing_cfg_blocks_or_edges"
            } else if !abi_ok {
                "abi_arity_or_return_mismatch"
            } else if b_hit < b_tot {
                "branch_cond_mismatch"
            } else if spurious > 0 {
                "spurious_goto"
            } else {
                "high_cyclomatic_ratio"
            };
            let detail = clang_err.or_else(|| {
                (!abi_ok).then(|| {
                    format!(
                        "rec(arity={rec_arity}, void={rec_void}, sig={}) vs gt(arity={}, void={})",
                        item.dec.signature, gt_fn.param_count, gt_fn.returns_void
                    )
                })
            });
            worst.push(WorstFunctionReport {
                binary: gt.id.clone(),
                target: gt.target,
                opt_level: gt.opt_level,
                func: gt_fn.name.clone(),
                addr: format!("{:#x}", gt_fn.start_va),
                spurious_gotos: spurious,
                missing_blocks: miss_blocks,
                missing_edges: miss_edges,
                abi_ok,
                c_syntax_ok,
                placeholders: ph,
                cyclomatic_ratio: cyc_ratio,
                reason: reason.to_string(),
                detail,
            });
        }
    }

    let cg_tp = gt_cg_edges.intersection(&rec_cg_edges).count();
    let cg_fp = rec_cg_edges.difference(&gt_cg_edges).count();
    let cg_fn = gt_cg_edges.difference(&rec_cg_edges).count();

    let metrics = OracleMetrics {
        func_boundary_f1: f1_score(fn_boundary_tp, fn_boundary_fp, fn_boundary_fn),
        cfg_block_recall: ratio_or_one(blk_hit, blk_total),
        cfg_edge_recall: ratio_or_one(edge_hit, edge_total),
        callgraph_edge_f1: f1_score(cg_tp, cg_fp, cg_fn),
        abi_arity_accuracy: ratio_or_one(abi_hit, abi_total),
        branch_cond_accuracy: ratio_or_one(br_hit, br_total),
        spurious_goto_per_fn: if spurious_goto_fns == 0 {
            0.0
        } else {
            (spurious_goto_sum as f64) / (spurious_goto_fns as f64)
        },
        cyclomatic_ratio_median: median_f64(&cyclomatic_ratios),
        c_syntax_validity_rate: ratio_or_one(syntax_ok, syntax_total),
        placeholder_failures: placeholders_total,
    };

    let summary = BinaryReportSummary {
        id: gt.id,
        target: gt.target,
        opt_level: gt.opt_level,
        stripped_sha256: gt.stripped_sha256,
        gt_functions: gt.functions.len(),
        recovered_functions: recovered_in_span.len(),
        matched_functions: matched.len(),
        metrics,
    };

    Ok(BinaryEvalAccum {
        summary,
        fn_boundary_tp,
        fn_boundary_fp,
        fn_boundary_fn,
        blk_hit,
        blk_total,
        edge_hit,
        edge_total,
        cg_tp,
        cg_fp,
        cg_fn,
        abi_hit,
        abi_total,
        br_hit,
        br_total,
        spurious_goto_sum,
        spurious_goto_fns,
        cyclomatic_ratios,
        syntax_ok,
        syntax_total,
        placeholders: placeholders_total,
        worst,
    })
}

fn aggregate_metrics(items: &[&BinaryEvalAccum]) -> OracleMetrics {
    if items.is_empty() {
        return OracleMetrics::default();
    }
    let mut fn_tp = 0usize;
    let mut fn_fp = 0usize;
    let mut fn_fn = 0usize;
    let mut blk_hit = 0usize;
    let mut blk_tot = 0usize;
    let mut edge_hit = 0usize;
    let mut edge_tot = 0usize;
    let mut cg_tp = 0usize;
    let mut cg_fp = 0usize;
    let mut cg_fn = 0usize;
    let mut abi_hit = 0usize;
    let mut abi_tot = 0usize;
    let mut br_hit = 0usize;
    let mut br_tot = 0usize;
    let mut sg_sum = 0usize;
    let mut sg_fns = 0usize;
    let mut cyc = Vec::new();
    let mut syn_ok = 0usize;
    let mut syn_tot = 0usize;
    let mut ph = 0usize;

    for it in items {
        fn_tp += it.fn_boundary_tp;
        fn_fp += it.fn_boundary_fp;
        fn_fn += it.fn_boundary_fn;
        blk_hit += it.blk_hit;
        blk_tot += it.blk_total;
        edge_hit += it.edge_hit;
        edge_tot += it.edge_total;
        cg_tp += it.cg_tp;
        cg_fp += it.cg_fp;
        cg_fn += it.cg_fn;
        abi_hit += it.abi_hit;
        abi_tot += it.abi_total;
        br_hit += it.br_hit;
        br_tot += it.br_total;
        sg_sum += it.spurious_goto_sum;
        sg_fns += it.spurious_goto_fns;
        cyc.extend_from_slice(&it.cyclomatic_ratios);
        syn_ok += it.syntax_ok;
        syn_tot += it.syntax_total;
        ph += it.placeholders;
    }

    OracleMetrics {
        func_boundary_f1: f1_score(fn_tp, fn_fp, fn_fn),
        cfg_block_recall: ratio_or_one(blk_hit, blk_tot),
        cfg_edge_recall: ratio_or_one(edge_hit, edge_tot),
        callgraph_edge_f1: f1_score(cg_tp, cg_fp, cg_fn),
        abi_arity_accuracy: ratio_or_one(abi_hit, abi_tot),
        branch_cond_accuracy: ratio_or_one(br_hit, br_tot),
        spurious_goto_per_fn: if sg_fns == 0 {
            0.0
        } else {
            (sg_sum as f64) / (sg_fns as f64)
        },
        cyclomatic_ratio_median: median_f64(&cyc),
        c_syntax_validity_rate: ratio_or_one(syn_ok, syn_tot),
        placeholder_failures: ph,
    }
}

fn score_branch_conditions(ssa: &SsaFunc, gt_fn: &FuncGroundTruth) -> (usize, usize) {
    if gt_fn.ref_branches.is_empty() {
        return (0, 0);
    }

    let reachable: FxHashSet<u32> = ssa.rpo.iter().map(|b| b.0).collect();
    let mut ssa_branches: Vec<(u64, u64, BranchSignKind, u32)> = Vec::new();
    let mut switch_ranges: Vec<(u64, u64)> = Vec::new();

    for bb in &ssa.blocks {
        if !reachable.contains(&bb.id.0) {
            continue;
        }
        match &bb.term {
            Terminator::Branch { cond, .. } => {
                let c_id = ssa.resolve(*cond);
                let vd = &ssa.values[c_id.0 as usize];
                if let SsaOp::Cmp { pred, width, .. } = vd.op {
                    let sign = if pred.is_signed() {
                        BranchSignKind::Signed
                    } else if pred.is_unsigned() {
                        BranchSignKind::Unsigned
                    } else {
                        BranchSignKind::Equality
                    };
                    ssa_branches.push((bb.start_va, bb.end_va, sign, width.bits()));
                }
            }
            Terminator::Switch { .. } => {
                switch_ranges.push((bb.start_va, bb.end_va));
            }
            _ => {}
        }
    }

    let mut hits = 0usize;
    let mut total = 0usize;
    for rb in &gt_fn.ref_branches {
        // If a guard `cmp; ja default` was absorbed into a jump-table Switch block, skip guard penalty.
        if switch_ranges
            .iter()
            .any(|&(s, e)| rb.branch_va >= s && rb.branch_va < e)
        {
            continue;
        }
        total += 1;
        if let Some(&(_, _, ssa_sign, ssa_w)) = ssa_branches
            .iter()
            .find(|&&(s, e, _, _)| rb.branch_va >= s && rb.branch_va < e)
        {
            let sign_ok = ssa_sign == rb.kind;
            let width_ok = match rb.kind {
                BranchSignKind::Equality => {
                    ssa_w == rb.width_bits || (rb.width_bits < 32 && ssa_w <= 32)
                }
                BranchSignKind::Signed | BranchSignKind::Unsigned => ssa_w == rb.width_bits,
            };
            if sign_ok && width_ok {
                hits += 1;
            }
        }
    }

    (hits, total)
}

fn count_oracle_placeholders(c_code: &str) -> usize {
    let base = count_placeholders(c_code);
    let extra = ["/* intrinsic:", "unallocated(", "flags_"]
        .into_iter()
        .map(|tok| c_code.matches(tok).count())
        .sum::<usize>();
    let saved_regs = c_code
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|tok| {
            tok.strip_prefix("saved_r")
                .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
        })
        .count();
    base + extra + saved_regs
}

fn extract_return_type(sig: &str, fn_name: &str) -> String {
    if let Some(pos) = sig.find(fn_name) {
        let head = sig[..pos].trim();
        if !head.is_empty() {
            return head.to_string();
        }
    }
    "int64_t".to_string()
}

fn build_c_preamble(current_name: &str, sibling_sigs: &[(String, String)], c_code: &str) -> String {
    let mut out = String::from(
        "#include <stdint.h>\n#include <stdbool.h>\n#include <stddef.h>\n\
         void *malloc(size_t);\n\
         void *calloc(size_t, size_t);\n\
         void *realloc(void *, size_t);\n\
         void free(void *);\n\
         void abort(void);\n\
         void exit(int);\n\
         int printf(const char *, ...);\n\
         int puts(const char *);\n\
         size_t strlen(const char *);\n\
         int strcmp(const char *, const char *);\n\
         void *memcpy(void *, const void *, size_t);\n\
         void *memset(void *, int, size_t);\n\
         void __stack_chk_fail(void);\n\
         void __unresolved_jump();\n",
    );
    let mut declared = FxHashSet::default();
    for std_name in [
        "malloc",
        "calloc",
        "realloc",
        "free",
        "abort",
        "exit",
        "printf",
        "puts",
        "strlen",
        "strcmp",
        "memcpy",
        "memset",
        "__stack_chk_fail",
        "__unresolved_jump",
    ] {
        declared.insert(std_name.to_string());
    }
    for (name, ret_ty) in sibling_sigs {
        if name != current_name && declared.insert(name.clone()) {
            out.push_str(&format!("{ret_ty} {name}();\n"));
        }
    }
    // Declare any `sub_<hex>` helpers called from `c_code` that were discovered dynamically.
    for tok in c_code.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        if tok.starts_with("sub_") && tok != current_name && declared.insert(tok.to_string()) {
            out.push_str(&format!("int64_t {tok}();\n"));
        }
    }
    out
}

fn check_c_syntax_and_ast(
    clang: &str,
    preamble: &str,
    c_code: &str,
    target_fn_name: &str,
) -> Result<(bool, usize, usize, Option<String>), OracleError> {
    let mut child = Command::new(clang)
        .args([
            "-x",
            "c",
            "-std=gnu11",
            "-Wno-deprecated-non-prototype",
            "-Xclang",
            "-ast-dump=json",
            "-fsyntax-only",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| OracleError::CompilerUnavailable(clang.to_string(), e))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(preamble.as_bytes());
        let _ = stdin.write_all(c_code.as_bytes());
        let _ = stdin.write_all(b"\n");
    }

    let output = child
        .wait_with_output()
        .map_err(|e| OracleError::CompilerUnavailable(clang.to_string(), e))?;

    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        let first_err = err
            .lines()
            .find(|l| l.contains("error:"))
            .unwrap_or_else(|| err.lines().next().unwrap_or("syntax check failed"))
            .to_string();
        return Ok((false, 0, 1, Some(first_err)));
    }

    let (gotos, decisions) = parse_decomp_ast_metrics(&output.stdout, target_fn_name);
    Ok((true, gotos, 1 + decisions, None))
}

fn parse_decomp_ast_metrics(json_bytes: &[u8], target_fn_name: &str) -> (usize, usize) {
    let Ok(root) = serde_json::from_slice::<Value>(json_bytes) else {
        return (0, 0);
    };
    let Some(inner) = root.get("inner").and_then(Value::as_array) else {
        return (0, 0);
    };
    for node in inner {
        if node.get("kind").and_then(Value::as_str) == Some("FunctionDecl")
            && node.get("name").and_then(Value::as_str) == Some(target_fn_name)
            && let Some(fn_inner) = node.get("inner").and_then(Value::as_array)
            && let Some(body) = fn_inner
                .iter()
                .find(|c| c.get("kind").and_then(Value::as_str) == Some("CompoundStmt"))
        {
            return count_ast_gotos_and_decisions(body);
        }
    }
    (0, 0)
}

/// Compares `current` against `baseline`, returning any metric that dropped more than `max_drop`
/// (or placeholders/syntax regressions).
pub fn compare_reports(
    baseline: &CorpusOracleReportV1,
    current: &CorpusOracleReportV1,
    max_drop: f64,
) -> Vec<RegressionEntry> {
    let mut out = Vec::new();
    for (level, bm, cm) in [
        (
            OptLevel::O0,
            &baseline.aggregates.by_opt_level.o0,
            &current.aggregates.by_opt_level.o0,
        ),
        (
            OptLevel::O2,
            &baseline.aggregates.by_opt_level.o2,
            &current.aggregates.by_opt_level.o2,
        ),
    ] {
        let higher_better = [
            ("func_boundary_f1", bm.func_boundary_f1, cm.func_boundary_f1),
            ("cfg_block_recall", bm.cfg_block_recall, cm.cfg_block_recall),
            ("cfg_edge_recall", bm.cfg_edge_recall, cm.cfg_edge_recall),
            (
                "callgraph_edge_f1",
                bm.callgraph_edge_f1,
                cm.callgraph_edge_f1,
            ),
            (
                "abi_arity_accuracy",
                bm.abi_arity_accuracy,
                cm.abi_arity_accuracy,
            ),
            (
                "branch_cond_accuracy",
                bm.branch_cond_accuracy,
                cm.branch_cond_accuracy,
            ),
            (
                "c_syntax_validity_rate",
                bm.c_syntax_validity_rate,
                cm.c_syntax_validity_rate,
            ),
        ];
        for (metric, base_val, cur_val) in higher_better {
            if base_val - cur_val > max_drop {
                out.push(RegressionEntry {
                    opt_level: level,
                    metric: metric.to_string(),
                    baseline: base_val,
                    current: cur_val,
                    max_allowed_drop: max_drop,
                });
            }
        }
        if cm.spurious_goto_per_fn - bm.spurious_goto_per_fn > max_drop {
            out.push(RegressionEntry {
                opt_level: level,
                metric: "spurious_goto_per_fn".to_string(),
                baseline: bm.spurious_goto_per_fn,
                current: cm.spurious_goto_per_fn,
                max_allowed_drop: max_drop,
            });
        }
        if (cm.cyclomatic_ratio_median - 1.0).abs() - (bm.cyclomatic_ratio_median - 1.0).abs()
            > max_drop * 10.0
        {
            out.push(RegressionEntry {
                opt_level: level,
                metric: "cyclomatic_ratio_median".to_string(),
                baseline: bm.cyclomatic_ratio_median,
                current: cm.cyclomatic_ratio_median,
                max_allowed_drop: max_drop * 10.0,
            });
        }
        if cm.placeholder_failures > bm.placeholder_failures {
            out.push(RegressionEntry {
                opt_level: level,
                metric: "placeholder_failures".to_string(),
                baseline: bm.placeholder_failures as f64,
                current: cm.placeholder_failures as f64,
                max_allowed_drop: 0.0,
            });
        }
    }
    out
}

fn f1_score(tp: usize, fp: usize, fn_miss: usize) -> f64 {
    let denom = 2 * tp + fp + fn_miss;
    if denom == 0 {
        1.0
    } else {
        (2 * tp) as f64 / (denom as f64)
    }
}

fn ratio_or_one(num: usize, denom: usize) -> f64 {
    if denom == 0 {
        1.0
    } else {
        (num as f64) / (denom as f64)
    }
}

fn median_f64(vals: &[f64]) -> f64 {
    if vals.is_empty() {
        return 1.0;
    }
    let mut s = vals.to_vec();
    s.sort_by(f64::total_cmp);
    let mid = s.len() / 2;
    if s.len().is_multiple_of(2) {
        (s[mid - 1] + s[mid]) * 0.5
    } else {
        s[mid]
    }
}

fn git_short_commit() -> String {
    Command::new("git")
        .args(["rev-parse", "--short=8", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

fn utc_timestamp_iso8601() -> String {
    Command::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string())
}
