//! Headless decompiler correctness oracle, v0.1 Spec #12 gate evaluator,
//! and `clang -fsyntax-only` C pseudocode syntax checker.

use std::io::Write;
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical report schema version emitted by `hexveil-oracle`.
pub const SCHEMA_VERSION_V1: &str = "oracle-report.v1";

/// Compiler optimization tier targeted by an oracle gate evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OptLevel {
    O0,
    O2,
}

/// Errors produced while probing C syntax or loading binaries in the oracle CLI.
#[derive(Debug, Error)]
pub enum OracleError {
    #[error("failed to invoke C syntax checker `{0}`: {1}")]
    CompilerUnavailable(String, #[source] std::io::Error),
    #[error("loader error: {0}")]
    Loader(#[from] hexveil_loader::LoaderError),
    #[error("decompile error: {0}")]
    Decompile(#[from] hexveil_decompile::DecompileError),
    #[error("target function `{0}` not found")]
    TargetNotFound(String),
}

/// Spec #12 threshold gates for a compiler optimization tier.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OracleGateThresholds {
    pub min_func_boundary_f1: f64,
    pub min_cfg_block_recall: f64,
    pub min_cfg_edge_recall: f64,
    pub min_callgraph_edge_f1: f64,
    pub min_abi_arity_accuracy: f64,
    pub min_branch_cond_accuracy: f64,
    pub max_spurious_goto_per_fn: f64,
    pub min_cyclomatic_ratio_median: f64,
    pub max_cyclomatic_ratio_median: f64,
    pub min_c_syntax_validity_rate: f64,
    pub max_placeholder_failures: usize,
}

impl OracleGateThresholds {
    /// Returns the v0.1 release gate thresholds defined in Spec #12.
    pub fn for_opt_level(level: OptLevel) -> Self {
        match level {
            OptLevel::O0 => Self {
                min_func_boundary_f1: 0.99,
                min_cfg_block_recall: 0.99,
                min_cfg_edge_recall: 0.98,
                min_callgraph_edge_f1: 0.99,
                min_abi_arity_accuracy: 0.97,
                min_branch_cond_accuracy: 0.95,
                max_spurious_goto_per_fn: 0.05,
                min_cyclomatic_ratio_median: 0.95,
                max_cyclomatic_ratio_median: 1.15,
                min_c_syntax_validity_rate: 1.0,
                max_placeholder_failures: 0,
            },
            OptLevel::O2 => Self {
                min_func_boundary_f1: 0.96,
                min_cfg_block_recall: 0.95,
                min_cfg_edge_recall: 0.94,
                min_callgraph_edge_f1: 0.96,
                min_abi_arity_accuracy: 0.92,
                min_branch_cond_accuracy: 0.90,
                max_spurious_goto_per_fn: 0.35,
                min_cyclomatic_ratio_median: 0.0,
                max_cyclomatic_ratio_median: 1.35,
                min_c_syntax_validity_rate: 1.0,
                max_placeholder_failures: 0,
            },
        }
    }
}

/// Measured decompiler oracle metrics over a binary or corpus slice.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OracleMetrics {
    pub func_boundary_f1: f64,
    pub cfg_block_recall: f64,
    pub cfg_edge_recall: f64,
    pub callgraph_edge_f1: f64,
    pub abi_arity_accuracy: f64,
    pub branch_cond_accuracy: f64,
    pub spurious_goto_per_fn: f64,
    pub cyclomatic_ratio_median: f64,
    pub c_syntax_validity_rate: f64,
    pub placeholder_failures: usize,
}

impl Default for OracleMetrics {
    fn default() -> Self {
        Self {
            func_boundary_f1: 1.0,
            cfg_block_recall: 1.0,
            cfg_edge_recall: 1.0,
            callgraph_edge_f1: 1.0,
            abi_arity_accuracy: 1.0,
            branch_cond_accuracy: 1.0,
            spurious_goto_per_fn: 0.0,
            cyclomatic_ratio_median: 1.0,
            c_syntax_validity_rate: 1.0,
            placeholder_failures: 0,
        }
    }
}

/// Single failed gate criterion reported inside [`OracleReportV1`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleGateFailure {
    pub metric: String,
    pub observed: String,
    pub expected: String,
}

/// Version 1 machine-readable oracle report matching `oracle-report.v1`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OracleReportV1 {
    pub schema_version: String,
    pub opt_level: OptLevel,
    pub binary: Option<String>,
    pub host_arch: String,
    pub total_functions: usize,
    pub passed: bool,
    pub metrics: OracleMetrics,
    pub failures: Vec<OracleGateFailure>,
}

impl OracleReportV1 {
    /// Constructs and evaluates an [`OracleReportV1`] against `thresholds`.
    pub fn evaluate(
        opt_level: OptLevel,
        binary: Option<String>,
        total_functions: usize,
        metrics: OracleMetrics,
        thresholds: &OracleGateThresholds,
    ) -> Self {
        let failures = evaluate_gates(&metrics, thresholds);
        Self {
            schema_version: SCHEMA_VERSION_V1.to_string(),
            opt_level,
            binary,
            host_arch: format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
            total_functions,
            passed: failures.is_empty(),
            metrics,
            failures,
        }
    }
}

/// Evaluates `metrics` against `thresholds` and returns all violated gate constraints.
pub fn evaluate_gates(
    metrics: &OracleMetrics,
    thresholds: &OracleGateThresholds,
) -> Vec<OracleGateFailure> {
    let mut failures = Vec::new();
    let min_checks = [
        (
            "func_boundary_f1",
            metrics.func_boundary_f1,
            thresholds.min_func_boundary_f1,
        ),
        (
            "cfg_block_recall",
            metrics.cfg_block_recall,
            thresholds.min_cfg_block_recall,
        ),
        (
            "cfg_edge_recall",
            metrics.cfg_edge_recall,
            thresholds.min_cfg_edge_recall,
        ),
        (
            "callgraph_edge_f1",
            metrics.callgraph_edge_f1,
            thresholds.min_callgraph_edge_f1,
        ),
        (
            "abi_arity_accuracy",
            metrics.abi_arity_accuracy,
            thresholds.min_abi_arity_accuracy,
        ),
        (
            "branch_cond_accuracy",
            metrics.branch_cond_accuracy,
            thresholds.min_branch_cond_accuracy,
        ),
        (
            "c_syntax_validity_rate",
            metrics.c_syntax_validity_rate,
            thresholds.min_c_syntax_validity_rate,
        ),
    ];
    for (metric, observed, min_req) in min_checks {
        if observed < min_req {
            failures.push(OracleGateFailure {
                metric: metric.to_string(),
                observed: format!("{observed:.4}"),
                expected: format!(">= {min_req:.4}"),
            });
        }
    }

    if metrics.spurious_goto_per_fn > thresholds.max_spurious_goto_per_fn {
        failures.push(OracleGateFailure {
            metric: "spurious_goto_per_fn".to_string(),
            observed: format!("{:.4}", metrics.spurious_goto_per_fn),
            expected: format!("<= {:.4}", thresholds.max_spurious_goto_per_fn),
        });
    }
    if metrics.cyclomatic_ratio_median < thresholds.min_cyclomatic_ratio_median
        || metrics.cyclomatic_ratio_median > thresholds.max_cyclomatic_ratio_median
    {
        failures.push(OracleGateFailure {
            metric: "cyclomatic_ratio_median".to_string(),
            observed: format!("{:.4}", metrics.cyclomatic_ratio_median),
            expected: format!(
                "{:.4}..={:.4}",
                thresholds.min_cyclomatic_ratio_median, thresholds.max_cyclomatic_ratio_median
            ),
        });
    }
    if metrics.placeholder_failures > thresholds.max_placeholder_failures {
        failures.push(OracleGateFailure {
            metric: "placeholder_failures".to_string(),
            observed: metrics.placeholder_failures.to_string(),
            expected: format!("<= {}", thresholds.max_placeholder_failures),
        });
    }
    failures
}

/// Counts unresolved decompiler placeholder tokens (`TODO`, `UNIMPL`, `???`) in emitted C code.
pub fn count_placeholders(c_code: &str) -> usize {
    ["TODO", "UNIMPL", "???"]
        .into_iter()
        .map(|tok| c_code.matches(tok).count())
        .sum()
}

/// Checks whether a C snippet parses cleanly under `clang -x c -fsyntax-only`
/// with a minimal synthetic `<stdint.h>`/`<stdbool.h>` preamble.
pub fn check_c_syntax_with_clang(c_code: &str) -> Result<bool, OracleError> {
    let compiler = ["clang", "cc"]
        .into_iter()
        .find(|cc| Command::new(cc).arg("--version").output().is_ok())
        .unwrap_or("clang");

    let mut child = Command::new(compiler)
        .args([
            "-x",
            "c",
            "-fsyntax-only",
            "-Wno-implicit-function-declaration",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| OracleError::CompilerUnavailable(compiler.to_string(), e))?;

    if let Some(mut stdin) = child.stdin.take() {
        let preamble = "#include <stdint.h>\n#include <stdbool.h>\n#include <stddef.h>\n";
        let _ = stdin.write_all(preamble.as_bytes());
        let _ = stdin.write_all(c_code.as_bytes());
    }

    let output = child
        .wait_with_output()
        .map_err(|e| OracleError::CompilerUnavailable(compiler.to_string(), e))?;
    Ok(output.status.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_evaluate_gates_pass_and_fail_thresholds() {
        let thresholds_o0 = OracleGateThresholds::for_opt_level(OptLevel::O0);
        let passing = OracleMetrics {
            func_boundary_f1: 0.994,
            cfg_block_recall: 0.996,
            cfg_edge_recall: 0.991,
            callgraph_edge_f1: 0.995,
            abi_arity_accuracy: 0.981,
            branch_cond_accuracy: 0.968,
            spurious_goto_per_fn: 0.02,
            cyclomatic_ratio_median: 1.00,
            c_syntax_validity_rate: 1.0,
            placeholder_failures: 0,
        };
        let report_ok = OracleReportV1::evaluate(
            OptLevel::O0,
            Some("sample".into()),
            4,
            passing,
            &thresholds_o0,
        );
        assert!(
            report_ok.passed,
            "expected passing report: {:?}",
            report_ok.failures
        );
        assert_eq!(report_ok.schema_version, SCHEMA_VERSION_V1);

        let failing = OracleMetrics {
            func_boundary_f1: 0.80,
            spurious_goto_per_fn: 0.40,
            c_syntax_validity_rate: 0.75,
            placeholder_failures: 2,
            ..OracleMetrics::default()
        };
        let report_fail = OracleReportV1::evaluate(
            OptLevel::O2,
            None,
            1,
            failing,
            &OracleGateThresholds::for_opt_level(OptLevel::O2),
        );
        assert!(!report_fail.passed);
        let failed_metrics: Vec<&str> = report_fail
            .failures
            .iter()
            .map(|f| f.metric.as_str())
            .collect();
        assert!(failed_metrics.contains(&"func_boundary_f1"));
        assert!(failed_metrics.contains(&"spurious_goto_per_fn"));
        assert!(failed_metrics.contains(&"c_syntax_validity_rate"));
        assert!(failed_metrics.contains(&"placeholder_failures"));
    }

    #[test]
    fn test_clang_c_syntax_checker_accepts_valid_and_rejects_broken_c() {
        let valid = "int64_t add_vals(int64_t a, int64_t b) { return a + b; }\n";
        let ok = check_c_syntax_with_clang(valid).expect("run clang syntax check");
        assert!(ok, "valid C snippet should pass clang -fsyntax-only");

        let broken = "int64_t broken( { return ;;; }\n";
        let err_ok = check_c_syntax_with_clang(broken).expect("run clang syntax check");
        assert!(!err_ok, "broken C snippet must fail clang -fsyntax-only");
        assert_eq!(
            count_placeholders("int f(void) { /* UNIMPL */ return 0; }"),
            1
        );
    }
}
