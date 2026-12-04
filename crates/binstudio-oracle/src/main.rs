//! Headless CLI for `binstudio-oracle`: `build`, `run`, `compare`, and `check`.

use std::path::PathBuf;
use std::process::ExitCode;

use binstudio_decompile::decompile_function;
use binstudio_loader::{BinaryIndex, FuncId, LoadOptions};
use binstudio_oracle::{
    CorpusOracleReportV1, CorpusTarget, OptLevel, OracleError, OracleGateThresholds, OracleMetrics,
    OracleReportV1, build_corpus, check_c_syntax_with_clang, compare_reports, count_placeholders,
    run_corpus_oracle,
};
use clap::{Parser, Subcommand, ValueEnum};

#[derive(Parser, Debug)]
#[command(
    name = "binstudio-oracle",
    version,
    about = "Automated decompiler regression oracle and v0.1 gate checker"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum OptArg {
    O0,
    O2,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Build stripped/unstripped corpus binaries + DWARF/PDB/Clang-AST ground truth.
    Build {
        #[arg(long)]
        corpus: PathBuf,
        #[arg(long)]
        out: PathBuf,
        /// Optional comma-separated target list (`arm64-macho,x86_64-elf,x86_64-pe`).
        #[arg(long)]
        targets: Option<String>,
    },
    /// Run the oracle scorer over a built corpus manifest and write `oracle-report.v1.json`.
    Run {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Compare current oracle report against baseline and fail if any metric drops past `--max-drop`.
    Compare {
        baseline: PathBuf,
        current: PathBuf,
        #[arg(long, default_value_t = 0.002)]
        max_drop: f64,
    },
    /// Decompile functions in a single binary and check placeholder + clang syntax rates.
    Check {
        binary: PathBuf,
        #[arg(long)]
        func: Option<String>,
        #[arg(long = "opt-level", value_enum, default_value_t = OptArg::O0)]
        opt_level: OptArg,
        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(passed) => {
            if passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}

fn run(cli: Cli) -> Result<bool, OracleError> {
    match cli.command {
        Command::Build {
            corpus,
            out,
            targets,
        } => {
            let parsed_targets = if let Some(ref raw) = targets {
                let mut ts = Vec::new();
                for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    let t = CorpusTarget::parse_str(part).ok_or_else(|| {
                        OracleError::BuildFailed(format!("unknown target `{part}`"))
                    })?;
                    ts.push(t);
                }
                Some(ts)
            } else {
                None
            };
            let manifest = build_corpus(&corpus, &out, parsed_targets.as_deref())?;
            println!(
                "Built {} corpus binaries from {} -> {}",
                manifest.entries.len(),
                corpus.display(),
                out.join("corpus-manifest.json").display()
            );
            Ok(true)
        }
        Command::Run { manifest, out } => {
            let report = run_corpus_oracle(&manifest)?;
            let json = serde_json::to_string_pretty(&report)
                .map_err(|e| OracleError::BuildFailed(format!("serialize report: {e}")))?;
            if let Some(ref out_path) = out {
                if let Some(parent) = out_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    let _ = std::fs::create_dir_all(parent);
                }
                std::fs::write(out_path, &json)
                    .map_err(|e| OracleError::Io(out_path.clone(), e))?;
            }
            print_summary(&report);
            if out.is_none() {
                println!("{json}");
            }
            Ok(report.passed)
        }
        Command::Compare {
            baseline,
            current,
            max_drop,
        } => {
            let base_bytes =
                std::fs::read(&baseline).map_err(|e| OracleError::Io(baseline.clone(), e))?;
            let cur_bytes =
                std::fs::read(&current).map_err(|e| OracleError::Io(current.clone(), e))?;
            let base_rep: CorpusOracleReportV1 = serde_json::from_slice(&base_bytes)
                .map_err(|e| OracleError::BuildFailed(format!("parse baseline: {e}")))?;
            let mut cur_rep: CorpusOracleReportV1 = serde_json::from_slice(&cur_bytes)
                .map_err(|e| OracleError::BuildFailed(format!("parse current: {e}")))?;

            let regs = compare_reports(&base_rep, &cur_rep, max_drop);
            let ok = regs.is_empty()
                && cur_rep.passed
                && cur_rep.aggregates.by_opt_level.o0.placeholder_failures == 0
                && cur_rep.aggregates.by_opt_level.o2.placeholder_failures == 0;
            cur_rep.regressions = regs.clone();
            if regs.is_empty() {
                println!(
                    "Oracle compare PASS (max_drop={max_drop:.4}, gate_passed={})",
                    cur_rep.passed
                );
            } else {
                eprintln!("Oracle compare FAIL ({} regressions):", regs.len());
                for r in &regs {
                    eprintln!(
                        "  [{:?}] {}: baseline={:.4} -> current={:.4} (max_drop={:.4})",
                        r.opt_level, r.metric, r.baseline, r.current, r.max_allowed_drop
                    );
                }
            }
            if !cur_rep.worst_functions.is_empty() {
                println!("Top worst functions:");
                for w in cur_rep.worst_functions.iter().take(10) {
                    println!(
                        "  {} :: {} ({}) -> {} [gotos={}, miss_blk={}, miss_edge={}, abi_ok={}, syn_ok={}, ph={}]",
                        w.binary,
                        w.func,
                        w.addr,
                        w.reason,
                        w.spurious_gotos,
                        w.missing_blocks,
                        w.missing_edges,
                        w.abi_ok,
                        w.c_syntax_ok,
                        w.placeholders
                    );
                }
            }
            Ok(ok)
        }
        Command::Check {
            binary,
            func,
            opt_level,
            json,
        } => {
            let index = BinaryIndex::open(&binary, &LoadOptions::default())?;
            let target_ids: Vec<FuncId> = if let Some(ref target) = func {
                let id = (0..index.functions.len())
                    .map(|i| i as FuncId)
                    .find(|&id| {
                        let raw = index.raw_function_name(id);
                        raw == target
                            || raw.strip_prefix('_') == Some(target.as_str())
                            || index.display_function_name(id) == target.as_str()
                    })
                    .ok_or_else(|| OracleError::TargetNotFound(target.clone()))?;
                vec![id]
            } else {
                (0..index.functions.len().min(16))
                    .map(|i| i as FuncId)
                    .collect()
            };

            let mut syntax_ok = 0usize;
            let mut placeholders = 0usize;
            for &id in &target_ids {
                let dec = decompile_function(&index, id)?;
                placeholders += count_placeholders(&dec.c_code);
                if check_c_syntax_with_clang(&dec.c_code)? {
                    syntax_ok += 1;
                }
            }

            let level = match opt_level {
                OptArg::O0 => OptLevel::O0,
                OptArg::O2 => OptLevel::O2,
            };
            let rate = if target_ids.is_empty() {
                1.0
            } else {
                (syntax_ok as f64) / (target_ids.len() as f64)
            };
            let metrics = OracleMetrics {
                c_syntax_validity_rate: rate,
                placeholder_failures: placeholders,
                ..OracleMetrics::default()
            };
            let report = OracleReportV1::evaluate(
                level,
                Some(binary.display().to_string()),
                target_ids.len(),
                metrics,
                &OracleGateThresholds::for_opt_level(level),
            );

            if json {
                if let Ok(text) = serde_json::to_string_pretty(&report) {
                    println!("{text}");
                }
            } else {
                println!(
                    "Oracle {:?}: passed={} checked={} syntax_rate={:.2} placeholders={}",
                    report.opt_level,
                    report.passed,
                    report.total_functions,
                    report.metrics.c_syntax_validity_rate,
                    report.metrics.placeholder_failures
                );
            }
            Ok(report.passed)
        }
    }
}

fn print_summary(report: &CorpusOracleReportV1) {
    println!(
        "binstudio-oracle ({}) commit={} binaries={} functions={} passed={}",
        report.host_arch,
        report.commit,
        report.aggregates.total_binaries,
        report.aggregates.total_functions,
        report.passed
    );
    for (label, m, fails) in [
        (
            "O0",
            &report.aggregates.by_opt_level.o0,
            &report.failures_o0,
        ),
        (
            "O2",
            &report.aggregates.by_opt_level.o2,
            &report.failures_o2,
        ),
    ] {
        println!(
            "  [{label}] fn_f1={:.4} blk_rec={:.4} edge_rec={:.4} cg_f1={:.4} abi={:.4} br={:.4} goto/fn={:.4} cyc_med={:.4} c_syn={:.4} ph={}",
            m.func_boundary_f1,
            m.cfg_block_recall,
            m.cfg_edge_recall,
            m.callgraph_edge_f1,
            m.abi_arity_accuracy,
            m.branch_cond_accuracy,
            m.spurious_goto_per_fn,
            m.cyclomatic_ratio_median,
            m.c_syntax_validity_rate,
            m.placeholder_failures
        );
        for f in fails {
            println!(
                "    FAIL {}: observed={} expected={}",
                f.metric, f.observed, f.expected
            );
        }
    }
}
