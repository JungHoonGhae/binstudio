//! Headless CLI stub for `hexveil-oracle`.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use hexveil_decompile::decompile_function;
use hexveil_loader::{BinaryIndex, FuncId, LoadOptions};
use hexveil_oracle::{
    OptLevel, OracleError, OracleGateThresholds, OracleMetrics, OracleReportV1,
    check_c_syntax_with_clang, count_placeholders,
};

#[derive(Parser, Debug)]
#[command(
    name = "hexveil-oracle",
    version,
    about = "Decompiler oracle gate checker"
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
    /// Decompile functions in a binary and check placeholder + clang syntax rates.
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
