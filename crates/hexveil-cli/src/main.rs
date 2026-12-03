//! Headless vertical CLI (`hexveil`) for parallel binary indexing, inspection,
//! disassembly, C decompilation, and cold-load benchmarking.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand, ValueEnum};
use hexveil_db::{DbError, HexDb, parse_rva};
use hexveil_loader::{BinaryIndex, FuncId, LoadOptions, LoaderError, Xref};
use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
enum CliError {
    #[error(transparent)]
    Loader(#[from] LoaderError),
    #[error(transparent)]
    Db(#[from] DbError),
    #[error("failed to configure Rayon thread pool: {0}")]
    ThreadPool(#[from] rayon::ThreadPoolBuildError),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    InvalidArgs(String),
    #[error("target `{0}` could not be resolved to an address or function")]
    TargetNotFound(String),
}

#[derive(Parser, Debug)]
#[command(
    name = "hexveil",
    version,
    about = "Pure-Rust binary indexer, disassembler, and C decompiler"
)]
struct Cli {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    /// Disable memmap2 and read the entire binary via std::fs::read.
    #[arg(long, global = true)]
    no_mmap: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum FuncSort {
    Va,
    Size,
    Name,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum XrefDirection {
    To,
    From,
    Both,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Print container format, sections, counts, and index timings.
    Info {
        binary: PathBuf,
        #[arg(long)]
        pdb: Option<PathBuf>,
    },
    /// Run the parallel 4-stage binary indexer and print stage timings.
    Index {
        binary: PathBuf,
        #[arg(long)]
        threads: Option<usize>,
        #[arg(long)]
        pdb: Option<PathBuf>,
    },
    /// List discovered functions with optional substring filtering and sorting.
    Funcs {
        binary: PathBuf,
        #[arg(long)]
        filter: Option<String>,
        #[arg(long, value_enum, default_value_t = FuncSort::Va)]
        sort: FuncSort,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long)]
        pdb: Option<PathBuf>,
    },
    /// List or filter ASCII/UTF-16 strings indexed from the binary.
    Strings {
        binary: PathBuf,
        #[arg(short = 'q', long)]
        query: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long, default_value_t = 0)]
        offset: usize,
    },
    /// Query incoming and outgoing cross-references for a VA or function name.
    Xrefs {
        binary: PathBuf,
        target: String,
        #[arg(long, value_enum, default_value_t = XrefDirection::Both)]
        direction: XrefDirection,
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    /// Disassemble instructions starting at a function name or virtual address.
    Disasm {
        binary: PathBuf,
        target: String,
        #[arg(short = 'n', long, default_value_t = 64)]
        max_insns: usize,
    },
    /// Decompile a function to structured C pseudocode (optionally using a .hxv WAL).
    Decompile {
        binary: PathBuf,
        #[arg(value_name = "TARGET")]
        target: Option<String>,
        #[arg(long = "func", value_name = "TARGET")]
        func_flag: Option<String>,
        #[arg(long)]
        wal: Option<PathBuf>,
        #[arg(long)]
        force_rebase: bool,
        #[arg(long)]
        pdb: Option<PathBuf>,
    },
    /// Benchmark repeated cold binary loads and report min/median/max timings.
    BenchLoad {
        binary: PathBuf,
        #[arg(long, default_value_t = 3)]
        runs: usize,
        #[arg(long)]
        threads: Option<usize>,
        #[arg(long)]
        pdb: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}

fn run(cli: Cli) -> Result<(), CliError> {
    let json = cli.json;
    let no_mmap = cli.no_mmap;

    match cli.command {
        Command::Info { binary, pdb } => cmd_info(&binary, no_mmap, pdb, json),
        Command::Index {
            binary,
            threads,
            pdb,
        } => cmd_index(&binary, no_mmap, pdb, threads, json),
        Command::Funcs {
            binary,
            filter,
            sort,
            limit,
            offset,
            pdb,
        } => {
            let load_opts = LoadOptions {
                no_mmap,
                pdb_path: pdb,
            };
            cmd_funcs(
                &binary,
                &load_opts,
                filter.as_deref(),
                sort,
                limit,
                offset,
                json,
            )
        }
        Command::Strings {
            binary,
            query,
            limit,
            offset,
        } => cmd_strings(&binary, no_mmap, query.as_deref(), limit, offset, json),
        Command::Xrefs {
            binary,
            target,
            direction,
            limit,
        } => cmd_xrefs(&binary, no_mmap, &target, direction, limit, json),
        Command::Disasm {
            binary,
            target,
            max_insns,
        } => cmd_disasm(&binary, no_mmap, &target, max_insns, json),
        Command::Decompile {
            binary,
            target,
            func_flag,
            wal,
            force_rebase,
            pdb,
        } => {
            let resolved = target.or(func_flag).ok_or_else(|| {
                CliError::InvalidArgs(
                    "decompile requires a target function name or VA (positional or via --func)"
                        .to_string(),
                )
            })?;
            cmd_decompile(
                &binary,
                no_mmap,
                pdb,
                wal.as_deref(),
                force_rebase,
                &resolved,
                json,
            )
        }
        Command::BenchLoad {
            binary,
            runs,
            threads,
            pdb,
        } => cmd_bench_load(&binary, no_mmap, pdb, runs, threads, json),
    }
}

fn open_index(
    binary: &Path,
    no_mmap: bool,
    pdb_path: Option<PathBuf>,
    threads: Option<usize>,
) -> Result<BinaryIndex, CliError> {
    let opts = LoadOptions { no_mmap, pdb_path };
    if let Some(n) = threads {
        let count = n.max(1);
        let pool = rayon::ThreadPoolBuilder::new().num_threads(count).build()?;
        Ok(pool.install(|| BinaryIndex::open(binary, &opts))?)
    } else {
        Ok(BinaryIndex::open(binary, &opts)?)
    }
}

fn print_json<T: Serialize>(value: &T) -> Result<(), CliError> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn resolve_target_va_and_func(
    index: &BinaryIndex,
    target: &str,
) -> Result<(u64, Option<FuncId>), CliError> {
    let trimmed = target.trim();
    if let Ok(va) = parse_rva(trimmed) {
        if let Some((id, _)) = index.function_by_va(va) {
            return Ok((va, Some(id)));
        }
        if let Some(id) = index.find_function(va) {
            return Ok((va, Some(id)));
        }
        if index.is_valid_va(va) {
            return Ok((va, None));
        }
        return Err(CliError::TargetNotFound(target.to_string()));
    }

    for (idx, func) in index.functions.iter().enumerate() {
        let id = idx as FuncId;
        let raw = index.raw_function_name(id);
        if raw == trimmed || raw.strip_prefix('_') == Some(trimmed) {
            return Ok((func.start_va, Some(id)));
        }
    }

    for (idx, func) in index.functions.iter().enumerate() {
        let id = idx as FuncId;
        if index.display_function_name(id) == trimmed {
            return Ok((func.start_va, Some(id)));
        }
    }

    Err(CliError::TargetNotFound(target.to_string()))
}

fn cmd_info(
    binary: &Path,
    no_mmap: bool,
    pdb: Option<PathBuf>,
    json: bool,
) -> Result<(), CliError> {
    let idx = open_index(binary, no_mmap, pdb, None)?;
    if json {
        #[derive(Serialize)]
        struct InfoOut<'a> {
            binary: String,
            format: hexveil_loader::BinaryFormat,
            arch: hexveil_loader::BinaryArch,
            arch_label: String,
            is_arm64e: bool,
            sha256: String,
            image_base: String,
            entry_va: String,
            pdb_path: &'a Option<String>,
            fat_slices: &'a [hexveil_loader::FatSliceInfo],
            sections: &'a [hexveil_loader::SectionRecord],
            metrics: &'a hexveil_loader::LoaderMetrics,
            stats: &'a hexveil_loader::IndexStats,
            timings: &'a hexveil_loader::IndexTimings,
        }
        return print_json(&InfoOut {
            binary: binary.display().to_string(),
            format: idx.format,
            arch: idx.arch,
            arch_label: idx.arch_label(),
            is_arm64e: idx.is_arm64e,
            sha256: idx.sha256_hex(),
            image_base: format!("{:#x}", idx.image_base),
            entry_va: format!("{:#x}", idx.entry_va),
            pdb_path: &idx.pdb_path,
            fat_slices: &idx.fat_slices,
            sections: &idx.sections,
            metrics: &idx.metrics,
            stats: &idx.stats,
            timings: &idx.timings,
        });
    }

    println!("Binary:      {}", binary.display());
    println!(
        "Target:      {} (arm64e={})",
        idx.arch_label(),
        idx.is_arm64e
    );
    println!("SHA-256:     {}", idx.sha256_hex());
    println!("Image base:  {:#x}", idx.image_base);
    println!("Entry VA:    {:#x}", idx.entry_va);
    println!(
        "Counts:      {} functions, {} strings, {} xrefs ({} calls)",
        idx.stats.function_count,
        idx.stats.string_count,
        idx.stats.xref_count,
        idx.stats.call_xref_count
    );
    println!(
        "Timings:     total {:.2} ms (s0={:.2}, s1={:.2}, s2={:.2}, s3={:.2})",
        idx.timings.total_ms,
        idx.timings.stage0_ms,
        idx.timings.stage1_ms,
        idx.timings.stage2_ms,
        idx.timings.stage3_ms
    );
    println!("Sections ({}):", idx.sections.len());
    for sec in &idx.sections {
        println!(
            "  {:<18} va={:#012x} size={:#10x} exec={} ro={} cstr={}",
            sec.name, sec.va, sec.file_size, sec.executable, sec.is_rodata, sec.is_cstring
        );
    }
    Ok(())
}

fn cmd_index(
    binary: &Path,
    no_mmap: bool,
    pdb: Option<PathBuf>,
    threads: Option<usize>,
    json: bool,
) -> Result<(), CliError> {
    let idx = open_index(binary, no_mmap, pdb, threads)?;
    if json {
        #[derive(Serialize)]
        struct IndexOut<'a> {
            binary: String,
            arch_label: String,
            sha256: String,
            threads: Option<usize>,
            timings: &'a hexveil_loader::IndexTimings,
            stats: &'a hexveil_loader::IndexStats,
        }
        return print_json(&IndexOut {
            binary: binary.display().to_string(),
            arch_label: idx.arch_label(),
            sha256: idx.sha256_hex(),
            threads,
            timings: &idx.timings,
            stats: &idx.stats,
        });
    }

    println!(
        "Indexed {} ({}) in {:.2} ms [s0={:.2} s1={:.2} s2={:.2} s3={:.2}]: {} funcs, {} strings, {} xrefs, {} insns",
        binary.display(),
        idx.arch_label(),
        idx.timings.total_ms,
        idx.timings.stage0_ms,
        idx.timings.stage1_ms,
        idx.timings.stage2_ms,
        idx.timings.stage3_ms,
        idx.stats.function_count,
        idx.stats.string_count,
        idx.stats.xref_count,
        idx.stats.inst_count,
    );
    Ok(())
}

fn cmd_funcs(
    binary: &Path,
    load_opts: &LoadOptions,
    filter: Option<&str>,
    sort: FuncSort,
    limit: usize,
    offset: usize,
    json: bool,
) -> Result<(), CliError> {
    let idx = open_index(binary, load_opts.no_mmap, load_opts.pdb_path.clone(), None)?;
    let filter_lower = filter.map(str::to_ascii_lowercase);

    #[derive(Serialize)]
    struct FuncRow {
        func_id: FuncId,
        rva: String,
        #[serde(skip_serializing)]
        rva_num: u64,
        size: u64,
        name: String,
        callers: usize,
        callees: usize,
        has_strings: bool,
        seed_source: Option<hexveil_loader::SeedSource>,
    }

    let mut rows: Vec<FuncRow> = idx
        .functions
        .iter()
        .enumerate()
        .filter_map(|(i, rec)| {
            let id = i as FuncId;
            let name = idx.display_function_name(id).into_owned();
            if let Some(ref f) = filter_lower
                && !name.to_ascii_lowercase().contains(f)
            {
                return None;
            }
            Some(FuncRow {
                func_id: id,
                rva: format!("{:#x}", rec.start_va),
                rva_num: rec.start_va,
                size: rec.size(),
                name,
                callers: idx.callers_of(id).len(),
                callees: idx.callees_of(id).len(),
                has_strings: rec.has_strings(),
                seed_source: rec.seed_source(),
            })
        })
        .collect();

    match sort {
        FuncSort::Va => rows.sort_by_key(|r| r.rva_num),
        FuncSort::Size => {
            rows.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.rva_num.cmp(&b.rva_num)))
        }
        FuncSort::Name => {
            rows.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.rva_num.cmp(&b.rva_num)))
        }
    }

    let total_count = rows.len();
    let start = offset.min(total_count);
    let end = start.saturating_add(limit).min(total_count);
    let page = &rows[start..end];

    if json {
        #[derive(Serialize)]
        struct FuncsOut<'a> {
            total_count: usize,
            offset: usize,
            returned_count: usize,
            functions: &'a [FuncRow],
        }
        return print_json(&FuncsOut {
            total_count,
            offset: start,
            returned_count: page.len(),
            functions: page,
        });
    }

    println!(
        "Functions ({}..{} of {} matching):",
        start, end, total_count
    );
    for row in page {
        println!(
            "  #{:<5} {:<14} size={:<6} in={:<3} out={:<3} {}",
            row.func_id, row.rva, row.size, row.callers, row.callees, row.name
        );
    }
    Ok(())
}

fn cmd_strings(
    binary: &Path,
    no_mmap: bool,
    query: Option<&str>,
    limit: usize,
    offset: usize,
    json: bool,
) -> Result<(), CliError> {
    let idx = open_index(binary, no_mmap, None, None)?;
    let query_lower = query.map(str::to_ascii_lowercase);

    #[derive(Serialize)]
    struct StringRow {
        rva: String,
        file_off: u32,
        len: usize,
        value: String,
    }

    let rows: Vec<StringRow> = idx
        .strings
        .iter()
        .filter_map(|s| {
            let val = idx.string_value(s)?;
            if let Some(ref q) = query_lower
                && !val.to_ascii_lowercase().contains(q)
            {
                return None;
            }
            Some(StringRow {
                rva: format!("{:#x}", s.va),
                file_off: s.file_off,
                len: s.len(),
                value: val.to_string(),
            })
        })
        .collect();

    let total_count = rows.len();
    let start = offset.min(total_count);
    let end = start.saturating_add(limit).min(total_count);
    let page = &rows[start..end];

    if json {
        #[derive(Serialize)]
        struct StringsOut<'a> {
            total_count: usize,
            offset: usize,
            returned_count: usize,
            strings: &'a [StringRow],
        }
        return print_json(&StringsOut {
            total_count,
            offset: start,
            returned_count: page.len(),
            strings: page,
        });
    }

    println!("Strings ({}..{} of {} matching):", start, end, total_count);
    for row in page {
        println!("  {:<14} [{}] {:?}", row.rva, row.len, row.value);
    }
    Ok(())
}

fn cmd_xrefs(
    binary: &Path,
    no_mmap: bool,
    target: &str,
    direction: XrefDirection,
    limit: usize,
    json: bool,
) -> Result<(), CliError> {
    let idx = open_index(binary, no_mmap, None, None)?;
    let (target_va, func_id) = resolve_target_va_and_func(&idx, target)?;

    #[derive(Serialize)]
    struct XrefRow {
        from_va: String,
        to_va: String,
        kind: Option<hexveil_loader::XrefKind>,
    }

    let map_xref = |x: &Xref| XrefRow {
        from_va: format!("{:#x}", x.from_va()),
        to_va: format!("{:#x}", x.to_va),
        kind: x.kind(),
    };

    let incoming: Vec<XrefRow> = match direction {
        XrefDirection::To | XrefDirection::Both => idx
            .xrefs_to(target_va)
            .iter()
            .take(limit)
            .map(map_xref)
            .collect(),
        XrefDirection::From => Vec::new(),
    };

    let outgoing: Vec<XrefRow> = match (direction, func_id) {
        (XrefDirection::From | XrefDirection::Both, Some(id)) => idx
            .scan_function_xrefs(id)
            .iter()
            .take(limit)
            .map(map_xref)
            .collect(),
        _ => Vec::new(),
    };

    if json {
        #[derive(Serialize)]
        struct XrefsOut {
            target: String,
            rva: String,
            func_id: Option<FuncId>,
            incoming: Vec<XrefRow>,
            outgoing: Vec<XrefRow>,
        }
        return print_json(&XrefsOut {
            target: target.to_string(),
            rva: format!("{target_va:#x}"),
            func_id,
            incoming,
            outgoing,
        });
    }

    println!(
        "Xrefs for {} (va={:#x}, func_id={:?}): {} incoming, {} outgoing",
        target,
        target_va,
        func_id,
        incoming.len(),
        outgoing.len()
    );
    for x in &incoming {
        println!("  IN  {} -> {} ({:?})", x.from_va, x.to_va, x.kind);
    }
    for x in &outgoing {
        println!("  OUT {} -> {} ({:?})", x.from_va, x.to_va, x.kind);
    }
    Ok(())
}

fn cmd_disasm(
    binary: &Path,
    no_mmap: bool,
    target: &str,
    max_insns: usize,
    json: bool,
) -> Result<(), CliError> {
    let idx = open_index(binary, no_mmap, None, None)?;
    let (target_va, func_id) = resolve_target_va_and_func(&idx, target)?;
    let insns = if let Some(id) = func_id {
        idx.disassemble_function(id, max_insns)
    } else {
        let span = (max_insns as u64).saturating_mul(16).max(64);
        idx.disassemble_range(target_va, target_va.saturating_add(span), max_insns)
    };

    #[derive(Serialize)]
    struct InsnRow<'a> {
        rva: String,
        bytes: String,
        mnemonic: &'a str,
        operands: &'a str,
        call_target: Option<String>,
        branch_target: Option<String>,
        is_return: bool,
    }

    let rows: Vec<InsnRow<'_>> = insns
        .iter()
        .map(|i| InsnRow {
            rva: format!("{:#x}", i.va),
            bytes: i.bytes_hex(),
            mnemonic: &i.mnemonic,
            operands: &i.operands,
            call_target: i.call_target.map(|a| format!("{a:#x}")),
            branch_target: i.branch_target.map(|a| format!("{a:#x}")),
            is_return: i.is_return,
        })
        .collect();

    if json {
        #[derive(Serialize)]
        struct DisasmOut<'a> {
            target: &'a str,
            rva: String,
            func_id: Option<FuncId>,
            count: usize,
            instructions: Vec<InsnRow<'a>>,
        }
        return print_json(&DisasmOut {
            target,
            rva: format!("{target_va:#x}"),
            func_id,
            count: rows.len(),
            instructions: rows,
        });
    }

    println!(
        "Disassembly at {target_va:#x} ({} instructions):",
        rows.len()
    );
    for row in &rows {
        println!(
            "  {:<12} {:<16} {:<8} {}",
            row.rva, row.bytes, row.mnemonic, row.operands
        );
    }
    Ok(())
}

fn cmd_decompile(
    binary: &Path,
    no_mmap: bool,
    pdb_path: Option<PathBuf>,
    wal: Option<&Path>,
    force_rebase: bool,
    target: &str,
    json: bool,
) -> Result<(), CliError> {
    let opts = LoadOptions { no_mmap, pdb_path };
    let db = Arc::new(HexDb::open_binary(binary, &opts, wal, force_rebase)?);
    let func_id = db
        .overlay()
        .resolve_target(&db.base, target)
        .ok_or_else(|| CliError::TargetNotFound(target.to_string()))?;
    let decompiled = db.decompile_function(func_id)?;

    if json {
        #[derive(Serialize)]
        struct DecompileOut<'a> {
            func_id: FuncId,
            rva: String,
            name: &'a str,
            signature: &'a str,
            vars: &'a [hexveil_decompile::RecoveredVar],
            lines: &'a [hexveil_decompile::DecompiledLine],
            line_to_rva: &'a [Option<u64>],
            c_code: &'a str,
            warnings: &'a [String],
        }
        return print_json(&DecompileOut {
            func_id: decompiled.func_id,
            rva: format!("{:#x}", decompiled.rva),
            name: &decompiled.name,
            signature: &decompiled.signature,
            vars: &decompiled.vars,
            lines: &decompiled.lines,
            line_to_rva: &decompiled.line_to_rva,
            c_code: &decompiled.c_code,
            warnings: &decompiled.warnings,
        });
    }

    println!("{}", decompiled.c_code);
    Ok(())
}

fn cmd_bench_load(
    binary: &Path,
    no_mmap: bool,
    pdb: Option<PathBuf>,
    runs: usize,
    threads: Option<usize>,
    json: bool,
) -> Result<(), CliError> {
    let iterations = runs.max(1);
    let mut samples = Vec::with_capacity(iterations);
    let mut last_stats = None;

    for _ in 0..iterations {
        let idx = open_index(binary, no_mmap, pdb.clone(), threads)?;
        samples.push(idx.timings.clone());
        last_stats = Some(idx.stats.clone());
    }

    let mut totals: Vec<f64> = samples.iter().map(|s| s.total_ms).collect();
    totals.sort_by(f64::total_cmp);
    let min_ms = totals[0];
    let max_ms = totals[totals.len() - 1];
    let median_ms = if totals.len().is_multiple_of(2) {
        let mid = totals.len() / 2;
        (totals[mid - 1] + totals[mid]) * 0.5
    } else {
        totals[totals.len() / 2]
    };
    let mean_ms = totals.iter().sum::<f64>() / (totals.len() as f64);
    let stats = last_stats.unwrap_or_default();

    if json {
        #[derive(Serialize)]
        struct BenchOut {
            binary: String,
            runs: usize,
            threads: Option<usize>,
            min_ms: f64,
            median_ms: f64,
            max_ms: f64,
            mean_ms: f64,
            samples: Vec<hexveil_loader::IndexTimings>,
            stats: hexveil_loader::IndexStats,
        }
        return print_json(&BenchOut {
            binary: binary.display().to_string(),
            runs: iterations,
            threads,
            min_ms,
            median_ms,
            max_ms,
            mean_ms,
            samples,
            stats,
        });
    }

    println!(
        "Benchmarked {} ({} runs, {} funcs, {} strings): min={:.2} ms median={:.2} ms mean={:.2} ms max={:.2} ms",
        binary.display(),
        iterations,
        stats.function_count,
        stats.string_count,
        min_ms,
        median_ms,
        mean_ms,
        max_ms
    );
    Ok(())
}
