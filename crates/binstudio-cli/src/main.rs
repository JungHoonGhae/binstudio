//! Headless CLI (`binstudio`) with 1:1 parity against all 14 MCP tools,
//! parallel binary indexing, `.bst` WAL overlay commands, C export, and MCP/bridge modes.

/// `println!` that returns [`CliError::Stdout`] instead of panicking when stdout cannot be
/// written, as happens once a reader such as `head` has closed the pipe.
macro_rules! outln {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        writeln!(std::io::stdout(), $($arg)*).map_err($crate::CliError::Stdout)
    }};
}

mod mcp_cmd;
mod overlay_cmd;
mod skill_cmd;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use binstudio_db::{BinDb, DbError};
use binstudio_loader::{BinaryIndex, FuncId, LoadOptions, LoaderError, Xref};
use binstudio_mcp::bounds;
use binstudio_mcp::ops;
use clap::{Parser, Subcommand, ValueEnum};
use regex::Regex;
use serde::Serialize;
use thiserror::Error;

use mcp_cmd::{run_attach_command, run_mcp_bridge_command, run_mcp_command};
use overlay_cmd::{DbOpenArgs, OverlayCommand, run_compact, run_overlay_command};
use skill_cmd::{SkillAgent, run_install_skill};

#[derive(Debug, Error)]
pub(crate) enum CliError {
    #[error(transparent)]
    Loader(#[from] LoaderError),
    #[error(transparent)]
    Db(#[from] DbError),
    #[error("failed to configure Rayon thread pool: {0}")]
    ThreadPool(#[from] rayon::ThreadPoolBuildError),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid regular expression: {0}")]
    Regex(#[from] regex::Error),
    #[error("{0}")]
    InvalidArgs(String),
    #[error("{0}")]
    Runtime(String),
    #[error("target `{0}` could not be resolved to an address or function")]
    TargetNotFound(String),
    #[error("failed to write to stdout: {0}")]
    Stdout(std::io::Error),
}

#[derive(Parser, Debug)]
#[command(
    name = "binstudio",
    version,
    about = "Pure-Rust binary indexer, disassembler, C decompiler, and AI-first MCP CLI"
)]
struct Cli {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    /// Disable memmap2 and read the entire binary via std::fs::read.
    #[arg(long, global = true)]
    no_mmap: bool,

    /// Attach or create a persistent `.bst` JSONL WAL overlay file.
    #[arg(long = "project", global = true, value_name = "BST_FILE")]
    project: Option<PathBuf>,

    /// Allow opening an `.bst` WAL file even if its binary SHA-256 differs.
    #[arg(long, global = true)]
    force_rebase: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum FuncSort {
    Va,
    Rva,
    Size,
    Name,
    Xrefs,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum XrefDirection {
    To,
    From,
    Both,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CallgraphDirArg {
    Callees,
    Callers,
    Both,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Print container format, sections, counts, and index timings (`open_binary` parity).
    #[command(alias = "inspect")]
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
    /// List discovered functions (`list_functions` parity).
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
        cursor: Option<String>,
        #[arg(long)]
        pdb: Option<PathBuf>,
    },
    /// List or search indexed strings (`search_strings` parity).
    Strings {
        binary: PathBuf,
        #[arg(short = 'q', long = "query", alias = "pattern")]
        query: Option<String>,
        #[arg(long)]
        regex: bool,
        #[arg(long)]
        section: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Query incoming and outgoing cross-references (`get_xrefs` parity).
    Xrefs {
        binary: PathBuf,
        target: String,
        #[arg(long, value_enum, default_value_t = XrefDirection::Both)]
        direction: XrefDirection,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Disassemble instructions for a function or virtual address (`get_disasm` parity).
    Disasm {
        binary: PathBuf,
        target: String,
        #[arg(short = 'n', long, default_value_t = 120)]
        max_insns: usize,
        #[arg(long)]
        cursor_rva: Option<String>,
    },
    /// Decompile a function or batch of functions (`decompile_function` parity).
    Decompile {
        binary: PathBuf,
        #[arg(value_name = "TARGET")]
        target: Option<String>,
        #[arg(long = "func", value_name = "TARGET")]
        func_flag: Option<String>,
        #[arg(long, value_name = "@FILE|CSV")]
        addrs: Option<String>,
        #[arg(long)]
        threads: Option<usize>,
        #[arg(long)]
        wal: Option<PathBuf>,
        #[arg(long, default_value_t = 0)]
        line_start: usize,
        #[arg(long)]
        cursor: Option<String>,
        #[arg(long, default_value_t = 200)]
        max_lines: usize,
        #[arg(long)]
        no_line_map: bool,
        #[arg(long)]
        pdb: Option<PathBuf>,
    },
    /// Inspect local caller/callee callgraph subgraph (`get_callgraph` parity).
    Callgraph {
        binary: PathBuf,
        root: String,
        #[arg(long, default_value_t = 2)]
        depth: usize,
        #[arg(long, value_enum, default_value_t = CallgraphDirArg::Both)]
        direction: CallgraphDirArg,
        #[arg(long, default_value_t = 100)]
        max_nodes: usize,
        #[arg(long)]
        pdb: Option<PathBuf>,
    },
    /// Inspect and mutate `.bst` overlay annotations (`status`, `rename-fn`, `rename-var`, `retype-var`, `comment`, `apply`).
    Overlay {
        #[command(subcommand)]
        subcommand: OverlayCommand,
    },
    /// Export decompiled functions into `.c`, `binstudio_types.h`, and `manifest.json` (`export_c_project` parity).
    ExportC {
        binary: PathBuf,
        #[arg(short = 'o', long = "out-dir")]
        out_dir: PathBuf,
        #[arg(long = "filter-rva")]
        filter_rvas: Vec<String>,
        #[arg(long, default_value_t = 200)]
        max_functions: usize,
        #[arg(long)]
        workspace_root: Option<PathBuf>,
        #[arg(long)]
        pdb: Option<PathBuf>,
    },
    /// Compact an `.bst` WAL file down to header + single materialized snapshot.
    Compact {
        binary: PathBuf,
        #[arg(long)]
        pdb: Option<PathBuf>,
    },
    /// Start the headless `binstudio-mcp` server over `--stdio` (default) or loopback `--http`.
    Mcp {
        binary: Option<PathBuf>,
        #[arg(long)]
        stdio: bool,
        #[arg(long)]
        http: bool,
        #[arg(long)]
        workspace_root: Option<PathBuf>,
        #[arg(long)]
        bearer_token: Option<String>,
        #[arg(long)]
        sessions_dir: Option<PathBuf>,
        #[arg(long)]
        pdb: Option<PathBuf>,
    },
    /// Bridge stdio JSON-RPC messages to a live Streamable HTTP studio session.
    McpBridge {
        #[arg(long)]
        latest: bool,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long)]
        sessions_dir: Option<PathBuf>,
    },
    /// Attach to a live studio session (`~/.binstudio/sessions/<pid>.json`) and query/invoke tools.
    Attach {
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long)]
        latest: bool,
        #[arg(long)]
        sessions_dir: Option<PathBuf>,
        #[arg(long)]
        tool: Option<String>,
        #[arg(long)]
        args: Option<String>,
        #[arg(long)]
        list_tools: bool,
        #[arg(long)]
        status: bool,
    },
    /// Benchmark repeated cold binary loads and report min/median/max timings.
    BenchLoad {
        binary: PathBuf,
        #[arg(long, default_value_t = 3)]
        runs: usize,
        #[arg(long)]
        threads: Option<usize>,
        #[arg(long)]
        parse_only: bool,
        #[arg(long)]
        pdb: Option<PathBuf>,
    },
    /// Install the bundled BinStudio AI agent skill (`SKILL.md`) for Claude, Codex, or Cursor.
    InstallSkill {
        /// Target AI coding agent directory layout (`claude`, `codex`, `cursor`, or `all`).
        #[arg(long, value_enum, default_value_t = SkillAgent::All)]
        agent: SkillAgent,
        /// Custom base directory instead of `$HOME` (writes `.claude/`, `.codex/`, `.cursor/` underneath).
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Show planned destinations without creating directories or writing files.
        #[arg(long)]
        dry_run: bool,
        /// Print the embedded `SKILL.md` document to stdout without writing files.
        #[arg(long)]
        print: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        // The reader closed the pipe early (`binstudio ... | head`) and wants no more output.
        Err(CliError::Stdout(err)) if err.kind() == std::io::ErrorKind::BrokenPipe => {
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}

fn run(cli: Cli) -> Result<(), CliError> {
    let json = cli.json;
    let no_mmap = cli.no_mmap;
    let open_args = DbOpenArgs {
        no_mmap,
        project: cli.project.as_deref(),
        force_rebase: cli.force_rebase,
    };

    match cli.command {
        Command::Info { binary, pdb } => cmd_info(&binary, &open_args, pdb, json),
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
            cursor,
            pdb,
        } => {
            let eff_offset = match cursor.as_deref() {
                Some(c) => bounds::parse_offset_cursor(Some(c)).map_err(CliError::InvalidArgs)?,
                None => offset,
            };
            cmd_funcs(
                &binary,
                &open_args,
                pdb,
                filter.as_deref(),
                sort,
                limit,
                eff_offset,
                json,
            )
        }
        Command::Strings {
            binary,
            query,
            regex,
            section,
            limit,
            offset,
            cursor,
        } => {
            let eff_offset = match cursor.as_deref() {
                Some(c) => bounds::parse_offset_cursor(Some(c)).map_err(CliError::InvalidArgs)?,
                None => offset,
            };
            cmd_strings(
                &binary,
                no_mmap,
                query.as_deref(),
                regex,
                section.as_deref(),
                limit,
                eff_offset,
                json,
            )
        }
        Command::Xrefs {
            binary,
            target,
            direction,
            limit,
            offset,
            cursor,
        } => {
            let eff_offset = match cursor.as_deref() {
                Some(c) => bounds::parse_offset_cursor(Some(c)).map_err(CliError::InvalidArgs)?,
                None => offset,
            };
            cmd_xrefs(
                &binary, &open_args, &target, direction, limit, eff_offset, json,
            )
        }
        Command::Disasm {
            binary,
            target,
            max_insns,
            cursor_rva,
        } => cmd_disasm(
            &binary,
            &open_args,
            &target,
            max_insns,
            cursor_rva.as_deref(),
            json,
        ),
        Command::Decompile {
            binary,
            target,
            func_flag,
            addrs,
            threads,
            wal,
            line_start,
            cursor,
            max_lines,
            no_line_map,
            pdb,
        } => {
            let eff_wal = wal.as_deref().or(open_args.project);
            if let Some(addrs_spec) = addrs {
                return cmd_decompile_batch(
                    &binary,
                    no_mmap,
                    pdb,
                    eff_wal,
                    open_args.force_rebase,
                    &addrs_spec,
                    threads,
                    json,
                );
            }
            let resolved = target.or(func_flag).ok_or_else(|| {
                CliError::InvalidArgs(
                    "decompile requires a target function name or VA (positional, --func, or --addrs)"
                        .to_string(),
                )
            })?;
            let eff_start = match cursor.as_deref() {
                Some(c) if line_start == 0 => {
                    bounds::parse_line_cursor(Some(c)).map_err(CliError::InvalidArgs)?
                }
                _ => line_start,
            };
            cmd_decompile(
                &binary,
                no_mmap,
                pdb,
                eff_wal,
                open_args.force_rebase,
                &resolved,
                eff_start,
                max_lines,
                !no_line_map,
                threads,
                json,
            )
        }
        Command::Callgraph {
            binary,
            root,
            depth,
            direction,
            max_nodes,
            pdb,
        } => cmd_callgraph(
            &binary, &open_args, pdb, &root, depth, direction, max_nodes, json,
        ),
        Command::Overlay { subcommand } => run_overlay_command(subcommand, &open_args, json),
        Command::ExportC {
            binary,
            out_dir,
            filter_rvas,
            max_functions,
            workspace_root,
            pdb,
        } => cmd_export_c(
            &binary,
            &open_args,
            pdb,
            &out_dir,
            &filter_rvas,
            max_functions,
            workspace_root.as_deref(),
            json,
        ),
        Command::Compact { binary, pdb } => run_compact(&binary, &open_args, pdb, json),
        Command::Mcp {
            binary,
            stdio,
            http,
            workspace_root,
            bearer_token,
            sessions_dir,
            pdb,
        } => run_mcp_command(
            binary,
            stdio,
            http,
            workspace_root,
            bearer_token,
            sessions_dir,
            pdb,
            &open_args,
            json,
        ),
        Command::McpBridge {
            latest,
            pid,
            sessions_dir,
        } => run_mcp_bridge_command(latest, pid, sessions_dir),
        Command::Attach {
            pid,
            latest,
            sessions_dir,
            tool,
            args,
            list_tools,
            status: _,
        } => run_attach_command(pid, latest, sessions_dir, tool, args, list_tools, json),
        Command::BenchLoad {
            binary,
            runs,
            threads,
            parse_only,
            pdb,
        } => cmd_bench_load(&binary, no_mmap, pdb, runs, threads, parse_only, json),
        Command::InstallSkill {
            agent,
            dir,
            dry_run,
            print,
        } => run_install_skill(agent, dir, dry_run, print, json),
    }
}

pub(crate) fn open_index(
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

pub(crate) fn open_db(
    binary: &Path,
    load_opts: LoadOptions,
    project: Option<&Path>,
    force_rebase: bool,
) -> Result<BinDb, CliError> {
    Ok(BinDb::open_binary(
        binary,
        &load_opts,
        project,
        force_rebase,
    )?)
}

pub(crate) fn print_json<T: Serialize>(value: &T) -> Result<(), CliError> {
    outln!("{}", serde_json::to_string_pretty(value)?)?;
    Ok(())
}

fn cmd_info(
    binary: &Path,
    open_args: &DbOpenArgs<'_>,
    pdb: Option<PathBuf>,
    json: bool,
) -> Result<(), CliError> {
    let db = open_db(
        binary,
        LoadOptions {
            no_mmap: open_args.no_mmap,
            pdb_path: pdb,
        },
        open_args.project,
        open_args.force_rebase,
    )?;
    let idx = &db.base;
    let overlay_rev = db.overlay().revision;
    let project_wal = db.wal_path().map(|p| p.to_string_lossy().into_owned());

    if json {
        #[derive(Serialize)]
        struct InfoOut<'a> {
            binary: String,
            format: binstudio_loader::BinaryFormat,
            arch: binstudio_loader::BinaryArch,
            arch_label: String,
            is_arm64e: bool,
            sha256: String,
            binary_sha256: String,
            image_base: String,
            entry_va: String,
            pdb_path: &'a Option<String>,
            fat_slices: &'a [binstudio_loader::FatSliceInfo],
            sections: &'a [binstudio_loader::SectionRecord],
            section_count: usize,
            func_count: usize,
            string_count: usize,
            xref_count: usize,
            project_wal: Option<String>,
            overlay_revision: u64,
            metrics: &'a binstudio_loader::LoaderMetrics,
            stats: &'a binstudio_loader::IndexStats,
            timings: &'a binstudio_loader::IndexTimings,
        }
        let sha = idx.sha256_hex();
        return print_json(&InfoOut {
            binary: binary.display().to_string(),
            format: idx.format,
            arch: idx.arch,
            arch_label: idx.arch_label(),
            is_arm64e: idx.is_arm64e,
            sha256: sha.clone(),
            binary_sha256: sha,
            image_base: format!("{:#x}", idx.image_base),
            entry_va: format!("{:#x}", idx.entry_va),
            pdb_path: &idx.pdb_path,
            fat_slices: &idx.fat_slices,
            sections: &idx.sections,
            section_count: idx.sections.len(),
            func_count: idx.stats.function_count,
            string_count: idx.stats.string_count,
            xref_count: idx.stats.xref_count,
            project_wal,
            overlay_revision: overlay_rev,
            metrics: &idx.metrics,
            stats: &idx.stats,
            timings: &idx.timings,
        });
    }

    outln!("Binary:      {}", binary.display())?;
    outln!(
        "Target:      {} (arm64e={})",
        idx.arch_label(),
        idx.is_arm64e
    )?;
    outln!("SHA-256:     {}", idx.sha256_hex())?;
    outln!("Image base:  {:#x}", idx.image_base)?;
    outln!("Entry VA:    {:#x}", idx.entry_va)?;
    if let Some(ref wal_file) = project_wal {
        outln!("Project WAL: {wal_file} (overlay rev {overlay_rev})")?;
    }
    outln!(
        "Counts:      {} functions, {} strings, {} xrefs ({} calls)",
        idx.stats.function_count,
        idx.stats.string_count,
        idx.stats.xref_count,
        idx.stats.call_xref_count
    )?;
    outln!(
        "Timings:     total {:.2} ms (s0={:.2}, s1={:.2}, s2={:.2}, s3={:.2})",
        idx.timings.total_ms,
        idx.timings.stage0_ms,
        idx.timings.stage1_ms,
        idx.timings.stage2_ms,
        idx.timings.stage3_ms
    )?;
    outln!("Sections ({}):", idx.sections.len())?;
    for sec in &idx.sections {
        outln!(
            "  {:<18} va={:#012x} size={:#10x} exec={} ro={} cstr={}",
            sec.name,
            sec.va,
            sec.file_size,
            sec.executable,
            sec.is_rodata,
            sec.is_cstring
        )?;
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
            timings: &'a binstudio_loader::IndexTimings,
            stats: &'a binstudio_loader::IndexStats,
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

    outln!(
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
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_funcs(
    binary: &Path,
    open_args: &DbOpenArgs<'_>,
    pdb: Option<PathBuf>,
    filter: Option<&str>,
    sort: FuncSort,
    limit: usize,
    offset: usize,
    json: bool,
) -> Result<(), CliError> {
    let db = open_db(
        binary,
        LoadOptions {
            no_mmap: open_args.no_mmap,
            pdb_path: pdb,
        },
        open_args.project,
        open_args.force_rebase,
    )?;
    let idx = &db.base;
    let overlay = db.overlay();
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
        caller_count: usize,
        callee_count: usize,
        has_strings: bool,
        overlay_rev: u64,
        seed_source: Option<binstudio_loader::SeedSource>,
    }

    let mut rows: Vec<FuncRow> = idx
        .functions
        .iter()
        .enumerate()
        .filter_map(|(i, rec)| {
            let id = i as FuncId;
            let name = overlay.func_name(idx, id).into_owned();
            let rva_str = format!("{:#x}", rec.start_va);
            if let Some(ref f) = filter_lower
                && !name.to_ascii_lowercase().contains(f)
                && !rva_str.contains(f)
            {
                return None;
            }
            let callers = idx.callers_of(id).len();
            let callees = idx.callees_of(id).len();
            Some(FuncRow {
                func_id: id,
                rva: rva_str,
                rva_num: rec.start_va,
                size: rec.size(),
                name,
                callers,
                callees,
                caller_count: callers,
                callee_count: callees,
                has_strings: rec.has_strings(),
                overlay_rev: overlay.func_rev(id),
                seed_source: rec.seed_source(),
            })
        })
        .collect();

    match sort {
        FuncSort::Va | FuncSort::Rva => rows.sort_by_key(|r| r.rva_num),
        FuncSort::Size => {
            rows.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.rva_num.cmp(&b.rva_num)))
        }
        FuncSort::Name => {
            rows.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.rva_num.cmp(&b.rva_num)))
        }
        FuncSort::Xrefs => rows.sort_by(|a, b| {
            (b.caller_count + b.callee_count)
                .cmp(&(a.caller_count + a.callee_count))
                .then_with(|| a.rva_num.cmp(&b.rva_num))
        }),
    }

    let total_count = rows.len();
    let start = offset.min(total_count);
    let end = start.saturating_add(limit).min(total_count);
    let page = &rows[start..end];
    let truncated = end < total_count;
    let next_cursor = truncated.then(|| format!("offset:{end}"));

    if json {
        #[derive(Serialize)]
        struct FuncsOut<'a> {
            revision: u64,
            total_count: usize,
            offset: usize,
            returned_count: usize,
            truncated: bool,
            next_cursor: Option<String>,
            functions: &'a [FuncRow],
        }
        return print_json(&FuncsOut {
            revision: overlay.revision,
            total_count,
            offset: start,
            returned_count: page.len(),
            truncated,
            next_cursor,
            functions: page,
        });
    }

    outln!(
        "Functions ({}..{} of {} matching):",
        start,
        end,
        total_count
    )?;
    for row in page {
        outln!(
            "  #{:<5} {:<14} size={:<6} in={:<3} out={:<3} {}",
            row.func_id,
            row.rva,
            row.size,
            row.callers,
            row.callees,
            row.name
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_strings(
    binary: &Path,
    no_mmap: bool,
    query: Option<&str>,
    use_regex: bool,
    section: Option<&str>,
    limit: usize,
    offset: usize,
    json: bool,
) -> Result<(), CliError> {
    let idx = open_index(binary, no_mmap, None, None)?;
    let compiled_re = if use_regex {
        query
            .filter(|q| !q.is_empty())
            .map(Regex::new)
            .transpose()?
    } else {
        None
    };
    let query_lower = if !use_regex {
        query.filter(|q| !q.is_empty()).map(str::to_ascii_lowercase)
    } else {
        None
    };
    let section_lower = section
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    #[derive(Serialize)]
    struct StringRow {
        rva: String,
        section: String,
        encoding: String,
        file_off: u32,
        len: usize,
        value: String,
        value_preview: String,
        xref_count: usize,
    }

    let rows: Vec<StringRow> = idx
        .strings
        .iter()
        .filter_map(|s| {
            let val = idx.string_value(s)?;
            let sec = ops::find_section_name(&idx, s.va).unwrap_or("");
            if let Some(ref sec_f) = section_lower
                && !sec.to_ascii_lowercase().contains(sec_f)
            {
                return None;
            }
            if let Some(ref re) = compiled_re {
                if !re.is_match(val) {
                    return None;
                }
            } else if let Some(ref q) = query_lower
                && !val.to_ascii_lowercase().contains(q)
            {
                return None;
            }
            Some(StringRow {
                rva: format!("{:#x}", s.va),
                section: sec.to_string(),
                encoding: ops::string_encoding_label(s.len_and_enc).to_string(),
                file_off: s.file_off,
                len: s.len(),
                value: val.to_string(),
                value_preview: bounds::safe_utf8_preview(val, 240),
                xref_count: idx.xrefs_to(s.va).len(),
            })
        })
        .collect();

    let total_count = rows.len();
    let start = offset.min(total_count);
    let end = start.saturating_add(limit).min(total_count);
    let page = &rows[start..end];
    let truncated = end < total_count;
    let next_cursor = truncated.then(|| format!("offset:{end}"));

    if json {
        #[derive(Serialize)]
        struct StringsOut<'a> {
            total_count: usize,
            offset: usize,
            returned_count: usize,
            truncated: bool,
            next_cursor: Option<String>,
            strings: &'a [StringRow],
        }
        return print_json(&StringsOut {
            total_count,
            offset: start,
            returned_count: page.len(),
            truncated,
            next_cursor,
            strings: page,
        });
    }

    outln!("Strings ({}..{} of {} matching):", start, end, total_count)?;
    for row in page {
        outln!(
            "  {:<14} [{} {} xrefs={}] {:?}",
            row.rva,
            row.section,
            row.len,
            row.xref_count,
            row.value_preview
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_xrefs(
    binary: &Path,
    open_args: &DbOpenArgs<'_>,
    target: &str,
    direction: XrefDirection,
    limit: usize,
    offset: usize,
    json: bool,
) -> Result<(), CliError> {
    let db = open_db(
        binary,
        LoadOptions {
            no_mmap: open_args.no_mmap,
            pdb_path: None,
        },
        open_args.project,
        open_args.force_rebase,
    )?;
    let (target_va, func_id) = ops::resolve_va_and_func(&db, target)
        .map_err(|_| CliError::TargetNotFound(target.to_string()))?;
    let idx = &db.base;
    let overlay = db.overlay();

    #[derive(Clone, Serialize)]
    struct XrefRow {
        direction: &'static str,
        from_va: String,
        to_va: String,
        from_rva: String,
        to_rva: String,
        func_rva: Option<String>,
        func_name: Option<String>,
        kind: Option<binstudio_loader::XrefKind>,
    }

    let map_in = |x: &Xref| {
        let from_va = x.from_va();
        let caller_fid = idx.find_function(from_va);
        XrefRow {
            direction: "to",
            from_va: format!("{from_va:#x}"),
            to_va: format!("{:#x}", x.to_va),
            from_rva: format!("{from_va:#x}"),
            to_rva: format!("{:#x}", x.to_va),
            func_rva: caller_fid.map(|fid| format!("{:#x}", idx.functions[fid as usize].start_va)),
            func_name: caller_fid.map(|fid| overlay.func_name(idx, fid).into_owned()),
            kind: x.kind(),
        }
    };

    let map_out = |x: &Xref| {
        let to_va = x.to_va;
        let callee_fid = idx
            .function_by_va(to_va)
            .map(|(id, _)| id)
            .or_else(|| idx.find_function(to_va));
        XrefRow {
            direction: "from",
            from_va: format!("{:#x}", x.from_va()),
            to_va: format!("{to_va:#x}"),
            from_rva: format!("{:#x}", x.from_va()),
            to_rva: format!("{to_va:#x}"),
            func_rva: callee_fid
                .map(|id| format!("{:#x}", idx.functions[id as usize].start_va))
                .or_else(|| {
                    idx.import_stubs
                        .contains_key(&to_va)
                        .then(|| format!("{to_va:#x}"))
                }),
            func_name: overlay.func_name_at(idx, to_va).map(|c| c.into_owned()),
            kind: x.kind(),
        }
    };

    let all_in: Vec<XrefRow> = match direction {
        XrefDirection::To | XrefDirection::Both => {
            idx.xrefs_to(target_va).iter().map(map_in).collect()
        }
        XrefDirection::From => Vec::new(),
    };
    let all_out: Vec<XrefRow> = match (direction, func_id) {
        (XrefDirection::From | XrefDirection::Both, Some(id)) => {
            idx.scan_function_xrefs(id).iter().map(map_out).collect()
        }
        _ => Vec::new(),
    };

    let mut combined: Vec<XrefRow> = Vec::with_capacity(all_in.len() + all_out.len());
    combined.extend(all_in.iter().cloned());
    combined.extend(all_out.iter().cloned());

    let total_count = combined.len();
    let start = offset.min(total_count);
    let end = start.saturating_add(limit).min(total_count);
    let page_items = &combined[start..end];
    let truncated = end < total_count;
    let next_cursor = truncated.then(|| format!("offset:{end}"));

    let incoming: Vec<XrefRow> = all_in.into_iter().take(limit).collect();
    let outgoing: Vec<XrefRow> = all_out.into_iter().take(limit).collect();

    if json {
        #[derive(Serialize)]
        struct XrefsOut<'a> {
            revision: u64,
            target: String,
            rva: String,
            func_id: Option<FuncId>,
            total_count: usize,
            returned_count: usize,
            truncated: bool,
            next_cursor: Option<String>,
            items: &'a [XrefRow],
            incoming: Vec<XrefRow>,
            outgoing: Vec<XrefRow>,
        }
        return print_json(&XrefsOut {
            revision: overlay.revision,
            target: target.to_string(),
            rva: format!("{target_va:#x}"),
            func_id,
            total_count,
            returned_count: page_items.len(),
            truncated,
            next_cursor,
            items: page_items,
            incoming,
            outgoing,
        });
    }

    outln!(
        "Xrefs for {} (va={:#x}, func_id={:?}): {} incoming, {} outgoing",
        target,
        target_va,
        func_id,
        incoming.len(),
        outgoing.len()
    )?;
    for x in page_items {
        outln!(
            "  {:<4} {} -> {} ({:?}) {}",
            x.direction.to_ascii_uppercase(),
            x.from_va,
            x.to_va,
            x.kind,
            x.func_name.as_deref().unwrap_or("")
        )?;
    }
    Ok(())
}

fn cmd_disasm(
    binary: &Path,
    open_args: &DbOpenArgs<'_>,
    target: &str,
    max_insns: usize,
    cursor_rva: Option<&str>,
    json: bool,
) -> Result<(), CliError> {
    let db = open_db(
        binary,
        LoadOptions {
            no_mmap: open_args.no_mmap,
            pdb_path: None,
        },
        open_args.project,
        open_args.force_rebase,
    )?;
    let (target_va, func_id) = ops::resolve_va_and_func(&db, target)
        .map_err(|_| CliError::TargetNotFound(target.to_string()))?;
    let cursor_va = bounds::parse_rva_cursor(cursor_rva).map_err(CliError::InvalidArgs)?;

    let idx = &db.base;
    let overlay = db.overlay();

    let mut xrefs_by_from: HashMap<u64, Vec<String>> = HashMap::new();
    if let Some(fid) = func_id {
        for x in idx.scan_function_xrefs(fid) {
            let label = match overlay.func_name_at(idx, x.to_va) {
                Some(name) => format!("{name}@{:#x}", x.to_va),
                None => format!("{:#x}", x.to_va),
            };
            xrefs_by_from.entry(x.from_va()).or_default().push(label);
        }
    }

    let cap = max_insns.max(1);
    let all_insns = if let Some(id) = func_id {
        idx.disassemble_function(id, 8192)
    } else {
        let start = cursor_va.unwrap_or(target_va);
        let span = (cap as u64).saturating_mul(16).max(64);
        idx.disassemble_range(start, start.saturating_add(span), cap + 1)
    };

    #[derive(Serialize)]
    struct InsnRow {
        rva: String,
        bytes: String,
        bytes_hex: String,
        mnemonic: String,
        operands: String,
        comment: Option<String>,
        xrefs_out: Vec<String>,
        call_target: Option<String>,
        branch_target: Option<String>,
        is_return: bool,
    }

    let filtered: Vec<InsnRow> = all_insns
        .iter()
        .filter(|i| cursor_va.is_none_or(|min_va| i.va >= min_va))
        .map(|i| {
            let mut operands = i.operands.clone();
            if let Some(t_va) = i.call_target
                && let Some(t_name) = overlay.func_name_at(idx, t_va)
            {
                operands = format!("{t_name} ; {t_va:#x}");
            }
            let bytes = i.bytes_hex();
            InsnRow {
                rva: format!("{:#x}", i.va),
                bytes: bytes.clone(),
                bytes_hex: bytes,
                mnemonic: i.mnemonic.clone(),
                operands,
                comment: overlay.comment_at(i.va).map(|c| c.text.clone()),
                xrefs_out: xrefs_by_from.remove(&i.va).unwrap_or_default(),
                call_target: i.call_target.map(|a| format!("{a:#x}")),
                branch_target: i.branch_target.map(|a| format!("{a:#x}")),
                is_return: i.is_return,
            }
        })
        .collect();

    let total_count = filtered.len();
    let end = cap.min(total_count);
    let truncated = end < total_count;
    let next_cursor = truncated
        .then(|| filtered.get(end).map(|r| format!("rva:{}", r.rva)))
        .flatten();
    let rows = &filtered[..end];

    if json {
        #[derive(Serialize)]
        struct DisasmOut<'a> {
            revision: u64,
            target: &'a str,
            rva: String,
            func_id: Option<FuncId>,
            count: usize,
            total_count: usize,
            returned_count: usize,
            truncated: bool,
            next_cursor: Option<String>,
            instructions: &'a [InsnRow],
        }
        return print_json(&DisasmOut {
            revision: overlay.revision,
            target,
            rva: format!("{target_va:#x}"),
            func_id,
            count: rows.len(),
            total_count,
            returned_count: rows.len(),
            truncated,
            next_cursor,
            instructions: rows,
        });
    }

    outln!(
        "Disassembly at {target_va:#x} ({} of {} instructions):",
        rows.len(),
        total_count
    )?;
    for row in rows {
        let cmt = row
            .comment
            .as_deref()
            .map(|c| format!(" ; {c}"))
            .unwrap_or_default();
        outln!(
            "  {:<12} {:<16} {:<8} {}{}",
            row.rva,
            row.bytes,
            row.mnemonic,
            row.operands,
            cmt
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_decompile(
    binary: &Path,
    no_mmap: bool,
    pdb_path: Option<PathBuf>,
    wal: Option<&Path>,
    force_rebase: bool,
    target: &str,
    line_start: usize,
    max_lines: usize,
    include_line_map: bool,
    threads: Option<usize>,
    json: bool,
) -> Result<(), CliError> {
    let run_single = || -> Result<(u64, Arc<binstudio_decompile::DecompiledFunction>), CliError> {
        let opts = LoadOptions {
            no_mmap,
            pdb_path: pdb_path.clone(),
        };
        let db = Arc::new(BinDb::open_binary(binary, &opts, wal, force_rebase)?);
        let func_id = ops::resolve_func_id(&db, target)
            .map_err(|_| CliError::TargetNotFound(target.to_string()))?;
        let decompiled = db.decompile_function(func_id)?;
        let revision = db.overlay().revision;
        Ok((revision, decompiled))
    };
    let (revision, decompiled) = if let Some(n) = threads {
        let count = n.clamp(1, 256);
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(count)
            .stack_size(8 * 1024 * 1024)
            .build()?;
        pool.install(run_single)?
    } else {
        run_single()?
    };

    let total_count = decompiled.lines.len();
    let start = line_start.min(total_count);
    let end = start.saturating_add(max_lines.max(1)).min(total_count);
    let page_lines = &decompiled.lines[start..end];
    let page_rvas: Option<Vec<Option<u64>>> =
        include_line_map.then(|| decompiled.line_to_rva[start..end].to_vec());
    let truncated = end < total_count;
    let next_cursor = truncated.then(|| format!("line:{end}"));

    let page_code = if start == 0 && end == total_count {
        decompiled.c_code.clone()
    } else {
        page_lines
            .iter()
            .map(|l| l.text.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    };

    if json {
        #[derive(Serialize)]
        struct DecompileOut<'a> {
            revision: u64,
            func_id: FuncId,
            rva: String,
            name: &'a str,
            signature: &'a str,
            vars: &'a [binstudio_decompile::RecoveredVar],
            lines: &'a [binstudio_decompile::DecompiledLine],
            line_to_rva: Option<Vec<Option<u64>>>,
            c_code: String,
            warnings: &'a [String],
            warning_count: usize,
            total_count: usize,
            returned_count: usize,
            truncated: bool,
            next_cursor: Option<String>,
        }
        return print_json(&DecompileOut {
            revision,
            func_id: decompiled.func_id,
            rva: format!("{:#x}", decompiled.rva),
            name: &decompiled.name,
            signature: &decompiled.signature,
            vars: &decompiled.vars,
            lines: page_lines,
            line_to_rva: page_rvas,
            c_code: page_code,
            warnings: &decompiled.warnings,
            warning_count: decompiled.warnings.len(),
            total_count,
            returned_count: page_lines.len(),
            truncated,
            next_cursor,
        });
    }

    for warning in &decompiled.warnings {
        outln!("/* WARNING: {warning} */")?;
    }
    outln!("{page_code}")?;
    Ok(())
}

fn parse_addrs_spec(spec: &str) -> Result<Vec<String>, CliError> {
    let raw = if let Some(path) = spec.strip_prefix('@') {
        std::fs::read_to_string(path).map_err(|e| {
            CliError::InvalidArgs(format!("failed to read --addrs file '{path}': {e}"))
        })?
    } else {
        spec.to_string()
    };
    let items: Vec<String> = raw
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .map(ToString::to_string)
        .collect();
    if items.is_empty() {
        return Err(CliError::InvalidArgs(
            "--addrs produced an empty target list".to_string(),
        ));
    }
    Ok(items)
}

#[allow(clippy::too_many_arguments)]
fn cmd_decompile_batch(
    binary: &Path,
    no_mmap: bool,
    pdb_path: Option<PathBuf>,
    wal: Option<&Path>,
    force_rebase: bool,
    addrs_spec: &str,
    threads: Option<usize>,
    json: bool,
) -> Result<(), CliError> {
    use rayon::prelude::*;

    let targets = parse_addrs_spec(addrs_spec)?;
    let t0 = std::time::Instant::now();

    #[derive(Serialize)]
    struct BatchItem {
        target: String,
        func_id: FuncId,
        rva: String,
        name: String,
        signature: String,
        line_count: usize,
        c_bytes: usize,
        warning_count: usize,
        warnings: Vec<String>,
    }

    let run_batch = || -> Result<(f64, Vec<BatchItem>), CliError> {
        let opts = LoadOptions {
            no_mmap,
            pdb_path: pdb_path.clone(),
        };
        let db = Arc::new(BinDb::open_binary(binary, &opts, wal, force_rebase)?);
        let load_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let items = targets
            .par_iter()
            .map(|tgt| {
                let func_id = ops::resolve_func_id(&db, tgt)
                    .map_err(|_| CliError::TargetNotFound(tgt.clone()))?;
                let dec = db.decompile_function(func_id)?;
                Ok(BatchItem {
                    target: tgt.clone(),
                    func_id: dec.func_id,
                    rva: format!("{:#x}", dec.rva),
                    name: dec.name.clone(),
                    signature: dec.signature.clone(),
                    line_count: dec.lines.len(),
                    c_bytes: dec.c_code.len(),
                    warning_count: dec.warnings.len(),
                    warnings: dec.warnings.clone(),
                })
            })
            .collect::<Result<Vec<_>, CliError>>()?;
        Ok((load_ms, items))
    };

    let (load_ms, items) = if let Some(n) = threads {
        let count = n.clamp(1, 256);
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(count)
            .stack_size(8 * 1024 * 1024)
            .build()?;
        pool.install(run_batch)?
    } else {
        run_batch()?
    };
    let total_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let decompile_ms = (total_ms - load_ms).max(0.0);

    if json {
        #[derive(Serialize)]
        struct BatchOut {
            binary: String,
            count: usize,
            threads: Option<usize>,
            load_ms: f64,
            decompile_ms: f64,
            total_ms: f64,
            results: Vec<BatchItem>,
        }
        return print_json(&BatchOut {
            binary: binary.display().to_string(),
            count: items.len(),
            threads,
            load_ms,
            decompile_ms,
            total_ms,
            results: items,
        });
    }

    outln!(
        "Decompiled {} functions in {:.2} ms (load={:.2} ms, decompile={:.2} ms)",
        items.len(),
        total_ms,
        load_ms,
        decompile_ms
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_callgraph(
    binary: &Path,
    open_args: &DbOpenArgs<'_>,
    pdb: Option<PathBuf>,
    root: &str,
    depth: usize,
    direction: CallgraphDirArg,
    max_nodes: usize,
    json: bool,
) -> Result<(), CliError> {
    let db = open_db(
        binary,
        LoadOptions {
            no_mmap: open_args.no_mmap,
            pdb_path: pdb,
        },
        open_args.project,
        open_args.force_rebase,
    )?;
    let dir = match direction {
        CallgraphDirArg::Callees => ops::CallgraphDirection::Callees,
        CallgraphDirArg::Callers => ops::CallgraphDirection::Callers,
        CallgraphDirArg::Both => ops::CallgraphDirection::Both,
    };
    let res =
        ops::compute_callgraph(&db, root, depth, dir, max_nodes).map_err(CliError::InvalidArgs)?;

    if json {
        return print_json(&res);
    }

    outln!(
        "Callgraph root={} (depth={}, direction={}, {} nodes, {} edges):",
        res.root.name,
        res.depth,
        res.direction,
        res.nodes.len(),
        res.edges.len()
    )?;
    for n in &res.nodes {
        outln!(
            "  [d={}] {} ({})",
            n.depth,
            n.name,
            n.rva.as_deref().unwrap_or("external")
        )?;
    }
    for e in &res.edges {
        outln!("  {} -> {}", e.from, e.to)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_export_c(
    binary: &Path,
    open_args: &DbOpenArgs<'_>,
    pdb: Option<PathBuf>,
    out_dir: &Path,
    filter_rvas: &[String],
    max_functions: usize,
    workspace_root: Option<&Path>,
    json: bool,
) -> Result<(), CliError> {
    let db = open_db(
        binary,
        LoadOptions {
            no_mmap: open_args.no_mmap,
            pdb_path: pdb,
        },
        open_args.project,
        open_args.force_rebase,
    )?;
    let filter_slice = (!filter_rvas.is_empty()).then_some(filter_rvas);
    let out_str = out_dir.to_string_lossy();
    let res = ops::export_c_project(&db, &out_str, workspace_root, filter_slice, max_functions)
        .map_err(CliError::InvalidArgs)?;

    if json {
        return print_json(&res);
    }

    outln!(
        "Exported {} functions ({} failed) to {} (rev {})",
        res.exported_count,
        res.failed_count,
        res.out_dir,
        res.revision
    )?;
    outln!("  header:   {}", res.header_file)?;
    outln!("  manifest: {}", res.manifest_file)?;
    Ok(())
}

fn cmd_bench_load(
    binary: &Path,
    no_mmap: bool,
    pdb: Option<PathBuf>,
    runs: usize,
    threads: Option<usize>,
    parse_only: bool,
    json: bool,
) -> Result<(), CliError> {
    let iterations = runs.max(1);
    let mut samples = Vec::with_capacity(iterations);
    let mut last_stats = None;

    for _ in 0..iterations {
        let idx = if parse_only {
            let opts = LoadOptions {
                no_mmap,
                pdb_path: pdb.clone(),
            };
            BinaryIndex::parse_headers_only(binary, &opts)?
        } else {
            open_index(binary, no_mmap, pdb.clone(), threads)?
        };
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
            parse_only: bool,
            min_ms: f64,
            median_ms: f64,
            max_ms: f64,
            mean_ms: f64,
            samples: Vec<binstudio_loader::IndexTimings>,
            stats: binstudio_loader::IndexStats,
        }
        return print_json(&BenchOut {
            binary: binary.display().to_string(),
            runs: iterations,
            threads,
            parse_only,
            min_ms,
            median_ms,
            max_ms,
            mean_ms,
            samples,
            stats,
        });
    }

    outln!(
        "Benchmarked {} ({} runs, parse_only={}, {} funcs, {} strings): min={:.2} ms median={:.2} ms mean={:.2} ms max={:.2} ms",
        binary.display(),
        iterations,
        parse_only,
        stats.function_count,
        stats.string_count,
        min_ms,
        median_ms,
        mean_ms,
        max_ms
    )?;
    Ok(())
}
