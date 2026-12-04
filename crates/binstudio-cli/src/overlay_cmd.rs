//! Overlay subcommand handlers (`status`, `rename-fn`, `rename-var`, `retype-var`,
//! `comment`, `apply`, and `compact`) for `binstudio`.

use std::path::{Path, PathBuf};

use binstudio_db::{CommitAuthor, MAX_BATCH_OPS, OverlayOp};
use binstudio_loader::LoadOptions;
use binstudio_mcp::PatchOperationInput;
use binstudio_mcp::ops;
use clap::Subcommand;
use serde::Serialize;
use serde_json::json;

use crate::{CliError, open_db, print_json};

#[derive(Subcommand, Debug)]
pub enum OverlayCommand {
    /// Inspect overlay revision, counts, changed functions, and WAL state.
    Status {
        binary: PathBuf,
        #[arg(long)]
        since_rev: Option<u64>,
        #[arg(long)]
        pdb: Option<PathBuf>,
    },
    /// Rename a function by RVA or current name.
    RenameFn {
        binary: PathBuf,
        target: String,
        new_name: String,
        #[arg(long)]
        pdb: Option<PathBuf>,
    },
    /// Rename a variable or parameter within a function.
    RenameVar {
        binary: PathBuf,
        func_target: String,
        var_id: String,
        new_name: String,
        #[arg(long)]
        pdb: Option<PathBuf>,
    },
    /// Set the C type of a variable or parameter within a function.
    RetypeVar {
        binary: PathBuf,
        func_target: String,
        var_id: String,
        c_type: String,
        #[arg(long)]
        pdb: Option<PathBuf>,
    },
    /// Set or clear a line/plate UTF-8 comment at an RVA or function name.
    Comment {
        binary: PathBuf,
        target: String,
        text: Option<String>,
        #[arg(long)]
        clear: bool,
        #[arg(long, default_value = "line")]
        kind: String,
        #[arg(long)]
        pdb: Option<PathBuf>,
    },
    /// Atomically apply up to 100 operations from a JSON patch plan file.
    Apply {
        binary: PathBuf,
        plan_path: PathBuf,
        #[arg(long)]
        pdb: Option<PathBuf>,
    },
}

pub struct DbOpenArgs<'a> {
    pub no_mmap: bool,
    pub project: Option<&'a Path>,
    pub force_rebase: bool,
}

pub fn run_overlay_command(
    sub: OverlayCommand,
    open_args: &DbOpenArgs<'_>,
    json_out: bool,
) -> Result<(), CliError> {
    match sub {
        OverlayCommand::Status {
            binary,
            since_rev,
            pdb,
        } => {
            let db = open_db(
                &binary,
                LoadOptions {
                    no_mmap: open_args.no_mmap,
                    pdb_path: pdb,
                },
                open_args.project,
                open_args.force_rebase,
            )?;
            let status = db.overlay_status(since_rev);
            let watermark = since_rev.unwrap_or(0);
            let changed_functions: Vec<_> = ops::changed_funcs_since(&db, watermark)
                .into_iter()
                .map(|(fid, frev, rva, name)| {
                    json!({
                        "func_id": fid,
                        "func_rev": frev,
                        "rva": rva,
                        "name": name,
                    })
                })
                .collect();

            if json_out {
                return print_json(&json!({
                    "revision": status.revision,
                    "wal_path": status.wal_path,
                    "unsaved_changes": status.wal_path.is_none() && status.revision > 0,
                    "changed_func_count": status.changed_func_count,
                    "renamed_functions": status.renamed_functions,
                    "var_overrides": status.var_overrides,
                    "comments": status.comments,
                    "bookmarks": status.bookmarks,
                    "can_undo": status.can_undo,
                    "can_redo": status.can_redo,
                    "changed_since_funcs": status.changed_since_funcs,
                    "changed_functions": changed_functions,
                }));
            }

            outln!(
                "Overlay rev {} (wal={})",
                status.revision,
                status.wal_path.as_deref().unwrap_or("<in-memory>")
            )?;
            outln!(
                "  renamed_functions={} var_overrides={} comments={} bookmarks={}",
                status.renamed_functions,
                status.var_overrides,
                status.comments,
                status.bookmarks
            )?;
            Ok(())
        }
        OverlayCommand::RenameFn {
            binary,
            target,
            new_name,
            pdb,
        } => {
            warn_if_ephemeral(open_args.project);
            let db = open_db(
                &binary,
                LoadOptions {
                    no_mmap: open_args.no_mmap,
                    pdb_path: pdb,
                },
                open_args.project,
                open_args.force_rebase,
            )?;
            let rva = ops::resolve_func_rva(&db, &target).map_err(CliError::InvalidArgs)?;
            let old_name = db
                .overlay()
                .func_name_at(&db.base, rva)
                .map(|c| c.into_owned())
                .unwrap_or_default();
            let receipt = db.commit_batch(
                CommitAuthor::Cli,
                vec![OverlayOp::RenameFunction {
                    rva,
                    name: new_name.clone(),
                }],
            )?;
            if json_out {
                return print_json(&json!({
                    "revision": receipt.new_revision,
                    "rva": format!("{rva:#x}"),
                    "old_name": old_name,
                    "new_name": new_name,
                    "applied_count": receipt.applied_count,
                    "affected_funcs": receipt.affected_funcs,
                }));
            }
            outln!(
                "Renamed {old_name} @ {rva:#x} -> {new_name} (rev {})",
                receipt.new_revision
            )?;
            Ok(())
        }
        OverlayCommand::RenameVar {
            binary,
            func_target,
            var_id,
            new_name,
            pdb,
        } => {
            warn_if_ephemeral(open_args.project);
            let db = open_db(
                &binary,
                LoadOptions {
                    no_mmap: open_args.no_mmap,
                    pdb_path: pdb,
                },
                open_args.project,
                open_args.force_rebase,
            )?;
            let func_rva =
                ops::resolve_func_rva(&db, &func_target).map_err(CliError::InvalidArgs)?;
            let receipt = db.commit_batch(
                CommitAuthor::Cli,
                vec![OverlayOp::RenameVariable {
                    func_rva,
                    var_id: var_id.clone(),
                    new_name: new_name.clone(),
                }],
            )?;
            if json_out {
                return print_json(&json!({
                    "revision": receipt.new_revision,
                    "func_rva": format!("{func_rva:#x}"),
                    "var_id": var_id,
                    "new_name": new_name,
                    "applied_count": receipt.applied_count,
                    "affected_funcs": receipt.affected_funcs,
                }));
            }
            outln!(
                "Renamed variable {var_id} -> {new_name} in {func_rva:#x} (rev {})",
                receipt.new_revision
            )?;
            Ok(())
        }
        OverlayCommand::RetypeVar {
            binary,
            func_target,
            var_id,
            c_type,
            pdb,
        } => {
            warn_if_ephemeral(open_args.project);
            let db = open_db(
                &binary,
                LoadOptions {
                    no_mmap: open_args.no_mmap,
                    pdb_path: pdb,
                },
                open_args.project,
                open_args.force_rebase,
            )?;
            let func_rva =
                ops::resolve_func_rva(&db, &func_target).map_err(CliError::InvalidArgs)?;
            let (parsed_type, warnings) =
                ops::validate_c_type(&c_type).map_err(CliError::InvalidArgs)?;
            let receipt = db.commit_batch(
                CommitAuthor::Cli,
                vec![OverlayOp::SetVariableType {
                    func_rva,
                    var_id: var_id.clone(),
                    c_type: parsed_type.clone(),
                }],
            )?;
            if json_out {
                return print_json(&json!({
                    "revision": receipt.new_revision,
                    "func_rva": format!("{func_rva:#x}"),
                    "var_id": var_id,
                    "parsed_type": parsed_type,
                    "warnings": warnings,
                    "applied_count": receipt.applied_count,
                    "affected_funcs": receipt.affected_funcs,
                }));
            }
            outln!(
                "Retyped variable {var_id} -> `{parsed_type}` in {func_rva:#x} (rev {})",
                receipt.new_revision
            )?;
            Ok(())
        }
        OverlayCommand::Comment {
            binary,
            target,
            text,
            clear,
            kind,
            pdb,
        } => {
            warn_if_ephemeral(open_args.project);
            let db = open_db(
                &binary,
                LoadOptions {
                    no_mmap: open_args.no_mmap,
                    pdb_path: pdb,
                },
                open_args.project,
                open_args.force_rebase,
            )?;
            let (rva, _) = ops::resolve_va_and_func(&db, &target).map_err(CliError::InvalidArgs)?;
            let parsed_kind =
                ops::parse_comment_kind(Some(&kind)).map_err(CliError::InvalidArgs)?;
            let clean_text = if clear {
                None
            } else {
                match text {
                    Some(t) if !t.is_empty() => Some(t),
                    Some(_) => None,
                    None => {
                        return Err(CliError::InvalidArgs(
                            "provide comment text or pass --clear".to_string(),
                        ));
                    }
                }
            };
            let receipt = db.commit_batch(
                CommitAuthor::Cli,
                vec![OverlayOp::SetComment {
                    rva,
                    text: clean_text.clone(),
                    kind: parsed_kind,
                }],
            )?;
            if json_out {
                return print_json(&json!({
                    "revision": receipt.new_revision,
                    "rva": format!("{rva:#x}"),
                    "comment": clean_text,
                    "kind": parsed_kind,
                    "applied_count": receipt.applied_count,
                    "affected_funcs": receipt.affected_funcs,
                }));
            }
            outln!("Updated comment at {rva:#x} (rev {})", receipt.new_revision)?;
            Ok(())
        }
        OverlayCommand::Apply {
            binary,
            plan_path,
            pdb,
        } => {
            warn_if_ephemeral(open_args.project);
            let raw = std::fs::read_to_string(&plan_path).map_err(|e| {
                CliError::InvalidArgs(format!(
                    "failed to read patch plan `{}`: {e}",
                    plan_path.display()
                ))
            })?;
            let inputs = parse_patch_plan_json(&raw)?;
            if inputs.len() > MAX_BATCH_OPS {
                return Err(CliError::InvalidArgs(format!(
                    "patch plan contains {} operations, exceeding max {MAX_BATCH_OPS}",
                    inputs.len()
                )));
            }

            let db = open_db(
                &binary,
                LoadOptions {
                    no_mmap: open_args.no_mmap,
                    pdb_path: pdb,
                },
                open_args.project,
                open_args.force_rebase,
            )?;
            let ops = ops::convert_patch_ops(&db, inputs).map_err(CliError::InvalidArgs)?;
            let receipt = db.apply_patch_plan(CommitAuthor::Cli, ops)?;
            if json_out {
                return print_json(&json!({
                    "new_revision": receipt.new_revision,
                    "revision": receipt.new_revision,
                    "applied_count": receipt.applied_count,
                    "affected_funcs": receipt.affected_funcs,
                }));
            }
            outln!(
                "Applied {} operations atomically (rev {})",
                receipt.applied_count,
                receipt.new_revision
            )?;
            Ok(())
        }
    }
}

pub fn run_compact(
    binary: &Path,
    open_args: &DbOpenArgs<'_>,
    pdb: Option<PathBuf>,
    json_out: bool,
) -> Result<(), CliError> {
    let Some(project_path) = open_args.project else {
        return Err(CliError::InvalidArgs(
            "`compact` requires --project <file.bst>".to_string(),
        ));
    };
    let db = open_db(
        binary,
        LoadOptions {
            no_mmap: open_args.no_mmap,
            pdb_path: pdb,
        },
        Some(project_path),
        open_args.force_rebase,
    )?;
    let stats = db
        .compact()?
        .ok_or_else(|| CliError::InvalidArgs("no WAL attached to compact".to_string()))?;

    if json_out {
        #[derive(Serialize)]
        struct CompactOut {
            path: String,
            previous_lines: usize,
            compacted_lines: usize,
            revision: u64,
        }
        return print_json(&CompactOut {
            path: stats.path.to_string_lossy().into_owned(),
            previous_lines: stats.previous_lines,
            compacted_lines: stats.compacted_lines,
            revision: stats.revision,
        });
    }

    outln!(
        "Compacted {} ({} -> {} lines, rev {})",
        stats.path.display(),
        stats.previous_lines,
        stats.compacted_lines,
        stats.revision
    )?;
    Ok(())
}

fn parse_patch_plan_json(raw: &str) -> Result<Vec<PatchOperationInput>, CliError> {
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum PlanFile {
        Wrapper {
            operations: Vec<PatchOperationInput>,
        },
        Array(Vec<PatchOperationInput>),
    }
    match serde_json::from_str::<PlanFile>(raw)? {
        PlanFile::Wrapper { operations } => Ok(operations),
        PlanFile::Array(operations) => Ok(operations),
    }
}

fn warn_if_ephemeral(project: Option<&Path>) {
    if project.is_none() {
        eprintln!(
            "warning: --project <file.bst> not passed; overlay mutation is ephemeral in-memory only"
        );
    }
}
