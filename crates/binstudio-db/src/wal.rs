//! Append-only UTF-8 JSON Lines `.bst` Write-Ahead Log persistence and compaction.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use binstudio_loader::BinaryIndex;
use serde::{Deserialize, Serialize};

use crate::{
    CommitAuthor, CompactStats, DbError, FuncId, OverlayOp, OverlaySnapshot, apply_op_to_snapshot,
    parse_rva,
};

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum WalRecord {
    Header {
        format_version: u32,
        binary_sha256: String,
        arch: String,
        image_base: String,
        created_at_unix_ms: u64,
    },
    Tx {
        rev: u64,
        ts_unix_ms: u64,
        author: String,
        ops: Vec<OverlayOp>,
    },
}

/// Append-only writer for `.bst` WAL transactions.
pub struct BstWalWriter {
    writer: BufWriter<File>,
}

impl BstWalWriter {
    pub fn append_tx(
        &mut self,
        rev: u64,
        author: &CommitAuthor,
        ops: &[OverlayOp],
    ) -> Result<(), DbError> {
        let rec = WalRecord::Tx {
            rev,
            ts_unix_ms: now_unix_ms(),
            author: author.as_wal_label(),
            ops: ops.to_vec(),
        };
        serde_json::to_writer(&mut self.writer, &rec)?;
        self.writer.write_all(b"\n")?;
        self.writer.flush()?;
        self.writer.get_ref().sync_data()?;
        Ok(())
    }
}

pub(crate) fn open_or_create_wal(
    base: &BinaryIndex,
    path: &Path,
    force_rebase: bool,
) -> Result<(OverlaySnapshot, BstWalWriter), DbError> {
    let expected_sha = base.sha256_hex();

    if path.exists() && path.metadata()?.len() > 0 {
        let file = File::open(path)?;
        let reader = BufReader::new(file);
        let mut snap = OverlaySnapshot::default();
        let mut saw_header = false;

        for line in reader.lines() {
            let line = line?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let record: WalRecord = serde_json::from_str(trimmed)?;
            match record {
                WalRecord::Header {
                    binary_sha256,
                    image_base,
                    ..
                } => {
                    saw_header = true;
                    if binary_sha256 != expected_sha && !force_rebase {
                        return Err(DbError::Sha256Mismatch {
                            expected: expected_sha,
                            found: binary_sha256,
                        });
                    }
                    let _ = parse_rva(&image_base);
                }
                WalRecord::Tx { rev, ops, .. } => {
                    snap.revision = rev;
                    for op in &ops {
                        apply_op_to_snapshot(&mut snap, op);
                        let fids = affected_funcs_for_op(base, op);
                        let revs = Arc::make_mut(&mut snap.func_revs);
                        for fid in fids {
                            revs.insert(fid, rev);
                        }
                    }
                }
            }
        }

        if !saw_header {
            let mut file = OpenOptions::new().append(true).open(path)?;
            write_header(&mut file, base, &expected_sha)?;
        }

        let append_file = OpenOptions::new().create(true).append(true).open(path)?;
        return Ok((
            snap,
            BstWalWriter {
                writer: BufWriter::new(append_file),
            },
        ));
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    write_header(&mut file, base, &expected_sha)?;
    Ok((
        OverlaySnapshot::default(),
        BstWalWriter {
            writer: BufWriter::new(file),
        },
    ))
}

pub(crate) fn compact_wal(
    base: &BinaryIndex,
    path: &Path,
    snap: &OverlaySnapshot,
) -> Result<(CompactStats, BstWalWriter), DbError> {
    let previous_lines = if path.exists() {
        let f = File::open(path)?;
        BufReader::new(f)
            .lines()
            .map_while(Result::ok)
            .filter(|l| !l.trim().is_empty())
            .count()
    } else {
        0
    };

    let mut materialized_ops = Vec::new();
    for (&rva, name) in snap.func_names.iter() {
        materialized_ops.push(OverlayOp::RenameFunction {
            rva,
            name: name.clone(),
        });
    }
    for ((func_rva, var_id), ov) in snap.var_overrides.iter() {
        if let Some(ref name) = ov.name {
            materialized_ops.push(OverlayOp::RenameVariable {
                func_rva: *func_rva,
                var_id: var_id.clone(),
                new_name: name.clone(),
            });
        }
        if let Some(ref ty) = ov.c_type {
            materialized_ops.push(OverlayOp::SetVariableType {
                func_rva: *func_rva,
                var_id: var_id.clone(),
                c_type: ty.clone(),
            });
        }
    }
    for (&rva, cmt) in snap.comments.iter() {
        materialized_ops.push(OverlayOp::SetComment {
            rva,
            text: Some(cmt.text.clone()),
            kind: cmt.kind,
        });
    }
    for (&rva, label) in snap.bookmarks.iter() {
        materialized_ops.push(OverlayOp::SetBookmark {
            rva,
            label: Some(label.clone()),
        });
    }

    let tmp_path = path.with_extension("bst.tmp");
    let expected_sha = base.sha256_hex();
    let mut compacted_lines = 1usize;

    {
        let mut tmp_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        write_header(&mut tmp_file, base, &expected_sha)?;
        if !materialized_ops.is_empty() {
            let rec = WalRecord::Tx {
                rev: snap.revision,
                ts_unix_ms: now_unix_ms(),
                author: CommitAuthor::Cli.as_wal_label(),
                ops: materialized_ops,
            };
            serde_json::to_writer(&mut tmp_file, &rec)?;
            tmp_file.write_all(b"\n")?;
            tmp_file.flush()?;
            tmp_file.sync_data()?;
            compacted_lines += 1;
        }
    }

    std::fs::rename(&tmp_path, path)?;

    let append_file = OpenOptions::new().create(true).append(true).open(path)?;
    Ok((
        CompactStats {
            path: path.to_path_buf(),
            previous_lines,
            compacted_lines,
            revision: snap.revision,
        },
        BstWalWriter {
            writer: BufWriter::new(append_file),
        },
    ))
}

fn write_header(file: &mut File, base: &BinaryIndex, sha_hex: &str) -> Result<(), DbError> {
    let header = WalRecord::Header {
        format_version: 1,
        binary_sha256: sha_hex.to_string(),
        arch: base.arch_label(),
        image_base: format!("{:#x}", base.image_base),
        created_at_unix_ms: now_unix_ms(),
    };
    serde_json::to_writer(&mut *file, &header)?;
    file.write_all(b"\n")?;
    file.flush()?;
    file.sync_data()?;
    Ok(())
}

fn affected_funcs_for_op(base: &BinaryIndex, op: &OverlayOp) -> Vec<FuncId> {
    let mut out = Vec::new();
    match op {
        OverlayOp::RenameFunction { rva, .. } | OverlayOp::ResetFunctionName { rva } => {
            if let Some((fid, _)) = base.function_by_va(*rva) {
                out.push(fid);
                out.extend_from_slice(base.callers_of(fid));
            }
        }
        OverlayOp::RenameVariable { func_rva, .. }
        | OverlayOp::ResetVariableName { func_rva, .. }
        | OverlayOp::SetVariableType { func_rva, .. }
        | OverlayOp::ResetVariableType { func_rva, .. } => {
            if let Some((fid, _)) = base.function_by_va(*func_rva) {
                out.push(fid);
            }
        }
        OverlayOp::SetComment { rva, .. } | OverlayOp::SetBookmark { rva, .. } => {
            if let Some(fid) = base.find_function(*rva) {
                out.push(fid);
            }
        }
    }
    out
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
