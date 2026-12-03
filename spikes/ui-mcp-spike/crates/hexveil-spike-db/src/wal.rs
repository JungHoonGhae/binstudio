//! Append-only UTF-8 JSON Lines `.hxv` Write-Ahead Log persistence.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::{
    BinaryIndex, ChangeAuthor, DbError, OverlayOp, OverlaySnapshot, apply_op_to_snapshot,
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

/// Append-only writer for `.hxv` WAL transactions.
pub struct HxvWalWriter {
    writer: BufWriter<File>,
}

impl HxvWalWriter {
    pub fn append_tx(
        &mut self,
        rev: u64,
        author: &ChangeAuthor,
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
) -> Result<(OverlaySnapshot, HxvWalWriter), DbError> {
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
                        if let Some(func_id) = affected_func_for_op(base, op) {
                            Arc::make_mut(&mut snap.func_revs).insert(func_id, rev);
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
            HxvWalWriter {
                writer: BufWriter::new(append_file),
            },
        ));
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    write_header(&mut file, base, &expected_sha)?;
    Ok((
        OverlaySnapshot::default(),
        HxvWalWriter {
            writer: BufWriter::new(file),
        },
    ))
}

fn write_header(file: &mut File, base: &BinaryIndex, sha_hex: &str) -> Result<(), DbError> {
    let header = WalRecord::Header {
        format_version: 1,
        binary_sha256: sha_hex.to_string(),
        arch: base.arch.clone(),
        image_base: format!("{:#x}", base.image_base),
        created_at_unix_ms: now_unix_ms(),
    };
    serde_json::to_writer(&mut *file, &header)?;
    file.write_all(b"\n")?;
    file.flush()?;
    file.sync_data()?;
    Ok(())
}

fn affected_func_for_op(base: &BinaryIndex, op: &OverlayOp) -> Option<crate::FuncId> {
    match op {
        OverlayOp::RenameFunction { rva, .. }
        | OverlayOp::RenameVariable { func_rva: rva, .. }
        | OverlayOp::SetVariableType { func_rva: rva, .. } => {
            base.func_by_rva(*rva).map(|f| f.id)
        }
        OverlayOp::SetComment { rva, .. } | OverlayOp::SetBookmark { rva, .. } => {
            base.func_containing_rva(*rva).map(|f| f.id)
        }
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
