//! Headless reactive binary index and wait-free annotation overlay database.
//!
//! `HexDb` combines an immutable `Arc<BinaryIndex>` base with an `ArcSwap<OverlaySnapshot>`
//! so 60fps UI frames read without locks while serialized writers commit atomic batches
//! to an append-only `.hxv` JSONL WAL and trigger targeted repaint notifications.

pub mod synth;
pub mod wal;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::{ArcSwap, Guard};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::broadcast;

use crate::wal::HxvWalWriter;

/// Relative or virtual address used as the ASLR-independent primary key.
pub type Rva = u64;

/// Compact function identifier indexing into `BinaryIndex::functions`.
pub type FuncId = u32;

/// Compact basic-block identifier inside a `FunctionMeta`.
pub type BlockId = u32;

/// Maximum operations allowed in a single atomic `commit_batch` call.
pub const MAX_BATCH_OPS: usize = 100;

/// Errors returned by `HexDb` validation and `.hxv` WAL operations.
#[derive(Debug, Error)]
pub enum DbError {
    #[error("batch contains {0} operations, exceeding limit of {MAX_BATCH_OPS}")]
    BatchTooLarge(usize),

    #[error("invalid RVA {0:?}")]
    InvalidRva(String),

    #[error("no function at RVA {0:#x}")]
    FunctionNotFound(Rva),

    #[error("no variable {var_id:?} in function at {func_rva:#x}")]
    VariableNotFound { func_rva: Rva, var_id: String },

    #[error("name or value cannot be empty")]
    EmptyValue,

    #[error("target RVA {0:#x} is outside known binary address space")]
    AddressOutOfRange(Rva),

    #[error("WAL SHA-256 mismatch: file has {found}, binary has {expected} (pass force_rebase=true to override)")]
    Sha256Mismatch { expected: String, found: String },

    #[error("WAL I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("WAL JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Binary section metadata in the immutable base index.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SectionInfo {
    pub name: String,
    pub start_rva: Rva,
    pub size: u64,
    pub executable: bool,
}

/// Single disassembled instruction stored in a basic block.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DisasmInsn {
    pub rva: Rva,
    pub bytes_hex: String,
    pub mnemonic: String,
    pub operands: String,
    pub call_target: Option<Rva>,
}

/// Control-flow edge classification for CFG rendering and port locking.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum BranchKind {
    Unconditional,
    True,
    False,
}

/// Directed control-flow edge between basic blocks of a function.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfgEdge {
    pub from: BlockId,
    pub to: BlockId,
    pub kind: BranchKind,
}

/// Basic block within a function CFG.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BasicBlock {
    pub id: BlockId,
    pub start_rva: Rva,
    pub insns: Vec<DisasmInsn>,
}

/// Default recovered variable metadata for a function.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VarMeta {
    pub id: String,
    pub default_name: String,
    pub default_type: String,
}

/// Indexed function metadata in the immutable base index.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FunctionMeta {
    pub id: FuncId,
    pub rva: Rva,
    pub default_name: String,
    pub size: u64,
    pub callee_rvas: Vec<Rva>,
    pub caller_rvas: Vec<Rva>,
    pub has_strings: bool,
    pub blocks: Vec<BasicBlock>,
    pub edges: Vec<CfgEdge>,
    pub default_vars: Vec<VarMeta>,
}

/// Immutable binary base created once during initial load/indexing.
#[derive(Debug)]
pub struct BinaryIndex {
    pub binary_sha256: [u8; 32],
    pub arch: String,
    pub image_base: u64,
    pub sections: Box<[SectionInfo]>,
    pub functions: Box<[FunctionMeta]>,
    pub total_disasm_lines: usize,
    rva_to_func_idx: HashMap<Rva, usize>,
    virtual_stride_rva: u64,
}

impl BinaryIndex {
    /// Constructs a `BinaryIndex` sorted by function RVA for O(log N) lookup.
    pub fn new(
        binary_sha256: [u8; 32],
        arch: impl Into<String>,
        image_base: u64,
        sections: Vec<SectionInfo>,
        mut functions: Vec<FunctionMeta>,
        total_disasm_lines: usize,
    ) -> Self {
        functions.sort_by_key(|f| f.rva);
        let mut rva_to_func_idx = HashMap::with_capacity(functions.len());
        for (idx, f) in functions.iter().enumerate() {
            rva_to_func_idx.insert(f.rva, idx);
        }
        Self {
            binary_sha256,
            arch: arch.into(),
            image_base,
            sections: sections.into_boxed_slice(),
            functions: functions.into_boxed_slice(),
            total_disasm_lines,
            rva_to_func_idx,
            virtual_stride_rva: 4,
        }
    }

    /// Lowercase hexadecimal representation of `binary_sha256`.
    pub fn sha256_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        for b in self.binary_sha256 {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    /// Returns function metadata by `FuncId`.
    pub fn func_by_id(&self, id: FuncId) -> Option<&FunctionMeta> {
        self.functions.iter().find(|f| f.id == id)
    }

    /// Returns function metadata starting exactly at `rva`.
    pub fn func_by_rva(&self, rva: Rva) -> Option<&FunctionMeta> {
        self.rva_to_func_idx
            .get(&rva)
            .and_then(|&idx| self.functions.get(idx))
    }

    /// Finds the function whose address range `[rva, rva + size)` contains `rva`.
    pub fn func_containing_rva(&self, rva: Rva) -> Option<&FunctionMeta> {
        let pos = self.functions.partition_point(|f| f.rva <= rva);
        let idx = pos.checked_sub(1)?;
        let f = &self.functions[idx];
        if rva < f.rva.saturating_add(f.size.max(1)) {
            Some(f)
        } else {
            None
        }
    }

    /// Resolves either a numeric RVA (`"0x..."` / decimal) or a current/default function name.
    pub fn resolve_target<'a>(
        &'a self,
        snap: &OverlaySnapshot,
        target: &str,
    ) -> Option<&'a FunctionMeta> {
        let trimmed = target.trim();
        if let Ok(rva) = parse_rva(trimmed)
            && let Some(func) = self.func_by_rva(rva).or_else(|| self.func_containing_rva(rva))
        {
            return Some(func);
        }
        self.functions.iter().find(|f| {
            snap.func_name(f) == trimmed || f.default_name == trimmed
        })
    }

    /// Parses a virtual address string (`"0x100004000"` or decimal).
    pub fn parse_rva(raw: &str) -> Result<Rva, DbError> {
        parse_rva(raw)
    }

    /// Returns true if `rva` falls within a known function or virtual disassembly window.
    pub fn is_valid_rva(&self, rva: Rva) -> bool {
        if self.func_containing_rva(rva).is_some() {
            return true;
        }
        let min_rva = self.image_base;
        let max_rva = self
            .image_base
            .saturating_add((self.total_disasm_lines as u64).saturating_mul(self.virtual_stride_rva));
        rva >= min_rva && rva < max_rva
    }
}

/// Parses hex (`0x...`) or decimal RVA strings.
pub fn parse_rva(raw: &str) -> Result<Rva, DbError> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| DbError::InvalidRva(raw.to_string()))
    } else {
        s.parse::<u64>()
            .map_err(|_| DbError::InvalidRva(raw.to_string()))
    }
}

/// Comment placement kind.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CommentKind {
    #[default]
    Line,
    Plate,
}

/// Comment annotation stored in the overlay.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommentEntry {
    pub text: String,
    pub kind: CommentKind,
}

/// Variable override annotation stored in the overlay.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct VarAnnotation {
    pub name: Option<String>,
    pub c_type: Option<String>,
}

/// Copy-on-Write annotation snapshot swapped atomically for wait-free UI reads.
#[derive(Clone, Debug, Default)]
pub struct OverlaySnapshot {
    pub revision: u64,
    pub func_revs: Arc<HashMap<FuncId, u64>>,
    pub func_names: Arc<BTreeMap<Rva, String>>,
    pub func_signatures: Arc<BTreeMap<Rva, String>>,
    pub var_overrides: Arc<BTreeMap<(Rva, String), VarAnnotation>>,
    pub comments: Arc<BTreeMap<Rva, CommentEntry>>,
    pub bookmarks: Arc<BTreeMap<Rva, String>>,
    pub patches: Arc<BTreeMap<Rva, Vec<u8>>>,
}

impl OverlaySnapshot {
    /// Returns the overridden function name if present, else the base index default name.
    pub fn func_name<'a>(&'a self, func: &'a FunctionMeta) -> &'a str {
        self.func_names
            .get(&func.rva)
            .map(String::as_str)
            .unwrap_or(func.default_name.as_str())
    }

    /// Returns the overridden function name by RVA if present, else `default_name`.
    pub fn func_name_at<'a>(&'a self, base: &'a BinaryIndex, rva: Rva) -> Option<&'a str> {
        if let Some(overridden) = self.func_names.get(&rva) {
            return Some(overridden.as_str());
        }
        base.func_by_rva(rva).map(|f| f.default_name.as_str())
    }

    /// Per-function revision number used for selective UI/CFG cache invalidation.
    pub fn func_rev(&self, func_id: FuncId) -> u64 {
        self.func_revs.get(&func_id).copied().unwrap_or(0)
    }

    /// Returns comment entry at `rva`, if any.
    pub fn comment_at(&self, rva: Rva) -> Option<&CommentEntry> {
        self.comments.get(&rva)
    }

    /// Returns effective `(name, c_type)` for a variable in function `func_rva`.
    pub fn var_display(&self, func_rva: Rva, var: &VarMeta) -> (String, String) {
        if let Some(ov) = self.var_overrides.get(&(func_rva, var.id.clone())) {
            let name = ov
                .name
                .clone()
                .unwrap_or_else(|| var.default_name.clone());
            let c_type = ov
                .c_type
                .clone()
                .unwrap_or_else(|| var.default_type.clone());
            (name, c_type)
        } else {
            (var.default_name.clone(), var.default_type.clone())
        }
    }
}

/// Individual atomic overlay operation persisted to the `.hxv` WAL.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum OverlayOp {
    RenameFunction {
        rva: Rva,
        name: String,
    },
    RenameVariable {
        func_rva: Rva,
        var_id: String,
        new_name: String,
    },
    SetVariableType {
        func_rva: Rva,
        var_id: String,
        c_type: String,
    },
    SetComment {
        rva: Rva,
        text: Option<String>,
        kind: CommentKind,
    },
    SetBookmark {
        rva: Rva,
        label: Option<String>,
    },
}

/// Originator of a committed `HexDb` batch transaction.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChangeAuthor {
    User,
    McpAgent(String),
}

impl ChangeAuthor {
    pub fn as_wal_label(&self) -> String {
        match self {
            Self::User => "user".to_string(),
            Self::McpAgent(name) => format!("mcp:{name}"),
        }
    }
}

/// Broadcast notification emitted after each atomic commit.
#[derive(Clone, Debug)]
pub struct DbEvent {
    pub new_revision: u64,
    pub affected_funcs: Arc<[FuncId]>,
    pub affected_rvas: Arc<[Rva]>,
    pub author: ChangeAuthor,
}

/// Summary returned by `HexDb::commit_batch`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitReceipt {
    pub new_revision: u64,
    pub applied_count: usize,
    pub affected_funcs: Vec<FuncId>,
    pub affected_rvas: Vec<Rva>,
}

/// Thread-safe reactive annotation database backed by immutable `BinaryIndex`,
/// wait-free `ArcSwap<OverlaySnapshot>`, serialized batch writer, and `.hxv` WAL.
pub struct HexDb {
    pub base: Arc<BinaryIndex>,
    overlay: ArcSwap<OverlaySnapshot>,
    write_lock: Mutex<()>,
    wal: Mutex<Option<HxvWalWriter>>,
    wal_path: Option<PathBuf>,
    events: broadcast::Sender<DbEvent>,
    repaint_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl HexDb {
    /// Creates an in-memory `HexDb` with no WAL attached.
    pub fn new(base: Arc<BinaryIndex>) -> Self {
        let (events, _) = broadcast::channel(256);
        Self {
            base,
            overlay: ArcSwap::from_pointee(OverlaySnapshot::default()),
            write_lock: Mutex::new(()),
            wal: Mutex::new(None),
            wal_path: None,
            events,
            repaint_hook: Mutex::new(None),
        }
    }

    /// Creates or reopens an `.hxv` JSONL WAL file, validates the binary SHA-256 header,
    /// replays any existing transactions, and opens the WAL in append mode.
    pub fn open_with_wal(
        base: Arc<BinaryIndex>,
        path: impl AsRef<Path>,
        force_rebase: bool,
    ) -> Result<Self, DbError> {
        let path_buf = path.as_ref().to_path_buf();
        let (snapshot, writer) = wal::open_or_create_wal(&base, &path_buf, force_rebase)?;
        let (events, _) = broadcast::channel(256);
        Ok(Self {
            base,
            overlay: ArcSwap::from_pointee(snapshot),
            write_lock: Mutex::new(()),
            wal: Mutex::new(Some(writer)),
            wal_path: Some(path_buf),
            events,
            repaint_hook: Mutex::new(None),
        })
    }

    /// Wait-free snapshot load for 60fps UI frames and concurrent readers.
    #[inline]
    pub fn overlay(&self) -> Guard<Arc<OverlaySnapshot>> {
        self.overlay.load()
    }

    /// Subscribes to committed transaction notifications.
    pub fn subscribe(&self) -> broadcast::Receiver<DbEvent> {
        self.events.subscribe()
    }

    /// Registers a zero-polling repaint hook (e.g. `egui::Context::request_repaint`).
    pub fn set_repaint_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        *self.repaint_hook.lock() = Some(hook);
    }

    /// Clears the registered repaint hook.
    pub fn clear_repaint_hook(&self) {
        *self.repaint_hook.lock() = None;
    }

    /// Returns the attached `.hxv` WAL path if persistence is enabled.
    pub fn wal_path(&self) -> Option<&Path> {
        self.wal_path.as_deref()
    }

    /// Atomically validates, persists to WAL, swaps the `OverlaySnapshot`, broadcasts `DbEvent`,
    /// and invokes the UI repaint hook.
    pub fn commit_batch(
        &self,
        author: ChangeAuthor,
        ops: Vec<OverlayOp>,
    ) -> Result<CommitReceipt, DbError> {
        if ops.len() > MAX_BATCH_OPS {
            return Err(DbError::BatchTooLarge(ops.len()));
        }

        let _guard = self.write_lock.lock();
        let current = self.overlay.load_full();
        if ops.is_empty() {
            return Ok(CommitReceipt {
                new_revision: current.revision,
                applied_count: 0,
                affected_funcs: Vec::new(),
                affected_rvas: Vec::new(),
            });
        }

        // Phase 1: validate every operation before touching state or WAL (all-or-nothing).
        let mut affected_func_set = BTreeSet::new();
        let mut affected_rva_set = BTreeSet::new();
        for op in &ops {
            self.validate_op(op, &mut affected_func_set, &mut affected_rva_set)?;
        }

        // Phase 2: CoW clone only touched sub-tables.
        let mut next = (*current).clone();
        let next_rev = current.revision + 1;
        next.revision = next_rev;

        for op in &ops {
            apply_op_to_snapshot(&mut next, op);
        }

        let func_revs = Arc::make_mut(&mut next.func_revs);
        for &func_id in &affected_func_set {
            func_revs.insert(func_id, next_rev);
        }

        // Phase 3: write and sync single transaction record to `.hxv` WAL before publish.
        if let Some(writer) = self.wal.lock().as_mut() {
            writer.append_tx(next_rev, &author, &ops)?;
        }

        // Phase 4: wait-free publish to UI/MCP readers.
        self.overlay.store(Arc::new(next));

        let affected_funcs: Vec<FuncId> = affected_func_set.into_iter().collect();
        let affected_rvas: Vec<Rva> = affected_rva_set.into_iter().collect();
        let applied_count = ops.len();

        let event = DbEvent {
            new_revision: next_rev,
            affected_funcs: Arc::from(affected_funcs.as_slice()),
            affected_rvas: Arc::from(affected_rvas.as_slice()),
            author,
        };

        let hook = self.repaint_hook.lock().clone();
        drop(_guard);

        let _ = self.events.send(event);
        if let Some(hook) = hook {
            hook();
        }

        Ok(CommitReceipt {
            new_revision: next_rev,
            applied_count,
            affected_funcs,
            affected_rvas,
        })
    }

    fn validate_op(
        &self,
        op: &OverlayOp,
        affected_funcs: &mut BTreeSet<FuncId>,
        affected_rvas: &mut BTreeSet<Rva>,
    ) -> Result<(), DbError> {
        match op {
            OverlayOp::RenameFunction { rva, name } => {
                if name.trim().is_empty() {
                    return Err(DbError::EmptyValue);
                }
                let func = self
                    .base
                    .func_by_rva(*rva)
                    .ok_or(DbError::FunctionNotFound(*rva))?;
                affected_funcs.insert(func.id);
                affected_rvas.insert(*rva);
                // Callers display the renamed callee in disassembly & pseudocode.
                for &caller_rva in &func.caller_rvas {
                    if let Some(caller) = self.base.func_by_rva(caller_rva) {
                        affected_funcs.insert(caller.id);
                    }
                }
            }
            OverlayOp::RenameVariable {
                func_rva,
                var_id,
                new_name,
            } => {
                if new_name.trim().is_empty() {
                    return Err(DbError::EmptyValue);
                }
                let func = self
                    .base
                    .func_by_rva(*func_rva)
                    .ok_or(DbError::FunctionNotFound(*func_rva))?;
                if !func.default_vars.iter().any(|v| v.id == *var_id) {
                    return Err(DbError::VariableNotFound {
                        func_rva: *func_rva,
                        var_id: var_id.clone(),
                    });
                }
                affected_funcs.insert(func.id);
                affected_rvas.insert(*func_rva);
            }
            OverlayOp::SetVariableType {
                func_rva,
                var_id,
                c_type,
            } => {
                if c_type.trim().is_empty() {
                    return Err(DbError::EmptyValue);
                }
                let func = self
                    .base
                    .func_by_rva(*func_rva)
                    .ok_or(DbError::FunctionNotFound(*func_rva))?;
                if !func.default_vars.iter().any(|v| v.id == *var_id) {
                    return Err(DbError::VariableNotFound {
                        func_rva: *func_rva,
                        var_id: var_id.clone(),
                    });
                }
                affected_funcs.insert(func.id);
                affected_rvas.insert(*func_rva);
            }
            OverlayOp::SetComment { rva, .. } => {
                if !self.base.is_valid_rva(*rva) {
                    return Err(DbError::AddressOutOfRange(*rva));
                }
                if let Some(func) = self.base.func_containing_rva(*rva) {
                    affected_funcs.insert(func.id);
                }
                affected_rvas.insert(*rva);
            }
            OverlayOp::SetBookmark { rva, .. } => {
                if !self.base.is_valid_rva(*rva) {
                    return Err(DbError::AddressOutOfRange(*rva));
                }
                if let Some(func) = self.base.func_containing_rva(*rva) {
                    affected_funcs.insert(func.id);
                }
                affected_rvas.insert(*rva);
            }
        }
        Ok(())
    }
}

pub(crate) fn apply_op_to_snapshot(snap: &mut OverlaySnapshot, op: &OverlayOp) {
    match op {
        OverlayOp::RenameFunction { rva, name } => {
            Arc::make_mut(&mut snap.func_names).insert(*rva, name.clone());
        }
        OverlayOp::RenameVariable {
            func_rva,
            var_id,
            new_name,
        } => {
            let map = Arc::make_mut(&mut snap.var_overrides);
            let entry = map.entry((*func_rva, var_id.clone())).or_default();
            entry.name = Some(new_name.clone());
        }
        OverlayOp::SetVariableType {
            func_rva,
            var_id,
            c_type,
        } => {
            let map = Arc::make_mut(&mut snap.var_overrides);
            let entry = map.entry((*func_rva, var_id.clone())).or_default();
            entry.c_type = Some(c_type.clone());
        }
        OverlayOp::SetComment { rva, text, kind } => {
            let map = Arc::make_mut(&mut snap.comments);
            match text {
                Some(t) if !t.is_empty() => {
                    map.insert(
                        *rva,
                        CommentEntry {
                            text: t.clone(),
                            kind: *kind,
                        },
                    );
                }
                _ => {
                    map.remove(rva);
                }
            }
        }
        OverlayOp::SetBookmark { rva, label } => {
            let map = Arc::make_mut(&mut snap.bookmarks);
            match label {
                Some(l) if !l.is_empty() => {
                    map.insert(*rva, l.clone());
                }
                _ => {
                    map.remove(rva);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::synth::{
        decompile_function, format_disasm_row, make_demo_binary_index, make_stress_cfg_function,
    };

    #[test]
    fn test_atomic_batch_rollback_caller_invalidation_and_repaint_hook() {
        let base = make_demo_binary_index(16, 1_000_000);
        let db = HexDb::new(base.clone());
        let mut rx = db.subscribe();
        let repaints = Arc::new(AtomicUsize::new(0));
        let repaints_clone = repaints.clone();
        db.set_repaint_hook(Arc::new(move || {
            repaints_clone.fetch_add(1, Ordering::SeqCst);
        }));

        // Function 1 is called by Function 0 in the demo binary index.
        let callee_rva = base.functions[1].rva;
        let caller_id = base.functions[0].id;

        // Invalid second op must roll back the entire batch atomically.
        let err = db
            .commit_batch(
                ChangeAuthor::McpAgent("test".into()),
                vec![
                    OverlayOp::RenameFunction {
                        rva: callee_rva,
                        name: "should_rollback".into(),
                    },
                    OverlayOp::RenameFunction {
                        rva: 0xdead_beef,
                        name: "missing_fn".into(),
                    },
                ],
            )
            .unwrap_err();
        assert!(matches!(err, DbError::FunctionNotFound(0xdead_beef)));
        assert_eq!(db.overlay().revision, 0);
        assert_eq!(db.overlay().func_names.get(&callee_rva), None);
        assert_eq!(repaints.load(Ordering::SeqCst), 0);

        // Valid batch updates callee, invalidates caller, emits DbEvent, and fires repaint hook.
        let receipt = db
            .commit_batch(
                ChangeAuthor::McpAgent("claude".into()),
                vec![
                    OverlayOp::RenameFunction {
                        rva: callee_rva,
                        name: "aes_gcm_key_schedule".into(),
                    },
                    OverlayOp::SetComment {
                        rva: callee_rva,
                        text: Some("키 스케줄 초기화".into()),
                        kind: CommentKind::Plate,
                    },
                ],
            )
            .unwrap();

        assert_eq!(receipt.new_revision, 1);
        assert_eq!(receipt.applied_count, 2);
        assert!(receipt.affected_funcs.contains(&base.functions[1].id));
        assert!(receipt.affected_funcs.contains(&caller_id));
        assert_eq!(repaints.load(Ordering::SeqCst), 1);

        let snap = db.overlay();
        assert_eq!(snap.func_rev(caller_id), 1);
        assert_eq!(snap.func_name(&base.functions[1]), "aes_gcm_key_schedule");

        let ev = rx.try_recv().unwrap();
        assert_eq!(ev.new_revision, 1);
        assert!(ev.affected_funcs.contains(&caller_id));

        // Caller's decompiled C pseudocode reflects the callee's new name immediately.
        let caller_c = decompile_function(&base, &snap, caller_id).unwrap();
        let joined = caller_c
            .lines
            .iter()
            .map(|l| l.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            joined.contains("aes_gcm_key_schedule("),
            "expected renamed callee in caller C pseudocode:\n{joined}"
        );
    }

    #[test]
    fn test_wal_roundtrip_korean_utf8_and_sha256_mismatch_guard() {
        let dir = tempfile::tempdir().unwrap();
        let wal_path = dir.path().join("session.hxv");
        let base = make_demo_binary_index(8, 100_000);
        let target_rva = base.functions[2].rva;

        {
            let db = HexDb::open_with_wal(base.clone(), &wal_path, false).unwrap();
            db.commit_batch(
                ChangeAuthor::McpAgent("mcp".into()),
                vec![
                    OverlayOp::RenameFunction {
                        rva: target_rva,
                        name: "verify_hmac_tag".into(),
                    },
                    OverlayOp::SetComment {
                        rva: target_rva + 4,
                        text: Some("태그 불일치 분기 (Korean UTF-8)".into()),
                        kind: CommentKind::Line,
                    },
                    OverlayOp::RenameVariable {
                        func_rva: target_rva,
                        var_id: "v0".into(),
                        new_name: "tag_acc".into(),
                    },
                    OverlayOp::SetVariableType {
                        func_rva: target_rva,
                        var_id: "v0".into(),
                        c_type: "uint32_t".into(),
                    },
                ],
            )
            .unwrap();
        }

        // Reopen with matching SHA-256 and confirm state restored.
        let reopened = HexDb::open_with_wal(base.clone(), &wal_path, false).unwrap();
        let snap = reopened.overlay();
        assert_eq!(snap.revision, 1);
        assert_eq!(snap.func_name(&base.functions[2]), "verify_hmac_tag");
        assert_eq!(
            snap.comment_at(target_rva + 4).unwrap().text,
            "태그 불일치 분기 (Korean UTF-8)"
        );

        let dec = decompile_function(&base, &snap, base.functions[2].id).unwrap();
        let code = dec
            .lines
            .iter()
            .map(|l| l.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(code.contains("uint32_t tag_acc"));
        assert!(code.contains("태그 불일치 분기"));

        // Different binary SHA-256 must fail unless force_rebase=true.
        let mut other_sha = base.binary_sha256;
        other_sha[0] ^= 0xff;
        let other_base = Arc::new(BinaryIndex::new(
            other_sha,
            "aarch64-macho",
            base.image_base,
            base.sections.to_vec(),
            base.functions.to_vec(),
            base.total_disasm_lines,
        ));
        let err = HexDb::open_with_wal(other_base.clone(), &wal_path, false)
            .err()
            .expect("expected SHA-256 mismatch");
        assert!(matches!(err, DbError::Sha256Mismatch { .. }));

        let forced = HexDb::open_with_wal(other_base, &wal_path, true).unwrap();
        assert_eq!(forced.overlay().revision, 1);
    }

    #[test]
    fn test_one_million_disasm_lines_and_stress_cfg_shape() {
        let base = make_demo_binary_index(32, 1_000_000);
        assert_eq!(base.total_disasm_lines, 1_000_000);
        let snap = OverlaySnapshot::default();

        let first = format_disasm_row(&base, &snap, 0);
        let last = format_disasm_row(&base, &snap, 999_999);
        assert_eq!(first.rva, base.functions[0].rva);
        assert!(last.rva > first.rva);

        let f500 = make_stress_cfg_function(500);
        assert_eq!(f500.blocks.len(), 500);
        assert!(f500.edges.len() >= 700, "edges={}", f500.edges.len());

        let f1000 = make_stress_cfg_function(1_000);
        assert_eq!(f1000.blocks.len(), 1_000);
        assert!(f1000.edges.len() >= 1_400, "edges={}", f1000.edges.len());
    }
}
