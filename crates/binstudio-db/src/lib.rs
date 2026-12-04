//! Headless reactive binary index, wait-free `ArcSwap<OverlaySnapshot>`,
//! atomic batch transactions with undo/redo, `.bst` JSONL WAL, and
//! caller-invalidated per-function decompile/CFG cache.

pub mod wal;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::{ArcSwap, Guard};
use binstudio_decompile::{
    DecompileError, DecompiledFunction, Decompiler, DefaultDecompiler, FunctionCfg, SymbolOverlay,
};
use binstudio_loader::{BinaryIndex, LoadOptions, LoaderError};
use parking_lot::{Mutex, RwLock};
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::broadcast;

pub use binstudio_loader::{FuncId, Rva};
use wal::BstWalWriter;

/// Maximum operations allowed in a single atomic `commit_batch` call.
pub const MAX_BATCH_OPS: usize = 100;

/// Errors returned by `BinDb`, decompile cache, and `.bst` WAL operations.
#[derive(Debug, Error)]
pub enum DbError {
    #[error("batch contains {0} operations, exceeding limit of {MAX_BATCH_OPS}")]
    BatchTooLarge(usize),

    #[error("invalid RVA {0:?}")]
    InvalidRva(String),

    #[error("no function at RVA {0:#x}")]
    FunctionNotFound(Rva),

    #[error("no function with id {0}")]
    FuncIdNotFound(FuncId),

    #[error("name or value cannot be empty")]
    EmptyValue,

    #[error("target RVA {0:#x} is outside known binary address space")]
    AddressOutOfRange(Rva),

    #[error(
        "WAL SHA-256 mismatch: file has {found}, binary has {expected} (pass force_rebase=true to override)"
    )]
    Sha256Mismatch { expected: String, found: String },

    #[error(transparent)]
    Decompile(#[from] DecompileError),

    #[error(transparent)]
    Loader(#[from] LoaderError),

    #[error("WAL I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("WAL JSON error: {0}")]
    Json(#[from] serde_json::Error),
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

/// Originator of a committed `BinDb` batch transaction.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CommitAuthor {
    User,
    McpAgent(String),
    Cli,
}

/// Compatibility alias for `CommitAuthor`.
pub type ChangeAuthor = CommitAuthor;

impl CommitAuthor {
    pub fn as_wal_label(&self) -> String {
        match self {
            Self::User => "user".to_string(),
            Self::McpAgent(name) => format!("mcp:{name}"),
            Self::Cli => "cli".to_string(),
        }
    }
}

/// Individual atomic overlay operation persisted to the `.bst` WAL.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum OverlayOp {
    RenameFunction {
        rva: Rva,
        name: String,
    },
    ResetFunctionName {
        rva: Rva,
    },
    RenameVariable {
        func_rva: Rva,
        var_id: String,
        new_name: String,
    },
    ResetVariableName {
        func_rva: Rva,
        var_id: String,
    },
    SetVariableType {
        func_rva: Rva,
        var_id: String,
        c_type: String,
    },
    ResetVariableType {
        func_rva: Rva,
        var_id: String,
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

/// Copy-on-Write annotation snapshot swapped atomically for wait-free UI reads.
#[derive(Clone, Debug, Default)]
pub struct OverlaySnapshot {
    pub revision: u64,
    pub func_revs: Arc<FxHashMap<FuncId, u64>>,
    pub func_names: Arc<BTreeMap<Rva, String>>,
    pub func_signatures: Arc<BTreeMap<Rva, String>>,
    pub var_overrides: Arc<BTreeMap<(Rva, String), VarAnnotation>>,
    pub comments: Arc<BTreeMap<Rva, CommentEntry>>,
    pub bookmarks: Arc<BTreeMap<Rva, String>>,
    pub patches: Arc<BTreeMap<Rva, Vec<u8>>>,
}

impl OverlaySnapshot {
    /// Returns the overridden function name if present, else the base display name.
    pub fn func_name<'a>(&'a self, base: &'a BinaryIndex, func_id: FuncId) -> Cow<'a, str> {
        if let Some(rec) = base.function_by_id(func_id)
            && let Some(overridden) = self.func_names.get(&rec.start_va)
        {
            return Cow::Borrowed(overridden.as_str());
        }
        base.display_function_name(func_id)
    }

    /// Returns the overridden function name at `rva` if present, else base symbol name.
    pub fn func_name_at<'a>(&'a self, base: &'a BinaryIndex, rva: Rva) -> Option<Cow<'a, str>> {
        if let Some(overridden) = self.func_names.get(&rva) {
            return Some(Cow::Borrowed(overridden.as_str()));
        }
        if let Some((id, _)) = base.function_by_va(rva) {
            return Some(base.display_function_name(id));
        }
        base.resolve_symbol(rva)
    }

    /// Per-function revision number used for selective cache invalidation.
    #[inline]
    pub fn func_rev(&self, func_id: FuncId) -> u64 {
        self.func_revs.get(&func_id).copied().unwrap_or(0)
    }

    /// Returns comment entry at `rva`, if any.
    #[inline]
    pub fn comment_at(&self, rva: Rva) -> Option<&CommentEntry> {
        self.comments.get(&rva)
    }

    /// Returns bookmark label at `rva`, if any.
    #[inline]
    pub fn bookmark_at(&self, rva: Rva) -> Option<&str> {
        self.bookmarks.get(&rva).map(String::as_str)
    }

    /// Returns variable annotation overrides for `(func_rva, var_id)`.
    #[inline]
    pub fn var_override(&self, func_rva: Rva, var_id: &str) -> Option<&VarAnnotation> {
        self.var_overrides.get(&(func_rva, var_id.to_string()))
    }

    /// Resolves a hex/decimal RVA or current/default function name into a `FuncId`.
    pub fn resolve_target(&self, base: &BinaryIndex, target: &str) -> Option<FuncId> {
        let trimmed = target.trim();
        if let Ok(rva) = parse_rva(trimmed) {
            if let Some((id, _)) = base.function_by_va(rva) {
                return Some(id);
            }
            if let Some(id) = base.find_function(rva) {
                return Some(id);
            }
        }

        for (&rva, name) in self.func_names.iter() {
            if name == trimmed
                && let Some((id, _)) = base.function_by_va(rva)
            {
                return Some(id);
            }
        }

        for idx in 0..base.functions.len() {
            let id = idx as FuncId;
            let raw = base.raw_function_name(id);
            if raw == trimmed || raw.strip_prefix('_') == Some(trimmed) {
                return Some(id);
            }
        }

        for idx in 0..base.functions.len() {
            let id = idx as FuncId;
            if base.display_function_name(id) == trimmed {
                return Some(id);
            }
        }

        None
    }
}

impl SymbolOverlay for OverlaySnapshot {
    fn function_name(&self, rva: u64) -> Option<&str> {
        self.func_names.get(&rva).map(String::as_str)
    }

    fn variable_name(&self, func_rva: u64, var_id: &str) -> Option<&str> {
        self.var_overrides
            .get(&(func_rva, var_id.to_string()))
            .and_then(|v| v.name.as_deref())
    }

    fn variable_type(&self, func_rva: u64, var_id: &str) -> Option<&str> {
        self.var_overrides
            .get(&(func_rva, var_id.to_string()))
            .and_then(|v| v.c_type.as_deref())
    }

    fn comment(&self, rva: u64) -> Option<&str> {
        self.comments.get(&rva).map(|c| c.text.as_str())
    }
}

/// Broadcast notification emitted after each atomic commit.
#[derive(Clone, Debug)]
pub struct DbEvent {
    pub new_revision: u64,
    pub affected_funcs: Arc<[FuncId]>,
    pub affected_rvas: Arc<[Rva]>,
    pub author: CommitAuthor,
    pub summary: String,
}

/// Summary returned by `BinDb::commit_batch`, `undo`, and `redo`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitReceipt {
    pub new_revision: u64,
    pub applied_count: usize,
    pub affected_funcs: Vec<FuncId>,
    pub affected_rvas: Vec<Rva>,
}

/// Snapshot summary exposed to MCP/CLI `get_overlay_status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayStatus {
    pub revision: u64,
    pub wal_path: Option<String>,
    pub changed_func_count: usize,
    pub renamed_functions: usize,
    pub var_overrides: usize,
    pub comments: usize,
    pub bookmarks: usize,
    pub can_undo: bool,
    pub can_redo: bool,
    pub changed_since_funcs: Vec<FuncId>,
}

/// Summary returned after `.bst` WAL compaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactStats {
    pub path: PathBuf,
    pub previous_lines: usize,
    pub compacted_lines: usize,
    pub revision: u64,
}

#[derive(Clone, Debug)]
struct UndoEntry {
    forward: Vec<OverlayOp>,
    inverse: Vec<OverlayOp>,
}

/// Thread-safe reactive annotation database combining immutable `Arc<BinaryIndex>`,
/// wait-free `ArcSwap<OverlaySnapshot>`, atomic batch writer + undo/redo, `.bst` WAL,
/// and caller-invalidated per-function decompile/CFG cache.
pub struct BinDb {
    pub base: Arc<BinaryIndex>,
    overlay: ArcSwap<OverlaySnapshot>,
    write_lock: Mutex<()>,
    wal: Mutex<Option<BstWalWriter>>,
    wal_path: Option<PathBuf>,
    events: broadcast::Sender<DbEvent>,
    repaint_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    undo_stack: Mutex<Vec<UndoEntry>>,
    redo_stack: Mutex<Vec<UndoEntry>>,
    decompiler: Arc<dyn Decompiler>,
    decompile_cache: RwLock<FxHashMap<FuncId, (u64, Arc<DecompiledFunction>)>>,
    cfg_cache: RwLock<FxHashMap<FuncId, Arc<FunctionCfg>>>,
}

impl BinDb {
    /// Creates an in-memory `BinDb` with no WAL attached.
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
            undo_stack: Mutex::new(Vec::new()),
            redo_stack: Mutex::new(Vec::new()),
            decompiler: Arc::new(DefaultDecompiler),
            decompile_cache: RwLock::new(FxHashMap::default()),
            cfg_cache: RwLock::new(FxHashMap::default()),
        }
    }

    /// Creates or reopens an `.bst` JSONL WAL file, validates the binary SHA-256 header,
    /// replays existing transactions, and opens the WAL in append mode.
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
            undo_stack: Mutex::new(Vec::new()),
            redo_stack: Mutex::new(Vec::new()),
            decompiler: Arc::new(DefaultDecompiler),
            decompile_cache: RwLock::new(FxHashMap::default()),
            cfg_cache: RwLock::new(FxHashMap::default()),
        })
    }

    /// Convenience helper opening a binary on disk and attaching an optional `.bst` WAL.
    pub fn open_binary(
        path: &Path,
        load_opts: &LoadOptions,
        wal_path: Option<&Path>,
        force_rebase: bool,
    ) -> Result<Self, DbError> {
        let base = Arc::new(BinaryIndex::open(path, load_opts)?);
        match wal_path {
            Some(wp) => Self::open_with_wal(base, wp, force_rebase),
            None => Ok(Self::new(base)),
        }
    }

    /// Replaces the default `DefaultDecompiler` implementation (used by tests or future slices).
    pub fn with_decompiler(mut self, decompiler: Arc<dyn Decompiler>) -> Self {
        self.decompiler = decompiler;
        self.decompile_cache.write().clear();
        self.cfg_cache.write().clear();
        self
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

    /// Returns the attached `.bst` WAL path if persistence is enabled.
    pub fn wal_path(&self) -> Option<&Path> {
        self.wal_path.as_deref()
    }

    /// Atomically validates, persists to WAL, swaps `OverlaySnapshot`, invalidates affected
    /// decompile caches, broadcasts `DbEvent`, and invokes the UI repaint hook.
    pub fn commit_batch(
        &self,
        author: CommitAuthor,
        ops: Vec<OverlayOp>,
    ) -> Result<CommitReceipt, DbError> {
        let _guard = self.write_lock.lock();
        let (receipt, inverse) = self.commit_batch_locked(&author, &ops)?;
        if !ops.is_empty() {
            self.undo_stack.lock().push(UndoEntry {
                forward: ops,
                inverse,
            });
            self.redo_stack.lock().clear();
        }
        Ok(receipt)
    }

    /// Alias matching MCP `apply_patch_plan` terminology.
    pub fn apply_patch_plan(
        &self,
        author: CommitAuthor,
        ops: Vec<OverlayOp>,
    ) -> Result<CommitReceipt, DbError> {
        self.commit_batch(author, ops)
    }

    /// Returns true if an undoable transaction exists.
    pub fn can_undo(&self) -> bool {
        !self.undo_stack.lock().is_empty()
    }

    /// Returns true if a redoable transaction exists.
    pub fn can_redo(&self) -> bool {
        !self.redo_stack.lock().is_empty()
    }

    /// Undoes the most recent committed batch atomically and persists the undo to the WAL.
    pub fn undo(&self) -> Result<Option<CommitReceipt>, DbError> {
        let _guard = self.write_lock.lock();
        let Some(entry) = self.undo_stack.lock().pop() else {
            return Ok(None);
        };
        let (receipt, _) = self.commit_batch_locked(&CommitAuthor::User, &entry.inverse)?;
        self.redo_stack.lock().push(entry);
        Ok(Some(receipt))
    }

    /// Re-applies the most recently undone batch atomically and persists it to the WAL.
    pub fn redo(&self) -> Result<Option<CommitReceipt>, DbError> {
        let _guard = self.write_lock.lock();
        let Some(entry) = self.redo_stack.lock().pop() else {
            return Ok(None);
        };
        let (receipt, _) = self.commit_batch_locked(&CommitAuthor::User, &entry.forward)?;
        self.undo_stack.lock().push(entry);
        Ok(Some(receipt))
    }

    /// Compacts the attached `.bst` WAL to a header + single materialized state snapshot.
    pub fn compact(&self) -> Result<Option<CompactStats>, DbError> {
        let _guard = self.write_lock.lock();
        let Some(ref path) = self.wal_path else {
            return Ok(None);
        };
        let snap = self.overlay.load_full();
        let mut wal_guard = self.wal.lock();
        let old_writer = wal_guard.take();
        drop(old_writer);

        let (stats, new_writer) = wal::compact_wal(&self.base, path, &snap)?;
        *wal_guard = Some(new_writer);
        Ok(Some(stats))
    }

    /// Returns summary metadata about the current overlay state and changed functions since `since_rev`.
    pub fn overlay_status(&self, since_rev: Option<u64>) -> OverlayStatus {
        let snap = self.overlay.load();
        let changed_since_funcs = match since_rev {
            Some(rev) => {
                let mut list: Vec<FuncId> = snap
                    .func_revs
                    .iter()
                    .filter_map(|(&fid, &frev)| (frev > rev).then_some(fid))
                    .collect();
                list.sort_unstable();
                list
            }
            None => Vec::new(),
        };
        OverlayStatus {
            revision: snap.revision,
            wal_path: self
                .wal_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            changed_func_count: snap.func_revs.len(),
            renamed_functions: snap.func_names.len(),
            var_overrides: snap.var_overrides.len(),
            comments: snap.comments.len(),
            bookmarks: snap.bookmarks.len(),
            can_undo: self.can_undo(),
            can_redo: self.can_redo(),
            changed_since_funcs,
        }
    }

    /// Returns cached or freshly decompiled C pseudocode reflecting the current overlay snapshot.
    pub fn decompile_function(&self, func_id: FuncId) -> Result<Arc<DecompiledFunction>, DbError> {
        if self.base.function_by_id(func_id).is_none() {
            return Err(DbError::FuncIdNotFound(func_id));
        }
        let snap = self.overlay.load();
        let expected_rev = snap.func_rev(func_id);

        if let Some((cached_rev, cached)) = self.decompile_cache.read().get(&func_id)
            && *cached_rev == expected_rev
        {
            return Ok(Arc::clone(cached));
        }

        let compiled = Arc::new(
            self.decompiler
                .decompile(&self.base, func_id, snap.as_ref())?,
        );
        self.decompile_cache
            .write()
            .insert(func_id, (expected_rev, Arc::clone(&compiled)));
        Ok(compiled)
    }

    /// Returns cached or freshly recovered CFG for `func_id`.
    pub fn function_cfg(&self, func_id: FuncId) -> Result<Arc<FunctionCfg>, DbError> {
        if self.base.function_by_id(func_id).is_none() {
            return Err(DbError::FuncIdNotFound(func_id));
        }
        if let Some(cached) = self.cfg_cache.read().get(&func_id) {
            return Ok(Arc::clone(cached));
        }
        let cfg = Arc::new(self.decompiler.recover_cfg(&self.base, func_id)?);
        self.cfg_cache.write().insert(func_id, Arc::clone(&cfg));
        Ok(cfg)
    }

    /// Explicitly evicts cached decompiled output for `func_ids`.
    pub fn invalidate_decompile_cache(&self, func_ids: &[FuncId]) {
        let mut cache = self.decompile_cache.write();
        for fid in func_ids {
            cache.remove(fid);
        }
    }

    /// Current number of cached decompiled functions.
    pub fn decompile_cache_len(&self) -> usize {
        self.decompile_cache.read().len()
    }

    fn commit_batch_locked(
        &self,
        author: &CommitAuthor,
        ops: &[OverlayOp],
    ) -> Result<(CommitReceipt, Vec<OverlayOp>), DbError> {
        if ops.len() > MAX_BATCH_OPS {
            return Err(DbError::BatchTooLarge(ops.len()));
        }

        let current = self.overlay.load_full();
        if ops.is_empty() {
            return Ok((
                CommitReceipt {
                    new_revision: current.revision,
                    applied_count: 0,
                    affected_funcs: Vec::new(),
                    affected_rvas: Vec::new(),
                },
                Vec::new(),
            ));
        }

        // Phase 1: Validate all ops before touching snapshot or WAL.
        let mut affected_func_set = BTreeSet::new();
        let mut affected_rva_set = BTreeSet::new();
        for op in ops {
            self.validate_op(op, &mut affected_func_set, &mut affected_rva_set)?;
        }

        // Phase 2: CoW clone + build inverse ops in a scratch snapshot so inverse handles
        // repeated ops against the same key inside one batch cleanly.
        let mut next = (*current).clone();
        let next_rev = current.revision + 1;
        next.revision = next_rev;

        let mut inverse_ops = Vec::with_capacity(ops.len());
        for op in ops {
            inverse_ops.push(inverse_for_op(&next, op));
            apply_op_to_snapshot(&mut next, op);
        }
        inverse_ops.reverse();

        let func_revs = Arc::make_mut(&mut next.func_revs);
        for &func_id in &affected_func_set {
            func_revs.insert(func_id, next_rev);
        }

        // Phase 3: Write and fsync WAL before publishing snapshot.
        if let Some(writer) = self.wal.lock().as_mut() {
            writer.append_tx(next_rev, author, ops)?;
        }

        // Phase 4: Evict affected caches and wait-free publish.
        let affected_funcs: Vec<FuncId> = affected_func_set.into_iter().collect();
        let affected_rvas: Vec<Rva> = affected_rva_set.into_iter().collect();
        self.invalidate_decompile_cache(&affected_funcs);
        self.overlay.store(Arc::new(next));

        let event = DbEvent {
            new_revision: next_rev,
            affected_funcs: Arc::from(affected_funcs.as_slice()),
            affected_rvas: Arc::from(affected_rvas.as_slice()),
            author: author.clone(),
            summary: summarize_ops(ops),
        };

        let hook = self.repaint_hook.lock().clone();
        let _ = self.events.send(event);
        if let Some(hook) = hook {
            hook();
        }

        Ok((
            CommitReceipt {
                new_revision: next_rev,
                applied_count: ops.len(),
                affected_funcs,
                affected_rvas,
            },
            inverse_ops,
        ))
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
                self.mark_function_and_callers(*rva, affected_funcs, affected_rvas)?;
            }
            OverlayOp::ResetFunctionName { rva } => {
                self.mark_function_and_callers(*rva, affected_funcs, affected_rvas)?;
            }
            OverlayOp::RenameVariable {
                func_rva,
                var_id,
                new_name,
            } => {
                if var_id.trim().is_empty() || new_name.trim().is_empty() {
                    return Err(DbError::EmptyValue);
                }
                let (fid, _) = self
                    .base
                    .function_by_va(*func_rva)
                    .ok_or(DbError::FunctionNotFound(*func_rva))?;
                affected_funcs.insert(fid);
                affected_rvas.insert(*func_rva);
            }
            OverlayOp::ResetVariableName { func_rva, var_id }
            | OverlayOp::ResetVariableType { func_rva, var_id } => {
                if var_id.trim().is_empty() {
                    return Err(DbError::EmptyValue);
                }
                let (fid, _) = self
                    .base
                    .function_by_va(*func_rva)
                    .ok_or(DbError::FunctionNotFound(*func_rva))?;
                affected_funcs.insert(fid);
                affected_rvas.insert(*func_rva);
            }
            OverlayOp::SetVariableType {
                func_rva,
                var_id,
                c_type,
            } => {
                if var_id.trim().is_empty() || c_type.trim().is_empty() {
                    return Err(DbError::EmptyValue);
                }
                let (fid, _) = self
                    .base
                    .function_by_va(*func_rva)
                    .ok_or(DbError::FunctionNotFound(*func_rva))?;
                affected_funcs.insert(fid);
                affected_rvas.insert(*func_rva);
            }
            OverlayOp::SetComment { rva, .. } | OverlayOp::SetBookmark { rva, .. } => {
                if !self.base.is_valid_va(*rva) && self.base.find_function(*rva).is_none() {
                    return Err(DbError::AddressOutOfRange(*rva));
                }
                if let Some(fid) = self.base.find_function(*rva) {
                    affected_funcs.insert(fid);
                }
                affected_rvas.insert(*rva);
            }
        }
        Ok(())
    }

    fn mark_function_and_callers(
        &self,
        rva: Rva,
        affected_funcs: &mut BTreeSet<FuncId>,
        affected_rvas: &mut BTreeSet<Rva>,
    ) -> Result<(), DbError> {
        let (fid, _) = self
            .base
            .function_by_va(rva)
            .ok_or(DbError::FunctionNotFound(rva))?;
        affected_funcs.insert(fid);
        affected_rvas.insert(rva);
        for &caller_id in self.base.callers_of(fid) {
            affected_funcs.insert(caller_id);
        }
        Ok(())
    }
}

fn inverse_for_op(snap: &OverlaySnapshot, op: &OverlayOp) -> OverlayOp {
    match op {
        OverlayOp::RenameFunction { rva, .. } | OverlayOp::ResetFunctionName { rva } => {
            match snap.func_names.get(rva) {
                Some(old) => OverlayOp::RenameFunction {
                    rva: *rva,
                    name: old.clone(),
                },
                None => OverlayOp::ResetFunctionName { rva: *rva },
            }
        }
        OverlayOp::RenameVariable {
            func_rva, var_id, ..
        }
        | OverlayOp::ResetVariableName { func_rva, var_id } => {
            match snap
                .var_overrides
                .get(&(*func_rva, var_id.clone()))
                .and_then(|v| v.name.as_ref())
            {
                Some(old) => OverlayOp::RenameVariable {
                    func_rva: *func_rva,
                    var_id: var_id.clone(),
                    new_name: old.clone(),
                },
                None => OverlayOp::ResetVariableName {
                    func_rva: *func_rva,
                    var_id: var_id.clone(),
                },
            }
        }
        OverlayOp::SetVariableType {
            func_rva, var_id, ..
        }
        | OverlayOp::ResetVariableType { func_rva, var_id } => {
            match snap
                .var_overrides
                .get(&(*func_rva, var_id.clone()))
                .and_then(|v| v.c_type.as_ref())
            {
                Some(old) => OverlayOp::SetVariableType {
                    func_rva: *func_rva,
                    var_id: var_id.clone(),
                    c_type: old.clone(),
                },
                None => OverlayOp::ResetVariableType {
                    func_rva: *func_rva,
                    var_id: var_id.clone(),
                },
            }
        }
        OverlayOp::SetComment { rva, .. } => match snap.comments.get(rva) {
            Some(c) => OverlayOp::SetComment {
                rva: *rva,
                text: Some(c.text.clone()),
                kind: c.kind,
            },
            None => OverlayOp::SetComment {
                rva: *rva,
                text: None,
                kind: CommentKind::Line,
            },
        },
        OverlayOp::SetBookmark { rva, .. } => match snap.bookmarks.get(rva) {
            Some(l) => OverlayOp::SetBookmark {
                rva: *rva,
                label: Some(l.clone()),
            },
            None => OverlayOp::SetBookmark {
                rva: *rva,
                label: None,
            },
        },
    }
}

pub(crate) fn apply_op_to_snapshot(snap: &mut OverlaySnapshot, op: &OverlayOp) {
    match op {
        OverlayOp::RenameFunction { rva, name } => {
            Arc::make_mut(&mut snap.func_names).insert(*rva, name.clone());
        }
        OverlayOp::ResetFunctionName { rva } => {
            Arc::make_mut(&mut snap.func_names).remove(rva);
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
        OverlayOp::ResetVariableName { func_rva, var_id } => {
            let map = Arc::make_mut(&mut snap.var_overrides);
            if let Some(entry) = map.get_mut(&(*func_rva, var_id.clone())) {
                entry.name = None;
                if entry.c_type.is_none() {
                    map.remove(&(*func_rva, var_id.clone()));
                }
            }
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
        OverlayOp::ResetVariableType { func_rva, var_id } => {
            let map = Arc::make_mut(&mut snap.var_overrides);
            if let Some(entry) = map.get_mut(&(*func_rva, var_id.clone())) {
                entry.c_type = None;
                if entry.name.is_none() {
                    map.remove(&(*func_rva, var_id.clone()));
                }
            }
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

fn summarize_ops(ops: &[OverlayOp]) -> String {
    match ops {
        [] => "no-op".to_string(),
        [single] => match single {
            OverlayOp::RenameFunction { name, .. } => format!("rename_function -> {name}"),
            OverlayOp::ResetFunctionName { rva } => format!("reset_function_name @ {rva:#x}"),
            OverlayOp::RenameVariable {
                var_id, new_name, ..
            } => format!("rename_variable {var_id} -> {new_name}"),
            OverlayOp::ResetVariableName { var_id, .. } => {
                format!("reset_variable_name {var_id}")
            }
            OverlayOp::SetVariableType { var_id, c_type, .. } => {
                format!("set_variable_type {var_id}: {c_type}")
            }
            OverlayOp::ResetVariableType { var_id, .. } => {
                format!("reset_variable_type {var_id}")
            }
            OverlayOp::SetComment { rva, text, .. } => {
                if text.is_some() {
                    format!("set_comment @ {rva:#x}")
                } else {
                    format!("clear_comment @ {rva:#x}")
                }
            }
            OverlayOp::SetBookmark { rva, label } => {
                if let Some(lbl) = label {
                    format!("set_bookmark {lbl} @ {rva:#x}")
                } else {
                    format!("clear_bookmark @ {rva:#x}")
                }
            }
        },
        many => format!("apply_patch_plan ({} ops)", many.len()),
    }
}
