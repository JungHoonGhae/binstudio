//! Headless `rmcp 3.12.1` MCP server exposing 14 bounded read/write binary analysis tools
//! over `stdio` and authenticated `127.0.0.1` Streamable HTTP.
//!
//! All responses enforce the 32 KiB [`MAX_RESPONSE_BYTES`] payload budget, and
//! all mutating operations flow through [`BinDb::commit_batch`] /
//! [`BinDb::apply_patch_plan`] so the `.bst` WAL, undo stack, cache invalidation, and
//! UI repaint hooks stay atomic and synchronized.

pub mod bounds;
pub mod bridge;
pub mod ops;
pub mod regex_lite;
pub mod security;
pub mod session;

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use axum::Router;
use axum::middleware;
use binstudio_db::{BinDb, CommitAuthor, DbError, MAX_BATCH_OPS, OverlayOp};
use binstudio_loader::{BinaryIndex, FuncId, LoadOptions};
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock, Implementation, ServerCapabilities, ServerConfig};
use rmcp::transport::io::stdio;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ErrorData as McpError, ServerHandler, ServiceExt, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

pub use bounds::MAX_RESPONSE_BYTES;
pub use ops::PatchOperationInput;

/// Runtime configuration controlling path containment and binary load options.
#[derive(Clone, Debug, Default)]
pub struct McpRuntimeConfig {
    /// Optional workspace allowlist directory enforced via canonical symlink-safe paths.
    pub workspace_root: Option<PathBuf>,
    /// Default binary loading options applied by `open_binary`.
    pub load_options: LoadOptions,
}

/// Errors returned while binding, running, or shutting down the MCP server.
#[derive(Debug, Error)]
pub enum McpServerError {
    #[error("failed to bind TCP listener: {0}")]
    Bind(#[from] std::io::Error),
    #[error("server task join failed: {0}")]
    Join(String),
    #[error("MCP protocol error: {0}")]
    Protocol(String),
}

/// Handle to a running Streamable HTTP MCP server bound on localhost.
pub struct StreamableHttpHandle {
    pub addr: SocketAddr,
    pub endpoint_url: String,
    cancel: CancellationToken,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join: Option<tokio::task::JoinHandle<()>>,
}

impl StreamableHttpHandle {
    /// Gracefully stop the HTTP server and await task completion.
    pub async fn shutdown(mut self) -> Result<(), McpServerError> {
        self.cancel.cancel();
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(join) = self.join.take() {
            join.await
                .map_err(|e| McpServerError::Join(e.to_string()))?;
        }
        Ok(())
    }
}

impl Drop for StreamableHttpHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// Parameters for `open_binary`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct OpenBinaryParams {
    /// Path to the Mach-O, ELF, or PE binary file (validated against `--workspace-root` if configured).
    pub path: String,
    /// Optional `.bst` WAL project path to attach or resume.
    pub project_wal: Option<String>,
    /// Force opening `.bst` WAL even if its header SHA-256 differs from the binary.
    pub force_rebase: Option<bool>,
    /// Read the binary into owned memory instead of `mmap`.
    pub no_mmap: Option<bool>,
    /// Optional sidecar `.pdb` file for PE symbol enrichment.
    pub pdb_path: Option<String>,
}

/// Parameters for `list_functions`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListFunctionsParams {
    /// Optional case-insensitive substring filter over function name or hex RVA.
    pub filter: Option<String>,
    /// Sort order: `"rva"` (default), `"name"`, `"size"`, or `"xrefs"`.
    pub sort_by: Option<String>,
    /// Pagination cursor formatted as `"offset:<n>"`.
    pub cursor: Option<String>,
    /// Maximum number of functions to return (default 50, max 200).
    pub limit: Option<usize>,
}

/// Parameters for `search_strings`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SearchStringsParams {
    /// Literal substring (case-insensitive) or regex pattern when `regex` is true.
    pub pattern: Option<String>,
    /// Interpret `pattern` as a regular expression (default false).
    pub regex: Option<bool>,
    /// Optional case-insensitive section name filter (e.g. `"__cstring"`, `".rodata"`).
    pub section: Option<String>,
    /// Pagination cursor formatted as `"offset:<n>"`.
    pub cursor: Option<String>,
    /// Maximum number of strings to return (default 50, max 200).
    pub limit: Option<usize>,
}

/// Parameters for `get_xrefs`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetXrefsParams {
    /// Target RVA (hex `"0x..."` or decimal) or function name.
    pub target_rva: String,
    /// Direction filter: `"to"`, `"from"`, or `"both"` (default).
    pub direction: Option<String>,
    /// Pagination cursor formatted as `"offset:<n>"`.
    pub cursor: Option<String>,
    /// Maximum number of cross-references to return (default 50, max 200).
    pub limit: Option<usize>,
}

/// Parameters for `get_disasm`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetDisasmParams {
    /// Target function name, numeric `func_id`, or hex RVA (e.g. `"0x1000"`).
    pub target: String,
    /// Maximum number of instructions to decode (default 120, max 400).
    pub max_insns: Option<usize>,
    /// Optional instruction cursor RVA (`"rva:0x..."` or `"0x..."`) to resume pagination.
    pub cursor_rva: Option<String>,
}

/// Parameters for `decompile_function`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct DecompileFunctionParams {
    /// Target function name, numeric `func_id`, or hex RVA (e.g. `"0x1000"`).
    pub target: String,
    /// Zero-based starting line index (default 0).
    pub line_start: Option<usize>,
    /// Pagination cursor formatted as `"line:<n>"` (used when `line_start` is omitted).
    pub cursor: Option<String>,
    /// Maximum number of pseudocode lines to return (default 200, max 600).
    pub max_lines: Option<usize>,
    /// Include `line_to_rva` provenance array (default true).
    pub include_line_map: Option<bool>,
}

/// Parameters for `get_callgraph`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetCallgraphParams {
    /// Root function name, numeric `func_id`, or hex RVA.
    pub root: String,
    /// Traversal depth from root (default 2, max 4).
    pub depth: Option<usize>,
    /// Direction: `"callees"`, `"callers"`, or `"both"` (default).
    pub direction: Option<String>,
    /// Maximum nodes in the returned subgraph (default 100, max 250).
    pub max_nodes: Option<usize>,
}

/// Parameters for `get_overlay_status`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetOverlayStatusParams {
    /// Optional revision watermark; when set, lists functions modified strictly after `since_rev`.
    pub since_rev: Option<u64>,
}

/// Parameters for `rename_function`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct RenameFunctionParams {
    /// Target function RVA (hex `"0x..."` or decimal) or current function name.
    pub rva: String,
    /// New symbol name for the function.
    pub new_name: String,
    /// Optional agent identifier recorded in the WAL audit entry.
    pub author: Option<String>,
}

/// Parameters for `rename_variable`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct RenameVariableParams {
    /// Target function RVA (hex `"0x..."` or decimal) or current function name.
    pub func_rva: String,
    /// Canonical variable ID (e.g. `"arg0"`, `"v0"`).
    pub var_id: String,
    /// New identifier name for the variable.
    pub new_name: String,
    /// Optional agent identifier recorded in the WAL audit entry.
    pub author: Option<String>,
}

/// Parameters for `set_variable_type`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SetVariableTypeParams {
    /// Target function RVA (hex `"0x..."` or decimal) or current function name.
    pub func_rva: String,
    /// Canonical variable ID (e.g. `"arg0"`, `"v0"`).
    pub var_id: String,
    /// C type declaration (e.g. `"uint32_t"`, `"const char *"`).
    pub c_type: String,
    /// Optional agent identifier recorded in the WAL audit entry.
    pub author: Option<String>,
}

/// Parameters for `set_comment`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SetCommentParams {
    /// Target RVA (hex `"0x..."` or decimal) or function name.
    pub rva: String,
    /// Comment text (UTF-8, Korean/CJK supported), or `null`/empty string to clear.
    #[serde(default, alias = "text")]
    pub comment: Option<String>,
    /// Optional placement kind: `"line"` (default) or `"plate"`.
    pub kind: Option<String>,
    /// Optional agent identifier recorded in the WAL audit entry.
    pub author: Option<String>,
}

/// Parameters for `apply_patch_plan`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ApplyPatchPlanParams {
    /// Ordered list of overlay mutations applied atomically as one revision (max 100 ops).
    pub operations: Vec<PatchOperationInput>,
    /// Enforce atomic rollback on any failure (must be true or omitted).
    pub atomic: Option<bool>,
    /// Optional agent identifier recorded in the WAL audit entry.
    pub author: Option<String>,
}

/// Parameters for `export_c_project`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ExportCProjectParams {
    /// Output directory path (validated against `--workspace-root` if configured).
    pub out_dir: String,
    /// Optional subset of target function RVAs or names to export.
    pub filter_rvas: Option<Vec<String>>,
    /// Maximum number of functions to export (default 200, max 2000).
    pub max_functions: Option<usize>,
}

#[derive(Clone, Debug, Serialize)]
struct FunctionSummary {
    func_id: FuncId,
    rva: String,
    name: String,
    size: u64,
    callee_count: usize,
    caller_count: usize,
    has_strings: bool,
    overlay_rev: u64,
}

#[derive(Clone, Debug, Serialize)]
struct StringItemOut {
    rva: String,
    section: String,
    encoding: String,
    len: usize,
    value_preview: String,
    xref_count: usize,
}

#[derive(Clone, Debug, Serialize)]
struct XrefItemOut {
    direction: &'static str,
    from_rva: String,
    to_rva: String,
    func_rva: Option<String>,
    func_name: Option<String>,
    kind: Option<binstudio_loader::XrefKind>,
}

#[derive(Clone, Debug, Serialize)]
struct DisasmInsnOut {
    rva: String,
    bytes_hex: String,
    mnemonic: String,
    operands: String,
    comment: Option<String>,
    xrefs_out: Vec<String>,
    is_return: bool,
}

#[derive(Clone, Debug, Serialize)]
struct DecompileLineRow {
    line_num: usize,
    text: String,
    rva: Option<String>,
}

/// `rmcp 3.12.1` server handler exposing 14 bounded AI-first binary analysis tools backed by `BinDb`.
#[derive(Clone)]
pub struct BinStudioMcp {
    db: Arc<RwLock<Option<Arc<BinDb>>>>,
    config: Arc<McpRuntimeConfig>,
    tool_router: ToolRouter<Self>,
}

impl BinStudioMcp {
    /// Construct a new [`BinStudioMcp`] service attached to `db`.
    pub fn new(db: Arc<BinDb>) -> Self {
        Self::with_config(Some(db), McpRuntimeConfig::default())
    }

    /// Construct a [`BinStudioMcp`] service with optional initial `BinDb` and workspace/load config.
    pub fn with_config(db: Option<Arc<BinDb>>, config: McpRuntimeConfig) -> Self {
        Self {
            db: Arc::new(RwLock::new(db)),
            config: Arc::new(config),
            tool_router: Self::tool_router(),
        }
    }

    /// Returns the currently loaded [`Arc<BinDb>`], if any.
    pub fn active_db(&self) -> Option<Arc<BinDb>> {
        self.db.read().ok().and_then(|g| g.clone())
    }

    fn require_db(&self) -> Result<Arc<BinDb>, CallToolResult> {
        self.active_db().ok_or_else(|| {
            error_tool_result("no binary is currently open; call `open_binary` first".to_string())
        })
    }
}

#[tool_router]
impl BinStudioMcp {
    /// Open a Mach-O, ELF, or PE binary (read-only) and optional `.bst` WAL overlay.
    #[tool(
        description = "Open a Mach-O, ELF, or PE binary read-only with optional .bst WAL overlay (enforces --workspace-root)"
    )]
    async fn open_binary(
        &self,
        Parameters(params): Parameters<OpenBinaryParams>,
    ) -> Result<CallToolResult, McpError> {
        let ws_root = self.config.workspace_root.as_deref();
        let bin_path = match security::validate_read_path(&params.path, ws_root) {
            Ok(p) => p,
            Err(msg) => return Ok(error_tool_result(msg)),
        };
        let pdb_path = match params.pdb_path.as_deref() {
            Some(raw) => match security::validate_read_path(raw, ws_root) {
                Ok(p) => Some(p),
                Err(msg) => return Ok(error_tool_result(msg)),
            },
            None => self.config.load_options.pdb_path.clone(),
        };
        let project_wal = match params.project_wal.as_deref() {
            Some(raw) => match security::validate_write_path(raw, ws_root) {
                Ok(p) => Some(p),
                Err(msg) => return Ok(error_tool_result(msg)),
            },
            None => None,
        };

        let load_opts = LoadOptions {
            no_mmap: params.no_mmap.unwrap_or(self.config.load_options.no_mmap),
            pdb_path,
        };
        let force_rebase = params.force_rebase.unwrap_or(false);
        let bin_for_task = bin_path.clone();
        let wal_for_task = project_wal.clone();

        let opened = tokio::task::spawn_blocking(move || {
            BinDb::open_binary(
                &bin_for_task,
                &load_opts,
                wal_for_task.as_deref(),
                force_rebase,
            )
        })
        .await
        .map_err(|e| McpError::internal_error(e.to_string(), None))?;

        let new_db = match opened {
            Ok(db) => Arc::new(db),
            Err(err) => return Ok(error_tool_result(err.to_string())),
        };

        {
            let mut slot = self
                .db
                .write()
                .map_err(|_| McpError::internal_error("db state lock poisoned", None))?;
            *slot = Some(new_db.clone());
        }

        let base = &new_db.base;
        let overlay = new_db.overlay();
        json_tool_result(&json!({
            "binary_path": bin_path.to_string_lossy(),
            "binary_sha256": base.sha256_hex(),
            "format": base.format,
            "arch": base.arch_label(),
            "is_arm64e": base.is_arm64e,
            "image_base": format!("{:#x}", base.image_base),
            "entry_va": format!("{:#x}", base.entry_va),
            "section_count": base.sections.len(),
            "func_count": base.stats.function_count,
            "string_count": base.stats.string_count,
            "xref_count": base.stats.xref_count,
            "project_wal": project_wal.map(|p| p.to_string_lossy().into_owned()),
            "overlay_revision": overlay.revision,
            "load_ms": base.timings.total_ms,
        }))
    }

    /// List indexed functions with deterministic offset pagination and 32 KiB truncation.
    #[tool(
        description = "List functions with overlay names, RVAs, sizes, xref counts, and cursor pagination"
    )]
    async fn list_functions(
        &self,
        Parameters(params): Parameters<ListFunctionsParams>,
    ) -> Result<CallToolResult, McpError> {
        let db = match self.require_db() {
            Ok(d) => d,
            Err(res) => return Ok(res),
        };
        let offset = match bounds::parse_offset_cursor(params.cursor.as_deref()) {
            Ok(o) => o,
            Err(msg) => return Ok(error_tool_result(msg)),
        };
        let requested_limit = params
            .limit
            .unwrap_or(bounds::LIST_FUNCTIONS_DEFAULT)
            .clamp(1, bounds::LIST_FUNCTIONS_MAX);
        let filter_lower = params.filter.as_deref().map(str::to_ascii_lowercase);

        let base = &db.base;
        let overlay = db.overlay();

        let mut matched: Vec<FunctionSummary> = Vec::new();
        for (idx, func) in base.functions.iter().enumerate() {
            let func_id = idx as FuncId;
            let name = overlay.func_name(base, func_id).into_owned();
            let rva_hex = format!("{:#x}", func.start_va);
            if let Some(ref f) = filter_lower
                && !name.to_ascii_lowercase().contains(f)
                && !rva_hex.contains(f)
            {
                continue;
            }
            matched.push(FunctionSummary {
                func_id,
                rva: rva_hex,
                name,
                size: func.size(),
                callee_count: base.callees_of(func_id).len(),
                caller_count: base.callers_of(func_id).len(),
                has_strings: func.has_strings(),
                overlay_rev: overlay.func_rev(func_id),
            });
        }

        match params
            .sort_by
            .as_deref()
            .unwrap_or("rva")
            .to_ascii_lowercase()
            .as_str()
        {
            "name" => matched.sort_by(|a, b| a.name.cmp(&b.name).then(a.func_id.cmp(&b.func_id))),
            "size" => matched.sort_by(|a, b| b.size.cmp(&a.size).then(a.func_id.cmp(&b.func_id))),
            "xrefs" => matched.sort_by(|a, b| {
                (b.caller_count + b.callee_count)
                    .cmp(&(a.caller_count + a.callee_count))
                    .then(a.func_id.cmp(&b.func_id))
            }),
            "rva" | "va" => {}
            other => {
                return Ok(error_tool_result(format!(
                    "invalid sort_by `{other}`; expected `rva`, `name`, `size`, or `xrefs`"
                )));
            }
        }

        let total_count = matched.len();
        let start = offset.min(total_count);
        let max_end = start.saturating_add(requested_limit).min(total_count);
        let page = &matched[start..max_end];

        let encoded = bounds::serialize_bounded_items(
            page,
            Some(total_count),
            |slice, trimmed| {
                let next_idx = start + slice.len();
                let is_truncated = trimmed || next_idx < total_count;
                let next_cursor = is_truncated.then(|| format!("offset:{next_idx}"));
                json!({
                    "revision": overlay.revision,
                    "items": slice,
                    "total_count": total_count,
                    "returned_count": slice.len(),
                    "truncated": is_truncated,
                    "next_cursor": next_cursor,
                    "hint": if is_truncated {
                        "Use filter/sort_by or pass next_cursor to paginate; responses are capped at 32 KiB."
                    } else {
                        "Complete function page."
                    },
                })
            },
        )?;

        Ok(CallToolResult::success(vec![ContentBlock::text(encoded)]))
    }

    /// Search indexed strings by literal substring or regular expression with pagination.
    #[tool(
        description = "Search indexed strings by substring or regex with section filtering and pagination"
    )]
    async fn search_strings(
        &self,
        Parameters(params): Parameters<SearchStringsParams>,
    ) -> Result<CallToolResult, McpError> {
        let db = match self.require_db() {
            Ok(d) => d,
            Err(res) => return Ok(res),
        };
        let offset = match bounds::parse_offset_cursor(params.cursor.as_deref()) {
            Ok(o) => o,
            Err(msg) => return Ok(error_tool_result(msg)),
        };
        let limit = params
            .limit
            .unwrap_or(bounds::SEARCH_STRINGS_DEFAULT)
            .clamp(1, bounds::SEARCH_STRINGS_MAX);

        let use_regex = params.regex.unwrap_or(false);
        let compiled_regex = if use_regex {
            match params.pattern.as_deref() {
                Some(pat) if !pat.is_empty() => match regex_lite::MiniRegex::compile(pat) {
                    Ok(re) => Some(re),
                    Err(msg) => {
                        return Ok(error_tool_result(format!("invalid regex `{pat}`: {msg}")));
                    }
                },
                _ => None,
            }
        } else {
            None
        };
        let pattern_lower = if !use_regex {
            params
                .pattern
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_lowercase)
        } else {
            None
        };
        let section_filter_lc = params
            .section
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_ascii_lowercase());

        let base = &db.base;
        let mut matched: Vec<StringItemOut> = Vec::new();
        for s in &base.strings {
            let Some(val) = base.string_value(s) else {
                continue;
            };
            let sec_name = ops::find_section_name(base, s.va).unwrap_or("");
            if let Some(ref sec_f) = section_filter_lc
                && !sec_name.to_ascii_lowercase().contains(sec_f)
            {
                continue;
            }
            if let Some(ref re) = compiled_regex {
                if !re.is_match(val) {
                    continue;
                }
            } else if let Some(ref pat) = pattern_lower
                && !val.to_ascii_lowercase().contains(pat)
            {
                continue;
            }

            matched.push(StringItemOut {
                rva: format!("{:#x}", s.va),
                section: sec_name.to_string(),
                encoding: ops::string_encoding_label(s.len_and_enc).to_string(),
                len: s.len(),
                value_preview: bounds::safe_utf8_preview(val, 240),
                xref_count: base.xrefs_to(s.va).len(),
            });
        }

        let total_count = matched.len();
        let start = offset.min(total_count);
        let max_end = start.saturating_add(limit).min(total_count);
        let page = &matched[start..max_end];

        let encoded = bounds::serialize_bounded_items(
            page,
            Some(total_count),
            |slice, trimmed| {
                let next_idx = start + slice.len();
                let is_truncated = trimmed || next_idx < total_count;
                let next_cursor = is_truncated.then(|| format!("offset:{next_idx}"));
                json!({
                    "items": slice,
                    "total_count": total_count,
                    "returned_count": slice.len(),
                    "truncated": is_truncated,
                    "next_cursor": next_cursor,
                    "hint": if is_truncated {
                        "Narrow pattern/section or pass next_cursor to paginate; responses are capped at 32 KiB."
                    } else {
                        "Complete string search page."
                    },
                })
            },
        )?;

        Ok(CallToolResult::success(vec![ContentBlock::text(encoded)]))
    }

    /// Query incoming and outgoing cross-references for an RVA or function name.
    #[tool(
        description = "Get incoming and outgoing cross-references for a target RVA or function name"
    )]
    async fn get_xrefs(
        &self,
        Parameters(params): Parameters<GetXrefsParams>,
    ) -> Result<CallToolResult, McpError> {
        let db = match self.require_db() {
            Ok(d) => d,
            Err(res) => return Ok(res),
        };
        let offset = match bounds::parse_offset_cursor(params.cursor.as_deref()) {
            Ok(o) => o,
            Err(msg) => return Ok(error_tool_result(msg)),
        };
        let limit = params
            .limit
            .unwrap_or(bounds::GET_XREFS_DEFAULT)
            .clamp(1, bounds::GET_XREFS_MAX);

        let direction = params
            .direction
            .as_deref()
            .unwrap_or("both")
            .trim()
            .to_ascii_lowercase();
        let include_to = match direction.as_str() {
            "to" => true,
            "from" => false,
            "both" => true,
            other => {
                return Ok(error_tool_result(format!(
                    "invalid xref direction `{other}`; expected `to`, `from`, or `both`"
                )));
            }
        };
        let include_from = direction == "from" || direction == "both";

        let (target_va, func_id_opt) = match ops::resolve_va_and_func(&db, &params.target_rva) {
            Ok(pair) => pair,
            Err(msg) => return Ok(error_tool_result(msg)),
        };

        let base = &db.base;
        let overlay = db.overlay();
        let mut all_items: Vec<XrefItemOut> = Vec::new();

        if include_to {
            for x in base.xrefs_to(target_va) {
                let from_va = x.from_va();
                let caller_fid = base.find_function(from_va);
                let func_rva =
                    caller_fid.map(|fid| format!("{:#x}", base.functions[fid as usize].start_va));
                let func_name = caller_fid.map(|fid| overlay.func_name(base, fid).into_owned());
                all_items.push(XrefItemOut {
                    direction: "to",
                    from_rva: format!("{from_va:#x}"),
                    to_rva: format!("{:#x}", x.to_va),
                    func_rva,
                    func_name,
                    kind: x.kind(),
                });
            }
        }

        if include_from && let Some(fid) = func_id_opt {
            for x in base.scan_function_xrefs(fid) {
                let to_va = x.to_va;
                let callee_fid = base
                    .function_by_va(to_va)
                    .map(|(id, _)| id)
                    .or_else(|| base.find_function(to_va));
                let func_rva = callee_fid
                    .map(|id| format!("{:#x}", base.functions[id as usize].start_va))
                    .or_else(|| {
                        base.import_stubs
                            .contains_key(&to_va)
                            .then(|| format!("{to_va:#x}"))
                    });
                let func_name = overlay.func_name_at(base, to_va).map(|c| c.into_owned());
                all_items.push(XrefItemOut {
                    direction: "from",
                    from_rva: format!("{:#x}", x.from_va()),
                    to_rva: format!("{to_va:#x}"),
                    func_rva,
                    func_name,
                    kind: x.kind(),
                });
            }
        }

        let total_count = all_items.len();
        let start = offset.min(total_count);
        let max_end = start.saturating_add(limit).min(total_count);
        let page = &all_items[start..max_end];

        let encoded = bounds::serialize_bounded_items(
            page,
            Some(total_count),
            |slice, trimmed| {
                let next_idx = start + slice.len();
                let is_truncated = trimmed || next_idx < total_count;
                let next_cursor = is_truncated.then(|| format!("offset:{next_idx}"));
                json!({
                    "revision": overlay.revision,
                    "target_rva": format!("{target_va:#x}"),
                    "direction": direction,
                    "items": slice,
                    "total_count": total_count,
                    "returned_count": slice.len(),
                    "truncated": is_truncated,
                    "next_cursor": next_cursor,
                    "hint": if is_truncated {
                        "Narrow direction or pass next_cursor to paginate cross-references; capped at 32 KiB."
                    } else {
                        "Complete xref page."
                    },
                })
            },
        )?;

        Ok(CallToolResult::success(vec![ContentBlock::text(encoded)]))
    }

    /// Disassemble instructions for a function resolved by name, `func_id`, or RVA.
    #[tool(
        description = "Disassemble instructions for a function with overlay symbol names, comments, and cursor_rva pagination"
    )]
    async fn get_disasm(
        &self,
        Parameters(params): Parameters<GetDisasmParams>,
    ) -> Result<CallToolResult, McpError> {
        let db = match self.require_db() {
            Ok(d) => d,
            Err(res) => return Ok(res),
        };
        let func_id = match ops::resolve_func_id(&db, &params.target) {
            Ok(id) => id,
            Err(msg) => return Ok(error_tool_result(msg)),
        };
        let cursor_va = match bounds::parse_rva_cursor(params.cursor_rva.as_deref()) {
            Ok(v) => v,
            Err(msg) => return Ok(error_tool_result(msg)),
        };

        let base = &db.base;
        let overlay = db.overlay();
        let func = base
            .function_by_id(func_id)
            .ok_or_else(|| McpError::internal_error("invalid func_id", None))?;
        let max_insns = params
            .max_insns
            .unwrap_or(bounds::GET_DISASM_DEFAULT)
            .clamp(1, bounds::GET_DISASM_MAX);

        let all_insns = base.disassemble_function(func_id, 8192);
        let mut xrefs_by_from: HashMap<u64, Vec<String>> = HashMap::new();
        for x in base.scan_function_xrefs(func_id) {
            let label = match overlay.func_name_at(base, x.to_va) {
                Some(name) => format!("{name}@{:#x}", x.to_va),
                None => format!("{:#x}", x.to_va),
            };
            xrefs_by_from.entry(x.from_va()).or_default().push(label);
        }

        let filtered: Vec<DisasmInsnOut> = all_insns
            .iter()
            .filter(|insn| cursor_va.is_none_or(|min_va| insn.va >= min_va))
            .map(|insn| {
                let mut operands = insn.operands.clone();
                if let Some(target_va) = insn.call_target
                    && let Some(target_name) = overlay.func_name_at(base, target_va)
                {
                    operands = format!("{target_name} ; {target_va:#x}");
                }
                DisasmInsnOut {
                    rva: format!("{:#x}", insn.va),
                    bytes_hex: insn.bytes_hex(),
                    mnemonic: insn.mnemonic.clone(),
                    operands,
                    comment: overlay.comment_at(insn.va).map(|c| c.text.clone()),
                    xrefs_out: xrefs_by_from.remove(&insn.va).unwrap_or_default(),
                    is_return: insn.is_return,
                }
            })
            .collect();

        let total_count = filtered.len();
        let page_end = max_insns.min(total_count);
        let page = &filtered[..page_end];
        let func_name = overlay.func_name(base, func_id).into_owned();

        let encoded = bounds::serialize_bounded_items(
            page,
            Some(total_count),
            |slice, trimmed| {
                let next_idx = slice.len();
                let is_truncated = trimmed || next_idx < total_count;
                let next_cursor = is_truncated
                    .then(|| filtered.get(next_idx).map(|i| format!("rva:{}", i.rva)))
                    .flatten();
                json!({
                    "revision": overlay.revision,
                    "func_id": func_id,
                    "rva": format!("{:#x}", func.start_va),
                    "name": func_name,
                    "items": slice,
                    "total_count": total_count,
                    "returned_count": slice.len(),
                    "truncated": is_truncated,
                    "next_cursor": next_cursor,
                    "hint": if is_truncated {
                        "Pass next_cursor as cursor_rva to paginate disassembly; responses are capped at 32 KiB."
                    } else {
                        "Complete disassembly slice."
                    },
                })
            },
        )?;

        Ok(CallToolResult::success(vec![ContentBlock::text(encoded)]))
    }

    /// Decompile a function through `BinDb`'s reactive overlay cache with bounded line pagination.
    #[tool(
        description = "Decompile a function to structured C pseudocode with overlay names/types/comments and line pagination"
    )]
    async fn decompile_function(
        &self,
        Parameters(params): Parameters<DecompileFunctionParams>,
    ) -> Result<CallToolResult, McpError> {
        let db = match self.require_db() {
            Ok(d) => d,
            Err(res) => return Ok(res),
        };
        let func_id = match ops::resolve_func_id(&db, &params.target) {
            Ok(id) => id,
            Err(msg) => return Ok(error_tool_result(msg)),
        };

        let start = match (params.line_start, params.cursor.as_deref()) {
            (Some(ls), _) => ls,
            (None, Some(c)) => match bounds::parse_line_cursor(Some(c)) {
                Ok(n) => n,
                Err(msg) => return Ok(error_tool_result(msg)),
            },
            (None, None) => 0,
        };
        let max_lines = params
            .max_lines
            .unwrap_or(bounds::DECOMPILE_LINES_DEFAULT)
            .clamp(1, bounds::DECOMPILE_LINES_MAX);
        let include_line_map = params.include_line_map.unwrap_or(true);

        let decompiled = match db.decompile_function(func_id) {
            Ok(d) => d,
            Err(err) => return Ok(error_tool_result(err.to_string())),
        };

        let revision = db.overlay().revision;
        let total_count = decompiled.lines.len();
        let clamped_start = start.min(total_count);
        let end = clamped_start.saturating_add(max_lines).min(total_count);
        let rows: Vec<DecompileLineRow> = decompiled.lines[clamped_start..end]
            .iter()
            .enumerate()
            .map(|(i, line)| DecompileLineRow {
                line_num: clamped_start + i + 1,
                text: line.text.clone(),
                rva: line.rva.map(|va| format!("{va:#x}")),
            })
            .collect();

        let vars: Vec<Value> = decompiled
            .vars
            .iter()
            .map(|v| {
                json!({
                    "id": v.id,
                    "name": v.name,
                    "c_type": v.c_type,
                })
            })
            .collect();

        let encoded = bounds::serialize_bounded_items(
            &rows,
            Some(total_count),
            |slice, trimmed| {
                let next_idx = clamped_start + slice.len();
                let is_truncated = trimmed || next_idx < total_count;
                let c_code = slice
                    .iter()
                    .map(|row| format!("{:4}: {}", row.line_num, row.text))
                    .collect::<Vec<_>>()
                    .join("\n");
                let line_to_rva = include_line_map
                    .then(|| slice.iter().map(|row| row.rva.clone()).collect::<Vec<_>>());
                json!({
                    "revision": revision,
                    "func_id": decompiled.func_id,
                    "rva": format!("{:#x}", decompiled.rva),
                    "name": decompiled.name,
                    "signature": decompiled.signature,
                    "vars": vars,
                    "c_code": c_code,
                    "line_to_rva": line_to_rva,
                    "warnings": decompiled.warnings,
                    "warning_count": decompiled.warnings.len(),
                    "total_count": total_count,
                    "returned_count": slice.len(),
                    "truncated": is_truncated,
                    "next_cursor": is_truncated.then(|| format!("line:{next_idx}")),
                    "hint": if is_truncated {
                        "Pass line_start or cursor (\"line:<n>\") to paginate C pseudocode; capped at 32 KiB."
                    } else {
                        "Complete C pseudocode."
                    },
                })
            },
        )?;

        Ok(CallToolResult::success(vec![ContentBlock::text(encoded)]))
    }

    /// Compute a bounded local callgraph subgraph around `root` with live overlay names.
    #[tool(
        description = "Get bounded callers/callees callgraph around a root function with live overlay names"
    )]
    async fn get_callgraph(
        &self,
        Parameters(params): Parameters<GetCallgraphParams>,
    ) -> Result<CallToolResult, McpError> {
        let db = match self.require_db() {
            Ok(d) => d,
            Err(res) => return Ok(res),
        };
        let direction = match ops::parse_callgraph_direction(params.direction.as_deref()) {
            Ok(d) => d,
            Err(msg) => return Ok(error_tool_result(msg)),
        };
        let depth = params.depth.unwrap_or(bounds::CALLGRAPH_DEPTH_DEFAULT);
        let max_nodes = params.max_nodes.unwrap_or(bounds::CALLGRAPH_NODES_DEFAULT);

        let cg = match ops::compute_callgraph(&db, &params.root, depth, direction, max_nodes) {
            Ok(c) => c,
            Err(msg) => return Ok(error_tool_result(msg)),
        };

        let encoded = bounds::serialize_bounded_items(
            &cg.nodes,
            Some(cg.total_discovered),
            |node_slice, byte_trimmed| {
                let included: HashSet<&str> = node_slice.iter().map(|n| n.id.as_str()).collect();
                let filtered_edges: Vec<&ops::CallgraphEdge> = cg
                    .edges
                    .iter()
                    .filter(|e| {
                        included.contains(e.from.as_str()) && included.contains(e.to.as_str())
                    })
                    .collect();
                let is_truncated = byte_trimmed
                    || cg.truncated_by_max_nodes
                    || node_slice.len() < cg.total_discovered;
                json!({
                    "revision": cg.revision,
                    "root": cg.root,
                    "depth": cg.depth,
                    "direction": cg.direction,
                    "nodes": node_slice,
                    "edges": filtered_edges,
                    "total_count": cg.total_discovered,
                    "returned_count": node_slice.len(),
                    "truncated": is_truncated,
                    "next_cursor": Value::Null,
                    "hint": if is_truncated {
                        "Reduce depth or max_nodes to inspect a smaller callgraph neighborhood; capped at 32 KiB."
                    } else {
                        "Complete callgraph neighborhood."
                    },
                })
            },
        )?;

        Ok(CallToolResult::success(vec![ContentBlock::text(encoded)]))
    }

    /// Query the current `BinDb` overlay revision, pending counts, changed functions, and WAL status.
    #[tool(
        description = "Inspect current BinDb overlay revision, counts, changed functions, and WAL state"
    )]
    async fn get_overlay_status(
        &self,
        Parameters(params): Parameters<GetOverlayStatusParams>,
    ) -> Result<CallToolResult, McpError> {
        let db = match self.require_db() {
            Ok(d) => d,
            Err(res) => return Ok(res),
        };
        let status = db.overlay_status(params.since_rev);
        let since_rev = params.since_rev.unwrap_or(0);
        let changed_rows: Vec<Value> = ops::changed_funcs_since(&db, since_rev)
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

        let unsaved_changes = status.wal_path.is_none() && status.revision > 0;
        let total_count = changed_rows.len();
        let encoded =
            bounds::serialize_bounded_items(&changed_rows, Some(total_count), |slice, trimmed| {
                let is_truncated = trimmed || slice.len() < total_count;
                json!({
                    "revision": status.revision,
                    "wal_path": status.wal_path,
                    "unsaved_changes": unsaved_changes,
                    "changed_func_count": status.changed_func_count,
                    "renamed_functions": status.renamed_functions,
                    "var_overrides": status.var_overrides,
                    "comments": status.comments,
                    "bookmarks": status.bookmarks,
                    "can_undo": status.can_undo,
                    "can_redo": status.can_redo,
                    "changed_since_funcs": status.changed_since_funcs,
                    "changed_functions": slice,
                    "total_count": total_count,
                    "returned_count": slice.len(),
                    "truncated": is_truncated,
                    "next_cursor": Value::Null,
                    "hint": if is_truncated {
                        "Pass a higher since_rev to narrow changed_functions; capped at 32 KiB."
                    } else {
                        "Complete overlay status."
                    },
                })
            })?;

        Ok(CallToolResult::success(vec![ContentBlock::text(encoded)]))
    }

    /// Rename a function at a given RVA or current name inside `BinDb`.
    #[tool(
        description = "Rename a function in the live BinDb overlay, persisting to WAL and invalidating callers"
    )]
    async fn rename_function(
        &self,
        Parameters(params): Parameters<RenameFunctionParams>,
    ) -> Result<CallToolResult, McpError> {
        let db = match self.require_db() {
            Ok(d) => d,
            Err(res) => return Ok(res),
        };
        let rva = match ops::resolve_func_rva(&db, &params.rva) {
            Ok(r) => r,
            Err(msg) => return Ok(error_tool_result(msg)),
        };
        let old_name = db
            .overlay()
            .func_name_at(&db.base, rva)
            .map(|c| c.into_owned())
            .unwrap_or_default();
        let author =
            CommitAuthor::McpAgent(params.author.unwrap_or_else(|| "mcp-client".to_string()));
        match db.commit_batch(
            author,
            vec![OverlayOp::RenameFunction {
                rva,
                name: params.new_name.clone(),
            }],
        ) {
            Ok(receipt) => json_tool_result(&json!({
                "revision": receipt.new_revision,
                "rev": receipt.new_revision,
                "rva": format!("{rva:#x}"),
                "old_name": old_name,
                "new_name": params.new_name,
                "applied_count": receipt.applied_count,
                "affected_funcs": receipt.affected_funcs,
                "affected_func_count": receipt.affected_funcs.len(),
            })),
            Err(err) => Ok(error_tool_result(err.to_string())),
        }
    }

    /// Rename a variable or parameter within a function inside `BinDb`.
    #[tool(
        description = "Rename a variable or parameter in a decompiled function and persist to WAL"
    )]
    async fn rename_variable(
        &self,
        Parameters(params): Parameters<RenameVariableParams>,
    ) -> Result<CallToolResult, McpError> {
        let db = match self.require_db() {
            Ok(d) => d,
            Err(res) => return Ok(res),
        };
        let func_rva = match ops::resolve_func_rva(&db, &params.func_rva) {
            Ok(r) => r,
            Err(msg) => return Ok(error_tool_result(msg)),
        };
        let author =
            CommitAuthor::McpAgent(params.author.unwrap_or_else(|| "mcp-client".to_string()));
        match db.commit_batch(
            author,
            vec![OverlayOp::RenameVariable {
                func_rva,
                var_id: params.var_id.clone(),
                new_name: params.new_name.clone(),
            }],
        ) {
            Ok(receipt) => json_tool_result(&json!({
                "revision": receipt.new_revision,
                "func_rva": format!("{func_rva:#x}"),
                "var_id": params.var_id,
                "new_name": params.new_name,
                "applied_count": receipt.applied_count,
                "affected_funcs": receipt.affected_funcs,
            })),
            Err(err) => Ok(error_tool_result(err.to_string())),
        }
    }

    /// Set the C type of a variable or parameter within a function inside `BinDb`.
    #[tool(
        description = "Set a variable C type annotation in a function, persisting to WAL and triggering repaint"
    )]
    async fn set_variable_type(
        &self,
        Parameters(params): Parameters<SetVariableTypeParams>,
    ) -> Result<CallToolResult, McpError> {
        let db = match self.require_db() {
            Ok(d) => d,
            Err(res) => return Ok(res),
        };
        let func_rva = match ops::resolve_func_rva(&db, &params.func_rva) {
            Ok(r) => r,
            Err(msg) => return Ok(error_tool_result(msg)),
        };
        let (parsed_type, warnings) = match ops::validate_c_type(&params.c_type) {
            Ok(ok) => ok,
            Err(msg) => return Ok(error_tool_result(msg)),
        };
        let author =
            CommitAuthor::McpAgent(params.author.unwrap_or_else(|| "mcp-client".to_string()));
        match db.commit_batch(
            author,
            vec![OverlayOp::SetVariableType {
                func_rva,
                var_id: params.var_id.clone(),
                c_type: parsed_type.clone(),
            }],
        ) {
            Ok(receipt) => json_tool_result(&json!({
                "revision": receipt.new_revision,
                "func_rva": format!("{func_rva:#x}"),
                "var_id": params.var_id,
                "parsed_type": parsed_type,
                "warnings": warnings,
                "applied_count": receipt.applied_count,
                "affected_funcs": receipt.affected_funcs,
            })),
            Err(err) => Ok(error_tool_result(err.to_string())),
        }
    }

    /// Attach or clear a line or plate UTF-8 comment at a virtual address.
    #[tool(
        description = "Set or clear a line/plate UTF-8 comment at an RVA and trigger UI repaint"
    )]
    async fn set_comment(
        &self,
        Parameters(params): Parameters<SetCommentParams>,
    ) -> Result<CallToolResult, McpError> {
        let db = match self.require_db() {
            Ok(d) => d,
            Err(res) => return Ok(res),
        };
        let (rva, _) = match ops::resolve_va_and_func(&db, &params.rva) {
            Ok(pair) => pair,
            Err(msg) => return Ok(error_tool_result(msg)),
        };
        let kind = match ops::parse_comment_kind(params.kind.as_deref()) {
            Ok(k) => k,
            Err(msg) => return Ok(error_tool_result(msg)),
        };
        let clean_comment = params.comment.and_then(|s| (!s.is_empty()).then_some(s));
        let author =
            CommitAuthor::McpAgent(params.author.unwrap_or_else(|| "mcp-client".to_string()));
        match db.commit_batch(
            author,
            vec![OverlayOp::SetComment {
                rva,
                text: clean_comment.clone(),
                kind,
            }],
        ) {
            Ok(receipt) => json_tool_result(&json!({
                "revision": receipt.new_revision,
                "rev": receipt.new_revision,
                "rva": format!("{rva:#x}"),
                "comment": clean_comment,
                "kind": kind,
                "applied_count": receipt.applied_count,
                "affected_funcs": receipt.affected_funcs,
                "affected_func_count": receipt.affected_funcs.len(),
            })),
            Err(err) => Ok(error_tool_result(err.to_string())),
        }
    }

    /// Apply a batch of up to 100 overlay operations atomically (all succeed or full rollback).
    #[tool(
        description = "Atomically apply up to 100 rename/retype/comment/bookmark operations with full rollback on error"
    )]
    async fn apply_patch_plan(
        &self,
        Parameters(params): Parameters<ApplyPatchPlanParams>,
    ) -> Result<CallToolResult, McpError> {
        if params.atomic == Some(false) {
            return Ok(error_tool_result(
                "non-atomic patch plans are not supported; `atomic` must be true".to_string(),
            ));
        }
        let db = match self.require_db() {
            Ok(d) => d,
            Err(res) => return Ok(res),
        };
        if params.operations.len() > MAX_BATCH_OPS {
            return Ok(error_tool_result(format!(
                "batch has {} operations (max {MAX_BATCH_OPS})",
                params.operations.len()
            )));
        }

        let ops = match ops::convert_patch_ops(&db, params.operations) {
            Ok(converted) => converted,
            Err(msg) => return Ok(error_tool_result(msg)),
        };
        let author =
            CommitAuthor::McpAgent(params.author.unwrap_or_else(|| "mcp-client".to_string()));
        match db.apply_patch_plan(author, ops) {
            Ok(receipt) => json_tool_result(&json!({
                "new_revision": receipt.new_revision,
                "revision": receipt.new_revision,
                "rev": receipt.new_revision,
                "applied_count": receipt.applied_count,
                "affected_funcs": receipt.affected_funcs,
                "affected_func_count": receipt.affected_funcs.len(),
            })),
            Err(DbError::BatchTooLarge(count)) => Ok(error_tool_result(format!(
                "batch has {count} operations (max {MAX_BATCH_OPS})"
            ))),
            Err(err) => Ok(error_tool_result(err.to_string())),
        }
    }

    /// Export decompiled functions and shared header/manifest into a workspace-scoped C project directory.
    #[tool(
        description = "Export decompiled C files, binstudio_types.h, and manifest.json to out_dir (enforces --workspace-root)"
    )]
    async fn export_c_project(
        &self,
        Parameters(params): Parameters<ExportCProjectParams>,
    ) -> Result<CallToolResult, McpError> {
        let db = match self.require_db() {
            Ok(d) => d,
            Err(res) => return Ok(res),
        };
        let ws_root = self.config.workspace_root.clone();
        let out_dir = params.out_dir;
        let filter_rvas = params.filter_rvas;
        let max_functions = params.max_functions.unwrap_or(bounds::EXPORT_C_DEFAULT);

        let exported = tokio::task::spawn_blocking(move || {
            ops::export_c_project(
                &db,
                &out_dir,
                ws_root.as_deref(),
                filter_rvas.as_deref(),
                max_functions,
            )
        })
        .await
        .map_err(|e| McpError::internal_error(e.to_string(), None))?;

        let res = match exported {
            Ok(r) => r,
            Err(msg) => return Ok(error_tool_result(msg)),
        };

        let total_files = res.files.len();
        let encoded = bounds::serialize_bounded_items(
            &res.files,
            Some(total_files),
            |file_slice, trimmed| {
                let is_truncated = trimmed || file_slice.len() < total_files;
                json!({
                    "out_dir": res.out_dir,
                    "revision": res.revision,
                    "header_file": res.header_file,
                    "manifest_file": res.manifest_file,
                    "exported_count": res.exported_count,
                    "failed_count": res.failed_count,
                    "files": file_slice,
                    "warnings": res.warnings,
                    "total_count": total_files,
                    "returned_count": file_slice.len(),
                    "truncated": is_truncated,
                    "next_cursor": Value::Null,
                    "hint": if is_truncated {
                        "See manifest.json in out_dir for the complete exported file inventory; MCP payload capped at 32 KiB."
                    } else {
                        "Complete C project export."
                    },
                })
            },
        )?;

        Ok(CallToolResult::success(vec![ContentBlock::text(encoded)]))
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for BinStudioMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("binstudio-mcp", env!("CARGO_PKG_VERSION")))
            .with_instructions(
                "Headless BinStudio MCP server backed by BinDb. Read-only queries enforce a 32 KiB payload cap with cursor pagination; writes are atomic and WAL-backed.",
            )
    }
}

/// Start an authenticated Streamable HTTP MCP server bound strictly to `127.0.0.1:0`.
pub async fn start_streamable_http_server(
    db: Arc<BinDb>,
    bearer_token: impl Into<String>,
) -> Result<StreamableHttpHandle, McpServerError> {
    start_streamable_http_server_with_config(Some(db), bearer_token, McpRuntimeConfig::default())
        .await
}

/// Start an authenticated Streamable HTTP MCP server with explicit optional `BinDb` and [`McpRuntimeConfig`].
pub async fn start_streamable_http_server_with_config(
    db: Option<Arc<BinDb>>,
    bearer_token: impl Into<String>,
    config: McpRuntimeConfig,
) -> Result<StreamableHttpHandle, McpServerError> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let cancel = CancellationToken::new();

    let allowed_hosts = vec![
        format!("127.0.0.1:{}", addr.port()),
        format!("localhost:{}", addr.port()),
    ];
    let allowed_origins = vec![
        format!("http://127.0.0.1:{}", addr.port()),
        format!("http://localhost:{}", addr.port()),
    ];

    let http_config = StreamableHttpServerConfig::default()
        .with_cancellation_token(cancel.child_token())
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_allowed_hosts(allowed_hosts)
        .with_allowed_origins(allowed_origins);

    // Share one BinStudioMcp state (Arc<RwLock<Option<Arc<BinDb>>>>) across all HTTP requests
    // so `open_binary` and mutations propagate immediately across every tool call.
    let shared_server = BinStudioMcp::with_config(db, config);
    let mcp_service = StreamableHttpService::new(
        move || Ok(shared_server.clone()),
        Arc::new(LocalSessionManager::default()),
        http_config,
    );

    let expected_token: Arc<str> = Arc::from(bearer_token.into());
    let app = Router::new()
        .route_service("/mcp", mcp_service)
        .layer(middleware::from_fn(move |req, next| {
            security::bearer_auth_middleware(req, next, expected_token.clone())
        }));

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let join = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    Ok(StreamableHttpHandle {
        addr,
        endpoint_url: format!("http://{addr}/mcp"),
        cancel,
        shutdown_tx: Some(shutdown_tx),
        join: Some(join),
    })
}

/// Run the MCP server on standard input/output until EOF or cancellation.
pub async fn serve_stdio(db: Arc<BinDb>) -> Result<(), McpServerError> {
    serve_stdio_with_config(Some(db), McpRuntimeConfig::default()).await
}

/// Run the MCP server on standard input/output with explicit optional `BinDb` and [`McpRuntimeConfig`].
pub async fn serve_stdio_with_config(
    db: Option<Arc<BinDb>>,
    config: McpRuntimeConfig,
) -> Result<(), McpServerError> {
    let _ = BinaryIndex::from_bytes; // keep linker aware of loader dependency invariants
    let server = BinStudioMcp::with_config(db, config)
        .serve(stdio())
        .await
        .map_err(|e| McpServerError::Protocol(e.to_string()))?;
    server
        .waiting()
        .await
        .map_err(|e| McpServerError::Protocol(e.to_string()))?;
    Ok(())
}

fn json_tool_result<T: Serialize>(value: &T) -> Result<CallToolResult, McpError> {
    let encoded =
        serde_json::to_string(value).map_err(|e| McpError::internal_error(e.to_string(), None))?;
    Ok(CallToolResult::success(vec![ContentBlock::text(
        bounds::clamp_json_text(encoded),
    )]))
}

fn error_tool_result(message: String) -> CallToolResult {
    let body = json!({ "error": message }).to_string();
    CallToolResult::error(vec![ContentBlock::text(bounds::clamp_json_text(body))])
}
