//! Headless MCP server exposing `hexveil-db` over stdio and Streamable HTTP.
//!
//! All responses enforce the 32 KiB [`MAX_RESPONSE_BYTES`] payload budget, and
//! all mutating operations flow through [`HexDb::commit_batch`] /
//! [`HexDb::apply_patch_plan`] so the WAL, undo stack, cache invalidation, and
//! UI repaint hooks stay consistent.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderValue, Request, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use hexveil_db::{CommentKind, CommitAuthor, DbError, HexDb, OverlayOp, parse_rva};
use hexveil_loader::FuncId;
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

/// Hard serialized JSON response byte cap (32 KiB) for every MCP tool call.
pub const MAX_RESPONSE_BYTES: usize = 32 * 1024;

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

/// Parameters for `list_functions`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListFunctionsParams {
    /// Pagination cursor formatted as `"offset:<n>"`.
    pub cursor: Option<String>,
    /// Maximum number of functions to return (1..=500, default 50).
    pub limit: Option<usize>,
    /// Optional case-insensitive substring filter over function display names.
    pub filter: Option<String>,
}

/// Parameters for `get_disasm`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetDisasmParams {
    /// Target function name, numeric `func_id`, or hex RVA (e.g. `"0x1000"`).
    pub target: String,
    /// Maximum number of instructions to decode (default 120, max 500).
    pub max_insns: Option<usize>,
}

/// Parameters for `decompile_function`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct DecompileFunctionParams {
    /// Target function name, numeric `func_id`, or hex RVA (e.g. `"0x1000"`).
    pub target: String,
}

/// Parameters for `get_overlay_status`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetOverlayStatusParams {
    /// Optional revision watermark; when set, only recent activity is summarized.
    pub since_rev: Option<u64>,
}

/// Parameters for `rename_function`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct RenameFunctionParams {
    /// Target function RVA as hex string (`"0x1000"`) or decimal string.
    pub rva: String,
    /// New symbol name for the function.
    pub new_name: String,
    /// Optional agent identifier recorded in the WAL audit entry.
    pub author: Option<String>,
}

/// Parameters for `set_comment`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SetCommentParams {
    /// Target RVA as hex string (`"0x1000"`) or decimal string.
    pub rva: String,
    /// Comment text (empty string clears an existing comment).
    pub text: String,
    /// Optional kind: `"line"` (default) or `"plate"`.
    pub kind: Option<String>,
    /// Optional agent identifier recorded in the WAL audit entry.
    pub author: Option<String>,
}

/// Single operation entry accepted by `apply_patch_plan`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PatchOperationInput {
    RenameFunction {
        rva: String,
        new_name: String,
    },
    ResetFunctionName {
        rva: String,
    },
    RenameVariable {
        func_rva: String,
        var_id: String,
        new_name: String,
    },
    SetVariableType {
        func_rva: String,
        var_id: String,
        c_type: String,
    },
    SetComment {
        rva: String,
        text: String,
        #[serde(default)]
        kind: Option<String>,
    },
    SetBookmark {
        rva: String,
        label: String,
    },
}

/// Parameters for `apply_patch_plan`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ApplyPatchPlanParams {
    /// Ordered list of overlay mutations applied atomically as one revision.
    pub operations: Vec<PatchOperationInput>,
    /// Optional agent identifier recorded in the WAL audit entry.
    pub author: Option<String>,
}

#[derive(Debug, Serialize)]
struct FunctionSummary {
    func_id: FuncId,
    rva: String,
    name: String,
    size: u64,
    overlay_rev: u64,
}

/// `rmcp` tool handler backed by an [`Arc<HexDb>`].
#[derive(Clone)]
pub struct HexveilMcp {
    db: Arc<HexDb>,
    tool_router: ToolRouter<Self>,
}

impl HexveilMcp {
    /// Construct a new [`HexveilMcp`] service attached to `db`.
    pub fn new(db: Arc<HexDb>) -> Self {
        Self {
            db,
            tool_router: Self::tool_router(),
        }
    }

    fn resolve_func_id(&self, target: &str) -> Result<FuncId, String> {
        let base = &self.db.base;
        let overlay = self.db.overlay();
        if let Some(id) = overlay.resolve_target(base, target) {
            return Ok(id);
        }
        if let Ok(rva) = parse_rva(target)
            && let Some(id) = base.find_function(rva)
        {
            return Ok(id);
        }
        Err(format!("unknown function target `{target}`"))
    }
}

#[tool_router]
impl HexveilMcp {
    /// List indexed functions with deterministic offset pagination and 32 KiB truncation.
    #[tool(description = "List functions with overlay names, RVAs, sizes, and cursor pagination")]
    async fn list_functions(
        &self,
        Parameters(params): Parameters<ListFunctionsParams>,
    ) -> Result<CallToolResult, McpError> {
        let offset = parse_cursor_offset(params.cursor.as_deref())
            .map_err(|msg| McpError::invalid_params(msg, None))?;
        let requested_limit = params.limit.unwrap_or(50).clamp(1, 500);
        let filter_lower = params.filter.as_ref().map(|f| f.to_ascii_lowercase());

        let base = &self.db.base;
        let overlay = self.db.overlay();

        let mut matched: Vec<FunctionSummary> = Vec::new();
        for (idx, func) in base.functions.iter().enumerate() {
            let func_id = idx as FuncId;
            let name = overlay.func_name(base, func_id).into_owned();
            if let Some(ref f) = filter_lower
                && !name.to_ascii_lowercase().contains(f)
            {
                continue;
            }
            matched.push(FunctionSummary {
                func_id,
                rva: format!("{:#x}", func.start_va),
                name,
                size: func.size(),
                overlay_rev: overlay.func_rev(func_id),
            });
        }

        let total_count = matched.len();
        let start = offset.min(total_count);
        let max_end = (start + requested_limit).min(total_count);
        let mut end = max_end;

        let text = loop {
            let slice = &matched[start..end];
            let has_more = end < total_count;
            let next_cursor = has_more.then(|| format!("offset:{end}"));
            let payload = json!({
                "total_count": total_count,
                "offset": start,
                "returned_count": slice.len(),
                "truncated": has_more,
                "next_cursor": next_cursor,
                "functions": slice,
            });
            let encoded = serde_json::to_string(&payload)
                .map_err(|e| McpError::internal_error(e.to_string(), None))?;
            if encoded.len() <= MAX_RESPONSE_BYTES || end <= start + 1 {
                break clamp_json_text(encoded);
            }
            let current_len = end - start;
            let next_len = (current_len / 2).max(1);
            end = start + next_len;
        };

        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }

    /// Disassemble instructions for a function resolved by name, `func_id`, or RVA.
    #[tool(description = "Disassemble instructions for a function by name, func_id, or hex RVA")]
    async fn get_disasm(
        &self,
        Parameters(params): Parameters<GetDisasmParams>,
    ) -> Result<CallToolResult, McpError> {
        let func_id = match self.resolve_func_id(&params.target) {
            Ok(id) => id,
            Err(msg) => return Ok(error_tool_result(msg)),
        };

        let base = &self.db.base;
        let overlay = self.db.overlay();
        let func = base
            .function_by_id(func_id)
            .ok_or_else(|| McpError::internal_error("invalid func_id", None))?;
        let max_insns = params.max_insns.unwrap_or(120).clamp(1, 500);
        let insns = base.disassemble_function(func_id, max_insns);
        let func_name = overlay.func_name(base, func_id);

        let rows: Vec<Value> = insns
            .iter()
            .map(|insn| {
                json!({
                    "rva": format!("{:#x}", insn.va),
                    "bytes": insn.bytes_hex(),
                    "mnemonic": insn.mnemonic,
                    "operands": insn.operands,
                    "is_return": insn.is_return,
                })
            })
            .collect();

        let mut end = rows.len();
        let text = loop {
            let truncated = end < rows.len();
            let payload = json!({
                "func_id": func_id,
                "rva": format!("{:#x}", func.start_va),
                "name": func_name,
                "returned_count": end,
                "total_decoded": rows.len(),
                "truncated": truncated,
                "instructions": &rows[..end],
            });
            let encoded = serde_json::to_string(&payload)
                .map_err(|e| McpError::internal_error(e.to_string(), None))?;
            if encoded.len() <= MAX_RESPONSE_BYTES || end <= 1 {
                break clamp_json_text(encoded);
            }
            end = (end / 2).max(1);
        };

        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }

    /// Decompile a function through `HexDb`'s reactive overlay cache.
    #[tool(
        description = "Decompile a function to structured C pseudocode using live overlay symbols"
    )]
    async fn decompile_function(
        &self,
        Parameters(params): Parameters<DecompileFunctionParams>,
    ) -> Result<CallToolResult, McpError> {
        let func_id = match self.resolve_func_id(&params.target) {
            Ok(id) => id,
            Err(msg) => return Ok(error_tool_result(msg)),
        };

        let decompiled = match self.db.decompile_function(func_id) {
            Ok(d) => d,
            Err(err) => return Ok(error_tool_result(err.to_string())),
        };

        let mut code_slice_len = decompiled.c_code.len();
        let text = loop {
            let truncated = code_slice_len < decompiled.c_code.len();
            let code = safe_utf8_prefix(&decompiled.c_code, code_slice_len);
            let payload = json!({
                "func_id": decompiled.func_id,
                "rva": format!("{:#x}", decompiled.rva),
                "name": decompiled.name,
                "signature": decompiled.signature,
                "vars": decompiled.vars.iter().map(|v| json!({
                    "id": v.id,
                    "name": v.name,
                    "c_type": v.c_type,
                })).collect::<Vec<_>>(),
                "line_count": decompiled.lines.len(),
                "warnings": decompiled.warnings,
                "truncated": truncated,
                "c_code": code,
            });
            let encoded = serde_json::to_string(&payload)
                .map_err(|e| McpError::internal_error(e.to_string(), None))?;
            if encoded.len() <= MAX_RESPONSE_BYTES || code_slice_len == 0 {
                break clamp_json_text(encoded);
            }
            code_slice_len /= 2;
        };

        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }

    /// Query the current `HexDb` overlay revision, pending counts, and WAL status.
    #[tool(description = "Inspect current HexDb overlay revision, counts, and WAL state")]
    async fn get_overlay_status(
        &self,
        Parameters(params): Parameters<GetOverlayStatusParams>,
    ) -> Result<CallToolResult, McpError> {
        let status = self.db.overlay_status(params.since_rev);
        json_tool_result(&status)
    }

    /// Rename a function at a given RVA inside `HexDb`.
    #[tool(description = "Rename a function at an RVA, persisting to WAL and invalidating callers")]
    async fn rename_function(
        &self,
        Parameters(params): Parameters<RenameFunctionParams>,
    ) -> Result<CallToolResult, McpError> {
        let rva = match parse_rva(&params.rva) {
            Ok(r) => r,
            Err(err) => return Ok(error_tool_result(err.to_string())),
        };
        let author =
            CommitAuthor::McpAgent(params.author.unwrap_or_else(|| "mcp-client".to_string()));
        match self.db.commit_batch(
            author,
            vec![OverlayOp::RenameFunction {
                rva,
                name: params.new_name,
            }],
        ) {
            Ok(receipt) => json_tool_result(&json!({
                "rev": receipt.new_revision,
                "applied_count": receipt.applied_count,
                "affected_func_count": receipt.affected_funcs.len(),
            })),
            Err(err) => Ok(error_tool_result(err.to_string())),
        }
    }

    /// Attach or clear a line or plate comment at a virtual address.
    #[tool(description = "Set or clear a line/plate comment at a virtual address")]
    async fn set_comment(
        &self,
        Parameters(params): Parameters<SetCommentParams>,
    ) -> Result<CallToolResult, McpError> {
        let rva = match parse_rva(&params.rva) {
            Ok(r) => r,
            Err(err) => return Ok(error_tool_result(err.to_string())),
        };
        let kind = match parse_comment_kind(params.kind.as_deref()) {
            Ok(k) => k,
            Err(msg) => return Ok(error_tool_result(msg)),
        };
        let author =
            CommitAuthor::McpAgent(params.author.unwrap_or_else(|| "mcp-client".to_string()));
        match self.db.commit_batch(
            author,
            vec![OverlayOp::SetComment {
                rva,
                text: (!params.text.is_empty()).then_some(params.text),
                kind,
            }],
        ) {
            Ok(receipt) => json_tool_result(&json!({
                "rev": receipt.new_revision,
                "applied_count": receipt.applied_count,
                "affected_func_count": receipt.affected_funcs.len(),
            })),
            Err(err) => Ok(error_tool_result(err.to_string())),
        }
    }

    /// Apply a batch of overlay operations atomically (all succeed or all roll back).
    #[tool(description = "Atomically apply up to 100 rename/retype/comment/bookmark operations")]
    async fn apply_patch_plan(
        &self,
        Parameters(params): Parameters<ApplyPatchPlanParams>,
    ) -> Result<CallToolResult, McpError> {
        let mut ops = Vec::with_capacity(params.operations.len());
        for op in params.operations {
            match convert_patch_op(op) {
                Ok(converted) => ops.push(converted),
                Err(msg) => return Ok(error_tool_result(msg)),
            }
        }
        let author =
            CommitAuthor::McpAgent(params.author.unwrap_or_else(|| "mcp-client".to_string()));
        match self.db.apply_patch_plan(author, ops) {
            Ok(receipt) => json_tool_result(&json!({
                "rev": receipt.new_revision,
                "applied_count": receipt.applied_count,
                "affected_func_count": receipt.affected_funcs.len(),
            })),
            Err(DbError::BatchTooLarge(count)) => Ok(error_tool_result(format!(
                "batch has {count} operations (max {})",
                hexveil_db::MAX_BATCH_OPS
            ))),
            Err(err) => Ok(error_tool_result(err.to_string())),
        }
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for HexveilMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("hexveil-mcp", env!("CARGO_PKG_VERSION")))
            .with_instructions(
                "Headless Hexveil MCP server backed by HexDb. Read-only queries enforce a 32 KiB payload cap; writes are atomic and WAL-backed.",
            )
    }
}

/// Start an authenticated Streamable HTTP MCP server bound to `127.0.0.1:0`.
pub async fn start_streamable_http_server(
    db: Arc<HexDb>,
    bearer_token: impl Into<String>,
) -> Result<StreamableHttpHandle, McpServerError> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let cancel = CancellationToken::new();

    let allowed_hosts = vec![
        addr.to_string(),
        format!("127.0.0.1:{}", addr.port()),
        format!("localhost:{}", addr.port()),
    ];
    let allowed_origins = vec![
        format!("http://{addr}"),
        format!("http://127.0.0.1:{}", addr.port()),
        format!("http://localhost:{}", addr.port()),
    ];

    let config = StreamableHttpServerConfig::default()
        .with_cancellation_token(cancel.child_token())
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_allowed_hosts(allowed_hosts)
        .with_allowed_origins(allowed_origins);

    let db_for_service = db.clone();
    let mcp_service = StreamableHttpService::new(
        move || Ok(HexveilMcp::new(db_for_service.clone())),
        Arc::new(LocalSessionManager::default()),
        config,
    );

    let expected_header: Arc<str> = Arc::from(format!("Bearer {}", bearer_token.into()));
    let app = Router::new()
        .nest_service("/mcp", mcp_service)
        .layer(middleware::from_fn(move |req, next| {
            bearer_auth_middleware(req, next, expected_header.clone())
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
pub async fn serve_stdio(db: Arc<HexDb>) -> Result<(), McpServerError> {
    let server = HexveilMcp::new(db)
        .serve(stdio())
        .await
        .map_err(|e| McpServerError::Protocol(e.to_string()))?;
    server
        .waiting()
        .await
        .map_err(|e| McpServerError::Protocol(e.to_string()))?;
    Ok(())
}

async fn bearer_auth_middleware(
    req: Request<Body>,
    next: Next,
    expected_auth: Arc<str>,
) -> Response {
    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());

    let authorized =
        matches!(provided, Some(val) if constant_time_eq(val.as_bytes(), expected_auth.as_bytes()));
    if !authorized {
        let mut resp = (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
        resp.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        return resp;
    }

    next.run(req).await
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn parse_cursor_offset(cursor: Option<&str>) -> Result<usize, String> {
    match cursor {
        None => Ok(0),
        Some(raw) => {
            let rest = raw
                .strip_prefix("offset:")
                .ok_or_else(|| format!("invalid cursor `{raw}`; expected `offset:<n>`"))?;
            rest.parse::<usize>()
                .map_err(|_| format!("invalid cursor offset `{rest}`"))
        }
    }
}

fn parse_comment_kind(kind: Option<&str>) -> Result<CommentKind, String> {
    match kind {
        None | Some("line") => Ok(CommentKind::Line),
        Some("plate") => Ok(CommentKind::Plate),
        Some(other) => Err(format!("unsupported comment kind `{other}`")),
    }
}

fn convert_patch_op(op: PatchOperationInput) -> Result<OverlayOp, String> {
    match op {
        PatchOperationInput::RenameFunction { rva, new_name } => Ok(OverlayOp::RenameFunction {
            rva: parse_rva(&rva).map_err(|e| e.to_string())?,
            name: new_name,
        }),
        PatchOperationInput::ResetFunctionName { rva } => Ok(OverlayOp::ResetFunctionName {
            rva: parse_rva(&rva).map_err(|e| e.to_string())?,
        }),
        PatchOperationInput::RenameVariable {
            func_rva,
            var_id,
            new_name,
        } => Ok(OverlayOp::RenameVariable {
            func_rva: parse_rva(&func_rva).map_err(|e| e.to_string())?,
            var_id,
            new_name,
        }),
        PatchOperationInput::SetVariableType {
            func_rva,
            var_id,
            c_type,
        } => Ok(OverlayOp::SetVariableType {
            func_rva: parse_rva(&func_rva).map_err(|e| e.to_string())?,
            var_id,
            c_type,
        }),
        PatchOperationInput::SetComment { rva, text, kind } => Ok(OverlayOp::SetComment {
            rva: parse_rva(&rva).map_err(|e| e.to_string())?,
            text: (!text.is_empty()).then_some(text),
            kind: parse_comment_kind(kind.as_deref())?,
        }),
        PatchOperationInput::SetBookmark { rva, label } => Ok(OverlayOp::SetBookmark {
            rva: parse_rva(&rva).map_err(|e| e.to_string())?,
            label: (!label.is_empty()).then_some(label),
        }),
    }
}

fn safe_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if max_bytes >= s.len() {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn clamp_json_text(encoded: String) -> String {
    if encoded.len() <= MAX_RESPONSE_BYTES {
        return encoded;
    }
    let fallback = json!({
        "truncated": true,
        "error": "response exceeded MAX_RESPONSE_BYTES limit",
    });
    fallback.to_string()
}

fn json_tool_result<T: Serialize>(value: &T) -> Result<CallToolResult, McpError> {
    let encoded =
        serde_json::to_string(value).map_err(|e| McpError::internal_error(e.to_string(), None))?;
    Ok(CallToolResult::success(vec![ContentBlock::text(
        clamp_json_text(encoded),
    )]))
}

fn error_tool_result(message: String) -> CallToolResult {
    let body = json!({ "error": message }).to_string();
    CallToolResult::error(vec![ContentBlock::text(clamp_json_text(body))])
}
