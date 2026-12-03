//! Headless `rmcp 3.12.1` MCP server (`stdio` + `127.0.0.1` Streamable HTTP)
//! wired directly to `HexDb`. Zero GPU/GUI dependencies.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderValue, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{
    CallToolResult, ContentBlock, Implementation, ServerCapabilities, ServerConfig,
};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use rmcp::{ErrorData as McpError, ServerHandler, ServiceExt, schemars, tool, tool_handler, tool_router};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use hexveil_spike_db::synth::decompile_function;
use hexveil_spike_db::{
    ChangeAuthor, CommentKind, DbError, HexDb, MAX_BATCH_OPS, OverlayOp, parse_rva,
};

/// Hard maximum serialized JSON payload size (32 KiB) per MCP tool response.
pub const MAX_RESPONSE_BYTES: usize = 32 * 1024;

/// Errors emitted while starting or serving the headless MCP server.
#[derive(Debug, Error)]
pub enum McpServerError {
    #[error("HTTP bind error: {0}")]
    Io(#[from] std::io::Error),
}

/// Live Streamable HTTP server handle bound to `127.0.0.1:<ephemeral_port>`.
pub struct StreamableHttpHandle {
    pub addr: SocketAddr,
    pub endpoint_url: String,
    pub bearer_token: String,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl StreamableHttpHandle {
    /// Signals graceful server shutdown and waits for the background task to stop.
    pub async fn shutdown(self) {
        self.cancel.cancel();
        let _ = self.task.await;
    }
}

#[derive(Clone)]
struct AuthState {
    bearer_token: Arc<String>,
}

/// Starts the embedded `rmcp 3.12.1` Streamable HTTP server on `127.0.0.1:0` (ephemeral port)
/// with constant-time Bearer token auth and loopback Host/Origin DNS-rebinding/CSRF protection.
pub async fn start_streamable_http_server(
    db: Arc<HexDb>,
    bearer_token: impl Into<String>,
) -> Result<StreamableHttpHandle, McpServerError> {
    let token = bearer_token.into();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let port = addr.port();
    let cancel = CancellationToken::new();

    let config = StreamableHttpServerConfig::default()
        .with_cancellation_token(cancel.child_token())
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_allowed_hosts([
            format!("127.0.0.1:{port}"),
            format!("localhost:{port}"),
            "127.0.0.1".to_string(),
            "localhost".to_string(),
        ])
        .with_allowed_origins(["http://127.0.0.1:*", "http://localhost:*"]);

    let db_for_service = db.clone();
    let service: StreamableHttpService<HexveilMcp, LocalSessionManager> =
        StreamableHttpService::new(
            move || Ok(HexveilMcp::new(db_for_service.clone())),
            LocalSessionManager::default().into(),
            config,
        );

    let auth_state = AuthState {
        bearer_token: Arc::new(token.clone()),
    };

    let router = Router::new()
        .route_service("/mcp", service)
        .layer(middleware::from_fn_with_state(auth_state, require_bearer_auth));

    let server_cancel = cancel.clone();
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                server_cancel.cancelled().await;
            })
            .await;
    });

    Ok(StreamableHttpHandle {
        addr,
        endpoint_url: format!("http://{addr}/mcp"),
        bearer_token: token,
        cancel,
        task,
    })
}

/// Runs the headless `rmcp` server over `stdin`/`stdout`.
pub async fn serve_stdio(db: Arc<HexDb>) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let service = HexveilMcp::new(db)
        .serve((tokio::io::stdin(), tokio::io::stdout()))
        .await?;
    service.waiting().await?;
    Ok(())
}

async fn require_bearer_auth(
    State(state): State<AuthState>,
    req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let header_val = req
        .headers()
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());

    let provided = header_val
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
        .map(str::trim);

    match provided {
        Some(tok) if constant_time_eq(tok.as_bytes(), state.bearer_token.as_bytes()) => {
            next.run(req).await
        }
        _ => {
            let mut resp = (
                StatusCode::UNAUTHORIZED,
                "Unauthorized: missing or invalid Bearer token",
            )
                .into_response();
            resp.headers_mut().insert(
                http::header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"hexveil-mcp\""),
            );
            resp
        }
    }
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

/// `rmcp 3.12.1` server exposing 6 AI-first binary analysis and live overlay tools.
#[derive(Clone)]
pub struct HexveilMcp {
    db: Arc<HexDb>,
    tool_router: ToolRouter<Self>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ListFunctionsArgs {
    /// Substring filter over function name or hex RVA.
    pub filter: Option<String>,
    /// Sort key: "rva" (default), "name", "size", or "xrefs".
    pub sort_by: Option<String>,
    /// Pagination cursor returned by a previous call (e.g. "offset:50").
    pub cursor: Option<String>,
    /// Page size (default 50, max 200).
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct GetDisasmArgs {
    /// Target function RVA (hex "0x..." or decimal) or current function name.
    pub target: String,
    /// Maximum instructions to return (default 120, max 400).
    pub max_insns: Option<usize>,
    /// Optional instruction RVA cursor to resume pagination.
    pub cursor_rva: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct DecompileFunctionArgs {
    /// Target function RVA (hex "0x..." or decimal) or current function name.
    pub target: String,
    /// Zero-based starting line index (default 0).
    pub line_start: Option<usize>,
    /// Maximum lines to emit (default 200, max 600).
    pub max_lines: Option<usize>,
    /// Include `line_to_rva` mapping array (default true).
    pub include_line_map: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct RenameFunctionArgs {
    /// Function RVA (hex "0x..." or decimal) or current function name.
    pub rva: String,
    /// New symbol name for the function.
    pub new_name: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct SetCommentArgs {
    /// Target RVA (hex "0x..." or decimal).
    pub rva: String,
    /// Comment text (UTF-8, Korean/CJK supported), or null/empty to remove.
    pub comment: Option<String>,
    /// Optional placement kind: "line" (default) or "plate".
    pub kind: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PatchOpArg {
    RenameFunction {
        rva: String,
        new_name: String,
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
        comment: Option<String>,
        kind: Option<String>,
    },
    SetBookmark {
        rva: String,
        label: Option<String>,
    },
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ApplyPatchPlanArgs {
    /// Atomic list of overlay mutations (max 100 operations per batch).
    pub operations: Vec<PatchOpArg>,
}

#[derive(Debug, Serialize)]
struct FunctionItemOut {
    id: u32,
    rva: String,
    name: String,
    size: u64,
    callee_count: usize,
    caller_count: usize,
    has_strings: bool,
}

#[derive(Debug, Serialize)]
struct ListFunctionsOut {
    revision: u64,
    items: Vec<FunctionItemOut>,
    total_count: usize,
    returned_count: usize,
    truncated: bool,
    next_cursor: Option<String>,
    hint: String,
}

#[derive(Debug, Serialize)]
struct DisasmInsnOut {
    rva: String,
    bytes_hex: String,
    mnemonic: String,
    operands: String,
    comment: Option<String>,
}

#[derive(Debug, Serialize)]
struct GetDisasmOut {
    revision: u64,
    function_rva: String,
    function_name: String,
    insns: Vec<DisasmInsnOut>,
    total_count: usize,
    returned_count: usize,
    truncated: bool,
    next_cursor: Option<String>,
    hint: String,
}

#[derive(Debug, Serialize)]
struct VarOut {
    id: String,
    name: String,
    c_type: String,
}

#[derive(Debug, Serialize)]
struct DecompileFunctionOut {
    revision: u64,
    function_rva: String,
    name: String,
    signature: String,
    vars: Vec<VarOut>,
    c_code: String,
    line_to_rva: Option<Vec<String>>,
    total_count: usize,
    returned_count: usize,
    truncated: bool,
    next_cursor: Option<String>,
    hint: String,
}

#[tool_router]
impl HexveilMcp {
    pub fn new(db: Arc<HexDb>) -> Self {
        Self {
            db,
            tool_router: Self::tool_router(),
        }
    }

    #[tool(description = "List indexed binary functions with bounded pagination and 32 KiB truncation guard.")]
    async fn list_functions(
        &self,
        Parameters(args): Parameters<ListFunctionsArgs>,
    ) -> Result<CallToolResult, McpError> {
        let snap = self.db.overlay();
        let filter_lc = args.filter.as_deref().map(str::to_lowercase);
        let mut items: Vec<FunctionItemOut> = self
            .db
            .base
            .functions
            .iter()
            .filter_map(|f| {
                let name = snap.func_name(f);
                let rva_hex = format!("{:#x}", f.rva);
                if let Some(ref flt) = filter_lc
                    && !name.to_lowercase().contains(flt)
                    && !rva_hex.contains(flt)
                {
                    return None;
                }
                Some(FunctionItemOut {
                    id: f.id,
                    rva: rva_hex,
                    name: name.to_string(),
                    size: f.size,
                    callee_count: f.callee_rvas.len(),
                    caller_count: f.caller_rvas.len(),
                    has_strings: f.has_strings,
                })
            })
            .collect();

        match args.sort_by.as_deref().unwrap_or("rva") {
            "name" => items.sort_by(|a, b| a.name.cmp(&b.name)),
            "size" => items.sort_by(|a, b| b.size.cmp(&a.size).then(a.id.cmp(&b.id))),
            "xrefs" => items.sort_by(|a, b| {
                (b.caller_count + b.callee_count)
                    .cmp(&(a.caller_count + a.callee_count))
                    .then(a.id.cmp(&b.id))
            }),
            _ => {}
        }

        let total_count = items.len();
        let offset = parse_offset_cursor(args.cursor.as_deref())?;
        let limit = args.limit.unwrap_or(50).clamp(1, 200);
        let slice_end = offset.saturating_add(limit).min(total_count);
        let mut page_items = if offset < total_count {
            items.drain(offset..slice_end).collect::<Vec<_>>()
        } else {
            Vec::new()
        };

        let mut truncated = slice_end < total_count;
        let json = serialize_bounded_32k(&mut page_items, |cur, byte_trimmed| {
            let next_idx = offset + cur.len();
            let is_trunc = truncated || byte_trimmed || next_idx < total_count;
            ListFunctionsOut {
                revision: snap.revision,
                items: cur.to_vec_ref_cloned(),
                total_count,
                returned_count: cur.len(),
                truncated: is_trunc,
                next_cursor: is_trunc.then(|| format!("offset:{next_idx}")),
                hint: if is_trunc {
                    "Use filter/sort_by or pass next_cursor to paginate; responses are capped at 32 KiB.".to_string()
                } else {
                    "Complete function page.".to_string()
                },
            }
        })?;
        let _ = &mut truncated;

        Ok(CallToolResult::success(vec![ContentBlock::text(json)]))
    }

    #[tool(description = "Get bounded disassembly instructions for a function with live symbol names and comments.")]
    async fn get_disasm(
        &self,
        Parameters(args): Parameters<GetDisasmArgs>,
    ) -> Result<CallToolResult, McpError> {
        let snap = self.db.overlay();
        let func = self
            .db
            .base
            .resolve_target(&snap, &args.target)
            .ok_or_else(|| {
                McpError::invalid_params(format!("target not found: {}", args.target), None)
            })?;

        let start_rva = match args.cursor_rva.as_deref() {
            Some(raw) => Some(parse_rva(raw).map_err(db_to_mcp)?),
            None => None,
        };

        let mut all_insns: Vec<DisasmInsnOut> = Vec::new();
        for bb in &func.blocks {
            for insn in &bb.insns {
                if let Some(min_rva) = start_rva
                    && insn.rva < min_rva
                {
                    continue;
                }
                let mut operands = insn.operands.clone();
                if let Some(target_rva) = insn.call_target
                    && let Some(target_name) = snap.func_name_at(&self.db.base, target_rva)
                {
                    operands = format!("{target_name} ; {target_rva:#x}");
                }
                all_insns.push(DisasmInsnOut {
                    rva: format!("{:#x}", insn.rva),
                    bytes_hex: insn.bytes_hex.clone(),
                    mnemonic: insn.mnemonic.clone(),
                    operands,
                    comment: snap.comment_at(insn.rva).map(|c| c.text.clone()),
                });
            }
        }

        let total_count = all_insns.len();
        let max_insns = args.max_insns.unwrap_or(120).clamp(1, 400);
        let over_limit = all_insns.len() > max_insns;
        let overflow_next = over_limit.then(|| all_insns[max_insns].rva.clone());
        all_insns.truncate(max_insns);

        let func_rva_str = format!("{:#x}", func.rva);
        let func_name = snap.func_name(func).to_string();
        let json = serialize_bounded_32k_with_tail(
            &mut all_insns,
            overflow_next,
            |cur, dropped_next| {
                let is_trunc = dropped_next.is_some();
                GetDisasmOut {
                    revision: snap.revision,
                    function_rva: func_rva_str.clone(),
                    function_name: func_name.clone(),
                    insns: cur.to_vec_ref_cloned(),
                    total_count,
                    returned_count: cur.len(),
                    truncated: is_trunc,
                    next_cursor: dropped_next,
                    hint: if is_trunc {
                        "Pass next_cursor as cursor_rva to paginate disassembly; capped at 32 KiB."
                            .to_string()
                    } else {
                        "Complete disassembly slice.".to_string()
                    },
                }
            },
            |item| item.rva.clone(),
        )?;

        Ok(CallToolResult::success(vec![ContentBlock::text(json)]))
    }

    #[tool(description = "Decompile a function to live C pseudocode reflecting all overlay renames, types, and comments.")]
    async fn decompile_function(
        &self,
        Parameters(args): Parameters<DecompileFunctionArgs>,
    ) -> Result<CallToolResult, McpError> {
        let snap = self.db.overlay();
        let func = self
            .db
            .base
            .resolve_target(&snap, &args.target)
            .ok_or_else(|| {
                McpError::invalid_params(format!("target not found: {}", args.target), None)
            })?;

        let dec = decompile_function(&self.db.base, &snap, func.id).ok_or_else(|| {
            McpError::internal_error("decompiler returned empty result".to_string(), None)
        })?;

        let total_count = dec.lines.len();
        let start = args.line_start.unwrap_or(0).min(total_count);
        let max_lines = args.max_lines.unwrap_or(200).clamp(1, 600);
        let end = start.saturating_add(max_lines).min(total_count);
        let include_map = args.include_line_map.unwrap_or(true);

        let mut slice: Vec<(usize, String, String)> = dec.lines[start..end]
            .iter()
            .enumerate()
            .map(|(i, l)| (start + i + 1, l.text.clone(), format!("{:#x}", l.rva)))
            .collect();

        let overflow = end < total_count;
        let vars: Vec<VarOut> = dec
            .vars
            .iter()
            .map(|(id, name, c_type)| VarOut {
                id: id.clone(),
                name: name.clone(),
                c_type: c_type.clone(),
            })
            .collect();

        let func_rva_str = format!("{:#x}", dec.rva);
        let json = serialize_bounded_32k(&mut slice, |cur, byte_trimmed| {
            let is_trunc = overflow || byte_trimmed;
            let next_idx = start + cur.len();
            let c_code = cur
                .iter()
                .map(|(ln, text, _)| format!("{ln:4}: {text}"))
                .collect::<Vec<_>>()
                .join("\n");
            let line_to_rva = include_map.then(|| {
                cur.iter()
                    .map(|(_, _, rva)| rva.clone())
                    .collect::<Vec<_>>()
            });
            DecompileFunctionOut {
                revision: snap.revision,
                function_rva: func_rva_str.clone(),
                name: dec.name.clone(),
                signature: dec.signature.clone(),
                vars: vars.clone(),
                c_code,
                line_to_rva,
                total_count,
                returned_count: cur.len(),
                truncated: is_trunc,
                next_cursor: is_trunc.then(|| format!("line:{next_idx}")),
                hint: if is_trunc {
                    "Pass line_start to paginate pseudocode; capped at 32 KiB.".to_string()
                } else {
                    "Complete C pseudocode.".to_string()
                },
            }
        })?;

        Ok(CallToolResult::success(vec![ContentBlock::text(json)]))
    }

    #[tool(description = "Rename a function in the live HexDb overlay and trigger UI repaint.")]
    async fn rename_function(
        &self,
        Parameters(args): Parameters<RenameFunctionArgs>,
    ) -> Result<CallToolResult, McpError> {
        let snap = self.db.overlay();
        let func = self
            .db
            .base
            .resolve_target(&snap, &args.rva)
            .ok_or_else(|| {
                McpError::invalid_params(format!("function not found: {}", args.rva), None)
            })?;
        let old_name = snap.func_name(func).to_string();
        let rva = func.rva;
        drop(snap);

        let receipt = self
            .db
            .commit_batch(
                ChangeAuthor::McpAgent("rmcp".into()),
                vec![OverlayOp::RenameFunction {
                    rva,
                    name: args.new_name.clone(),
                }],
            )
            .map_err(db_to_mcp)?;

        Ok(CallToolResult::success(vec![ContentBlock::text(
            serde_json::json!({
                "revision": receipt.new_revision,
                "rva": format!("{rva:#x}"),
                "old_name": old_name,
                "new_name": args.new_name,
                "affected_funcs": receipt.affected_funcs,
            })
            .to_string(),
        )]))
    }

    #[tool(description = "Set or clear a line/plate UTF-8 comment at an RVA and trigger UI repaint.")]
    async fn set_comment(
        &self,
        Parameters(args): Parameters<SetCommentArgs>,
    ) -> Result<CallToolResult, McpError> {
        let rva = parse_rva(&args.rva).map_err(db_to_mcp)?;
        let kind = parse_comment_kind(args.kind.as_deref())?;
        let receipt = self
            .db
            .commit_batch(
                ChangeAuthor::McpAgent("rmcp".into()),
                vec![OverlayOp::SetComment {
                    rva,
                    text: args.comment.clone(),
                    kind,
                }],
            )
            .map_err(db_to_mcp)?;

        Ok(CallToolResult::success(vec![ContentBlock::text(
            serde_json::json!({
                "revision": receipt.new_revision,
                "rva": format!("{rva:#x}"),
                "comment": args.comment,
                "affected_funcs": receipt.affected_funcs,
            })
            .to_string(),
        )]))
    }

    #[tool(description = "Atomically apply up to 100 overlay operations in one WAL transaction and one UI repaint.")]
    async fn apply_patch_plan(
        &self,
        Parameters(args): Parameters<ApplyPatchPlanArgs>,
    ) -> Result<CallToolResult, McpError> {
        if args.operations.len() > MAX_BATCH_OPS {
            return Err(McpError::invalid_params(
                format!(
                    "batch has {} operations, exceeding limit of {MAX_BATCH_OPS}",
                    args.operations.len()
                ),
                None,
            ));
        }

        let mut ops = Vec::with_capacity(args.operations.len());
        for raw in args.operations {
            let op = match raw {
                PatchOpArg::RenameFunction { rva, new_name } => OverlayOp::RenameFunction {
                    rva: parse_rva(&rva).map_err(db_to_mcp)?,
                    name: new_name,
                },
                PatchOpArg::RenameVariable {
                    func_rva,
                    var_id,
                    new_name,
                } => OverlayOp::RenameVariable {
                    func_rva: parse_rva(&func_rva).map_err(db_to_mcp)?,
                    var_id,
                    new_name,
                },
                PatchOpArg::SetVariableType {
                    func_rva,
                    var_id,
                    c_type,
                } => OverlayOp::SetVariableType {
                    func_rva: parse_rva(&func_rva).map_err(db_to_mcp)?,
                    var_id,
                    c_type,
                },
                PatchOpArg::SetComment { rva, comment, kind } => OverlayOp::SetComment {
                    rva: parse_rva(&rva).map_err(db_to_mcp)?,
                    text: comment,
                    kind: parse_comment_kind(kind.as_deref())?,
                },
                PatchOpArg::SetBookmark { rva, label } => OverlayOp::SetBookmark {
                    rva: parse_rva(&rva).map_err(db_to_mcp)?,
                    label,
                },
            };
            ops.push(op);
        }

        let receipt = self
            .db
            .commit_batch(ChangeAuthor::McpAgent("rmcp".into()), ops)
            .map_err(db_to_mcp)?;

        Ok(CallToolResult::success(vec![ContentBlock::text(
            serde_json::json!({
                "new_revision": receipt.new_revision,
                "applied_count": receipt.applied_count,
                "affected_funcs": receipt.affected_funcs,
            })
            .to_string(),
        )]))
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for HexveilMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::from_build_env())
            .with_instructions(
                "hexveil spike MCP server: bounded binary inspection + atomic live overlay writes."
                    .to_string(),
            )
    }
}

trait VecCloneHelper<T> {
    fn to_vec_ref_cloned(&self) -> Vec<T>;
}

impl<T: Clone> VecCloneHelper<T> for [T] {
    fn to_vec_ref_cloned(&self) -> Vec<T> {
        self.to_vec()
    }
}

impl Clone for FunctionItemOut {
    fn clone(&self) -> Self {
        Self {
            id: self.id,
            rva: self.rva.clone(),
            name: self.name.clone(),
            size: self.size,
            callee_count: self.callee_count,
            caller_count: self.caller_count,
            has_strings: self.has_strings,
        }
    }
}

impl Clone for DisasmInsnOut {
    fn clone(&self) -> Self {
        Self {
            rva: self.rva.clone(),
            bytes_hex: self.bytes_hex.clone(),
            mnemonic: self.mnemonic.clone(),
            operands: self.operands.clone(),
            comment: self.comment.clone(),
        }
    }
}

impl Clone for VarOut {
    fn clone(&self) -> Self {
        Self {
            id: self.id.clone(),
            name: self.name.clone(),
            c_type: self.c_type.clone(),
        }
    }
}

fn serialize_bounded_32k<T, O, F>(
    items: &mut Vec<T>,
    mut make_out: F,
) -> Result<String, McpError>
where
    O: Serialize,
    F: FnMut(&[T], bool) -> O,
{
    let mut byte_trimmed = false;
    loop {
        let out = make_out(items, byte_trimmed);
        let json = serde_json::to_string(&out)
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        if json.len() <= MAX_RESPONSE_BYTES || items.is_empty() {
            return Ok(json);
        }
        byte_trimmed = true;
        let drop_n = (items.len() / 5).max(1);
        items.truncate(items.len().saturating_sub(drop_n));
    }
}

fn serialize_bounded_32k_with_tail<T, O, F, C>(
    items: &mut Vec<T>,
    mut next_cursor: Option<String>,
    mut make_out: F,
    mut cursor_of: C,
) -> Result<String, McpError>
where
    O: Serialize,
    F: FnMut(&[T], Option<String>) -> O,
    C: FnMut(&T) -> String,
{
    loop {
        let out = make_out(items, next_cursor.clone());
        let json = serde_json::to_string(&out)
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        if json.len() <= MAX_RESPONSE_BYTES || items.is_empty() {
            return Ok(json);
        }
        let drop_n = (items.len() / 5).max(1);
        let keep = items.len().saturating_sub(drop_n);
        if let Some(first_dropped) = items.get(keep) {
            next_cursor = Some(cursor_of(first_dropped));
        }
        items.truncate(keep);
    }
}

fn parse_offset_cursor(cursor: Option<&str>) -> Result<usize, McpError> {
    let Some(raw) = cursor else {
        return Ok(0);
    };
    let trimmed = raw.trim();
    let num_str = trimmed.strip_prefix("offset:").unwrap_or(trimmed);
    num_str
        .parse::<usize>()
        .map_err(|_| McpError::invalid_params(format!("invalid cursor {raw:?}"), None))
}

fn parse_comment_kind(kind: Option<&str>) -> Result<CommentKind, McpError> {
    match kind.unwrap_or("line") {
        "line" => Ok(CommentKind::Line),
        "plate" => Ok(CommentKind::Plate),
        other => Err(McpError::invalid_params(
            format!("invalid comment kind {other:?}: expected \"line\" or \"plate\""),
            None,
        )),
    }
}

fn db_to_mcp(err: DbError) -> McpError {
    match err {
        DbError::InvalidRva(_)
        | DbError::FunctionNotFound(_)
        | DbError::VariableNotFound { .. }
        | DbError::EmptyValue
        | DbError::AddressOutOfRange(_)
        | DbError::BatchTooLarge(_) => McpError::invalid_params(err.to_string(), None),
        DbError::Sha256Mismatch { .. } | DbError::Io(_) | DbError::Json(_) => {
            McpError::internal_error(err.to_string(), None)
        }
    }
}
