//! MCP server (`mcp --stdio` / `--http`), `mcp-bridge`, and live studio `attach` subcommands.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use binstudio_loader::LoadOptions;
use binstudio_mcp::bridge::{HttpMcpClient, run_stdio_bridge};
use binstudio_mcp::security::generate_bearer_token;
use binstudio_mcp::session::{
    SessionInfo, current_unix_ms, default_sessions_dir, find_latest_reachable_session,
    read_session_by_pid, remove_session_file, write_session_file,
};
use binstudio_mcp::{
    McpRuntimeConfig, serve_stdio_with_config, start_streamable_http_server_with_config,
};
use serde_json::{Value, json};

use crate::overlay_cmd::DbOpenArgs;
use crate::{CliError, open_db, print_json};

#[allow(clippy::too_many_arguments)]
pub fn run_mcp_command(
    binary: Option<PathBuf>,
    stdio: bool,
    http: bool,
    workspace_root: Option<PathBuf>,
    bearer_token: Option<String>,
    sessions_dir: Option<PathBuf>,
    pdb: Option<PathBuf>,
    open_args: &DbOpenArgs<'_>,
    json_out: bool,
) -> Result<(), CliError> {
    if stdio && http {
        return Err(CliError::InvalidArgs(
            "pass either --stdio or --http, not both".to_string(),
        ));
    }

    let load_opts = LoadOptions {
        no_mmap: open_args.no_mmap,
        pdb_path: pdb,
    };

    let db = match binary.as_deref() {
        Some(path) => Some(Arc::new(open_db(
            path,
            load_opts.clone(),
            open_args.project,
            open_args.force_rebase,
        )?)),
        None => None,
    };

    let cfg = McpRuntimeConfig {
        workspace_root,
        load_options: load_opts,
    };

    let rt = tokio::runtime::Runtime::new()
        .map_err(|e| CliError::Runtime(format!("failed to start Tokio runtime: {e}")))?;

    if http {
        let token = bearer_token.unwrap_or_else(generate_bearer_token);
        let sess_dir = match sessions_dir {
            Some(d) => d,
            None => default_sessions_dir().map_err(CliError::Runtime)?,
        };
        let bin_label = binary
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let sha = db.as_ref().map(|d| d.base.sha256_hex()).unwrap_or_default();

        return rt.block_on(async move {
            let handle = start_streamable_http_server_with_config(db, token.clone(), cfg)
                .await
                .map_err(|e| CliError::Runtime(e.to_string()))?;
            let pid = std::process::id();
            let info = SessionInfo {
                pid,
                binary_path: bin_label,
                binary_sha256: sha,
                mcp_url: handle.endpoint_url.clone(),
                bearer_token: token.clone(),
                started_at_unix_ms: current_unix_ms(),
            };
            let sess_file = write_session_file(&sess_dir, &info).map_err(CliError::Runtime)?;
            let _cleanup = SessionFileGuard { dir: sess_dir, pid };

            if json_out {
                print_json(&json!({
                    "pid": pid,
                    "endpoint_url": handle.endpoint_url,
                    "bearer_token": token,
                    "session_file": sess_file.to_string_lossy(),
                }))?;
            } else {
                outln!(
                    "binstudio MCP HTTP server listening at {} (session: {})",
                    handle.endpoint_url,
                    sess_file.display()
                )?;
            }
            std::future::pending::<()>().await;
            #[allow(unreachable_code)]
            Ok(())
        });
    }

    rt.block_on(async move {
        serve_stdio_with_config(db, cfg)
            .await
            .map_err(|e| CliError::Runtime(e.to_string()))
    })
}

pub fn run_mcp_bridge_command(
    latest: bool,
    pid: Option<u32>,
    sessions_dir: Option<PathBuf>,
) -> Result<(), CliError> {
    let sess_dir = resolve_sessions_dir(sessions_dir)?;
    let rt = tokio::runtime::Runtime::new()
        .map_err(|e| CliError::Runtime(format!("failed to start Tokio runtime: {e}")))?;

    rt.block_on(async move {
        let info = select_session(&sess_dir, pid, latest).await?;
        let client = HttpMcpClient::from_session(&info).map_err(CliError::Runtime)?;
        run_stdio_bridge(&client).await.map_err(CliError::Runtime)
    })
}

pub fn run_attach_command(
    pid: Option<u32>,
    latest: bool,
    sessions_dir: Option<PathBuf>,
    tool: Option<String>,
    args_json: Option<String>,
    list_tools: bool,
    json_out: bool,
) -> Result<(), CliError> {
    let sess_dir = resolve_sessions_dir(sessions_dir)?;
    let rt = tokio::runtime::Runtime::new()
        .map_err(|e| CliError::Runtime(format!("failed to start Tokio runtime: {e}")))?;

    rt.block_on(async move {
        let info = select_session(&sess_dir, pid, latest).await?;
        let client = HttpMcpClient::from_session(&info).map_err(CliError::Runtime)?;

        if list_tools {
            let tools = client.list_tools().await.map_err(CliError::Runtime)?;
            if json_out {
                return print_json(&json!({
                    "session": {
                        "pid": info.pid,
                        "binary_path": info.binary_path,
                        "binary_sha256": info.binary_sha256,
                        "mcp_url": info.mcp_url,
                    },
                    "tools": tools["tools"],
                }));
            }
            outln!(
                "Connected to PID {} ({}) - {} tools available",
                info.pid,
                info.mcp_url,
                tools["tools"].as_array().map_or(0, Vec::len)
            )?;
            return Ok(());
        }

        if let Some(tool_name) = tool {
            let arguments: Value = match args_json {
                Some(raw) => serde_json::from_str(&raw)?,
                None => json!({}),
            };
            let (is_error, result) = client
                .call_tool(&tool_name, arguments)
                .await
                .map_err(CliError::Runtime)?;
            if json_out {
                print_json(&json!({
                    "pid": info.pid,
                    "tool": tool_name,
                    "is_error": is_error,
                    "result": result,
                }))?;
            } else {
                outln!("{result}")?;
            }
            if is_error {
                return Err(CliError::Runtime(format!(
                    "remote MCP tool `{tool_name}` reported error: {result}"
                )));
            }
            return Ok(());
        }

        let (is_error, status) = client
            .call_tool("get_overlay_status", json!({}))
            .await
            .map_err(CliError::Runtime)?;
        if is_error {
            return Err(CliError::Runtime(format!(
                "failed to query live studio status: {status}"
            )));
        }

        if json_out {
            return print_json(&json!({
                "pid": info.pid,
                "binary_path": info.binary_path,
                "binary_sha256": info.binary_sha256,
                "mcp_url": info.mcp_url,
                "status": status,
            }));
        }

        outln!(
            "Attached to PID {} ({}) | binary={} | overlay rev={}",
            info.pid,
            info.mcp_url,
            info.binary_path,
            status["revision"]
        )?;
        Ok(())
    })
}

fn resolve_sessions_dir(explicit: Option<PathBuf>) -> Result<PathBuf, CliError> {
    match explicit {
        Some(dir) => Ok(dir),
        None => default_sessions_dir().map_err(CliError::Runtime),
    }
}

async fn select_session(
    sessions_dir: &Path,
    pid: Option<u32>,
    latest: bool,
) -> Result<SessionInfo, CliError> {
    if let Some(target_pid) = pid {
        return read_session_by_pid(sessions_dir, target_pid).map_err(CliError::Runtime);
    }
    let _ = latest;
    find_latest_reachable_session(sessions_dir)
        .await
        .map_err(CliError::Runtime)
}

struct SessionFileGuard {
    dir: PathBuf,
    pid: u32,
}

impl Drop for SessionFileGuard {
    fn drop(&mut self) {
        let _ = remove_session_file(&self.dir, self.pid);
    }
}
