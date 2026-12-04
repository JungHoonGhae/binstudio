//! Loopback HTTP MCP client and stdio-to-Streamable-HTTP relay bridge used by
//! `binstudio attach` and `binstudio mcp-bridge`.

use std::net::SocketAddr;

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::security;
use crate::session::SessionInfo;

/// Lightweight authenticated HTTP/1.1 MCP client strictly targeting `127.0.0.1`/`localhost`.
#[derive(Clone, Debug)]
pub struct HttpMcpClient {
    addr: SocketAddr,
    host_header: String,
    path: String,
    bearer_token: String,
}

impl HttpMcpClient {
    /// Constructs a client from a validated [`SessionInfo`].
    pub fn from_session(info: &SessionInfo) -> Result<Self, String> {
        Self::new(&info.mcp_url, info.bearer_token.clone())
    }

    /// Constructs a client for an explicit loopback MCP URL and Bearer token.
    pub fn new(endpoint_url: &str, bearer_token: impl Into<String>) -> Result<Self, String> {
        let (addr, host_header, path) = security::validate_loopback_mcp_url(endpoint_url)?;
        let token = bearer_token.into();
        if token.trim().is_empty() {
            return Err("bearer_token cannot be empty".to_string());
        }
        Ok(Self {
            addr,
            host_header,
            path,
            bearer_token: token,
        })
    }

    /// Sends one raw JSON-RPC message via HTTP POST and returns the JSON response line,
    /// or `None` for notifications (`202 Accepted` / empty body).
    pub async fn post_jsonrpc_raw(&self, body: &str) -> Result<Option<String>, String> {
        let stream = TcpStream::connect(self.addr)
            .await
            .map_err(|e| format!("failed to connect to MCP server at {}: {e}", self.addr))?;
        let io = TokioIo::new(stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| format!("HTTP/1.1 handshake failed: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::builder()
            .method("POST")
            .uri(&self.path)
            .header("host", &self.host_header)
            .header("authorization", format!("Bearer {}", self.bearer_token))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .body(Full::new(Bytes::from(body.as_bytes().to_vec())))
            .map_err(|e| format!("failed to build HTTP request: {e}"))?;

        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| format!("HTTP request failed: {e}"))?;
        let status = resp.status();
        let content_type = resp
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| format!("failed to read HTTP response body: {e}"))?
            .to_bytes();
        let text = String::from_utf8_lossy(&bytes);

        if !status.is_success() {
            return Err(format!("HTTP {status}: {}", text.trim()));
        }
        if status == StatusCode::ACCEPTED || text.trim().is_empty() {
            return Ok(None);
        }

        if content_type.contains("text/event-stream") {
            let mut extracted: Vec<String> = Vec::new();
            for line in text.lines() {
                if let Some(data) = line.strip_prefix("data:") {
                    let trimmed = data.trim();
                    if !trimmed.is_empty() {
                        extracted.push(trimmed.to_string());
                    }
                }
            }
            if extracted.is_empty() {
                return Ok(None);
            }
            return Ok(Some(extracted.join("\n")));
        }

        // Normalize to single-line JSON for NDJSON stdio framing.
        let parsed: Value = serde_json::from_str(text.trim())
            .map_err(|e| format!("invalid JSON-RPC HTTP response ({e}): {}", text.trim()))?;
        Ok(Some(parsed.to_string()))
    }

    /// Sends an MCP `initialize` request.
    pub async fn initialize(&self) -> Result<Value, String> {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "binstudio-cli", "version": env!("CARGO_PKG_VERSION") }
            }
        });
        let raw = self
            .post_jsonrpc_raw(&req.to_string())
            .await?
            .ok_or_else(|| "empty initialize response".to_string())?;
        serde_json::from_str(&raw).map_err(|e| format!("invalid initialize JSON: {e}"))
    }

    /// Calls `tools/list` on the live server.
    pub async fn list_tools(&self) -> Result<Value, String> {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        });
        let raw = self
            .post_jsonrpc_raw(&req.to_string())
            .await?
            .ok_or_else(|| "empty tools/list response".to_string())?;
        let rpc: Value =
            serde_json::from_str(&raw).map_err(|e| format!("invalid tools/list JSON: {e}"))?;
        if let Some(err) = rpc.get("error") {
            return Err(format!("MCP error: {err}"));
        }
        Ok(rpc["result"].clone())
    }

    /// Invokes a named MCP tool with JSON `arguments` and returns `(is_error, parsed_json)`.
    pub async fn call_tool(&self, name: &str, arguments: Value) -> Result<(bool, Value), String> {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments,
            }
        });
        let raw = self
            .post_jsonrpc_raw(&req.to_string())
            .await?
            .ok_or_else(|| "empty tools/call response".to_string())?;
        let rpc: Value =
            serde_json::from_str(&raw).map_err(|e| format!("invalid tools/call JSON: {e}"))?;
        if let Some(err) = rpc.get("error") {
            return Err(format!("MCP error: {err}"));
        }
        let is_error = rpc["result"]["isError"].as_bool().unwrap_or(false);
        let text = rpc["result"]["content"][0]["text"]
            .as_str()
            .ok_or_else(|| format!("missing content[0].text in response: {rpc}"))?;
        let parsed = serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_string()));
        Ok((is_error, parsed))
    }
}

/// Relays newline-delimited JSON-RPC traffic between an async `reader`/`writer` pair
/// and a live Streamable HTTP MCP server.
pub async fn bridge_stdio_to_http<R, W>(
    client: &HttpMcpClient,
    mut reader: R,
    mut writer: W,
) -> Result<(), String>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut line = String::new();
    loop {
        line.clear();
        let read_bytes = reader
            .read_line(&mut line)
            .await
            .map_err(|e| format!("stdio bridge read error: {e}"))?;
        if read_bytes == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let parsed_id = serde_json::from_str::<Value>(trimmed)
            .ok()
            .and_then(|v| v.get("id").cloned());

        match client.post_jsonrpc_raw(trimmed).await {
            Ok(Some(resp_line)) => {
                writer
                    .write_all(resp_line.as_bytes())
                    .await
                    .map_err(|e| format!("stdio bridge write error: {e}"))?;
                writer
                    .write_all(b"\n")
                    .await
                    .map_err(|e| format!("stdio bridge write error: {e}"))?;
                writer
                    .flush()
                    .await
                    .map_err(|e| format!("stdio bridge flush error: {e}"))?;
            }
            Ok(None) => {}
            Err(err_msg) => {
                if let Some(id) = parsed_id {
                    let rpc_err = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32000,
                            "message": err_msg,
                        }
                    })
                    .to_string();
                    writer
                        .write_all(rpc_err.as_bytes())
                        .await
                        .map_err(|e| format!("stdio bridge write error: {e}"))?;
                    writer
                        .write_all(b"\n")
                        .await
                        .map_err(|e| format!("stdio bridge write error: {e}"))?;
                    writer
                        .flush()
                        .await
                        .map_err(|e| format!("stdio bridge flush error: {e}"))?;
                } else {
                    eprintln!("binstudio mcp-bridge notification relay error: {err_msg}");
                }
            }
        }
    }
    Ok(())
}

/// Relays process `stdin`/`stdout` JSON-RPC frames to the target HTTP MCP server.
pub async fn run_stdio_bridge(client: &HttpMcpClient) -> Result<(), String> {
    let reader = tokio::io::BufReader::new(tokio::io::stdin());
    let writer = tokio::io::stdout();
    bridge_stdio_to_http(client, reader, writer).await
}
