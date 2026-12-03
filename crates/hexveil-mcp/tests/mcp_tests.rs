use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use hexveil_db::HexDb;
use hexveil_loader::{BinaryIndex, LoadOptions};
use hexveil_mcp::{MAX_RESPONSE_BYTES, start_streamable_http_server};
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::net::TcpStream;

fn compile_fixture(dir: &std::path::Path) -> PathBuf {
    let c_path = dir.join("mcp_fixture.c");
    let bin_path = dir.join("mcp_fixture.bin");

    let mut src = String::from(
        "__attribute__((noinline)) int helper_sum(int a, int b) { return a + b + 42; }\n\
         __attribute__((noinline)) int caller_entry(int x) { return helper_sum(x, 7) * 2; }\n",
    );
    for i in 0..220 {
        let _ = writeln!(
            src,
            "__attribute__((noinline)) int stub_fn_{i:03}(int v) {{ return v + {i}; }}"
        );
    }
    src.push_str("int (*volatile keep_table[])(int) = { caller_entry");
    for i in 0..220 {
        let _ = write!(src, ", stub_fn_{i:03}");
    }
    src.push_str(" };\nint main(void) { return keep_table[0](3); }\n");

    std::fs::write(&c_path, src).expect("write fixture C source");

    let compiler = ["clang", "cc"]
        .into_iter()
        .find(|cc| Command::new(cc).arg("--version").output().is_ok())
        .expect("clang or cc available to compile test fixture");

    let output = Command::new(compiler)
        .args(["-O0", "-g"])
        .arg(&c_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("run C compiler");
    assert!(
        output.status.success(),
        "C compiler failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    bin_path
}

async fn post_mcp(
    addr: SocketAddr,
    token: Option<&str>,
    origin: Option<&str>,
    payload: Value,
) -> (StatusCode, String) {
    let stream = TcpStream::connect(addr).await.expect("connect TCP");
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .expect("HTTP/1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let body = serde_json::to_vec(&payload).expect("encode JSON-RPC request");
    let mut builder = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", addr.to_string())
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream");
    if let Some(tok) = token {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    if let Some(org) = origin {
        builder = builder.header("origin", org);
    }
    let req = builder
        .body(Full::new(Bytes::from(body)))
        .expect("build HTTP request");
    let resp = sender.send_request(req).await.expect("send HTTP request");
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect HTTP response")
        .to_bytes();
    (status, String::from_utf8_lossy(&bytes).to_string())
}

fn extract_tool_json(resp_body: &str) -> (bool, Value) {
    let rpc: Value = serde_json::from_str(resp_body)
        .unwrap_or_else(|e| panic!("invalid JSON-RPC response ({e}): {resp_body}"));
    assert!(
        rpc.get("error").is_none(),
        "unexpected JSON-RPC protocol error: {rpc}"
    );
    let is_error = rpc["result"]["isError"].as_bool().unwrap_or(false);
    let text = rpc["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("missing result.content[0].text in: {rpc}"));
    let parsed = serde_json::from_str(text)
        .unwrap_or_else(|e| panic!("tool text is not JSON ({e}): {text}"));
    (is_error, parsed)
}

#[tokio::test]
async fn test_streamable_http_auth_tools_truncation_rollback_and_wal_roundtrip() {
    let dir = tempfile::tempdir().expect("create tempdir");
    let bin_path = compile_fixture(dir.path());
    let wal_path = dir.path().join("mcp_live.hxv");

    let base =
        Arc::new(BinaryIndex::open(&bin_path, &LoadOptions::default()).expect("index fixture"));
    let db = Arc::new(HexDb::open_with_wal(base.clone(), &wal_path, false).expect("open HexDb"));

    let repaints = Arc::new(AtomicUsize::new(0));
    let repaints_clone = repaints.clone();
    db.set_repaint_hook(Arc::new(move || {
        repaints_clone.fetch_add(1, Ordering::SeqCst);
    }));

    let token = "hexveil-slice1-secret-bearer-token";
    let handle = start_streamable_http_server(db.clone(), token)
        .await
        .expect("start Streamable HTTP server");
    let addr = handle.addr;

    // 1. Missing / wrong Bearer token must return 401 Unauthorized.
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "hexveil-mcp-test", "version": "0.1.0" }
        }
    });
    let (status_none, _) = post_mcp(addr, None, None, init_req.clone()).await;
    assert_eq!(status_none, StatusCode::UNAUTHORIZED);

    let (status_wrong, _) = post_mcp(addr, Some("wrong-token"), None, init_req.clone()).await;
    assert_eq!(status_wrong, StatusCode::UNAUTHORIZED);

    // 2. Disallowed Origin must fail with 403 Forbidden.
    let (status_origin, _) = post_mcp(
        addr,
        Some(token),
        Some("https://evil.example"),
        init_req.clone(),
    )
    .await;
    assert_eq!(status_origin, StatusCode::FORBIDDEN);

    // 3. Valid initialize + tools/list exposes all 7 tools.
    let (status_ok, init_resp) = post_mcp(addr, Some(token), None, init_req).await;
    assert_eq!(status_ok, StatusCode::OK, "init resp: {init_resp}");
    let init_json: Value = serde_json::from_str(&init_resp).expect("parse init response");
    assert!(init_json["result"]["capabilities"]["tools"].is_object());

    let (status_list, list_resp) = post_mcp(
        addr,
        Some(token),
        None,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(status_list, StatusCode::OK);
    let list_json: Value = serde_json::from_str(&list_resp).expect("parse tools/list");
    let tool_names: Vec<&str> = list_json["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    for expected in [
        "list_functions",
        "get_disasm",
        "decompile_function",
        "get_overlay_status",
        "rename_function",
        "set_comment",
        "apply_patch_plan",
    ] {
        assert!(tool_names.contains(&expected), "missing tool {expected}");
    }

    // 4. Bulk rename with long names forces list_functions to truncate at <= 32 KiB.
    let pad = "X".repeat(220);
    let mut bulk_ops = Vec::new();
    let stub_rvas: Vec<u64> = base
        .functions
        .iter()
        .enumerate()
        .filter_map(|(idx, f)| {
            base.display_function_name(idx as u32)
                .contains("stub_fn_")
                .then_some(f.start_va)
        })
        .take(100)
        .collect();
    assert_eq!(stub_rvas.len(), 100, "expected at least 100 stub functions");

    for (idx, rva) in stub_rvas.iter().enumerate() {
        bulk_ops.push(json!({
            "op": "rename_function",
            "rva": format!("{rva:#x}"),
            "new_name": format!("long_stub_{idx:03}_{pad}")
        }));
    }
    let (st_bulk, bulk_resp) = post_mcp(
        addr,
        Some(token),
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "apply_patch_plan",
                "arguments": { "operations": bulk_ops }
            }
        }),
    )
    .await;
    assert_eq!(st_bulk, StatusCode::OK);
    let (bulk_err, bulk_val) = extract_tool_json(&bulk_resp);
    assert!(!bulk_err, "unexpected bulk error: {bulk_val}");
    assert_eq!(bulk_val["applied_count"], 100);

    let (st_lf, lf_resp) = post_mcp(
        addr,
        Some(token),
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "list_functions",
                "arguments": { "limit": 200 }
            }
        }),
    )
    .await;
    assert_eq!(st_lf, StatusCode::OK);
    let lf_rpc: Value = serde_json::from_str(&lf_resp).unwrap();
    let lf_text = lf_rpc["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        lf_text.len() <= MAX_RESPONSE_BYTES,
        "list_functions exceeded 32 KiB: {} bytes",
        lf_text.len()
    );
    let lf_json: Value = serde_json::from_str(lf_text).unwrap();
    assert_eq!(lf_json["truncated"], true);
    assert!(lf_json["returned_count"].as_u64().unwrap() < 200);
    assert!(
        lf_json["next_cursor"]
            .as_str()
            .unwrap()
            .starts_with("offset:")
    );

    // 5. Rename helper_sum, comment caller_entry, verify caller decompilation + repaint hook.
    let helper_id = db
        .overlay()
        .resolve_target(&base, "helper_sum")
        .or_else(|| db.overlay().resolve_target(&base, "_helper_sum"))
        .expect("locate helper_sum");
    let helper_rva = base.functions[helper_id as usize].start_va;
    let caller_id = db
        .overlay()
        .resolve_target(&base, "caller_entry")
        .or_else(|| db.overlay().resolve_target(&base, "_caller_entry"))
        .expect("locate caller_entry");
    let caller_rva = base.functions[caller_id as usize].start_va;

    let (st_rn, rn_resp) = post_mcp(
        addr,
        Some(token),
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "rename_function",
                "arguments": { "rva": format!("{helper_rva:#x}"), "new_name": "compute_magic_bias" }
            }
        }),
    )
    .await;
    assert_eq!(st_rn, StatusCode::OK);
    let (rn_err, _) = extract_tool_json(&rn_resp);
    assert!(!rn_err);

    let (st_cm, cm_resp) = post_mcp(
        addr,
        Some(token),
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "set_comment",
                "arguments": { "rva": format!("{caller_rva:#x}"), "text": "verified via mcp", "kind": "plate" }
            }
        }),
    )
    .await;
    assert_eq!(st_cm, StatusCode::OK);
    let (cm_err, _) = extract_tool_json(&cm_resp);
    assert!(!cm_err);

    let (st_dec, dec_resp) = post_mcp(
        addr,
        Some(token),
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "decompile_function",
                "arguments": { "target": format!("{caller_rva:#x}") }
            }
        }),
    )
    .await;
    assert_eq!(st_dec, StatusCode::OK);
    let (dec_err, dec_json) = extract_tool_json(&dec_resp);
    assert!(!dec_err);
    assert!(
        dec_json["c_code"]
            .as_str()
            .unwrap()
            .contains("compute_magic_bias"),
        "expected renamed callee in decompiled output: {}",
        dec_json["c_code"]
    );
    assert!(repaints.load(Ordering::SeqCst) >= 3);

    // 6. Atomic rollback: invalid RVA in second operation aborts entire apply_patch_plan.
    let (st_st0, st0_resp) = post_mcp(
        addr,
        Some(token),
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": { "name": "get_overlay_status", "arguments": {} }
        }),
    )
    .await;
    assert_eq!(st_st0, StatusCode::OK);
    let (_, st0_json) = extract_tool_json(&st0_resp);
    let rev_before = st0_json["revision"].as_u64().unwrap();

    let (st_rb, rb_resp) = post_mcp(
        addr,
        Some(token),
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "apply_patch_plan",
                "arguments": {
                    "operations": [
                        { "op": "rename_function", "rva": format!("{caller_rva:#x}"), "new_name": "should_rollback" },
                        { "op": "rename_function", "rva": "0xdeadbeef", "new_name": "invalid_target" }
                    ]
                }
            }
        }),
    )
    .await;
    assert_eq!(st_rb, StatusCode::OK);
    let (rb_err, _) = extract_tool_json(&rb_resp);
    assert!(rb_err, "invalid batch should return tool error");

    assert_eq!(db.overlay().revision, rev_before);
    assert_ne!(
        db.overlay().func_name(&base, caller_id).as_ref(),
        "should_rollback"
    );

    handle.shutdown().await.expect("shutdown HTTP server");

    // 7. Reopening a fresh HexDb replays WAL state accurately.
    let reopened = HexDb::open_with_wal(base.clone(), &wal_path, false).expect("reopen WAL");
    assert_eq!(
        reopened.overlay().func_name(&base, helper_id).as_ref(),
        "compute_magic_bias"
    );
    assert_eq!(
        reopened.overlay().comment_at(caller_rva).unwrap().text,
        "verified via mcp"
    );
}
