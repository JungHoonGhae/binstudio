use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::net::TcpStream;

use hexveil_spike_db::synth::make_demo_binary_index;
use hexveil_spike_db::{BinaryIndex, HexDb};
use hexveil_spike_mcp::{MAX_RESPONSE_BYTES, start_streamable_http_server};

async fn post_mcp(
    addr: SocketAddr,
    token: Option<&str>,
    origin: Option<&str>,
    payload: Value,
) -> (StatusCode, String) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let body = serde_json::to_vec(&payload).unwrap();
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
    let req = builder.body(Full::new(Bytes::from(body))).unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).to_string())
}

fn extract_tool_json(resp_body: &str) -> Value {
    let rpc: Value = serde_json::from_str(resp_body)
        .unwrap_or_else(|e| panic!("invalid JSON-RPC response ({e}): {resp_body}"));
    assert!(
        rpc.get("error").is_none(),
        "unexpected JSON-RPC error: {rpc}"
    );
    let text = rpc["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("missing result.content[0].text in: {rpc}"));
    serde_json::from_str(text)
        .unwrap_or_else(|e| panic!("tool text is not JSON ({e}): {text}"))
}

#[tokio::test]
async fn test_streamable_http_auth_tools_truncation_and_wal_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let wal_path = dir.path().join("mcp_live.hxv");
    // 220 functions lets us verify 32 KiB truncation deterministically too.
    let base: Arc<BinaryIndex> = make_demo_binary_index(220, 100_000);
    let db = Arc::new(HexDb::open_with_wal(base.clone(), &wal_path, false).unwrap());

    let repaints = Arc::new(AtomicUsize::new(0));
    let repaints_clone = repaints.clone();
    db.set_repaint_hook(Arc::new(move || {
        repaints_clone.fetch_add(1, Ordering::SeqCst);
    }));

    let token = "hexveil-test-secret-token-256bit";
    let server = start_streamable_http_server(db.clone(), token)
        .await
        .unwrap();
    let url = server.addr;

    // 1. Unauthorized requests must fail with 401.
    let init_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "spike-test", "version": "0.1.0" }
        }
    });
    let (status_no_auth, _) = post_mcp(url, None, None, init_body.clone()).await;
    assert_eq!(status_no_auth, StatusCode::UNAUTHORIZED);

    let (status_bad_auth, _) = post_mcp(url, Some("wrong-token"), None, init_body.clone()).await;
    assert_eq!(status_bad_auth, StatusCode::UNAUTHORIZED);

    // 2. Disallowed Origin must fail with 403 Forbidden (CSRF / DNS-rebinding defense).
    let (status_bad_origin, _) =
        post_mcp(url, Some(token), Some("https://evil.example"), init_body.clone()).await;
    assert_eq!(status_bad_origin, StatusCode::FORBIDDEN);

    // 3. Valid initialize + tools/list.
    let (status_ok, init_resp) = post_mcp(url, Some(token), None, init_body).await;
    assert_eq!(status_ok, StatusCode::OK, "init resp: {init_resp}");
    let init_json: Value = serde_json::from_str(&init_resp).unwrap();
    assert!(init_json["result"]["capabilities"]["tools"].is_object());

    let (status_list, list_resp) = post_mcp(
        url,
        Some(token),
        None,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(status_list, StatusCode::OK);
    let list_json: Value = serde_json::from_str(&list_resp).unwrap();
    let tool_names: Vec<&str> = list_json["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    for required in [
        "list_functions",
        "get_disasm",
        "decompile_function",
        "rename_function",
        "set_comment",
        "apply_patch_plan",
    ] {
        assert!(tool_names.contains(&required), "missing tool {required}");
    }

    // 4. Read tools + 32 KiB truncation check on padded function names.
    let mut big_ops = Vec::new();
    let long_suffix = "X".repeat(240);
    for idx in 0..100 {
        big_ops.push(json!({
            "op": "rename_function",
            "rva": format!("{:#x}", base.functions[idx].rva),
            "new_name": format!("fn_{idx:03}_{long_suffix}")
        }));
    }
    let (st_big, big_resp) = post_mcp(
        url,
        Some(token),
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "apply_patch_plan",
                "arguments": { "operations": big_ops }
            }
        }),
    )
    .await;
    assert_eq!(st_big, StatusCode::OK, "{big_resp}");
    let big_res = extract_tool_json(&big_resp);
    assert_eq!(big_res["applied_count"], 100);

    let (st_lf, lf_resp) = post_mcp(
        url,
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
    assert!(lf_json["next_cursor"].as_str().unwrap().starts_with("offset:"));

    // 5. rename_function + set_comment + 20-op atomic apply_patch_plan.
    let target_rva = base.functions[1].rva;
    let (st_rn, rn_resp) = post_mcp(
        url,
        Some(token),
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "rename_function",
                "arguments": {
                    "rva": format!("{target_rva:#x}"),
                    "new_name": "chacha20_block_mix"
                }
            }
        }),
    )
    .await;
    assert_eq!(st_rn, StatusCode::OK);
    let rn_json = extract_tool_json(&rn_resp);
    assert_eq!(rn_json["new_name"], "chacha20_block_mix");

    let (st_cm, cm_resp) = post_mcp(
        url,
        Some(token),
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "set_comment",
                "arguments": {
                    "rva": format!("{:#x}", target_rva + 0x24),
                    "comment": "키 스케줄 초기화 및 라운드 혼합",
                    "kind": "line"
                }
            }
        }),
    )
    .await;
    assert_eq!(st_cm, StatusCode::OK);
    let _ = extract_tool_json(&cm_resp);

    let mut twenty_ops = Vec::with_capacity(20);
    for i in 0..20usize {
        let f_rva = base.functions[10 + i].rva;
        twenty_ops.push(json!({
            "op": "rename_function",
            "rva": format!("{f_rva:#x}"),
            "new_name": format!("stage2_handler_{i:02}")
        }));
    }
    let (st_20, resp_20) = post_mcp(
        url,
        Some(token),
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "apply_patch_plan",
                "arguments": { "operations": twenty_ops }
            }
        }),
    )
    .await;
    assert_eq!(st_20, StatusCode::OK);
    let json_20 = extract_tool_json(&resp_20);
    assert_eq!(json_20["applied_count"], 20);
    assert_eq!(repaints.load(Ordering::SeqCst), 4);

    // 6. Verify decompile_function & get_disasm reflect live mutations.
    let (st_dec, dec_resp) = post_mcp(
        url,
        Some(token),
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "decompile_function",
                "arguments": { "target": "chacha20_block_mix" }
            }
        }),
    )
    .await;
    assert_eq!(st_dec, StatusCode::OK);
    let dec_json = extract_tool_json(&dec_resp);
    let c_code = dec_json["c_code"].as_str().unwrap();
    assert!(c_code.contains("chacha20_block_mix"));
    assert!(c_code.contains("키 스케줄 초기화 및 라운드 혼합"));

    let (st_dis, dis_resp) = post_mcp(
        url,
        Some(token),
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "get_disasm",
                "arguments": { "target": format!("{target_rva:#x}") }
            }
        }),
    )
    .await;
    assert_eq!(st_dis, StatusCode::OK);
    let dis_json = extract_tool_json(&dis_resp);
    assert_eq!(dis_json["function_name"], "chacha20_block_mix");

    server.shutdown().await;

    // 7. Reopen WAL from disk and confirm all mutations persisted cleanly.
    let reloaded = HexDb::open_with_wal(base.clone(), &wal_path, false).unwrap();
    let snap = reloaded.overlay();
    assert_eq!(snap.revision, 4);
    assert_eq!(snap.func_name(&base.functions[1]), "chacha20_block_mix");
    assert_eq!(snap.func_name(&base.functions[29]), "stage2_handler_19");
    assert_eq!(
        snap.comment_at(target_rva + 0x24).unwrap().text,
        "키 스케줄 초기화 및 라운드 혼합"
    );
}
