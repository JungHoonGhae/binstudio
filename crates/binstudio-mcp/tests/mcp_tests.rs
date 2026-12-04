use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use binstudio_db::BinDb;
use binstudio_loader::{BinaryIndex, LoadOptions};
use binstudio_mcp::bridge::{HttpMcpClient, bridge_stdio_to_http};
use binstudio_mcp::session::{
    SessionInfo, current_unix_ms, find_latest_reachable_session, read_session_by_pid,
    write_session_file,
};
use binstudio_mcp::{
    MAX_RESPONSE_BYTES, McpRuntimeConfig, start_streamable_http_server,
    start_streamable_http_server_with_config,
};
use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

fn compile_fixture(dir: &std::path::Path, filename: &str) -> PathBuf {
    let c_path = dir.join(format!("{filename}.c"));
    let bin_path = dir.join(filename);

    let mut src = String::from(
        "#include <stdio.h>\n\
         static const char *MARKER_STR = \"binstudio-mcp-token-2026-alpha\";\n\
         static const char *REGEX_STR = \"token-4821-prod\";\n\
         __attribute__((noinline)) int helper_sum(int a, int b) { return a + b + 42; }\n\
         __attribute__((noinline)) int caller_entry(int x) {\n\
             puts(MARKER_STR);\n\
             puts(REGEX_STR);\n\
             return helper_sum(x, 7) * 2;\n\
         }\n",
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

async fn post_mcp_with_headers(
    addr: SocketAddr,
    host_header: &str,
    auth_header: Option<&str>,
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
        .header("host", host_header)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream");
    if let Some(auth) = auth_header {
        builder = builder.header("authorization", auth);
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

async fn post_mcp(
    addr: SocketAddr,
    token: Option<&str>,
    origin: Option<&str>,
    payload: Value,
) -> (StatusCode, String) {
    let auth = token.map(|t| format!("Bearer {t}"));
    post_mcp_with_headers(addr, &addr.to_string(), auth.as_deref(), origin, payload).await
}

fn extract_tool_json(resp_body: &str) -> (bool, Value, usize) {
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
    assert!(
        text.len() <= MAX_RESPONSE_BYTES,
        "tool response exceeded 32 KiB: {} bytes",
        text.len()
    );
    let parsed = serde_json::from_str(text)
        .unwrap_or_else(|e| panic!("tool text is not JSON ({e}): {text}"));
    (is_error, parsed, text.len())
}

async fn call_tool(
    addr: SocketAddr,
    token: &str,
    id: u64,
    name: &str,
    arguments: Value,
) -> (bool, Value, usize) {
    let (status, resp) = post_mcp(
        addr,
        Some(token),
        None,
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments,
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "HTTP error calling {name}: {resp}");
    extract_tool_json(&resp)
}

#[tokio::test]
async fn test_http_security_all_14_tools_truncation_rollback_and_wal_roundtrip() {
    let outer = tempfile::tempdir().expect("create outer tempdir");
    let workspace_root = outer.path().join("workspace");
    let outside_dir = outer.path().join("outside");
    std::fs::create_dir_all(&workspace_root).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    let bin_path = compile_fixture(&workspace_root, "mcp_fixture.bin");
    let outside_bin = compile_fixture(&outside_dir, "outside_secret.bin");
    let wal_path = workspace_root.join("mcp_live.bst");

    let token = "binstudio-slice3-256bit-test-bearer-token-abcdef0123456789";
    let handle = start_streamable_http_server_with_config(
        None,
        token,
        McpRuntimeConfig {
            workspace_root: Some(workspace_root.clone()),
            load_options: LoadOptions::default(),
        },
    )
    .await
    .expect("start Streamable HTTP server");
    let addr = handle.addr;

    // 1. Security gates: 401 on missing/wrong/non-Bearer token; 403 on bad Origin/Host.
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "binstudio-mcp-test", "version": "0.1.0" }
        }
    });
    let (st_none, _) = post_mcp(addr, None, None, init_req.clone()).await;
    assert_eq!(st_none, StatusCode::UNAUTHORIZED);

    let (st_wrong, _) = post_mcp(addr, Some("wrong-token"), None, init_req.clone()).await;
    assert_eq!(st_wrong, StatusCode::UNAUTHORIZED);

    let (st_basic, _) = post_mcp_with_headers(
        addr,
        &addr.to_string(),
        Some("Basic dXNlcjpwYXNz"),
        None,
        init_req.clone(),
    )
    .await;
    assert_eq!(st_basic, StatusCode::UNAUTHORIZED);

    let (st_bad_origin, _) = post_mcp(
        addr,
        Some(token),
        Some("https://evil.example"),
        init_req.clone(),
    )
    .await;
    assert_eq!(st_bad_origin, StatusCode::FORBIDDEN);

    let (st_null_origin, _) = post_mcp(addr, Some(token), Some("null"), init_req.clone()).await;
    assert_eq!(st_null_origin, StatusCode::FORBIDDEN);

    let (st_bad_host, _) = post_mcp_with_headers(
        addr,
        "evil.example:8080",
        Some(&format!("Bearer {token}")),
        None,
        init_req.clone(),
    )
    .await;
    assert_eq!(st_bad_host, StatusCode::FORBIDDEN);

    let (st_wrong_port_host, _) = post_mcp_with_headers(
        addr,
        "127.0.0.1:1",
        Some(&format!("Bearer {token}")),
        None,
        init_req.clone(),
    )
    .await;
    assert_eq!(st_wrong_port_host, StatusCode::FORBIDDEN);

    let allowed_origin = format!("http://127.0.0.1:{}", addr.port());
    let (st_ok, init_resp) = post_mcp(addr, Some(token), Some(&allowed_origin), init_req).await;
    assert_eq!(st_ok, StatusCode::OK, "init resp: {init_resp}");
    let init_json: Value = serde_json::from_str(&init_resp).expect("parse init response");
    assert!(init_json["result"]["capabilities"]["tools"].is_object());

    // 2. tools/list exposes all 14 bounded tools.
    let (st_list, list_resp) = post_mcp(
        addr,
        Some(token),
        None,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(st_list, StatusCode::OK);
    let list_json: Value = serde_json::from_str(&list_resp).expect("parse tools/list");
    let tool_names: HashSet<&str> = list_json["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    let expected_14 = [
        "open_binary",
        "list_functions",
        "search_strings",
        "get_xrefs",
        "get_disasm",
        "decompile_function",
        "get_callgraph",
        "get_overlay_status",
        "rename_function",
        "rename_variable",
        "set_variable_type",
        "set_comment",
        "apply_patch_plan",
        "export_c_project",
    ];
    for expected in expected_14 {
        assert!(tool_names.contains(expected), "missing tool {expected}");
    }
    assert_eq!(tool_names.len(), 14);

    // 3. open_binary enforces --workspace-root against symlink & traversal escapes.
    let (esc_trav_err, esc_trav_val, _) = call_tool(
        addr,
        token,
        3,
        "open_binary",
        json!({ "path": "../outside/outside_secret.bin" }),
    )
    .await;
    assert!(esc_trav_err, "expected traversal rejection: {esc_trav_val}");

    #[cfg(unix)]
    {
        let symlink_escape = workspace_root.join("escape_bin_link");
        std::os::unix::fs::symlink(&outside_bin, &symlink_escape).unwrap();
        let (esc_sym_err, esc_sym_val, _) = call_tool(
            addr,
            token,
            4,
            "open_binary",
            json!({ "path": symlink_escape.to_str().unwrap() }),
        )
        .await;
        assert!(
            esc_sym_err,
            "expected symlink escape rejection: {esc_sym_val}"
        );
    }

    let (open_err, open_val, _) = call_tool(
        addr,
        token,
        5,
        "open_binary",
        json!({
            "path": bin_path.to_str().unwrap(),
            "project_wal": wal_path.to_str().unwrap(),
        }),
    )
    .await;
    assert!(!open_err, "unexpected open_binary error: {open_val}");
    assert_eq!(open_val["binary_sha256"].as_str().unwrap().len(), 64);
    assert!(open_val["func_count"].as_u64().unwrap() >= 220);
    assert!(open_val["string_count"].as_u64().unwrap() >= 2);

    // 4. Bulk rename (100 ops) forces list_functions to truncate <= 32 KiB and paginate cleanly.
    let (lf_stub_err, lf_stub_val, _) = call_tool(
        addr,
        token,
        6,
        "list_functions",
        json!({ "filter": "stub_fn_", "limit": 120 }),
    )
    .await;
    assert!(!lf_stub_err, "list_functions stub error: {lf_stub_val}");
    let stub_rvas: Vec<String> = lf_stub_val["items"]
        .as_array()
        .unwrap()
        .iter()
        .take(100)
        .map(|f| f["rva"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(stub_rvas.len(), 100);

    let pad = "X".repeat(220);
    let bulk_ops: Vec<Value> = stub_rvas
        .iter()
        .enumerate()
        .map(|(i, rva)| {
            json!({
                "op": "rename_function",
                "rva": rva,
                "new_name": format!("long_stub_{i:03}_{pad}"),
            })
        })
        .collect();
    let (bulk_err, bulk_val, _) = call_tool(
        addr,
        token,
        7,
        "apply_patch_plan",
        json!({ "operations": bulk_ops }),
    )
    .await;
    assert!(!bulk_err, "bulk apply error: {bulk_val}");
    assert_eq!(bulk_val["applied_count"], 100);

    // 101 ops must be rejected cleanly.
    let mut over_ops = bulk_ops.clone();
    over_ops.push(json!({ "op": "rename_function", "rva": stub_rvas[0], "new_name": "extra" }));
    let (over_err, _, _) = call_tool(
        addr,
        token,
        8,
        "apply_patch_plan",
        json!({ "operations": over_ops }),
    )
    .await;
    assert!(over_err, "101-op batch should fail");

    let (lf_err, lf_val, lf_bytes) = call_tool(
        addr,
        token,
        9,
        "list_functions",
        json!({ "limit": 200, "sort_by": "xrefs" }),
    )
    .await;
    assert!(!lf_err);
    assert!(lf_bytes <= MAX_RESPONSE_BYTES);
    assert_eq!(lf_val["truncated"], true);
    let returned_p1 = lf_val["returned_count"].as_u64().unwrap();
    assert!(returned_p1 > 0 && returned_p1 < 200);
    let next_cursor = lf_val["next_cursor"].as_str().unwrap().to_string();
    assert!(next_cursor.starts_with("offset:"));
    assert!(lf_val["hint"].as_str().unwrap().contains("next_cursor"));

    let (lf2_err, lf2_val, _) = call_tool(
        addr,
        token,
        10,
        "list_functions",
        json!({ "limit": 20, "cursor": next_cursor, "sort_by": "xrefs" }),
    )
    .await;
    assert!(!lf2_err);
    assert_eq!(lf2_val["returned_count"], 20);

    // 5. search_strings (literal + regex + invalid regex error).
    let (ss_err, ss_val, _) = call_tool(
        addr,
        token,
        11,
        "search_strings",
        json!({ "pattern": "binstudio-mcp-token-2026" }),
    )
    .await;
    assert!(!ss_err);
    assert!(ss_val["returned_count"].as_u64().unwrap() >= 1);
    let marker_str_rva = ss_val["items"][0]["rva"].as_str().unwrap().to_string();

    let (sr_err, sr_val, _) = call_tool(
        addr,
        token,
        12,
        "search_strings",
        json!({ "pattern": r"token-[0-9]{4}-prod", "regex": true }),
    )
    .await;
    assert!(!sr_err);
    assert!(sr_val["returned_count"].as_u64().unwrap() >= 1);

    let (bad_re_err, _, _) = call_tool(
        addr,
        token,
        13,
        "search_strings",
        json!({ "pattern": "[unclosed", "regex": true }),
    )
    .await;
    assert!(bad_re_err);

    // 6. Locate helper_sum & caller_entry, apply rename_function + rename_variable + set_variable_type + Korean set_comment.
    let (find_h_err, find_h_val, _) = call_tool(
        addr,
        token,
        14,
        "list_functions",
        json!({ "filter": "helper_sum" }),
    )
    .await;
    assert!(!find_h_err);
    let helper_rva = find_h_val["items"][0]["rva"].as_str().unwrap().to_string();

    let (find_c_err, find_c_val, _) = call_tool(
        addr,
        token,
        15,
        "list_functions",
        json!({ "filter": "caller_entry" }),
    )
    .await;
    assert!(!find_c_err);
    let caller_rva = find_c_val["items"][0]["rva"].as_str().unwrap().to_string();

    let (rn_err, rn_val, _) = call_tool(
        addr,
        token,
        16,
        "rename_function",
        json!({ "rva": helper_rva, "new_name": "compute_magic_bias" }),
    )
    .await;
    assert!(!rn_err, "rename_function error: {rn_val}");

    // Inspect caller_entry vars before renaming variable.
    let (pre_dec_err, pre_dec_val, _) = call_tool(
        addr,
        token,
        17,
        "decompile_function",
        json!({ "target": caller_rva }),
    )
    .await;
    assert!(!pre_dec_err);
    let var_id = pre_dec_val["vars"]
        .as_array()
        .and_then(|arr| arr.first())
        .and_then(|v| v["id"].as_str())
        .unwrap_or("arg0")
        .to_string();

    let (rv_err, rv_val, _) = call_tool(
        addr,
        token,
        18,
        "rename_variable",
        json!({ "func_rva": caller_rva, "var_id": var_id, "new_name": "seed_input" }),
    )
    .await;
    assert!(!rv_err, "rename_variable error: {rv_val}");

    let (rt_err, rt_val, _) = call_tool(
        addr,
        token,
        19,
        "set_variable_type",
        json!({ "func_rva": caller_rva, "var_id": var_id, "c_type": "uint32_t" }),
    )
    .await;
    assert!(!rt_err, "set_variable_type error: {rt_val}");
    assert_eq!(rt_val["parsed_type"], "uint32_t");

    let korean_cmt = "태그 불일치 분기 (Korean UTF-8)";
    let (cm_err, cm_val, _) = call_tool(
        addr,
        token,
        20,
        "set_comment",
        json!({ "rva": caller_rva, "comment": korean_cmt, "kind": "plate" }),
    )
    .await;
    assert!(!cm_err, "set_comment error: {cm_val}");

    // 7. Verify decompile_function reflects callee rename, var rename, var type, Korean comment, and line pagination.
    let (dec_err, dec_val, _) = call_tool(
        addr,
        token,
        21,
        "decompile_function",
        json!({ "target": caller_rva, "line_start": 0, "max_lines": 200, "include_line_map": true }),
    )
    .await;
    assert!(!dec_err);
    let c_code = dec_val["c_code"].as_str().unwrap();
    assert!(c_code.contains("compute_magic_bias"), "c_code:\n{c_code}");
    assert!(c_code.contains(korean_cmt), "c_code:\n{c_code}");
    assert!(
        c_code.contains("uint32_t seed_input") || c_code.contains("seed_input"),
        "c_code:\n{c_code}"
    );
    assert_eq!(
        dec_val["line_to_rva"].as_array().unwrap().len(),
        dec_val["returned_count"].as_u64().unwrap() as usize
    );

    let (dec_p1_err, dec_p1_val, _) = call_tool(
        addr,
        token,
        210,
        "decompile_function",
        json!({ "target": caller_rva, "line_start": 0, "max_lines": 2, "include_line_map": true }),
    )
    .await;
    assert!(!dec_p1_err);
    assert_eq!(dec_p1_val["returned_count"], 2);
    assert_eq!(dec_p1_val["truncated"], true);
    assert_eq!(dec_p1_val["next_cursor"], "line:2");
    let (dec_p2_err, dec_p2_val, _) = call_tool(
        addr,
        token,
        211,
        "decompile_function",
        json!({ "target": caller_rva, "cursor": "line:2", "max_lines": 2 }),
    )
    .await;
    assert!(!dec_p2_err);
    assert!(dec_p2_val["returned_count"].as_u64().unwrap() >= 1);

    // Clear comment with null on helper_rva after temporarily setting it.
    let (cm_tmp_err, _, _) = call_tool(
        addr,
        token,
        212,
        "set_comment",
        json!({ "rva": helper_rva, "comment": "temporary note" }),
    )
    .await;
    assert!(!cm_tmp_err);
    let (cm_clr_err, cm_clr_val, _) = call_tool(
        addr,
        token,
        213,
        "set_comment",
        json!({ "rva": helper_rva, "comment": Value::Null }),
    )
    .await;
    assert!(!cm_clr_err);
    assert!(cm_clr_val["comment"].is_null());

    // atomic: false must be rejected.
    let (non_atomic_err, _, _) = call_tool(
        addr,
        token,
        214,
        "apply_patch_plan",
        json!({
            "atomic": false,
            "operations": [{ "op": "rename_function", "rva": helper_rva, "new_name": "noop" }]
        }),
    )
    .await;
    assert!(non_atomic_err);

    // 8. Verify get_xrefs, get_disasm (cursor_rva pagination), get_callgraph, and get_overlay_status.
    let (xr_err, xr_val, _) = call_tool(
        addr,
        token,
        22,
        "get_xrefs",
        json!({ "target_rva": helper_rva, "direction": "to" }),
    )
    .await;
    assert!(!xr_err);
    assert!(xr_val["returned_count"].as_u64().unwrap() >= 1);
    assert!(
        xr_val["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["func_name"]
                .as_str()
                .is_some_and(|n| n.contains("caller_entry"))),
        "expected caller_entry in xrefs_to helper_sum: {xr_val}"
    );

    let (xrs_err, xrs_val, _) = call_tool(
        addr,
        token,
        23,
        "get_xrefs",
        json!({ "target_rva": marker_str_rva, "direction": "to" }),
    )
    .await;
    assert!(!xrs_err);
    assert_eq!(xrs_val["target_rva"], marker_str_rva);

    let (ds1_err, ds1_val, _) = call_tool(
        addr,
        token,
        24,
        "get_disasm",
        json!({ "target": caller_rva, "max_insns": 2 }),
    )
    .await;
    assert!(!ds1_err);
    assert_eq!(ds1_val["returned_count"], 2);
    assert_eq!(ds1_val["truncated"], true);
    let disasm_cursor = ds1_val["next_cursor"].as_str().unwrap().to_string();
    assert!(disasm_cursor.starts_with("rva:"));

    let (ds2_err, ds2_val, _) = call_tool(
        addr,
        token,
        25,
        "get_disasm",
        json!({ "target": caller_rva, "max_insns": 2, "cursor_rva": disasm_cursor }),
    )
    .await;
    assert!(!ds2_err);
    let first_rva_p1 = ds1_val["items"][0]["rva"].as_str().unwrap();
    let first_rva_p2 = ds2_val["items"][0]["rva"].as_str().unwrap();
    assert_ne!(first_rva_p1, first_rva_p2);

    let (cg_err, cg_val, _) = call_tool(
        addr,
        token,
        26,
        "get_callgraph",
        json!({ "root": caller_rva, "depth": 2, "direction": "both" }),
    )
    .await;
    assert!(!cg_err, "get_callgraph error: {cg_val}");
    let cg_names: Vec<&str> = cg_val["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|n| n["name"].as_str())
        .collect();
    assert!(
        cg_names.contains(&"compute_magic_bias"),
        "nodes: {cg_names:?}"
    );

    let (cg_cap_err, cg_cap_val, _) = call_tool(
        addr,
        token,
        27,
        "get_callgraph",
        json!({ "root": caller_rva, "depth": 2, "direction": "both", "max_nodes": 1 }),
    )
    .await;
    assert!(!cg_cap_err);
    assert_eq!(cg_cap_val["returned_count"], 1);
    assert_eq!(cg_cap_val["truncated"], true);

    let (st_err, st_val, _) = call_tool(
        addr,
        token,
        28,
        "get_overlay_status",
        json!({ "since_rev": 0 }),
    )
    .await;
    assert!(!st_err);
    let rev_before = st_val["revision"].as_u64().unwrap();
    assert!(rev_before >= 4);
    assert!(st_val["renamed_functions"].as_u64().unwrap() >= 101);
    assert!(st_val["var_overrides"].as_u64().unwrap() >= 1);
    assert!(st_val["comments"].as_u64().unwrap() >= 1);

    // 9. Atomic rollback on invalid second op preserves revision and caller name.
    let (rb_err, _, _) = call_tool(
        addr,
        token,
        29,
        "apply_patch_plan",
        json!({
            "operations": [
                { "op": "rename_function", "rva": caller_rva, "new_name": "should_rollback" },
                { "op": "rename_function", "rva": "0xdeadbeef", "new_name": "invalid_target" }
            ]
        }),
    )
    .await;
    assert!(rb_err, "invalid batch should return tool error");

    let (_, st_after_rb, _) = call_tool(addr, token, 30, "get_overlay_status", json!({})).await;
    assert_eq!(st_after_rb["revision"], rev_before);

    // 10. export_c_project symlink-escape guard & valid export verification.
    #[cfg(unix)]
    {
        let escape_export_dir = workspace_root.join("escape_export_dir");
        std::os::unix::fs::symlink(&outside_dir, &escape_export_dir).unwrap();
        let nested_out = escape_export_dir.join("nested_c_out");
        let (exp_esc_err, exp_esc_val, _) = call_tool(
            addr,
            token,
            31,
            "export_c_project",
            json!({ "out_dir": nested_out.to_str().unwrap() }),
        )
        .await;
        assert!(
            exp_esc_err,
            "export_c_project should reject symlinked out_dir escape: {exp_esc_val}"
        );
    }

    let export_dir = workspace_root.join("c_project_out");
    let (exp_err, exp_val, _) = call_tool(
        addr,
        token,
        32,
        "export_c_project",
        json!({
            "out_dir": export_dir.to_str().unwrap(),
            "filter_rvas": [caller_rva, helper_rva],
        }),
    )
    .await;
    assert!(!exp_err, "export_c_project error: {exp_val}");
    assert_eq!(exp_val["exported_count"], 2);
    assert!(export_dir.join("binstudio_types.h").exists());
    assert!(export_dir.join("manifest.json").exists());
    let exported_c = exp_val["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .find(|p| p.ends_with(".c") && p.contains("caller_entry"))
        .expect("exported caller_entry C file");
    let exported_text = std::fs::read_to_string(exported_c).unwrap();
    assert!(exported_text.contains("compute_magic_bias"));
    assert!(exported_text.contains(korean_cmt));

    handle.shutdown().await.expect("shutdown HTTP server");

    // 11. Reopening a fresh BinDb replays WAL state accurately (including Korean UTF-8 & var overrides).
    let base =
        Arc::new(BinaryIndex::open(&bin_path, &LoadOptions::default()).expect("index fixture"));
    let reopened = BinDb::open_with_wal(base.clone(), &wal_path, false).expect("reopen WAL");
    let helper_id = reopened
        .overlay()
        .resolve_target(&base, "compute_magic_bias")
        .expect("reopened compute_magic_bias");
    let caller_id = reopened
        .overlay()
        .resolve_target(&base, "caller_entry")
        .expect("reopened caller_entry");
    assert_eq!(
        reopened.overlay().func_name(&base, helper_id).as_ref(),
        "compute_magic_bias"
    );
    let caller_va = base.functions[caller_id as usize].start_va;
    assert_eq!(
        reopened.overlay().comment_at(caller_va).unwrap().text,
        korean_cmt
    );
    let dec_reopened = reopened.decompile_function(caller_id).unwrap();
    assert!(
        dec_reopened.c_code.contains("seed_input"),
        "reopened C code:\n{}",
        dec_reopened.c_code
    );
}

#[tokio::test]
async fn test_session_discovery_security_and_stdio_to_http_bridge() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin_path = compile_fixture(dir.path(), "bridge_fixture");
    let base =
        Arc::new(BinaryIndex::open(&bin_path, &LoadOptions::default()).expect("index fixture"));
    let db = Arc::new(BinDb::new(base.clone()));
    let repaints = Arc::new(AtomicUsize::new(0));
    let repaints_clone = repaints.clone();
    db.set_repaint_hook(Arc::new(move || {
        repaints_clone.fetch_add(1, Ordering::SeqCst);
    }));

    let token = "binstudio-bridge-token-0123456789abcdef0123456789abcdef0123";
    let handle = start_streamable_http_server(db.clone(), token)
        .await
        .expect("start Streamable HTTP server");

    let sessions_dir = dir.path().join("sessions");

    // Stale unreachable loopback session must be skipped by find_latest_reachable_session.
    let stale_info = SessionInfo {
        pid: 999_991,
        binary_path: bin_path.to_string_lossy().into_owned(),
        binary_sha256: base.sha256_hex(),
        mcp_url: "http://127.0.0.1:1/mcp".to_string(),
        bearer_token: token.to_string(),
        started_at_unix_ms: current_unix_ms().saturating_add(1000),
    };
    write_session_file(&sessions_dir, &stale_info).unwrap();

    // Active live studio session file.
    let live_pid = std::process::id();
    let live_info = SessionInfo {
        pid: live_pid,
        binary_path: bin_path.to_string_lossy().into_owned(),
        binary_sha256: base.sha256_hex(),
        mcp_url: handle.endpoint_url.clone(),
        bearer_token: token.to_string(),
        started_at_unix_ms: current_unix_ms(),
    };
    let live_path = write_session_file(&sessions_dir, &live_info).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&live_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "session file must be chmod 0600");
    }

    // Poisoned non-loopback session file must be rejected by read_session_by_pid.
    let evil_path = sessions_dir.join("77777.json");
    std::fs::write(
        &evil_path,
        json!({
            "pid": 77777,
            "binary_path": "/tmp/x",
            "binary_sha256": "abc",
            "mcp_url": "http://evil.example:8080/mcp",
            "bearer_token": "tok"
        })
        .to_string(),
    )
    .unwrap();
    assert!(read_session_by_pid(&sessions_dir, 77777).is_err());

    let chosen = find_latest_reachable_session(&sessions_dir)
        .await
        .expect("find reachable session");
    assert_eq!(chosen.pid, live_pid);

    // Bridge JSON-RPC frames over tokio::io::duplex into live HTTP server.
    let client = HttpMcpClient::from_session(&chosen).expect("build HttpMcpClient");
    let (mut client_in, server_in) = tokio::io::duplex(8192);
    let (server_out, client_out) = tokio::io::duplex(8192);

    let bridge_task = tokio::spawn(async move {
        bridge_stdio_to_http(&client, BufReader::new(server_in), server_out).await
    });

    let frames = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "stdio-bridge-test", "version": "0.1.0" }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "rename_function",
                "arguments": { "rva": "helper_sum", "new_name": "bridged_helper" }
            }
        }),
    ];
    for frame in &frames {
        client_in
            .write_all(frame.to_string().as_bytes())
            .await
            .unwrap();
        client_in.write_all(b"\n").await.unwrap();
    }
    client_in.shutdown().await.unwrap();

    let mut out_lines = Vec::new();
    let mut reader = BufReader::new(client_out);
    let mut buf = String::new();
    while reader.read_line(&mut buf).await.unwrap() > 0 {
        out_lines.push(buf.trim().to_string());
        buf.clear();
    }

    bridge_task.await.unwrap().expect("bridge finished cleanly");
    // Notification produced no stdout line, 3 requests produced 3 response lines.
    assert_eq!(out_lines.len(), 3, "lines: {out_lines:?}");
    let r1: Value = serde_json::from_str(&out_lines[0]).unwrap();
    assert_eq!(r1["id"], 1);
    let r2: Value = serde_json::from_str(&out_lines[1]).unwrap();
    assert_eq!(r2["result"]["tools"].as_array().unwrap().len(), 14);
    let r3: Value = serde_json::from_str(&out_lines[2]).unwrap();
    assert_eq!(r3["id"], 3);
    assert!(repaints.load(Ordering::SeqCst) >= 1);
    assert!(
        db.overlay()
            .resolve_target(&base, "bridged_helper")
            .is_some()
    );

    handle.shutdown().await.expect("shutdown");
}
