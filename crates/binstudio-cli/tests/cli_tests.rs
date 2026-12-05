use std::collections::HashSet;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use binstudio_db::BinDb;
use binstudio_loader::{BinaryIndex, LoadOptions};
use binstudio_mcp::session::{SessionInfo, current_unix_ms, write_session_file};
use binstudio_mcp::start_streamable_http_server;
use serde_json::{Value, json};

fn compile_cli_fixture(dir: &std::path::Path) -> PathBuf {
    let c_path = dir.join("cli_fixture.c");
    let bin_path = dir.join("cli_fixture.bin");

    let src = r#"
#include <stdio.h>

static const char *REGEX_TAG = "token-9876-prod";

__attribute__((noinline))
int sum_and_branch(int a, int b) {
    if (a > b) {
        return a - b + 7;
    }
    return a + b + 11;
}

__attribute__((noinline))
const char *banner_msg(void) {
    return "binstudio-cli-vertical-slice-marker";
}

int main(int argc, char **argv) {
    const char *msg = banner_msg();
    int v = sum_and_branch(argc, 3);
    printf("%s %s %d\n", msg, REGEX_TAG, v);
    return v & 1;
}
"#;
    std::fs::write(&c_path, src).expect("write CLI C fixture");

    let compiler = ["clang", "cc"]
        .into_iter()
        .find(|cc| Command::new(cc).arg("--version").output().is_ok())
        .expect("clang or cc available");

    let output = Command::new(compiler)
        .args(["-O0", "-g"])
        .arg(&c_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("compile CLI fixture");
    assert!(
        output.status.success(),
        "C compiler failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    bin_path
}

fn compile_other_binary(dir: &std::path::Path) -> PathBuf {
    let c_path = dir.join("other_fixture.c");
    let bin_path = dir.join("other_fixture.bin");
    std::fs::write(&c_path, "int main(void) { return 77; }\n").expect("write other fixture");
    let compiler = ["clang", "cc"]
        .into_iter()
        .find(|cc| Command::new(cc).arg("--version").output().is_ok())
        .expect("clang or cc available");
    let output = Command::new(compiler)
        .args(["-O0"])
        .arg(&c_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("compile other fixture");
    assert!(output.status.success());
    bin_path
}

fn run_binstudio_raw(args: &[&str]) -> Output {
    let bin = env!("CARGO_BIN_EXE_binstudio");
    Command::new(bin)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to run binstudio {:?}: {e}", args))
}

fn run_binstudio_json(args: &[&str]) -> Value {
    let out = run_binstudio_raw(args);
    assert!(
        out.status.success(),
        "binstudio {:?} failed (stderr: {})",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON from binstudio {:?} ({e}): {}",
            args,
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

/// Runs `binstudio` with a stdout pipe whose read end is already closed, as `binstudio ... | head`
/// leaves it once `head` has exited. Returns `None` when the run exits 0 with nothing on stderr,
/// and otherwise a description of what happened. A run still going after 60 s is killed.
fn closed_stdout_failure(args: &[&str]) -> Option<String> {
    let (reader, writer) = std::io::pipe().expect("create stdout pipe");
    drop(reader);
    let mut child = Command::new(env!("CARGO_BIN_EXE_binstudio"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(writer)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn binstudio {args:?}: {e}"));
    let deadline = Instant::now() + Duration::from_secs(60);
    while child.try_wait().expect("poll binstudio").is_none() {
        if Instant::now() >= deadline {
            child.kill().expect("kill binstudio");
            child.wait().expect("reap binstudio");
            return Some(format!(
                "binstudio {args:?} was still running 60 s after its stdout closed"
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = child.wait_with_output().expect("collect binstudio stderr");
    if out.status.success() && out.stderr.is_empty() {
        return None;
    }
    Some(format!(
        "binstudio {args:?} exited with {}; stderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr).trim()
    ))
}

#[test]
fn test_cli_vertical_slice_all_subcommands() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin_path = compile_cli_fixture(dir.path());
    let bin_str = bin_path.to_str().expect("utf8 path");

    let info = run_binstudio_json(&["info", bin_str, "--json"]);
    assert!(info["stats"]["function_count"].as_u64().unwrap() >= 3);
    assert!(info["sha256"].as_str().unwrap().len() == 64);

    let index = run_binstudio_json(&["index", bin_str, "--threads", "2", "--json"]);
    assert!(index["timings"]["total_ms"].as_f64().unwrap() >= 0.0);
    assert_eq!(index["threads"].as_u64(), Some(2));

    let funcs = run_binstudio_json(&[
        "funcs",
        bin_str,
        "--filter",
        "sum_and_branch",
        "--sort",
        "size",
        "--json",
    ]);
    assert!(funcs["returned_count"].as_u64().unwrap() >= 1);
    let func_rva = funcs["functions"][0]["rva"].as_str().unwrap().to_string();

    let strings =
        run_binstudio_json(&["strings", bin_str, "-q", "vertical-slice-marker", "--json"]);
    assert!(strings["returned_count"].as_u64().unwrap() >= 1);

    let xrefs = run_binstudio_json(&["xrefs", bin_str, &func_rva, "--direction", "both", "--json"]);
    assert_eq!(xrefs["rva"].as_str(), Some(func_rva.as_str()));
    assert!(!xrefs["incoming"].as_array().unwrap().is_empty());

    let disasm = run_binstudio_json(&["disasm", bin_str, "sum_and_branch", "-n", "32", "--json"]);
    assert!(disasm["count"].as_u64().unwrap() >= 3);

    let decompile = run_binstudio_json(&["decompile", bin_str, "sum_and_branch", "--json"]);
    let c_code = decompile["c_code"].as_str().unwrap();
    assert!(c_code.contains("sum_and_branch"), "c_code: {c_code}");
    assert!(!decompile["line_to_rva"].as_array().unwrap().is_empty());

    let bench = run_binstudio_json(&["bench-load", bin_str, "--runs", "2", "--no-mmap", "--json"]);
    assert_eq!(bench["runs"].as_u64(), Some(2));
    assert_eq!(bench["samples"].as_array().unwrap().len(), 2);
}

#[test]
fn test_cli_14_tool_parity_overlay_wal_rebase_compact_and_export() {
    let outer = tempfile::tempdir().expect("tempdir");
    let workspace_root = outer.path().join("workspace");
    let outside_dir = outer.path().join("outside");
    std::fs::create_dir_all(&workspace_root).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    let bin_path = compile_cli_fixture(&workspace_root);
    let other_bin = compile_other_binary(&outside_dir);
    let wal_path = workspace_root.join("project.bst");

    let bin_str = bin_path.to_str().unwrap();
    let other_str = other_bin.to_str().unwrap();
    let wal_str = wal_path.to_str().unwrap();
    let ws_str = workspace_root.to_str().unwrap();

    // 1. info with --project + funcs --sort xrefs + regex strings + callgraph
    let info = run_binstudio_json(&["--project", wal_str, "--json", "info", bin_str]);
    assert_eq!(info["overlay_revision"], 0);
    assert!(info["binary_sha256"].as_str().unwrap().len() == 64);

    let funcs_xref = run_binstudio_json(&[
        "--project",
        wal_str,
        "--json",
        "funcs",
        bin_str,
        "--sort",
        "xrefs",
    ]);
    assert!(funcs_xref["returned_count"].as_u64().unwrap() >= 3);

    let regex_strings = run_binstudio_json(&[
        "--json",
        "strings",
        bin_str,
        "-q",
        r"token-[0-9]{4}-prod",
        "--regex",
    ]);
    assert_eq!(regex_strings["returned_count"], 1);

    let cg = run_binstudio_json(&[
        "--project",
        wal_str,
        "--json",
        "callgraph",
        bin_str,
        "main",
        "--depth",
        "2",
        "--direction",
        "callees",
    ]);
    let cg_names: Vec<&str> = cg["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|n| n["name"].as_str())
        .collect();
    assert!(
        cg_names
            .iter()
            .any(|n| n.trim_start_matches('_') == "sum_and_branch")
            && cg_names
                .iter()
                .any(|n| n.trim_start_matches('_') == "banner_msg"),
        "cg_names: {cg_names:?}"
    );

    // 2. Overlay mutations: rename-fn, rename-var, retype-var, Korean comment, apply plan + rollback
    let rn = run_binstudio_json(&[
        "--project",
        wal_str,
        "--json",
        "overlay",
        "rename-fn",
        bin_str,
        "sum_and_branch",
        "verified_branch_calc",
    ]);
    assert_eq!(rn["revision"], 1);

    let pre_dec = run_binstudio_json(&[
        "--project",
        wal_str,
        "--json",
        "decompile",
        bin_str,
        "verified_branch_calc",
    ]);
    let var_id = pre_dec["vars"]
        .as_array()
        .and_then(|a| a.first())
        .and_then(|v| v["id"].as_str())
        .unwrap_or("arg0")
        .to_string();

    let rv = run_binstudio_json(&[
        "--project",
        wal_str,
        "--json",
        "overlay",
        "rename-var",
        bin_str,
        "verified_branch_calc",
        &var_id,
        "threshold_arg",
    ]);
    assert_eq!(rv["revision"], 2);

    let rt = run_binstudio_json(&[
        "--project",
        wal_str,
        "--json",
        "overlay",
        "retype-var",
        bin_str,
        "verified_branch_calc",
        &var_id,
        "uint32_t",
    ]);
    assert_eq!(rt["revision"], 3);
    assert_eq!(rt["parsed_type"], "uint32_t");

    let korean_cmt = "한글 CLI 주석 테스트";
    let cm = run_binstudio_json(&[
        "--project",
        wal_str,
        "--json",
        "overlay",
        "comment",
        bin_str,
        "verified_branch_calc",
        korean_cmt,
        "--kind",
        "plate",
    ]);
    assert_eq!(cm["revision"], 4);

    // Valid atomic plan file
    let valid_plan_path = workspace_root.join("valid_plan.json");
    std::fs::write(
        &valid_plan_path,
        json!({
            "operations": [
                { "op": "rename_function", "rva": "banner_msg", "new_name": "emit_banner" },
                { "op": "set_bookmark", "rva": "emit_banner", "label": "banner_entry" }
            ]
        })
        .to_string(),
    )
    .unwrap();
    let applied = run_binstudio_json(&[
        "--project",
        wal_str,
        "--json",
        "overlay",
        "apply",
        bin_str,
        valid_plan_path.to_str().unwrap(),
    ]);
    assert_eq!(applied["revision"], 5);
    assert_eq!(applied["applied_count"], 2);

    // Invalid atomic plan must fail non-zero and leave revision at 5
    let bad_plan_path = workspace_root.join("bad_plan.json");
    std::fs::write(
        &bad_plan_path,
        json!([
            { "op": "rename_function", "rva": "emit_banner", "new_name": "should_rollback" },
            { "op": "rename_function", "rva": "0xdeadbeef", "new_name": "bad" }
        ])
        .to_string(),
    )
    .unwrap();
    let bad_out = run_binstudio_raw(&[
        "--project",
        wal_str,
        "--json",
        "overlay",
        "apply",
        bin_str,
        bad_plan_path.to_str().unwrap(),
    ]);
    assert!(!bad_out.status.success(), "bad plan must fail non-zero");

    let status = run_binstudio_json(&[
        "--project",
        wal_str,
        "--json",
        "overlay",
        "status",
        bin_str,
        "--since-rev",
        "0",
    ]);
    assert_eq!(status["revision"], 5);
    assert_eq!(status["renamed_functions"], 2);

    // 3. Disasm cursor_rva pagination + Decompile line pagination
    let ds1 = run_binstudio_json(&[
        "--project",
        wal_str,
        "--json",
        "disasm",
        bin_str,
        "verified_branch_calc",
        "-n",
        "2",
    ]);
    assert_eq!(ds1["returned_count"], 2);
    assert_eq!(ds1["truncated"], true);
    let ds_cursor = ds1["next_cursor"].as_str().unwrap().to_string();
    let ds2 = run_binstudio_json(&[
        "--project",
        wal_str,
        "--json",
        "disasm",
        bin_str,
        "verified_branch_calc",
        "-n",
        "2",
        "--cursor-rva",
        &ds_cursor,
    ]);
    assert_ne!(ds1["instructions"][0]["rva"], ds2["instructions"][0]["rva"]);

    let dec_page = run_binstudio_json(&[
        "--project",
        wal_str,
        "--json",
        "decompile",
        bin_str,
        "verified_branch_calc",
        "--line-start",
        "0",
        "--max-lines",
        "2",
    ]);
    assert_eq!(dec_page["returned_count"], 2);
    assert_eq!(dec_page["next_cursor"], "line:2");

    let dec_full = run_binstudio_json(&[
        "--project",
        wal_str,
        "--json",
        "decompile",
        bin_str,
        "verified_branch_calc",
    ]);
    let full_c = dec_full["c_code"].as_str().unwrap();
    assert!(full_c.contains(korean_cmt), "full_c:\n{full_c}");
    assert!(
        full_c.contains("uint32_t threshold_arg") || full_c.contains("threshold_arg"),
        "full_c:\n{full_c}"
    );

    // 4. Compact WAL
    let compacted = run_binstudio_json(&["--project", wal_str, "--json", "compact", bin_str]);
    assert!(compacted["previous_lines"].as_u64().unwrap() > 2);
    assert_eq!(compacted["compacted_lines"], 2);
    assert_eq!(compacted["revision"], 5);

    // 5. SHA-256 mismatch guard & --force-rebase
    let mismatch = run_binstudio_raw(&["--project", wal_str, "--json", "info", other_str]);
    assert!(!mismatch.status.success(), "SHA-256 mismatch must fail");

    let rebased = run_binstudio_json(&[
        "--project",
        wal_str,
        "--force-rebase",
        "--json",
        "info",
        other_str,
    ]);
    assert_eq!(rebased["overlay_revision"], 5);

    // 6. export-c with workspace-root + symlink escape rejection
    let export_dir = workspace_root.join("exported_c");
    let exported = run_binstudio_json(&[
        "--project",
        wal_str,
        "--json",
        "export-c",
        bin_str,
        "-o",
        export_dir.to_str().unwrap(),
        "--workspace-root",
        ws_str,
        "--filter-rva",
        "verified_branch_calc",
    ]);
    assert_eq!(exported["exported_count"], 1);
    assert!(export_dir.join("binstudio_types.h").exists());
    assert!(export_dir.join("manifest.json").exists());
    let exported_c = exported["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .find(|p| p.ends_with(".c"))
        .unwrap();
    let exported_body = std::fs::read_to_string(exported_c).unwrap();
    assert!(exported_body.contains(korean_cmt));

    #[cfg(unix)]
    {
        let escape_link = workspace_root.join("escape_out");
        std::os::unix::fs::symlink(&outside_dir, &escape_link).unwrap();
        let esc_res = run_binstudio_raw(&[
            "--project",
            wal_str,
            "--json",
            "export-c",
            bin_str,
            "-o",
            escape_link.join("sub").to_str().unwrap(),
            "--workspace-root",
            ws_str,
        ]);
        assert!(
            !esc_res.status.success(),
            "symlink escape export-c must fail"
        );
    }
}

#[test]
fn test_cli_mcp_stdio_subprocess_exposes_14_tools() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin_path = compile_cli_fixture(dir.path());
    let bin_str = bin_path.to_str().unwrap();

    let exe = env!("CARGO_BIN_EXE_binstudio");
    let mut child = Command::new(exe)
        .args(["mcp", bin_str, "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn binstudio mcp --stdio");

    let reqs = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "cli-stdio-test", "version": "0.1.0" }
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
                "name": "get_callgraph",
                "arguments": { "root": "main", "depth": 2, "direction": "callees" }
            }
        }),
    ];

    {
        let mut stdin = child.stdin.take().expect("child stdin");
        for req in &reqs {
            writeln!(stdin, "{}", req).unwrap();
        }
        stdin.flush().unwrap();
    }

    let output = child.wait_with_output().expect("wait child");
    assert!(
        output.status.success(),
        "binstudio mcp --stdio failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout_str = String::from_utf8(output.stdout).expect("utf8 stdout");
    let lines: Vec<Value> = stdout_str
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            serde_json::from_str(l)
                .unwrap_or_else(|e| panic!("non-JSON-RPC line on stdout ({e}): {l}"))
        })
        .collect();

    assert_eq!(
        lines.len(),
        3,
        "expected 3 JSON-RPC responses, got: {lines:?}"
    );
    let init_resp = lines
        .iter()
        .find(|v| v["id"] == json!(1))
        .unwrap_or_else(|| panic!("missing JSON-RPC response for id=1 in: {lines:?}"));
    assert!(
        init_resp.get("result").is_some(),
        "initialize response failed: {init_resp:?}"
    );

    let list_resp = lines
        .iter()
        .find(|v| v["id"] == json!(2))
        .unwrap_or_else(|| panic!("missing JSON-RPC response for id=2 in: {lines:?}"));
    let tool_names: HashSet<&str> = list_resp["result"]["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("missing result.tools in id=2 response: {list_resp:?}"))
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(tool_names.len(), 14);
    assert!(tool_names.contains("open_binary"));
    assert!(tool_names.contains("export_c_project"));

    let call_resp = lines
        .iter()
        .find(|v| v["id"] == json!(3))
        .unwrap_or_else(|| panic!("missing JSON-RPC response for id=3 in: {lines:?}"));
    let cg_text = call_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| {
            panic!("missing result.content[0].text in id=3 response: {call_resp:?}")
        });
    let cg_val: Value = serde_json::from_str(cg_text).unwrap();
    assert!(cg_val["nodes"].as_array().unwrap().len() >= 2);
}

#[test]
fn test_cli_live_session_attach_and_mcp_bridge() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin_path = compile_cli_fixture(dir.path());
    let base =
        Arc::new(BinaryIndex::open(&bin_path, &LoadOptions::default()).expect("index fixture"));
    let db = Arc::new(BinDb::new(base.clone()));
    let token = "binstudio-cli-live-session-token-abcdef0123456789abcdef0123456789";

    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    let sessions_dir = dir.path().join("sessions");

    rt.block_on(async {
        let handle = start_streamable_http_server(db.clone(), token)
            .await
            .expect("start Streamable HTTP server");
        let live_pid = std::process::id();
        let info = SessionInfo {
            pid: live_pid,
            binary_path: bin_path.to_string_lossy().into_owned(),
            binary_sha256: base.sha256_hex(),
            mcp_url: handle.endpoint_url.clone(),
            bearer_token: token.to_string(),
            started_at_unix_ms: current_unix_ms(),
        };
        write_session_file(&sessions_dir, &info).unwrap();

        // Poisoned non-loopback session file must be rejected by attach --pid.
        std::fs::write(
            sessions_dir.join("88888.json"),
            json!({
                "pid": 88888,
                "binary_path": "/tmp/x",
                "binary_sha256": "abc",
                "mcp_url": "http://evil.example:9000/mcp",
                "bearer_token": "tok"
            })
            .to_string(),
        )
        .unwrap();

        let sess_str = sessions_dir.to_string_lossy().into_owned();
        let pid_str = live_pid.to_string();

        tokio::task::spawn_blocking(move || {
            let poisoned = run_binstudio_raw(&[
                "attach",
                "--pid",
                "88888",
                "--sessions-dir",
                &sess_str,
                "--json",
            ]);
            assert!(
                !poisoned.status.success(),
                "evil non-loopback session must fail"
            );

            let attached = run_binstudio_json(&[
                "attach",
                "--pid",
                &pid_str,
                "--sessions-dir",
                &sess_str,
                "--json",
            ]);
            assert_eq!(attached["pid"], live_pid);
            assert_eq!(attached["status"]["revision"], 0);

            let mutated = run_binstudio_json(&[
                "attach",
                "--pid",
                &pid_str,
                "--sessions-dir",
                &sess_str,
                "--tool",
                "rename_function",
                "--args",
                r#"{"rva":"sum_and_branch","new_name":"attached_rename"}"#,
                "--json",
            ]);
            assert_eq!(mutated["is_error"], false);
            assert_eq!(mutated["result"]["revision"], 1);

            // `binstudio attach ... | head` must end quietly once `head` has exited.
            let attach = ["attach", "--pid", &pid_str, "--sessions-dir", &sess_str];
            for extra in [
                &[][..],
                &["--list-tools"],
                &["--tool", "get_overlay_status"],
            ] {
                for json_flag in [&[][..], &["--json"]] {
                    let args = [&attach[..], extra, json_flag].concat();
                    assert_eq!(closed_stdout_failure(&args), None);
                }
            }

            // Spawn `binstudio mcp-bridge --latest` and relay JSON-RPC requests.
            let exe = env!("CARGO_BIN_EXE_binstudio");
            let mut bridge = Command::new(exe)
                .args(["mcp-bridge", "--latest", "--sessions-dir", &sess_str])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn binstudio mcp-bridge");

            {
                let mut stdin = bridge.stdin.take().unwrap();
                writeln!(
                    stdin,
                    "{}",
                    json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-11-25",
                            "capabilities": {},
                            "clientInfo": { "name": "bridge-cli-test", "version": "0.1.0" }
                        }
                    })
                )
                .unwrap();
                writeln!(
                    stdin,
                    "{}",
                    json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })
                )
                .unwrap();
                writeln!(
                    stdin,
                    "{}",
                    json!({
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": { "name": "get_overlay_status", "arguments": {} }
                    })
                )
                .unwrap();
                stdin.flush().unwrap();
            }

            let out = bridge.wait_with_output().unwrap();
            assert!(
                out.status.success(),
                "mcp-bridge failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let lines: Vec<Value> = String::from_utf8(out.stdout)
                .unwrap()
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            assert_eq!(lines.len(), 2);
            let st_txt = lines[1]["result"]["content"][0]["text"].as_str().unwrap();
            let st_val: Value = serde_json::from_str(st_txt).unwrap();
            assert_eq!(st_val["revision"], 1);
        })
        .await
        .expect("blocking CLI tests finished");

        assert!(
            db.overlay()
                .resolve_target(&base, "attached_rename")
                .is_some()
        );
        handle.shutdown().await.expect("shutdown HTTP server");
    });
}

#[test]
fn test_cli_bench_load_parse_only_and_batch_decompile_addrs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin_path = compile_cli_fixture(dir.path());
    let bin_str = bin_path.to_str().expect("utf8 path");

    let parse_only = run_binstudio_json(&[
        "bench-load",
        bin_str,
        "--runs",
        "2",
        "--parse-only",
        "--json",
    ]);
    assert_eq!(parse_only["parse_only"].as_bool(), Some(true));
    assert_eq!(parse_only["samples"][0]["stage2_ms"].as_f64(), Some(0.0));
    assert_eq!(parse_only["stats"]["xref_count"].as_u64(), Some(0));
    assert!(parse_only["stats"]["function_count"].as_u64().unwrap() >= 3);

    let funcs = run_binstudio_json(&["funcs", bin_str, "--sort", "size", "--limit", "2", "--json"]);
    let f0 = funcs["functions"][0]["rva"].as_str().unwrap().to_string();
    let f1 = funcs["functions"][1]["rva"].as_str().unwrap().to_string();

    let csv_arg = format!("{f0},{f1}");
    let batch_csv = run_binstudio_json(&[
        "decompile",
        bin_str,
        "--addrs",
        &csv_arg,
        "--threads",
        "2",
        "--json",
    ]);
    assert_eq!(batch_csv["count"].as_u64(), Some(2));
    assert_eq!(batch_csv["results"].as_array().unwrap().len(), 2);
    for item in batch_csv["results"].as_array().unwrap() {
        assert!(item["line_count"].as_u64().unwrap() >= 1);
        assert!(item["c_bytes"].as_u64().unwrap() > 0);
    }

    let addrs_file = dir.path().join("addrs.txt");
    std::fs::write(&addrs_file, format!("{f0}\n{f1}\n")).unwrap();
    let file_arg = format!("@{}", addrs_file.display());
    let batch_file = run_binstudio_json(&[
        "decompile",
        bin_str,
        "--addrs",
        &file_arg,
        "--threads",
        "1",
        "--json",
    ]);
    assert_eq!(batch_file["count"].as_u64(), Some(2));
    assert_eq!(batch_file["results"].as_array().unwrap().len(), 2);
}

#[test]
fn test_cli_install_skill_print_dry_run_and_all_agents() {
    let embedded = include_str!("../../../skills/binstudio/SKILL.md");

    // 1. --print emits exact SKILL.md without writing anything.
    let print_out = run_binstudio_raw(&["install-skill", "--print"]);
    assert!(
        print_out.status.success(),
        "install-skill --print failed: {}",
        String::from_utf8_lossy(&print_out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&print_out.stdout), embedded);

    // 2. --dry-run --agent all --dir <tempdir> creates zero files and reports all 3 paths.
    let dry_dir = tempfile::tempdir().expect("dry tempdir");
    let dry_json = run_binstudio_json(&[
        "install-skill",
        "--agent",
        "all",
        "--dir",
        dry_dir.path().to_str().unwrap(),
        "--dry-run",
        "--json",
    ]);
    assert_eq!(dry_json["dry_run"].as_bool(), Some(true));
    assert_eq!(dry_json["targets"].as_array().unwrap().len(), 3);
    assert!(!dry_dir.path().join(".claude").exists());
    assert!(!dry_dir.path().join(".codex").exists());
    assert!(!dry_dir.path().join(".cursor").exists());

    // 3. Individual agents + all + idempotent overwrite in an isolated tempdir.
    for (agent, rel) in [
        ("claude", ".claude/skills/binstudio/SKILL.md"),
        ("codex", ".codex/skills/binstudio/SKILL.md"),
        ("cursor", ".cursor/skills/binstudio/SKILL.md"),
    ] {
        let single_dir = tempfile::tempdir().expect("single tempdir");
        let out = run_binstudio_json(&[
            "install-skill",
            "--agent",
            agent,
            "--dir",
            single_dir.path().to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(out["targets"].as_array().unwrap().len(), 1);
        assert_eq!(out["targets"][0]["action"].as_str(), Some("created"));
        let dest = single_dir.path().join(rel);
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), embedded);
    }

    let all_dir = tempfile::tempdir().expect("all tempdir");
    let first = run_binstudio_json(&[
        "install-skill",
        "--agent",
        "all",
        "--dir",
        all_dir.path().to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(first["targets"].as_array().unwrap().len(), 3);
    for t in first["targets"].as_array().unwrap() {
        assert_eq!(t["action"].as_str(), Some("created"));
    }

    // Re-running is idempotent and reports "updated".
    let second = run_binstudio_json(&[
        "install-skill",
        "--agent",
        "all",
        "--dir",
        all_dir.path().to_str().unwrap(),
        "--json",
    ]);
    for t in second["targets"].as_array().unwrap() {
        assert_eq!(t["action"].as_str(), Some("updated"));
    }
}

#[test]
fn test_cli_inspect_alias_works() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin_path = compile_cli_fixture(dir.path());
    let bin_str = bin_path.to_str().expect("utf8 path");
    let inspected = run_binstudio_json(&["inspect", bin_str, "--json"]);
    assert!(inspected["func_count"].as_u64().unwrap() >= 3);
}

#[test]
fn test_cli_exits_quietly_when_stdout_is_closed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin_path = compile_cli_fixture(dir.path());
    let bin = bin_path.to_str().expect("utf8 path");
    let decompiled = run_binstudio_json(&["decompile", bin, "sum_and_branch", "--json"]);
    let var_id = decompiled["vars"][0]["id"]
        .as_str()
        .unwrap_or("arg0")
        .to_string();
    let plan_path = dir.path().join("plan.json");
    std::fs::write(
        &plan_path,
        json!({ "operations": [{ "op": "set_bookmark", "rva": "main", "label": "entry" }] })
            .to_string(),
    )
    .unwrap();
    let plan = plan_path.to_str().expect("utf8 path");

    let mut failures = Vec::new();
    // Each output mode gets its own project, export, skill and session paths, so the overlay
    // edits start from the same state in both passes.
    for mode in ["text", "json"] {
        let path = |name: &str| {
            dir.path()
                .join(format!("{mode}-{name}"))
                .to_string_lossy()
                .into_owned()
        };
        let (wal, export, skill, sessions) = (
            path("project.bst"),
            path("export"),
            path("skill"),
            path("sessions"),
        );
        let commands: Vec<Vec<&str>> = vec![
            vec!["--version"],
            vec!["--help"],
            vec!["info", bin],
            vec!["inspect", bin],
            vec!["index", bin],
            vec!["funcs", bin],
            vec!["strings", bin],
            vec!["xrefs", bin, "sum_and_branch"],
            vec!["disasm", bin, "sum_and_branch"],
            vec!["decompile", bin, "sum_and_branch"],
            vec!["decompile", bin, "--addrs", "sum_and_branch,banner_msg"],
            vec!["callgraph", bin, "main"],
            vec!["export-c", bin, "-o", &export],
            vec!["bench-load", bin, "--runs", "1"],
            vec![
                "--project",
                &wal,
                "overlay",
                "rename-fn",
                bin,
                "sum_and_branch",
                "renamed_fn",
            ],
            vec![
                "--project",
                &wal,
                "overlay",
                "rename-var",
                bin,
                "renamed_fn",
                &var_id,
                "renamed_var",
            ],
            vec![
                "--project",
                &wal,
                "overlay",
                "retype-var",
                bin,
                "renamed_fn",
                &var_id,
                "uint32_t",
            ],
            vec![
                "--project",
                &wal,
                "overlay",
                "comment",
                bin,
                "renamed_fn",
                "note",
            ],
            vec!["--project", &wal, "overlay", "apply", bin, plan],
            vec!["--project", &wal, "overlay", "status", bin],
            vec!["--project", &wal, "compact", bin],
            vec!["install-skill", "--print"],
            vec!["install-skill", "--dry-run", "--dir", &skill],
            vec!["install-skill", "--dir", &skill],
            vec!["mcp", bin, "--http", "--sessions-dir", &sessions],
        ];
        for mut args in commands {
            if mode == "json" {
                args.push("--json");
            }
            failures.extend(closed_stdout_failure(&args));
        }
    }
    assert!(
        failures.is_empty(),
        "binstudio must exit 0 with an empty stderr when its stdout is closed:\n{}",
        failures.join("\n")
    );
}

/// Every function numbers the structs it recovers from `struct_0`, and `export-c` declares all
/// the prototypes in one header. In the reproducer of #59 the parameters of `sum_ab` and `sum_cd`
/// are recovered as two different structs; each exported file must compile with the header.
#[test]
fn test_cli_export_c_struct_parameters_compile_with_the_header() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../binstudio-decompile/tests/fixtures/macho-sweep/export-struct/export_struct.c");
    let bin_path = dir.path().join("export_struct");
    let compiler = ["clang", "cc"]
        .into_iter()
        .find(|cc| Command::new(cc).arg("--version").output().is_ok())
        .expect("clang or cc available");
    let built = Command::new(compiler)
        .arg("-O2")
        .arg(&src)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("compile the export-struct reproducer");
    assert!(
        built.status.success(),
        "C compiler failed: {}",
        String::from_utf8_lossy(&built.stderr)
    );

    let out_dir = dir.path().join("exp");
    let exported = run_binstudio_json(&[
        "--json",
        "export-c",
        bin_path.to_str().expect("utf8 path"),
        "-o",
        out_dir.to_str().expect("utf8 path"),
        "--filter-rva",
        "sum_ab",
        "--filter-rva",
        "sum_cd",
    ]);
    assert_eq!(exported["exported_count"], 2);
    let header = std::fs::read_to_string(out_dir.join("binstudio_types.h")).unwrap();
    let c_files: Vec<&str> = exported["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .filter(|p| p.ends_with(".c"))
        .collect();
    assert_eq!(c_files.len(), 2, "{c_files:?}");
    for file in c_files {
        let body = std::fs::read_to_string(file).unwrap();
        assert!(
            body.contains("struct struct_"),
            "the parameter is recovered as a struct:\n{body}"
        );
        let checked = Command::new(compiler)
            .args(["-fsyntax-only", "-x", "c", "-I"])
            .arg(&out_dir)
            .arg(file)
            .output()
            .expect("run the C compiler");
        assert!(
            checked.status.success(),
            "{file} does not compile with the header:\n{}\n{header}\n{body}",
            String::from_utf8_lossy(&checked.stderr)
        );
    }
}

/// Swift-mangled functions carry a `[swift] ` display tag for UI/CLI listings, but C definitions,
/// callers, and `binstudio_types.h` emitted by `export-c` must strip `[swift] ` so every file
/// compiles with the shared header (#60).
#[test]
fn test_cli_export_c_swift_mangled_name_compiles_with_header() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../binstudio-decompile/tests/fixtures/macho-sweep/swift-name/swift_name.c");
    let compiler = ["clang", "cc"]
        .into_iter()
        .find(|cc| Command::new(cc).arg("--version").output().is_ok())
        .expect("clang or cc available");

    let arches: &[&str] = if cfg!(target_os = "macos") {
        &["arm64", "x86_64"]
    } else {
        &["native"]
    };

    for arch in arches {
        let bin_path = dir.path().join(format!("swift_name_{arch}"));
        let mut cmd = Command::new(compiler);
        cmd.arg("-O2");
        if *arch != "native" {
            cmd.args(["-arch", arch]);
        }
        cmd.arg(&src).arg("-o").arg(&bin_path);
        let built = cmd.output().expect("compile swift-name fixture");
        assert!(
            built.status.success(),
            "C compiler failed ({arch}): {}",
            String::from_utf8_lossy(&built.stderr)
        );

        let funcs_json = run_binstudio_json(&["--json", "funcs", bin_path.to_str().unwrap()]);
        let funcs = funcs_json["functions"]
            .as_array()
            .expect("funcs JSON array");
        let mut target_rvas: Vec<String> = Vec::new();
        let mut saw_swift_display = false;
        for f in funcs {
            let name = f["name"].as_str().unwrap_or("");
            if name.contains("$s4demo5twiceyS2iF") {
                assert!(
                    name.starts_with("[swift] "),
                    "display name keeps [swift] tag ({arch}): {name}"
                );
                saw_swift_display = true;
                target_rvas.push(f["rva"].as_str().unwrap().to_string());
            } else if name.ends_with("call_twice") {
                target_rvas.push(f["rva"].as_str().unwrap().to_string());
            }
        }
        assert!(
            saw_swift_display && target_rvas.len() == 2,
            "expected Swift twice + call_twice in {arch} funcs: {funcs_json}"
        );

        let out_dir = dir.path().join(format!("exp_{arch}"));
        let mut export_args = vec![
            "--json".to_string(),
            "export-c".to_string(),
            bin_path.to_str().unwrap().to_string(),
            "-o".to_string(),
            out_dir.to_str().unwrap().to_string(),
        ];
        for rva in &target_rvas {
            export_args.push("--filter-rva".to_string());
            export_args.push(rva.clone());
        }
        let arg_refs: Vec<&str> = export_args.iter().map(String::as_str).collect();
        let exported = run_binstudio_json(&arg_refs);
        assert_eq!(exported["exported_count"], 2);

        let header = std::fs::read_to_string(out_dir.join("binstudio_types.h")).unwrap();
        assert!(
            !header.contains("[swift]") && header.contains("$s4demo5twiceyS2iF("),
            "header must declare clean Swift identifier without [swift] ({arch}):\n{header}"
        );

        let c_files: Vec<&str> = exported["files"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .filter(|p| p.ends_with(".c"))
            .collect();
        assert_eq!(c_files.len(), 2, "{c_files:?}");
        for file in c_files {
            let body = std::fs::read_to_string(file).unwrap();
            assert!(
                !body.contains("[swift]"),
                "{file} must not contain `[swift]` tag ({arch}):\n{body}"
            );
            let checked = Command::new(compiler)
                .args(["-fsyntax-only", "-x", "c", "-std=gnu11", "-I"])
                .arg(&out_dir)
                .arg(file)
                .output()
                .expect("run C compiler syntax check");
            assert!(
                checked.status.success(),
                "{file} ({arch}) does not compile with binstudio_types.h:\n{}\n{header}\n{body}",
                String::from_utf8_lossy(&checked.stderr)
            );
        }
    }
}
