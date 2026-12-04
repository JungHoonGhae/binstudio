//! Captures real offscreen `wgpu` Metal frames of `BinStudioApp` synced live with
//! `binstudio-mcp` over authenticated loopback HTTP against `/usr/bin/sqlite3`.
//!
//! Run:
//!   cargo run --release -p binstudio-app --example capture_showcase -- \
//!     --binary /usr/bin/sqlite3 --out-dir /tmp/binstudio-visual-verify/frames

use std::fs::{self, File};
use std::io::{BufWriter, Write as _};
use std::path::PathBuf;
use std::sync::Arc;

use binstudio_app::{
    BinStudioApp, EmbeddedMcpSession, capture_offscreen_frames, install_system_fonts,
};
use binstudio_db::BinDb;
use binstudio_loader::{BinaryIndex, LoadOptions};
use binstudio_mcp::bridge::HttpMcpClient;
use egui::{Event, RawInput, Rect, pos2, vec2};
use serde_json::{Value, json};

const WIDTH: u32 = 1280;
const HEIGHT: u32 = 760;
const WARMUP_FRAMES: usize = 2;
const TOTAL_FRAMES: usize = 114; // 7.6s @ 15fps
const BEAT2_FRAME: usize = 28;
const BEAT3_FRAME: usize = 60;
const BEAT4_FRAME: usize = 92;

fn parse_args() -> (PathBuf, PathBuf, u64) {
    let mut binary = PathBuf::from("/usr/bin/sqlite3");
    let mut out_dir = PathBuf::from("/tmp/binstudio-visual-verify/frames");
    let mut target_va = 0x100003670_u64;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--binary" => {
                binary = PathBuf::from(args.next().expect("--binary requires a path"));
            }
            "--out-dir" => {
                out_dir = PathBuf::from(args.next().expect("--out-dir requires a directory"));
            }
            "--target-va" => {
                let raw = args.next().expect("--target-va requires a hex RVA");
                target_va = u64::from_str_radix(raw.trim_start_matches("0x"), 16)
                    .expect("invalid hex --target-va");
            }
            other => panic!("unexpected argument: {other}"),
        }
    }
    (binary, out_dir, target_va)
}

fn raw_frame_input(time_s: f64) -> RawInput {
    RawInput {
        screen_rect: Some(Rect::from_min_size(
            pos2(0.0, 0.0),
            vec2(WIDTH as f32, HEIGHT as f32),
        )),
        time: Some(time_s),
        events: Vec::<Event>::new(),
        ..Default::default()
    }
}

fn write_ppm_rgba(path: &std::path::Path, width: u32, height: u32, rgba: &[u8]) {
    let file = File::create(path).expect("create frame ppm");
    let mut w = BufWriter::new(file);
    write!(w, "P6\n{width} {height}\n255\n").expect("write ppm header");
    let mut rgb = Vec::with_capacity((width * height * 3) as usize);
    for px in rgba.chunks_exact(4) {
        rgb.push(px[0]);
        rgb.push(px[1]);
        rgb.push(px[2]);
    }
    w.write_all(&rgb).expect("write ppm pixels");
    w.flush().expect("flush ppm");
}

fn call_mcp_sync(rt: &tokio::runtime::Runtime, client: &HttpMcpClient, tool: &str, args: Value) {
    let (is_err, body) = rt
        .block_on(client.call_tool(tool, args))
        .unwrap_or_else(|e| panic!("MCP call {tool} failed: {e}"));
    assert!(!is_err, "MCP tool {tool} returned error: {body}");
}

fn main() {
    let (binary_path, out_dir, target_va) = parse_args();
    fs::create_dir_all(&out_dir).expect("create out_dir");

    let temp_dir = tempfile::tempdir().expect("tempdir for showcase wal & session");
    let wal_path = temp_dir.path().join("sqlite3_showcase.bst");
    let sessions_dir = temp_dir.path().join("sessions");

    let base = Arc::new(
        BinaryIndex::open(&binary_path, &LoadOptions::default())
            .expect("open binary with binstudio-loader"),
    );
    let db = Arc::new(
        BinDb::open_with_wal(base.clone(), &wal_path, false).expect("open BinDb with .bst WAL"),
    );

    let (target_fid, _) = base.function_by_va(target_va).unwrap_or_else(|| {
        panic!(
            "target VA {target_va:#x} not found in {}",
            binary_path.display()
        )
    });

    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    let session = rt
        .block_on(EmbeddedMcpSession::start(
            db.clone(),
            &binary_path,
            Some(sessions_dir),
        ))
        .expect("start embedded MCP HTTP session");
    let client = HttpMcpClient::new(session.endpoint_url(), session.bearer_token())
        .expect("build HttpMcpClient");
    let _init = rt.block_on(client.initialize()).expect("MCP initialize");

    let ctx = egui::Context::default();
    ctx.set_theme(egui::Theme::Dark);
    install_system_fonts(&ctx);

    let mut app = BinStudioApp::with_context(Some(db.clone()), &ctx);
    let bin_label = binary_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("binary")
        .to_string();
    app.set_binary_label(&bin_label);
    app.set_mcp_endpoint(session.endpoint_url());
    app.focus_function(target_fid);

    let report = capture_offscreen_frames(
        &ctx,
        WIDTH,
        HEIGHT,
        1.0,
        WARMUP_FRAMES + TOTAL_FRAMES,
        |raw_idx| {
            let idx = raw_idx.saturating_sub(WARMUP_FRAMES);
            if raw_idx >= WARMUP_FRAMES && idx == BEAT2_FRAME {
                call_mcp_sync(
                    &rt,
                    &client,
                    "rename_function",
                    json!({
                        "rva": format!("{target_va:#x}"),
                        "new_name": "query_scalar_int",
                        "author": "claude-code"
                    }),
                );
            } else if raw_idx >= WARMUP_FRAMES && idx == BEAT3_FRAME {
                call_mcp_sync(
                    &rt,
                    &client,
                    "apply_patch_plan",
                    json!({
                        "author": "claude-code",
                        "operations": [
                            { "op": "rename_function", "rva": "0x100047224", "new_name": "sqlite3_prepare_v2" },
                            { "op": "rename_function", "rva": "0x10003c804", "new_name": "sqlite3_step" },
                            { "op": "rename_function", "rva": "0x10003d078", "new_name": "sqlite3_column_int" },
                            { "op": "rename_function", "rva": "0x10003d4fc", "new_name": "sqlite3_finalize" },
                            { "op": "rename_variable", "func_rva": format!("{target_va:#x}"), "var_id": "arg0", "new_name": "db" },
                            { "op": "set_variable_type", "func_rva": format!("{target_va:#x}"), "var_id": "arg0", "c_type": "sqlite3 *" },
                            { "op": "rename_variable", "func_rva": format!("{target_va:#x}"), "var_id": "arg1", "new_name": "sql" },
                            { "op": "set_variable_type", "func_rva": format!("{target_va:#x}"), "var_id": "arg1", "c_type": "char *" },
                            { "op": "rename_variable", "func_rva": format!("{target_va:#x}"), "var_id": "arg2", "new_name": "out" },
                            { "op": "set_variable_type", "func_rva": format!("{target_va:#x}"), "var_id": "arg2", "c_type": "int *" },
                            { "op": "rename_variable", "func_rva": format!("{target_va:#x}"), "var_id": "v0", "new_name": "rc" },
                            { "op": "rename_variable", "func_rva": format!("{target_va:#x}"), "var_id": "v2", "new_name": "step_rc" },
                            { "op": "set_comment", "rva": format!("{target_va:#x}"), "comment": "Query scalar int col 0", "kind": "plate" },
                            { "op": "set_comment", "rva": "0x1000036cc", "comment": "SQLITE_ROW", "kind": "line" }
                        ]
                    }),
                );
            } else if raw_idx >= WARMUP_FRAMES && idx == BEAT4_FRAME {
                app.sync.active_rva = Some(0x1000036cc);
            }

            let out = ctx.run_ui(raw_frame_input((raw_idx as f64) * (1.0 / 15.0)), |ui| {
                app.render_ui(ui);
            });

            if raw_idx >= WARMUP_FRAMES && idx == BEAT2_FRAME {
                assert!(
                    app.last_frame_sidebar_names
                        .iter()
                        .any(|n| n == "query_scalar_int"),
                    "Beat 2 sidebar must update in 1 frame"
                );
                assert!(
                    app.cfg_canvas
                        .snapshot
                        .rendered_headers
                        .iter()
                        .any(|h| h.contains("query_scalar_int")),
                    "Beat 2 CFG must update in 1 frame"
                );
                assert!(
                    app.last_frame_pseudocode_lines
                        .iter()
                        .any(|l| l.contains("query_scalar_int")),
                    "Beat 2 C Pseudocode must update in 1 frame"
                );
            } else if raw_idx >= WARMUP_FRAMES && idx == BEAT3_FRAME {
                let c_joined = app.last_frame_pseudocode_lines.join("\n");
                assert!(
                    c_joined.contains("sqlite3_prepare_v2")
                        && c_joined.contains("sqlite3_step")
                        && c_joined.contains("SQLITE_ROW"),
                    "Beat 3 C Pseudocode must reflect full MCP patch plan in 1 frame:\n{c_joined}"
                );
            }

            out
        },
        |raw_idx, rgba| {
            if let Some(idx) = raw_idx.checked_sub(WARMUP_FRAMES) {
                let frame_path = out_dir.join(format!("frame_{idx:04}.ppm"));
                write_ppm_rgba(&frame_path, WIDTH, HEIGHT, rgba);
            }
        },
    )
    .expect("capture offscreen frames via wgpu");

    println!(
        "Captured {TOTAL_FRAMES} frames ({WIDTH}x{HEIGHT}) on {} ({}) | p50={:.2} ms p95={:.2} ms",
        report.adapter_name,
        report.backend,
        report.p50_ms(2),
        report.p95_ms(2)
    );

    rt.block_on(session.shutdown())
        .expect("shutdown MCP showcase session");
}
