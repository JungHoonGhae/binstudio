use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use binstudio_app::{
    BinStudioApp, CfgCanvas, CodeRowContent, CodeSelection, CodeView, DocPos, EmbeddedMcpSession,
    GpuProbeError, SelectionSync, StyledSpan, install_system_fonts, probe_system_fonts,
    run_offscreen_frames,
};
use binstudio_db::{BinDb, CommitAuthor, OverlayOp, OverlaySnapshot};
use binstudio_decompile::{CfgBlock, CfgBranchKind, CfgEdge, FunctionCfg};
use binstudio_loader::{BinaryArch, BinaryIndex, LoadOptions, disassemble_slice};
use egui::{Color32, Event, ImeEvent, Modifiers, PointerButton, Pos2, RawInput, Rect, pos2, vec2};
use serde_json::{Value, json};

fn raw_frame_input(events: Vec<Event>, time_s: f64) -> RawInput {
    RawInput {
        screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(1440.0, 900.0))),
        time: Some(time_s),
        events,
        ..Default::default()
    }
}

fn run_studio_frame(
    ctx: &egui::Context,
    events: Vec<Event>,
    time_s: f64,
    app: &mut BinStudioApp,
) -> egui::FullOutput {
    let mut out = ctx.run_ui(raw_frame_input(events, time_s), |ui| {
        app.render_ui(ui);
    });
    out.textures_delta.clear();
    out
}

fn click_studio(ctx: &egui::Context, pos: Pos2, start_t: f64, app: &mut BinStudioApp) {
    let _ = run_studio_frame(
        ctx,
        vec![
            Event::PointerMoved(pos),
            Event::PointerButton {
                pos,
                button: PointerButton::Primary,
                pressed: true,
                modifiers: Modifiers::NONE,
            },
        ],
        start_t,
        app,
    );
    let _ = run_studio_frame(
        ctx,
        vec![Event::PointerButton {
            pos,
            button: PointerButton::Primary,
            pressed: false,
            modifiers: Modifiers::NONE,
        }],
        start_t + 0.016,
        app,
    );
}

fn compile_studio_fixture(dir: &Path) -> PathBuf {
    let c_path = dir.join("studio_fixture.c");
    let bin_path = dir.join("studio_fixture.bin");

    let mut src = String::from(
        "static const char *STUDIO_BANNER = \"binstudio_app_banner_tag\";\n\
         __attribute__((noinline)) int helper_calc(int a, int b) {\n\
             if (a > b) { return a - b + 11; }\n\
             return a + b + 3;\n\
         }\n\
         __attribute__((noinline)) const char *banner_ptr(void) { return STUDIO_BANNER; }\n\
         __attribute__((noinline)) int caller_main(int x) {\n\
             int v = helper_calc(x, 7);\n\
             if (v > 10) { return v * 2; }\n\
             return v + 1;\n\
         }\n",
    );
    for i in 0..24 {
        let _ = writeln!(
            src,
            "__attribute__((noinline)) int stub_fn_{i:02}(int v) {{ return v + {i}; }}"
        );
    }
    src.push_str("int (*volatile studio_table[])(int) = { caller_main");
    for i in 0..24 {
        let _ = write!(src, ", stub_fn_{i:02}");
    }
    src.push_str(" };\nint main(void) { return banner_ptr()[0] + studio_table[0](4); }\n");

    std::fs::write(&c_path, src).expect("write C fixture");

    let compiler = ["clang", "cc", "gcc"]
        .into_iter()
        .find(|cc| Command::new(cc).arg("--version").output().is_ok())
        .expect("C compiler available");

    let out = Command::new(compiler)
        .args(["-O0", "-g"])
        .arg(&c_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("compile studio fixture");
    assert!(
        out.status.success(),
        "C compiler failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    bin_path
}

fn post_mcp_http1(addr: SocketAddr, token: Option<&str>, payload: &Value) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect to embedded MCP");
    let body = serde_json::to_vec(payload).expect("serialize JSON-RPC");
    let mut req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(tok) = token {
        let _ = write!(req, "Authorization: Bearer {tok}\r\n");
    }
    req.push_str("\r\n");
    // One write, so the body arrives with the headers. Sent separately, Nagle holds the body
    // until the server's ACK, which can come with a 401 the server sends without reading the
    // body; the server then closes, the late body draws a TCP reset, and `read_to_end` fails
    // with ECONNRESET after the whole response has arrived.
    let mut request = req.into_bytes();
    request.extend_from_slice(&body);
    stream.write_all(&request).expect("write HTTP request");
    stream.flush().expect("flush HTTP request");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read HTTP response");
    let raw_str = String::from_utf8_lossy(&raw);
    let (head, body_part) = raw_str
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("malformed HTTP response: {raw_str}"));

    let status_line = head.lines().next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let is_chunked = head.lines().any(|l| {
        l.to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
    });
    let decoded_body = if is_chunked {
        decode_chunked(body_part)
    } else {
        body_part.to_string()
    };

    (status, decoded_body)
}

fn decode_chunked(mut s: &str) -> String {
    let mut out = String::new();
    while let Some((len_line, rest)) = s.split_once("\r\n") {
        let len_hex = len_line.split(';').next().unwrap_or("").trim();
        let Ok(len) = usize::from_str_radix(len_hex, 16) else {
            break;
        };
        if len == 0 {
            break;
        }
        if rest.len() >= len {
            out.push_str(&rest[..len]);
            s = rest[len..].strip_prefix("\r\n").unwrap_or(&rest[len..]);
        } else {
            out.push_str(rest);
            break;
        }
    }
    out
}

#[test]
fn test_code_view_f64_virtual_scroll_precision_drag_copy_and_double_click() {
    let mut cv = CodeView::new("test_1m_code_view");
    assert!(!cv.is_using_f64_virtual_scroll(10_000));
    assert!(!cv.is_using_f64_virtual_scroll(500_000));
    assert!(cv.is_using_f64_virtual_scroll(500_001));
    assert!(cv.is_using_f64_virtual_scroll(1_000_000));

    let ctx = egui::Context::default();
    install_system_fonts(&ctx);
    let mut sync = SelectionSync::default();
    let total_rows = 2_000_000usize;

    let make_row = |idx: usize| CodeRowContent {
        rva: Some(0x1000_0000 + (idx as u64) * 4),
        plain_text: format!("{:#012x}  mov x0, #{idx}", 0x1000_0000 + (idx as u64) * 4),
        spans: vec![StyledSpan {
            text: format!("{:#012x}  mov x0, #{idx}", 0x1000_0000 + (idx as u64) * 4),
            color: Color32::LIGHT_GRAY,
        }],
        double_click_target: idx
            .is_multiple_of(3)
            .then_some(0x2000_0000 + (idx as u64) * 4),
    };
    let make_plain =
        |idx: usize| format!("{:#012x}  mov x0, #{idx}", 0x1000_0000 + (idx as u64) * 4);

    let run_cv = |cv: &mut CodeView, sync: &mut SelectionSync, events: Vec<Event>, t: f64| {
        let mut out = ctx.run_ui(raw_frame_input(events, t), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                cv.show(ui, 1, total_rows, sync, make_row, make_plain);
            });
        });
        out.textures_delta.clear();
        out
    };

    // 1. Frame 0 enters f64 virtualized scroll mode.
    let _ = run_cv(&mut cv, &mut sync, Vec::new(), 0.0);
    assert!(cv.snapshot.used_f64_virtual_scroll);
    assert!(!cv.snapshot.visible_rows.is_empty());

    // 2. Single-row precision at 1,999,900 and 1,999,901 (> 46M px where f32 loses ULP precision).
    cv.scroll_to_row = Some(1_999_900);
    let _ = run_cv(&mut cv, &mut sync, Vec::new(), 0.016);
    assert_eq!(cv.snapshot.visible_rows.start, 1_999_900);

    cv.scroll_to_row = Some(1_999_901);
    let _ = run_cv(&mut cv, &mut sync, Vec::new(), 0.032);
    assert_eq!(cv.snapshot.visible_rows.start, 1_999_901);

    // 3. Click/drag the custom f64 scrollbar at ~60% down the track.
    let sb_rect = cv.snapshot.scrollbar_rect.expect("f64 scrollbar rect");
    let sb_pos = Pos2::new(sb_rect.center().x, sb_rect.min.y + sb_rect.height() * 0.60);
    let _ = run_cv(
        &mut cv,
        &mut sync,
        vec![
            Event::PointerMoved(sb_pos),
            Event::PointerButton {
                pos: sb_pos,
                button: PointerButton::Primary,
                pressed: true,
                modifiers: Modifiers::NONE,
            },
        ],
        0.048,
    );
    let _ = run_cv(
        &mut cv,
        &mut sync,
        vec![Event::PointerButton {
            pos: sb_pos,
            button: PointerButton::Primary,
            pressed: false,
            modifiers: Modifiers::NONE,
        }],
        0.064,
    );
    assert!(
        cv.snapshot.visible_rows.start > 900_000 && cv.snapshot.visible_rows.start < 1_500_000,
        "expected custom f64 scrollbar click near 60% to jump into middle of 2M rows, got {:?}",
        cv.snapshot.visible_rows
    );

    // 4. Offscreen logical selection across 750,002 rows.
    cv.selection = CodeSelection {
        anchor: Some(DocPos {
            row: 0,
            char_col: 0,
        }),
        focus: Some(DocPos {
            row: 750_002,
            char_col: 14,
        }),
    };
    let extracted = cv.selection.extract_text(total_rows, make_plain);
    assert!(extracted.is_some());

    // 5. Scroll back to row 0 and perform real pointer drag selection -> Event::Copy.
    cv.selection.clear();
    cv.scroll_to_row = Some(0);
    let _ = run_cv(&mut cv, &mut sync, Vec::new(), 0.080);
    assert_eq!(cv.snapshot.visible_rows.start, 0);

    let vp = cv.snapshot.viewport_rect;
    let stride = cv.row_height() + 4.0;
    let p_start = Pos2::new(vp.left() + 18.0, vp.top() + stride + 4.0);
    let p_end = Pos2::new(vp.left() + 260.0, vp.top() + 4.0 * stride + 4.0);
    let _ = run_cv(
        &mut cv,
        &mut sync,
        vec![
            Event::PointerMoved(p_start),
            Event::PointerButton {
                pos: p_start,
                button: PointerButton::Primary,
                pressed: true,
                modifiers: Modifiers::NONE,
            },
        ],
        0.096,
    );
    let _ = run_cv(&mut cv, &mut sync, vec![Event::PointerMoved(p_end)], 0.112);
    let _ = run_cv(
        &mut cv,
        &mut sync,
        vec![Event::PointerButton {
            pos: p_end,
            button: PointerButton::Primary,
            pressed: false,
            modifiers: Modifiers::NONE,
        }],
        0.128,
    );

    let (s0, s1) = cv
        .selection
        .normalized()
        .expect("pointer drag must select rows");
    assert!(s1.row > s0.row, "expected multi-row drag selection");

    let out = run_cv(&mut cv, &mut sync, vec![Event::Copy], 0.144);
    let copied = cv
        .snapshot
        .last_copied
        .clone()
        .expect("Event::Copy must capture selection");
    assert!(copied.lines().count() >= 2);
    assert!(
        out.platform_output
            .commands
            .iter()
            .any(|cmd| matches!(cmd, egui::OutputCommand::CopyText(txt) if txt == &copied))
    );

    // 6. Double-click row 0 (>0.3s after prior scrollbar click so egui does not count it as triple-click)
    //    sets jump_requested_rva = Some(0x2000_0000).
    let dbl_pos = Pos2::new(vp.left() + 40.0, vp.top() + 8.0);
    let _ = run_cv(
        &mut cv,
        &mut sync,
        vec![Event::PointerMoved(dbl_pos)],
        0.492,
    );
    for t_base in [0.500, 0.532] {
        let _ = run_cv(
            &mut cv,
            &mut sync,
            vec![Event::PointerButton {
                pos: dbl_pos,
                button: PointerButton::Primary,
                pressed: true,
                modifiers: Modifiers::NONE,
            }],
            t_base,
        );
        let _ = run_cv(
            &mut cv,
            &mut sync,
            vec![Event::PointerButton {
                pos: dbl_pos,
                button: PointerButton::Primary,
                pressed: false,
                modifiers: Modifiers::NONE,
            }],
            t_base + 0.016,
        );
    }
    assert_eq!(sync.jump_requested_rva, Some(0x2000_0000));
}

#[test]
fn test_bidirectional_rva_sync_and_interactive_edits() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin_path = compile_studio_fixture(dir.path());
    let base = Arc::new(BinaryIndex::open(&bin_path, &LoadOptions::default()).expect("index"));
    let db = Arc::new(BinDb::new(base.clone()));

    let caller_id = db
        .overlay()
        .resolve_target(&base, "caller_main")
        .or_else(|| db.overlay().resolve_target(&base, "_caller_main"))
        .expect("caller_main present");
    let helper_id = db
        .overlay()
        .resolve_target(&base, "helper_calc")
        .or_else(|| db.overlay().resolve_target(&base, "_helper_calc"))
        .expect("helper_calc present");

    let ctx = egui::Context::default();
    let mut app = BinStudioApp::with_context(Some(db.clone()), &ctx);
    app.sync.active_func = Some(caller_id);
    app.sync.active_rva = Some(base.functions[caller_id as usize].start_va);

    let _ = run_studio_frame(&ctx, Vec::new(), 0.0, &mut app);

    let disasm_vp = app.disasm_view.snapshot.viewport_rect;
    let decomp_vp = app.pseudocode_view.snapshot.viewport_rect;

    // 1. Click an instruction row in Disassembly -> updates active_rva.
    app.sync.active_rva = None;
    let stride = app.disasm_view.row_height() + 4.0;
    let disasm_click = Pos2::new(
        disasm_vp.left() + 40.0,
        disasm_vp.top() + 2.0 * stride + 6.0,
    );
    click_studio(&ctx, disasm_click, 0.016, &mut app);
    let rva_from_disasm = app
        .sync
        .active_rva
        .expect("clicking Disasm row must set active_rva");

    // 2. Click a C Pseudocode line with a distinct RVA -> moves active_rva back.
    let decompiled = db.decompile_function(caller_id).expect("decompile caller");
    let target_line_idx = decompiled
        .lines
        .iter()
        .enumerate()
        .skip(app.pseudocode_view.snapshot.visible_rows.start)
        .find_map(|(idx, line)| line.rva.filter(|&r| r != rva_from_disasm).map(|_| idx))
        .expect("expected a pseudocode line with distinct RVA");
    let local_row = target_line_idx - app.pseudocode_view.snapshot.visible_rows.start;
    let decomp_click = Pos2::new(
        decomp_vp.left() + 40.0,
        decomp_vp.top() + (local_row as f32) * stride + 6.0,
    );
    click_studio(&ctx, decomp_click, 0.048, &mut app);
    let rva_from_decomp = app
        .sync
        .active_rva
        .expect("clicking C Pseudocode line must set active_rva");
    assert_ne!(rva_from_decomp, rva_from_disasm);

    // 3. Double-clicking / jump request to helper_calc switches active_func + active_rva.
    let helper_rva = base.functions[helper_id as usize].start_va;
    app.sync.jump_requested_rva = Some(helper_rva);
    let _ = run_studio_frame(&ctx, Vec::new(), 0.080, &mut app);
    assert_eq!(app.sync.active_func, Some(helper_id));
    assert_eq!(app.sync.active_rva, Some(helper_rva));

    // 4. Interactive rename & comment via BinDb propagate across all 3 panels + undo/redo works.
    db.commit_batch(
        CommitAuthor::User,
        vec![
            OverlayOp::RenameFunction {
                rva: helper_rva,
                name: "user_renamed_helper".to_string(),
            },
            OverlayOp::SetComment {
                rva: helper_rva,
                text: Some("분기 검증 완료".to_string()),
                kind: binstudio_db::CommentKind::Line,
            },
        ],
    )
    .expect("commit interactive edit");
    let _ = run_studio_frame(&ctx, Vec::new(), 0.096, &mut app);
    assert!(
        app.cfg_canvas
            .snapshot
            .rendered_headers
            .iter()
            .any(|h| h.contains("user_renamed_helper"))
    );
    assert!(
        app.last_frame_pseudocode_lines
            .iter()
            .any(|l| l.contains("user_renamed_helper"))
    );
    assert!(
        app.disasm_view
            .snapshot
            .rendered_lines
            .iter()
            .any(|l| l.contains("user_renamed_helper") || l.contains("분기 검증 완료"))
    );

    db.undo().expect("undo");
    let _ = run_studio_frame(&ctx, Vec::new(), 0.112, &mut app);
    assert!(
        !app.last_frame_pseudocode_lines
            .iter()
            .any(|l| l.contains("user_renamed_helper"))
    );
}

#[test]
fn test_korean_cjk_system_fonts_and_ime_preedit_commit() {
    let samples = probe_system_fonts();
    assert!(
        samples
            .iter()
            .any(|s| s.label == "Latin Monospace" && s.font_name.is_some() && s.bytes_len > 0),
        "expected Latin Monospace font via SystemFontProvider: {samples:?}"
    );
    #[cfg(target_os = "macos")]
    assert!(
        samples
            .iter()
            .all(|s| s.font_name.is_some() && s.bytes_len > 0),
        "expected real macOS CoreText fonts for Latin + Korean + Japanese + Chinese without epaint_default_fonts: {samples:?}"
    );

    let dir = tempfile::tempdir().expect("tempdir");
    let bin_path = compile_studio_fixture(dir.path());
    let base = Arc::new(BinaryIndex::open(&bin_path, &LoadOptions::default()).expect("index"));
    let db = Arc::new(BinDb::new(base.clone()));
    let ctx = egui::Context::default();
    let mut app = BinStudioApp::with_context(Some(db.clone()), &ctx);

    let fn0_rva = base.functions[0].start_va;
    db.commit_batch(
        CommitAuthor::User,
        vec![OverlayOp::SetComment {
            rva: fn0_rva,
            text: Some("키 스케줄 초기화 / 制御フローグラフ / 密钥调度".to_string()),
            kind: binstudio_db::CommentKind::Line,
        }],
    )
    .expect("commit Korean/CJK comment");

    let _ = run_studio_frame(&ctx, Vec::new(), 0.0, &mut app);

    ctx.memory_mut(|m| m.request_focus(egui::Id::unique("korean_comment_input")));
    let _ = run_studio_frame(
        &ctx,
        vec![
            Event::Ime(ImeEvent::Preedit {
                text: "ㅎ".to_string(),
                active_range_chars: Some(0..1),
            }),
            Event::Ime(ImeEvent::Preedit {
                text: "하".to_string(),
                active_range_chars: Some(0..1),
            }),
            Event::Ime(ImeEvent::Commit("한글".to_string())),
        ],
        0.016,
        &mut app,
    );

    assert!(
        app.comment_draft.contains("한글"),
        "expected committed Korean IME text in comment_draft, got {:?}",
        app.comment_draft
    );
}

fn make_synthetic_500_block_cfg() -> FunctionCfg {
    let n = 500usize;
    let mut blocks = Vec::with_capacity(n);
    let mut edges = Vec::with_capacity(n * 2);
    // ARM64: mov x0, #0 ; cmp w0, #0 ; b.eq +0x8 (or b +0x8)
    let code_cond: [u8; 12] = [
        0x00, 0x00, 0x80, 0xd2, 0x1f, 0x00, 0x00, 0x71, 0x40, 0x00, 0x00, 0x54,
    ];
    let code_uncond: [u8; 12] = [
        0x00, 0x00, 0x80, 0xd2, 0x1f, 0x00, 0x00, 0x71, 0x02, 0x00, 0x00, 0x14,
    ];

    for id in 0..n {
        let va = 0x1000_0000 + (id as u64) * 16;
        let bytes = if id % 2 == 0 {
            &code_cond
        } else {
            &code_uncond
        };
        let insns = disassemble_slice(BinaryArch::Arm64, va, bytes, 3);
        blocks.push(CfgBlock {
            id: id as u32,
            start_va: va,
            end_va: va + 12,
            insns,
        });
    }

    for id in 0..(n - 1) {
        let u = id as u32;
        if id % 2 == 0 {
            edges.push(CfgEdge {
                from: u,
                to: (id + 1) as u32,
                kind: CfgBranchKind::True,
            });
            if id + 2 < n {
                edges.push(CfgEdge {
                    from: u,
                    to: (id + 2) as u32,
                    kind: CfgBranchKind::False,
                });
            }
        } else {
            edges.push(CfgEdge {
                from: u,
                to: (id + 1) as u32,
                kind: CfgBranchKind::Unconditional,
            });
            if id >= 5 && id % 7 == 1 {
                edges.push(CfgEdge {
                    from: u,
                    to: (id - 4) as u32,
                    kind: CfgBranchKind::True,
                });
            }
        }
    }

    FunctionCfg {
        func_id: 0,
        entry_block: 0,
        blocks,
        edges,
    }
}

/// True for virtual and software adapters, whose frame times say nothing about real
/// hardware. GitHub's hosted macOS runners expose "Apple Paravirtual device", which wgpu
/// reports as an `IntegratedGpu`, so the adapter name is checked as well as the type.
fn is_virtual_or_software_gpu(report: &binstudio_app::OffscreenGpuReport) -> bool {
    matches!(report.device_type.as_str(), "VirtualGpu" | "Cpu")
        || report
            .adapter_name
            .to_ascii_lowercase()
            .contains("paravirtual")
}

/// Holds a real GPU to the frame budget (p95 < 8.0 ms, p99 < 16.6 ms). On a virtual or
/// software GPU the frames still render, but the budget is skipped and the skip is written
/// straight to stderr, so it shows in the test output even when libtest captures output.
#[cfg(target_os = "macos")]
fn assert_frame_budget(label: &str, report: &binstudio_app::OffscreenGpuReport) {
    if is_virtual_or_software_gpu(report) {
        writeln!(
            std::io::stderr(),
            "[wgpu-offscreen] SKIPPED {label} frame budget (p95 < 8.0 ms, p99 < 16.6 ms) on virtual or software GPU \"{}\" ({} / {}); measured p95={:.3} ms, p99={:.3} ms",
            report.adapter_name,
            report.backend,
            report.device_type,
            report.p95_ms(2),
            report.p99_ms(2),
        )
        .expect("write frame budget skip notice to stderr");
        return;
    }
    assert!(
        report.p95_ms(2) < 8.0,
        "{label} p95 {:.3} ms exceeded 8.0 ms",
        report.p95_ms(2)
    );
    assert!(
        report.p99_ms(2) < 16.6,
        "{label} p99 {:.3} ms exceeded 16.6 ms",
        report.p99_ms(2)
    );
}

#[test]
fn test_frame_budget_applies_to_real_gpus_only() {
    let report = |name: &str, backend: &str, device_type: &str| binstudio_app::OffscreenGpuReport {
        adapter_name: name.to_string(),
        backend: backend.to_string(),
        device_type: device_type.to_string(),
        frame_times_ms: Vec::new(),
    };
    let skipped = [
        // GitHub's hosted macOS runners.
        report("Apple Paravirtual device", "Metal", "IntegratedGpu"),
        report("llvmpipe (LLVM 19.1.7, 256 bits)", "Vulkan", "Cpu"),
        report("VMware SVGA II Adapter", "Vulkan", "VirtualGpu"),
    ];
    for r in &skipped {
        assert!(is_virtual_or_software_gpu(r), "expected a skip for {r:?}");
    }
    let gated = [
        report("Apple M4 Max", "Metal", "IntegratedGpu"),
        report("AMD Radeon Pro 5500M", "Metal", "DiscreteGpu"),
    ];
    for r in &gated {
        assert!(
            !is_virtual_or_software_gpu(r),
            "expected the frame budget for {r:?}"
        );
    }
}

#[test]
fn test_wgpu_offscreen_metal_frame_times_and_500_block_cfg() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin_path = compile_studio_fixture(dir.path());
    let base = Arc::new(BinaryIndex::open(&bin_path, &LoadOptions::default()).expect("index"));
    let db = Arc::new(BinDb::new(base.clone()));

    // 1. Offscreen 3-panel BinStudioApp pass.
    let ctx = egui::Context::default();
    let mut app = BinStudioApp::with_context(Some(db), &ctx);
    let studio_res = run_offscreen_frames(&ctx, 1440, 900, 1.0, 24, |i| {
        ctx.run_ui(raw_frame_input(Vec::new(), i as f64 * 0.016), |ui| {
            app.render_ui(ui);
        })
    });

    match studio_res {
        Ok(report) => {
            eprintln!(
                "[wgpu-offscreen] 3-panel studio ({} / {} / {}): p50={:.3} ms, p95={:.3} ms, p99={:.3} ms, max={:.3} ms",
                report.adapter_name,
                report.backend,
                report.device_type,
                report.p50_ms(2),
                report.p95_ms(2),
                report.p99_ms(2),
                report.max_ms(2),
            );
            #[cfg(target_os = "macos")]
            {
                assert!(
                    report.backend.contains("Metal"),
                    "expected Metal backend on macOS, got {:?}",
                    report
                );
                assert_frame_budget("3-panel studio", &report);
            }
        }
        Err(GpuProbeError::NoAdapter(reason)) => {
            #[cfg(target_os = "macos")]
            panic!("Metal adapter must be available on macOS: {reason}");
            #[cfg(not(target_os = "macos"))]
            {
                eprintln!(
                    "[wgpu-offscreen] skipped on headless runner without GPU adapter: {reason}"
                );
                return;
            }
        }
        Err(err) => panic!("wgpu offscreen failed unexpectedly: {err}"),
    }

    // 2. 500-block CFG offscreen render across Overview, CompactHeaders, and FullText.
    let cfg_500 = make_synthetic_500_block_cfg();
    let snap = OverlaySnapshot::default();
    for (tier, zoom) in [
        ("Overview", 0.18_f32),
        ("CompactHeaders", 0.40_f32),
        ("FullText", 0.90_f32),
    ] {
        let cfg_ctx = egui::Context::default();
        install_system_fonts(&cfg_ctx);
        let mut canvas = CfgCanvas::new();
        let mut sync = SelectionSync::default();
        canvas.forced_zoom_override = Some(zoom);

        // Warm up CFG layout & block galley cache once before timed frames.
        let mut warm = cfg_ctx.run_ui(raw_frame_input(Vec::new(), 0.0), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                canvas.show_cfg(ui, &base, &snap, &cfg_500, &mut sync);
            });
        });
        warm.textures_delta.clear();

        let report = run_offscreen_frames(&cfg_ctx, 1440, 900, 1.0, 24, |i| {
            canvas.forced_pan_offset = vec2(((i % 8) as f32) * 28.0, (i as f32) * 22.0);
            cfg_ctx.run_ui(raw_frame_input(Vec::new(), (i + 1) as f64 * 0.016), |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    canvas.show_cfg(ui, &base, &snap, &cfg_500, &mut sync);
                });
            })
        })
        .expect("500-block CFG offscreen pass");

        eprintln!(
            "[wgpu-offscreen] 500-block {tier} (vis={}/{} blocks): p50={:.3} ms, p95={:.3} ms, p99={:.3} ms, max={:.3} ms",
            canvas.snapshot.visible_blocks,
            canvas.snapshot.total_blocks,
            report.p50_ms(2),
            report.p95_ms(2),
            report.p99_ms(2),
            report.max_ms(2),
        );

        #[cfg(target_os = "macos")]
        assert_frame_budget(&format!("500-block {tier}"), &report);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_embedded_mcp_session_file_0600_cleanup_and_two_frame_three_panel_sync() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin_path = compile_studio_fixture(dir.path());
    let wal_path = dir.path().join("studio_live.bst");
    let sessions_dir = dir.path().join("sessions");

    let base = Arc::new(BinaryIndex::open(&bin_path, &LoadOptions::default()).expect("index"));
    let db = Arc::new(BinDb::open_with_wal(base.clone(), &wal_path, false).expect("open BinDb"));

    let caller_id = db
        .overlay()
        .resolve_target(&base, "caller_main")
        .or_else(|| db.overlay().resolve_target(&base, "_caller_main"))
        .expect("caller_main present");
    let helper_id = db
        .overlay()
        .resolve_target(&base, "helper_calc")
        .or_else(|| db.overlay().resolve_target(&base, "_helper_calc"))
        .expect("helper_calc present");

    let caller_rva = base.functions[caller_id as usize].start_va;
    let helper_rva = base.functions[helper_id as usize].start_va;

    let ctx = egui::Context::default();
    let mut app = BinStudioApp::with_context(Some(db.clone()), &ctx);
    app.sync.active_func = Some(caller_id);
    app.sync.active_rva = Some(caller_rva);

    // Start live embedded MCP session + verify discovery file & 0600 permissions.
    let session = EmbeddedMcpSession::start(db.clone(), &bin_path, Some(sessions_dir.clone()))
        .await
        .expect("start embedded MCP session");
    let addr = session.addr().expect("bound addr");
    let token = session.bearer_token().to_string();
    let session_file = session.session_file_path().to_path_buf();
    assert!(session_file.exists(), "expected session discovery file");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&session_file)
            .expect("session metadata")
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "expected 0600 permissions on session file, got {:o}",
            mode & 0o777
        );
    }

    let parsed: Value =
        serde_json::from_str(&std::fs::read_to_string(&session_file).expect("read session file"))
            .expect("parse session JSON");
    assert_eq!(parsed["pid"], std::process::id());
    assert_eq!(parsed["binary_sha256"], base.sha256_hex());
    assert_eq!(parsed["mcp_url"], session.endpoint_url());
    assert_eq!(parsed["bearer_token"], token);

    // Baseline settle frames at 60fps dt; verify idle UI stops requesting repaints (zero polling).
    for frame_i in 0..35 {
        let _ = run_studio_frame(&ctx, Vec::new(), (frame_i as f64) * 0.016, &mut app);
    }
    assert!(
        !ctx.has_requested_repaint(),
        "idle studio UI must not spin-repaint; causes={:?}",
        ctx.repaint_causes()
    );

    // Unauthorized call must be rejected with 401.
    let unauth_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {}
    });
    let (status_401, _) =
        tokio::task::spawn_blocking(move || post_mcp_http1(addr, None, &unauth_req))
            .await
            .expect("http join");
    assert_eq!(status_401, 401);

    let before_repaints = app.repaint_notifications.load(Ordering::SeqCst);

    // Call rename_function, set_comment, and apply_patch_plan over live HTTP /mcp.
    let tok_a = token.clone();
    let (st1, body1) = tokio::task::spawn_blocking(move || {
        post_mcp_http1(
            addr,
            Some(&tok_a),
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "rename_function",
                    "arguments": {
                        "rva": format!("{helper_rva:#x}"),
                        "new_name": "aes_gcm_ghash_core"
                    }
                }
            }),
        )
    })
    .await
    .unwrap();
    assert_eq!(st1, 200, "rename_function resp: {body1}");

    let tok_b = token.clone();
    let (st2, body2) = tokio::task::spawn_blocking(move || {
        post_mcp_http1(
            addr,
            Some(&tok_b),
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "set_comment",
                    "arguments": {
                        "rva": format!("{caller_rva:#x}"),
                        "text": "태그 검증 및 키 스케줄 초기화",
                        "kind": "line"
                    }
                }
            }),
        )
    })
    .await
    .unwrap();
    assert_eq!(st2, 200, "set_comment resp: {body2}");

    let mut stub_ops = vec![json!({
        "op": "rename_function",
        "rva": format!("{caller_rva:#x}"),
        "new_name": "tls_decrypt_record"
    })];
    let mut stub_idx = 0usize;
    for (idx, rec) in base.functions.iter().enumerate() {
        let name = base.display_function_name(idx as u32);
        if name.contains("stub_fn_") && stub_idx < 5 {
            stub_ops.push(json!({
                "op": "rename_function",
                "rva": format!("{:#x}", rec.start_va),
                "new_name": format!("crypto_lane_{stub_idx:02}")
            }));
            stub_idx += 1;
        }
    }
    let tok_c = token.clone();
    let (st3, body3) = tokio::task::spawn_blocking(move || {
        post_mcp_http1(
            addr,
            Some(&tok_c),
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "apply_patch_plan",
                    "arguments": { "operations": stub_ops }
                }
            }),
        )
    })
    .await
    .unwrap();
    assert_eq!(st3, 200, "apply_patch_plan resp: {body3}");

    // Repaint hook must have fired immediately for all 3 transactions.
    let after_repaints = app.repaint_notifications.load(Ordering::SeqCst);
    assert_eq!(after_repaints - before_repaints, 3);
    assert!(ctx.has_requested_repaint());

    // Render 1 frame (<= 2 frames target) and verify ALL 3 panels + sidebar reflect every mutation.
    let _ = run_studio_frame(&ctx, Vec::new(), 0.032, &mut app);
    assert_eq!(app.last_seen_rev, 3);

    assert!(
        app.last_frame_sidebar_names
            .iter()
            .any(|n| n == "tls_decrypt_record"),
        "sidebar missing renamed caller: {:?}",
        app.last_frame_sidebar_names
    );
    assert!(
        app.last_frame_sidebar_names
            .iter()
            .any(|n| n == "aes_gcm_ghash_core"),
        "sidebar missing renamed callee: {:?}",
        app.last_frame_sidebar_names
    );

    assert!(
        app.cfg_canvas
            .snapshot
            .rendered_headers
            .iter()
            .any(|h| h.contains("tls_decrypt_record")),
        "CFG missing renamed function header: {:?}",
        app.cfg_canvas.snapshot.rendered_headers
    );
    assert!(
        app.cfg_canvas
            .snapshot
            .rendered_comments
            .iter()
            .any(|c| c.contains("태그 검증 및 키 스케줄 초기화")),
        "CFG missing Korean comment: {:?}",
        app.cfg_canvas.snapshot.rendered_comments
    );

    let disasm_joined = app.disasm_view.snapshot.rendered_lines.join("\n");
    assert!(
        disasm_joined.contains("tls_decrypt_record"),
        "Disasm missing renamed function:\n{disasm_joined}"
    );
    assert!(
        disasm_joined.contains("aes_gcm_ghash_core"),
        "Disasm missing renamed callee:\n{disasm_joined}"
    );
    assert!(
        disasm_joined.contains("태그 검증 및 키 스케줄 초기화"),
        "Disasm missing Korean comment:\n{disasm_joined}"
    );

    let c_joined = app.last_frame_pseudocode_lines.join("\n");
    assert!(
        c_joined.contains("tls_decrypt_record"),
        "C Pseudocode missing renamed function:\n{c_joined}"
    );
    assert!(
        c_joined.contains("aes_gcm_ghash_core("),
        "C Pseudocode missing renamed callee:\n{c_joined}"
    );
    assert!(
        c_joined.contains("태그 검증 및 키 스케줄 초기화"),
        "C Pseudocode missing Korean comment:\n{c_joined}"
    );

    // Shutdown deletes discovery file cleanly.
    session.shutdown().await.expect("shutdown session");
    assert!(
        !session_file.exists(),
        "session file should be removed on shutdown"
    );

    // Also verify Drop removes the session file when shutdown() is not called explicitly.
    {
        let temp_session = EmbeddedMcpSession::start(db.clone(), &bin_path, Some(sessions_dir))
            .await
            .expect("start drop-test session");
        assert!(temp_session.session_file_path().exists());
    }
    assert!(
        !session_file.exists(),
        "session file must be removed when EmbeddedMcpSession is dropped"
    );
}
