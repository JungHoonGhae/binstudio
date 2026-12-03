use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use egui::{Event, ImeEvent, Modifiers, PointerButton, Pos2, RawInput, Rect, pos2, vec2};
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::net::TcpStream;

use hexveil_spike_db::HexDb;
use hexveil_spike_db::synth::{format_disasm_row_text, make_demo_binary_index};
use hexveil_spike_mcp::start_streamable_http_server;
use hexveil_spike_ui::{
    CodeSelection, DocPos, HexveilStudioApp, install_system_fonts, probe_system_fonts,
    run_metal_offscreen_frames,
};

fn raw_frame_input(events: Vec<Event>, time_s: f64) -> RawInput {
    RawInput {
        screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(1440.0, 900.0))),
        time: Some(time_s),
        events,
        ..Default::default()
    }
}

fn run_frame_discard_textures(
    ctx: &egui::Context,
    events: Vec<Event>,
    time_s: f64,
    app: &mut HexveilStudioApp,
) -> egui::FullOutput {
    let mut out = ctx.run_ui(raw_frame_input(events, time_s), |ui| {
        app.render_ui(ui);
    });
    out.textures_delta.clear();
    out
}

async fn post_mcp(addr: SocketAddr, token: Option<&str>, payload: Value) -> (StatusCode, String) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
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
    let req = builder.body(Full::new(Bytes::from(body))).unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).to_string())
}

#[test]
fn test_code_view_one_million_lines_drag_selection_copy_and_rva_sync() {
    let base = make_demo_binary_index(32, 1_000_000);
    let db = Arc::new(HexDb::new(base.clone()));
    let ctx = egui::Context::default();
    let mut app = HexveilStudioApp::new(db.clone(), &ctx);

    // 1. Frame 0: initial layout & 1M-line scroll window check.
    let _ = run_frame_discard_textures(&ctx, Vec::new(), 0.0, &mut app);
    assert!(
        !app.disasm_view.snapshot.visible_rows.is_empty(),
        "disassembly viewport should render visible rows"
    );

    // 2. Scroll far down into the 1,000,000-line stream (row 750,000, then row 999,900).
    app.disasm_view.scroll_to_row = Some(750_000);
    let _ = run_frame_discard_textures(&ctx, Vec::new(), 0.016, &mut app);
    assert!(
        app.disasm_view.snapshot.visible_rows.start >= 749_950
            && app.disasm_view.snapshot.visible_rows.end <= 750_100,
        "expected virtualized scroll near 750k, got {:?}",
        app.disasm_view.snapshot.visible_rows
    );

    app.disasm_view.scroll_to_row = Some(999_900);
    let _ = run_frame_discard_textures(&ctx, Vec::new(), 0.024, &mut app);
    assert!(
        app.disasm_view.snapshot.visible_rows.end >= 999_900,
        "expected virtualized scroll at end of 1M lines, got {:?}",
        app.disasm_view.snapshot.visible_rows
    );

    // 3. Multi-row drag selection spanning scrolled-off rows + real pointer drag + Event::Copy.
    app.disasm_view.selection = CodeSelection {
        anchor: Some(DocPos {
            row: 0,
            char_col: 0,
        }),
        focus: Some(DocPos {
            row: 750_002,
            char_col: 18,
        }),
    };
    let extracted_full = app
        .disasm_view
        .selection
        .extract_text(base.total_disasm_lines, |r| {
            let snap = db.overlay();
            let row = hexveil_spike_db::synth::format_disasm_row(&base, &snap, r);
            format_disasm_row_text(&row)
        });
    assert!(extracted_full.is_some());

    // Scroll back to top and perform real pointer press -> drag across rows 1..=4 -> release -> Copy.
    app.disasm_view.selection.clear();
    app.disasm_view.scroll_to_row = Some(0);
    let _ = run_frame_discard_textures(&ctx, Vec::new(), 0.032, &mut app);

    let disasm_rect = app
        .tree
        .tiles
        .iter()
        .filter_map(|(id, t)| match t {
            egui_tiles::Tile::Pane(hexveil_spike_ui::StudioPane::Disassembly) => {
                app.tree.tiles.rect(*id)
            }
            _ => None,
        })
        .next()
        .expect("Disassembly tile rect");

    let stride = app.disasm_view.row_height() + 4.0;
    let p_start = Pos2::new(disasm_rect.left() + 18.0, disasm_rect.top() + 30.0 + 1.0 * stride);
    let p_end = Pos2::new(disasm_rect.left() + 260.0, disasm_rect.top() + 30.0 + 4.0 * stride);

    let _ = run_frame_discard_textures(
        &ctx,
        vec![
            Event::PointerMoved(p_start),
            Event::PointerButton {
                pos: p_start,
                button: PointerButton::Primary,
                pressed: true,
                modifiers: Modifiers::NONE,
            },
        ],
        0.040,
        &mut app,
    );
    let _ = run_frame_discard_textures(
        &ctx,
        vec![Event::PointerMoved(p_end)],
        0.048,
        &mut app,
    );
    let _ = run_frame_discard_textures(
        &ctx,
        vec![Event::PointerButton {
            pos: p_end,
            button: PointerButton::Primary,
            pressed: false,
            modifiers: Modifiers::NONE,
        }],
        0.056,
        &mut app,
    );

    let (sel_start, sel_end) = app
        .disasm_view
        .selection
        .normalized()
        .expect("pointer drag must produce non-empty multi-row selection");
    assert!(
        sel_end.row > sel_start.row,
        "expected multi-row pointer drag selection, got {sel_start:?}..{sel_end:?}"
    );

    let out = run_frame_discard_textures(&ctx, vec![Event::Copy], 0.064, &mut app);
    let copied = app
        .disasm_view
        .snapshot
        .last_copied
        .clone()
        .expect("Event::Copy must populate last_copied text");
    assert!(copied.lines().count() >= 2);
    assert!(out.platform_output.commands.iter().any(|cmd| {
        matches!(cmd, egui::OutputCommand::CopyText(txt) if txt == &copied)
    }));

    // 4. Bidirectional RVA sync: clicking Disassembly updates active_rva; clicking C Pseudocode updates it back.
    app.sync.active_rva = None;
    let click_pos = Pos2::new(disasm_rect.left() + 40.0, disasm_rect.top() + 30.0 + 3.0 * stride);
    let _ = run_frame_discard_textures(
        &ctx,
        vec![
            Event::PointerMoved(click_pos),
            Event::PointerButton {
                pos: click_pos,
                button: PointerButton::Primary,
                pressed: true,
                modifiers: Modifiers::NONE,
            },
        ],
        0.072,
        &mut app,
    );
    let _ = run_frame_discard_textures(
        &ctx,
        vec![Event::PointerButton {
            pos: click_pos,
            button: PointerButton::Primary,
            pressed: false,
            modifiers: Modifiers::NONE,
        }],
        0.080,
        &mut app,
    );
    let disasm_clicked_rva = app
        .sync
        .active_rva
        .expect("clicking Disassembly row must set active_rva");
    assert!(
        disasm_clicked_rva >= base.functions[0].rva && disasm_clicked_rva < base.functions[1].rva,
        "unexpected RVA from Disassembly click: {disasm_clicked_rva:#x}"
    );

    // Now click a different line in C Pseudocode and confirm active_rva updates from Pseudocode -> Disasm/CFG.
    let pseudo_rect = app
        .tree
        .tiles
        .iter()
        .filter_map(|(id, t)| match t {
            egui_tiles::Tile::Pane(hexveil_spike_ui::StudioPane::Pseudocode) => {
                app.tree.tiles.rect(*id)
            }
            _ => None,
        })
        .next()
        .expect("Pseudocode tile rect");
    let pseudo_click = Pos2::new(pseudo_rect.left() + 40.0, pseudo_rect.top() + 30.0 + 8.0 * stride);
    let _ = run_frame_discard_textures(
        &ctx,
        vec![
            Event::PointerMoved(pseudo_click),
            Event::PointerButton {
                pos: pseudo_click,
                button: PointerButton::Primary,
                pressed: true,
                modifiers: Modifiers::NONE,
            },
        ],
        0.088,
        &mut app,
    );
    let _ = run_frame_discard_textures(
        &ctx,
        vec![Event::PointerButton {
            pos: pseudo_click,
            button: PointerButton::Primary,
            pressed: false,
            modifiers: Modifiers::NONE,
        }],
        0.096,
        &mut app,
    );
    let pseudo_clicked_rva = app
        .sync
        .active_rva
        .expect("clicking C Pseudocode row must set active_rva");
    assert_ne!(
        pseudo_clicked_rva, disasm_clicked_rva,
        "bidirectional click in C Pseudocode must move shared active_rva"
    );
}

#[test]
fn test_korean_cjk_rendering_and_ime_preedit_no_crash() {
    let samples = probe_system_fonts();
    assert!(
        samples.iter().all(|s| s.font_name.is_some() && s.bytes_len > 0),
        "expected real OS fonts discovered via fontique without default_fonts: {samples:?}"
    );

    let base = make_demo_binary_index(8, 10_000);
    let db = Arc::new(HexDb::new(base.clone()));
    let ctx = egui::Context::default();
    install_system_fonts(&ctx);
    let mut app = HexveilStudioApp::new(db.clone(), &ctx);

    // Seed Korean + Japanese + Chinese text in overlay and verify rendering & IME events.
    db.commit_batch(
        hexveil_spike_db::ChangeAuthor::User,
        vec![hexveil_spike_db::OverlayOp::SetComment {
            rva: base.functions[0].rva + 0x24,
            text: Some("키 스케줄 초기화 / 制御フローグラフ / 密钥调度".into()),
            kind: hexveil_spike_db::CommentKind::Line,
        }],
    )
    .unwrap();

    // First frame draws everything including Korean/CJK glyphs
    let _ = run_frame_discard_textures(&ctx, Vec::new(), 0.0, &mut app);

    // Focus the Korean comment TextEdit and send IME Preedit + Commit events.
    ctx.memory_mut(|m| m.request_focus(egui::Id::unique("korean_comment_input")));
    let _ = run_frame_discard_textures(
        &ctx,
        vec![
            Event::Ime(ImeEvent::Preedit {
                text: "ㅎ".into(),
                active_range_chars: Some(0..1),
            }),
            Event::Ime(ImeEvent::Preedit {
                text: "하".into(),
                active_range_chars: Some(0..1),
            }),
            Event::Ime(ImeEvent::Commit("한글".into())),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_live_mcp_streamable_http_to_three_panels_sync_within_two_frames() {
    let dir = tempfile::tempdir().unwrap();
    let wal_path = dir.path().join("studio_live.hxv");
    let base = make_demo_binary_index(32, 100_000);
    let db = Arc::new(HexDb::open_with_wal(base.clone(), &wal_path, false).unwrap());

    let ctx = egui::Context::default();
    let mut app = HexveilStudioApp::new(db.clone(), &ctx);

    let token = "live-sync-bearer-token";
    let server = start_streamable_http_server(db.clone(), token)
        .await
        .unwrap();
    let addr = server.addr;

    // Render baseline frame 0
    let _ = run_frame_discard_textures(&ctx, Vec::new(), 0.0, &mut app);
    assert_eq!(app.last_seen_rev, 0);
    assert!(!app.last_frame_sidebar_names.iter().any(|n| n == "aes_gcm_decrypt_block"));

    // 1. Unauthorized call must fail with 401 and leave UI unchanged.
    let (unauth_status, _) = post_mcp(
        addr,
        None,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(unauth_status, StatusCode::UNAUTHORIZED);

    let before_repaints = app.repaint_notifications.load(Ordering::SeqCst);
    let fn0_rva = base.functions[0].rva;

    // 2. Call rename_function + set_comment + 20-op atomic apply_patch_plan over live Streamable HTTP.
    let (s1, _) = post_mcp(
        addr,
        Some(token),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "rename_function",
                "arguments": {
                    "rva": format!("{fn0_rva:#x}"),
                    "new_name": "aes_gcm_decrypt_block"
                }
            }
        }),
    )
    .await;
    assert_eq!(s1, StatusCode::OK);

    let (s2, _) = post_mcp(
        addr,
        Some(token),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "set_comment",
                "arguments": {
                    "rva": format!("{:#x}", fn0_rva + 0x24),
                    "comment": "태그 검증 및 키 스케줄 초기화",
                    "kind": "line"
                }
            }
        }),
    )
    .await;
    assert_eq!(s2, StatusCode::OK);

    let mut twenty_ops = Vec::with_capacity(20);
    for i in 0..20usize {
        let f_rva = base.functions[1 + i].rva;
        twenty_ops.push(json!({
            "op": "rename_function",
            "rva": format!("{f_rva:#x}"),
            "new_name": if i == 0 {
                "gf128_ghash_mul".to_string()
            } else {
                format!("crypto_helper_{i:02}")
            }
        }));
    }
    let (s3, _) = post_mcp(
        addr,
        Some(token),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "apply_patch_plan",
                "arguments": { "operations": twenty_ops }
            }
        }),
    )
    .await;
    assert_eq!(s3, StatusCode::OK);

    // Repaint notifications fired immediately on each commit (3 total).
    let after_repaints = app.repaint_notifications.load(Ordering::SeqCst);
    assert_eq!(after_repaints - before_repaints, 3);

    // 3. Render <= 2 egui frames (actually 1 frame!) and verify ALL 3 panels + sidebar updated.
    let _ = run_frame_discard_textures(&ctx, Vec::new(), 0.016, &mut app);

    assert_eq!(app.last_seen_rev, 3);
    assert!(
        app.last_frame_sidebar_names
            .iter()
            .any(|n| n == "aes_gcm_decrypt_block")
    );
    assert!(
        app.last_frame_sidebar_names
            .iter()
            .any(|n| n == "crypto_helper_19")
    );

    // CFG Graph panel reflected new function name + Korean comment:
    assert!(
        app.cfg_canvas
            .snapshot
            .rendered_headers
            .iter()
            .any(|h| h.contains("aes_gcm_decrypt_block")),
        "CFG headers did not reflect rename: {:?}",
        app.cfg_canvas.snapshot.rendered_headers
    );
    assert!(
        app.cfg_canvas
            .snapshot
            .rendered_comments
            .iter()
            .any(|c| c.contains("태그 검증 및 키 스케줄 초기화")),
        "CFG comments did not reflect set_comment: {:?}",
        app.cfg_canvas.snapshot.rendered_comments
    );

    // Disassembly panel reflected new function name, renamed callee, and Korean comment:
    let disasm_joined = app.disasm_view.snapshot.rendered_lines.join("\n");
    assert!(
        disasm_joined.contains("aes_gcm_decrypt_block"),
        "Disassembly missing renamed fn:\n{disasm_joined}"
    );
    assert!(
        disasm_joined.contains("gf128_ghash_mul"),
        "Disassembly missing renamed callee:\n{disasm_joined}"
    );
    assert!(
        disasm_joined.contains("태그 검증 및 키 스케줄 초기화"),
        "Disassembly missing Korean comment:\n{disasm_joined}"
    );

    // C Pseudocode panel reflected new function name, renamed callee, and Korean comment:
    let c_joined = app.last_frame_pseudocode_lines.join("\n");
    assert!(c_joined.contains("aes_gcm_decrypt_block"));
    assert!(c_joined.contains("gf128_ghash_mul("));
    assert!(c_joined.contains("태그 검증 및 키 스케줄 초기화"));

    server.shutdown().await;

    // Verify `.hxv` WAL reloads identically from disk.
    let reloaded = HexDb::open_with_wal(base.clone(), &wal_path, false).unwrap();
    assert_eq!(reloaded.overlay().revision, 3);
    assert_eq!(
        reloaded.overlay().func_name(&base.functions[0]),
        "aes_gcm_decrypt_block"
    );
    assert_eq!(
        reloaded.overlay().func_name(&base.functions[20]),
        "crypto_helper_19"
    );
}

#[test]
fn test_wgpu_metal_offscreen_smoke() {
    let base = make_demo_binary_index(8, 10_000);
    let db = Arc::new(HexDb::new(base));
    let ctx = egui::Context::default();
    let mut app = HexveilStudioApp::new(db, &ctx);

    let report = run_metal_offscreen_frames(&ctx, 1280, 720, 1.0, 3, |i| {
        ctx.run_ui(raw_frame_input(Vec::new(), i as f64 * 0.016), |ui| {
            app.render_ui(ui);
        })
    })
    .expect("expected wgpu Metal offscreen pass to succeed");

    assert_eq!(report.frame_times_ms.len(), 3);
    assert!(
        report.backend.contains("Metal") || !report.adapter_name.is_empty(),
        "unexpected adapter report: {report:?}"
    );
}
