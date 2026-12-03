//! CLI entrypoint for `hexveil-spike-ui`:
//! - `bench`: runs all quantitative CFG layout, 3-LOD Metal offscreen, 1M-line CodeView,
//!   Korean/CJK font discovery, and live MCP-to-UI latency benchmarks.
//! - `gui` (default): launches the live native `eframe 0.38` + `wgpu 30` window with an
//!   embedded `rmcp 3.12.1` Streamable HTTP MCP server.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use egui::{RawInput, Rect, pos2, vec2};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use hexveil_spike_cfg_layout::{
    CfgGraphInput, EdgeKind, LayoutBlockInput, LayoutConfig, LayoutEdgeInput, Size2, layout_cfg,
};
use hexveil_spike_db::synth::{
    make_demo_binary_index, make_stress_cfg_function, make_wide_stress_cfg_function,
};
use hexveil_spike_db::{BinaryIndex, BranchKind, HexDb, OverlaySnapshot};
use hexveil_spike_mcp::start_streamable_http_server;
use hexveil_spike_ui::{
    CfgCanvas, HexveilStudioApp, SelectionSync, install_system_fonts, probe_system_fonts,
    run_metal_offscreen_frames,
};

fn main() {
    let arg = std::env::args().nth(1).unwrap_or_else(|| "gui".to_string());
    if arg == "bench" {
        run_benchmarks();
    } else if arg == "gui" {
        if let Err(err) = run_gui() {
            eprintln!("GUI error: {err}");
            std::process::exit(1);
        }
    } else {
        eprintln!("Usage: hexveil-spike-ui [gui|bench]");
        std::process::exit(2);
    }
}

fn run_gui() -> eframe::Result {
    let base = make_demo_binary_index(64, 1_000_000);
    let wal_path = std::env::temp_dir().join("hexveil_ui_mcp_spike_live.hxv");
    let db = Arc::new(
        HexDb::open_with_wal(base, &wal_path, true).expect("failed to open spike WAL"),
    );

    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    let token = "hexveil-dev-token";
    let handle = rt
        .block_on(start_streamable_http_server(db.clone(), token))
        .expect("failed to start live MCP server");
    let endpoint = handle.endpoint_url.clone();
    println!("hexveil-spike-ui MCP listening at {endpoint} (Bearer {token})");

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1440.0, 900.0])
            .with_title("hexveil — UI & Live MCP Spike"),
        ..Default::default()
    };

    let res = eframe::run_native(
        "hexveil-spike-ui",
        native_options,
        Box::new(move |cc| {
            let mut app = HexveilStudioApp::new(db, &cc.egui_ctx);
            app.mcp_endpoint_label = Some(endpoint);
            Ok(Box::new(app))
        }),
    );

    rt.block_on(handle.shutdown());
    res
}

fn percentile(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn stats_summary(samples: &mut [f64]) -> (f64, f64, f64, f64) {
    samples.sort_by(f64::total_cmp);
    (
        percentile(samples, 0.50),
        percentile(samples, 0.95),
        percentile(samples, 0.99),
        samples.last().copied().unwrap_or(0.0),
    )
}

fn make_raw_input(w: f32, h: f32, t: f64) -> RawInput {
    RawInput {
        screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(w, h))),
        time: Some(t),
        ..Default::default()
    }
}

fn run_benchmarks() {
    println!("=== hexveil Prototype #6 Release Benchmarks ===");

    // 1. System Font Probe (zero epaint_default_fonts)
    println!("\n[1] System Font Probe (fontique, default_fonts=false):");
    let font_samples = probe_system_fonts();
    for s in &font_samples {
        println!(
            "  - {:<16} char='{}' ({}) -> {:?} ({} bytes)",
            s.label, s.sample_char, s.family, s.font_name, s.bytes_len
        );
    }

    // 2. Pure-Rust 5-Stage Orthogonal CFG Layout Benchmarks (500 & 1,000 blocks, tall + wide)
    println!("\n[2] Pure-Rust CFG Layout Benchmarks (20 runs, 3 warmups):");
    let cfg_cases = [
        ("500-block tall", make_stress_cfg_function(500)),
        ("1000-block tall", make_stress_cfg_function(1_000)),
        ("500-block wide", make_wide_stress_cfg_function(500)),
        ("1000-block wide", make_wide_stress_cfg_function(1_000)),
    ];
    for (case_label, func) in &cfg_cases {
        let graph = CfgGraphInput {
            entry_block: 0,
            blocks: func
                .blocks
                .iter()
                .map(|b| LayoutBlockInput {
                    id: b.id,
                    size: Size2::new(240.0, 28.0 + b.insns.len() as f32 * 16.5),
                })
                .collect(),
            edges: func
                .edges
                .iter()
                .map(|e| LayoutEdgeInput {
                    from: e.from,
                    to: e.to,
                    kind: match e.kind {
                        BranchKind::Unconditional => EdgeKind::Unconditional,
                        BranchKind::True => EdgeKind::TrueBranch,
                        BranchKind::False => EdgeKind::FalseBranch,
                    },
                })
                .collect(),
        };
        let cfg = LayoutConfig::default();

        for _ in 0..3 {
            let _ = layout_cfg(&graph, &cfg).unwrap();
        }
        let mut times_ms = Vec::with_capacity(20);
        let mut last_res = None;
        for _ in 0..20 {
            let t0 = Instant::now();
            let res = layout_cfg(&graph, &cfg).unwrap();
            times_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
            last_res = Some(res);
        }
        let (p50, p95, p99, max) = stats_summary(&mut times_ms);
        let res = last_res.unwrap();
        println!(
            "  - {case_label} ({} blocks / {} edges, layers={}, dummies={}): median={p50:.3} ms, p95={p95:.3} ms, p99={p99:.3} ms, max={max:.3} ms",
            func.blocks.len(),
            graph.edges.len(),
            res.layer_count,
            res.dummy_count
        );
        println!(
            "    stages (last run us): cycle={}, layer={}, cross={}, place={}, route={}, total={}",
            res.stage_timings_us.cycle_removal_us,
            res.stage_timings_us.layering_us,
            res.stage_timings_us.crossing_us,
            res.stage_timings_us.placement_us,
            res.stage_timings_us.routing_us,
            res.stage_timings_us.total_us
        );
    }

    // 3. 3-Tier LOD Pan/Zoom Benchmarks (CPU tessellation + real Metal wgpu offscreen)
    println!("\n[3] CFG 3-LOD Pan/Zoom Frame Times (1440x900, 60 frames/tier):");
    let base: Arc<BinaryIndex> = make_demo_binary_index(32, 1_000_000);
    let snap = OverlaySnapshot::default();
    let stress_500 = &cfg_cases[0].1;
    let stress_1000 = &cfg_cases[1].1;
    let wide_500 = &cfg_cases[2].1;
    let wide_1000 = &cfg_cases[3].1;

    for (label, func) in [
        ("500-tall", stress_500),
        ("1000-tall", stress_1000),
        ("500-wide", wide_500),
        ("1000-wide", wide_1000),
    ] {
        for (tier_name, zoom) in [("Overview", 0.18f32), ("HeadersOnly", 0.40), ("FullText", 0.90)] {
            let ctx = egui::Context::default();
            install_system_fonts(&ctx);
            let mut canvas = CfgCanvas::new();
            let mut sync = SelectionSync::default();
            canvas.forced_zoom_override = Some(zoom);

            // Warm up 2 frames (includes SystemFontProvider first-frame font load & CFG cache build)
            for i in 0..2 {
                let mut out = ctx.run_ui(make_raw_input(1440.0, 900.0, i as f64 * 0.016), |ui| {
                    egui::CentralPanel::default().show(ui, |ui| {
                        canvas.show_function(ui, &base, &snap, func, &mut sync);
                    });
                });
                out.textures_delta.clear();
                let _ = ctx.tessellate(out.shapes, out.pixels_per_point);
            }

            let mut cpu_ms = Vec::with_capacity(60);
            for i in 0..60 {
                canvas.forced_pan_offset =
                    vec2(((i % 15) as f32 - 7.0) * 35.0, (i as f32) * 28.0);
                let t0 = Instant::now();
                let mut out = ctx.run_ui(
                    make_raw_input(1440.0, 900.0, (i + 2) as f64 * 0.016),
                    |ui| {
                        egui::CentralPanel::default().show(ui, |ui| {
                            canvas.show_function(ui, &base, &snap, func, &mut sync);
                        });
                    },
                );
                out.textures_delta.clear();
                let _prims = ctx.tessellate(out.shapes, out.pixels_per_point);
                cpu_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
            }
            let (p50, p95, p99, max) = stats_summary(&mut cpu_ms);
            println!(
                "  - {label} {tier_name} (zoom={zoom:.2}, vis={}/{} blocks): CPU+tess p50={p50:.3} ms, p95={p95:.3} ms, p99={p99:.3} ms, max={max:.3} ms",
                canvas.snapshot.visible_blocks, canvas.snapshot.total_blocks
            );
        }
    }

    // Real wgpu 30.0.2 Metal offscreen full pass on 500-wide & 1000-wide FullText + Overview
    println!("\n[4] Real wgpu 30.0.2 Metal Offscreen Render Pass (1440x900, FullText zoom=0.90 & Wide Overview zoom=0.18):");
    for (label, zoom, func) in [
        ("500-tall-FullText", 0.90f32, stress_500),
        ("1000-tall-FullText", 0.90, stress_1000),
        ("500-wide-Overview", 0.18, wide_500),
        ("1000-wide-Overview", 0.18, wide_1000),
        ("1000-wide-FullText", 0.90, wide_1000),
    ] {
        let ctx = egui::Context::default();
        install_system_fonts(&ctx);
        let mut canvas = CfgCanvas::new();
        let mut sync = SelectionSync::default();
        canvas.forced_zoom_override = Some(zoom);

        // Warm up fonts & layout
        for i in 0..2 {
            let mut out = ctx.run_ui(make_raw_input(1440.0, 900.0, i as f64 * 0.016), |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    canvas.show_function(ui, &base, &snap, func, &mut sync);
                });
            });
            out.textures_delta.clear();
        }

        let mut frame_idx = 0usize;
        let report = run_metal_offscreen_frames(&ctx, 1440, 900, 1.0, 62, |_i| {
            frame_idx += 1;
            canvas.forced_pan_offset =
                vec2(((frame_idx % 12) as f32) * 30.0, (frame_idx as f32) * 24.0);
            ctx.run_ui(
                make_raw_input(1440.0, 900.0, (frame_idx + 2) as f64 * 0.016),
                |ui| {
                    egui::CentralPanel::default().show(ui, |ui| {
                        canvas.show_function(ui, &base, &snap, func, &mut sync);
                    });
                },
            )
        })
        .expect("Metal offscreen render failed");

        let mut samples = report.frame_times_ms[2..].to_vec();
        let (p50, p95, p99, max) = stats_summary(&mut samples);
        println!(
            "  - {label} [{} / {} / {}]: p50={p50:.3} ms, p95={p95:.3} ms, p99={p99:.3} ms, max={max:.3} ms",
            report.adapter_name, report.backend, report.device_type
        );
    }

    // 5. 1,000,000-line Virtualized CodeView Scrolling Benchmark
    println!("\n[5] 1,000,000-Line Virtualized CodeView Benchmark (1440x900, 60 scroll positions):");
    {
        let db = Arc::new(HexDb::new(base.clone()));
        let ctx = egui::Context::default();
        let mut app = HexveilStudioApp::new(db, &ctx);
        for i in 0..2 {
            let mut out = ctx.run_ui(make_raw_input(1440.0, 900.0, i as f64 * 0.016), |ui| {
                app.render_ui(ui);
            });
            out.textures_delta.clear();
            let _ = ctx.tessellate(out.shapes, out.pixels_per_point);
        }

        let mut frame_ms = Vec::with_capacity(60);
        for i in 0..60 {
            let target_row = (i * 16_900).min(999_900);
            app.disasm_view.scroll_to_row = Some(target_row);
            let t0 = Instant::now();
            let mut out = ctx.run_ui(
                make_raw_input(1440.0, 900.0, (i + 2) as f64 * 0.016),
                |ui| {
                    app.render_ui(ui);
                },
            );
            out.textures_delta.clear();
            let _ = ctx.tessellate(out.shapes, out.pixels_per_point);
            frame_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        let (p50, p95, p99, max) = stats_summary(&mut frame_ms);
        println!(
            "  - 1,000,000 rows (last visible {:?}): p50={p50:.3} ms, p95={p95:.3} ms, p99={p99:.3} ms, max={max:.3} ms",
            app.disasm_view.snapshot.visible_rows
        );
    }

    // 6. Live Streamable HTTP MCP -> HexDb -> Repaint -> egui Frame Sync Latency
    println!("\n[6] Live Streamable HTTP MCP -> 3-Panel Sync Benchmark:");
    {
        let dir = std::env::temp_dir().join("hexveil_bench_wal.hxv");
        let _ = std::fs::remove_file(&dir);
        let db = Arc::new(HexDb::open_with_wal(base.clone(), &dir, true).unwrap());
        let ctx = egui::Context::default();
        let mut app = HexveilStudioApp::new(db.clone(), &ctx);

        // Warm frame
        let mut warm = ctx.run_ui(make_raw_input(1440.0, 900.0, 0.0), |ui| app.render_ui(ui));
        warm.textures_delta.clear();

        let rt = tokio::runtime::Runtime::new().unwrap();
        let token = "bench-token";
        let server = rt
            .block_on(start_streamable_http_server(db.clone(), token))
            .unwrap();
        let addr = server.addr;

        let target_rva = base.functions[0].rva;
        let before_repaints = app.repaint_notifications.load(Ordering::SeqCst);

        let t0 = Instant::now();
        rt.block_on(async {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            let req_body = serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "apply_patch_plan",
                    "arguments": {
                        "operations": (0..20usize).map(|i| json!({
                            "op": "rename_function",
                            "rva": format!("{:#x}", base.functions[i].rva),
                            "new_name": if i == 0 { "tls_handshake_entry".to_string() } else { format!("helper_fn_{i:02}") }
                        })).collect::<Vec<_>>()
                    }
                }
            }))
            .unwrap();
            let http_req = format!(
                "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nAuthorization: Bearer {token}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                req_body.len()
            );
            stream.write_all(http_req.as_bytes()).await.unwrap();
            stream.write_all(&req_body).await.unwrap();
            let mut raw_resp = Vec::new();
            stream.read_to_end(&mut raw_resp).await.unwrap();
            let resp_text = String::from_utf8_lossy(&raw_resp);
            assert!(
                resp_text.starts_with("HTTP/1.1 200"),
                "unexpected MCP HTTP response: {resp_text}"
            );
        });
        let mcp_rtt_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let t_ui = Instant::now();
        let mut sync_out = ctx.run_ui(make_raw_input(1440.0, 900.0, 0.016), |ui| app.render_ui(ui));
        sync_out.textures_delta.clear();
        let ui_frame_ms = t_ui.elapsed().as_secs_f64() * 1000.0;
        let after_repaints = app.repaint_notifications.load(Ordering::SeqCst);

        println!(
            "  - 20-op atomic apply_patch_plan HTTP RTT+WAL={mcp_rtt_ms:.3} ms, single-frame 3-panel UI sync={ui_frame_ms:.3} ms, repaint_hooks={}, target_rva={target_rva:#x}, sidebar_has_new_name={}",
            after_repaints - before_repaints,
            app.last_frame_sidebar_names
                .iter()
                .any(|s| s == "tls_handshake_entry")
        );

        rt.block_on(server.shutdown());
        let _ = std::fs::remove_file(&dir);
    }
}
