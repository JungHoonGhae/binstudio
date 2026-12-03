use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use hexveil_db::{CommitAuthor, HexDb, OverlayOp};
use hexveil_loader::{BinaryIndex, LoadOptions};
use hexveil_ui::{HexveilStudioApp, fonts};

fn compile_ui_fixture(dir: &std::path::Path) -> PathBuf {
    let c_path = dir.join("ui_fixture.c");
    let bin_path = dir.join("ui_fixture.bin");
    std::fs::write(
        &c_path,
        "int ui_helper(int x) { return x > 0 ? x + 5 : x - 5; }\nint main(void) { return ui_helper(3); }\n",
    )
    .expect("write C fixture");

    let compiler = ["clang", "cc"]
        .into_iter()
        .find(|cc| Command::new(cc).arg("--version").output().is_ok())
        .expect("C compiler available");

    let out = Command::new(compiler)
        .args(["-O0", "-g"])
        .arg(&c_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("compile fixture");
    assert!(out.status.success());
    bin_path
}

#[test]
fn test_ui_smoke_system_fonts_render_and_repaint_hook() {
    let samples = fonts::probe_system_fonts();
    assert!(
        samples
            .iter()
            .any(|s| s.label == "Latin Monospace" && s.bytes_len > 0),
        "expected system font fallback for Latin Monospace: {samples:?}"
    );

    let dir = tempfile::tempdir().expect("tempdir");
    let bin_path = compile_ui_fixture(dir.path());
    let base =
        Arc::new(BinaryIndex::open(&bin_path, &LoadOptions::default()).expect("index fixture"));
    let db = Arc::new(HexDb::new(base.clone()));

    let ctx = egui::Context::default();
    fonts::install_system_fonts(&ctx);

    let mut app = HexveilStudioApp::new(Some(db.clone()));
    for _ in 0..2 {
        let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
            app.render_ui(ui);
        });
        out.textures_delta.clear();
    }

    // Verify commit_batch triggers custom repaint_hook cleanly as well.
    let hook_hits = Arc::new(AtomicUsize::new(0));
    let hook_hits_clone = hook_hits.clone();
    db.set_repaint_hook(Arc::new(move || {
        hook_hits_clone.fetch_add(1, Ordering::SeqCst);
    }));
    let target_rva = base.functions[0].start_va;
    db.commit_batch(
        CommitAuthor::User,
        vec![OverlayOp::RenameFunction {
            rva: target_rva,
            name: "ui_renamed_entry".to_string(),
        }],
    )
    .expect("rename via HexDb");
    assert_eq!(hook_hits.load(Ordering::SeqCst), 1);

    let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
        app.render_ui(ui);
    });
    out.textures_delta.clear();
}
