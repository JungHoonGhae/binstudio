//! Native GPU desktop entrypoint for `hexveil-studio`.

use std::path::PathBuf;
use std::sync::Arc;

use hexveil_db::HexDb;
use hexveil_loader::LoadOptions;
use hexveil_ui::{HexveilStudioApp, fonts};

fn main() -> eframe::Result {
    let maybe_bin = std::env::args_os().nth(1).map(PathBuf::from);
    let db = maybe_bin.and_then(|path| {
        match HexDb::open_binary(&path, &LoadOptions::default(), None, false) {
            Ok(db) => Some(Arc::new(db)),
            Err(err) => {
                eprintln!("failed to open {}: {err}", path.display());
                None
            }
        }
    });

    let options = eframe::NativeOptions {
        renderer: eframe::Renderer::Wgpu,
        viewport: egui::ViewportBuilder::default()
            .with_title("hexveil studio")
            .with_inner_size([1280.0, 800.0]),
        ..Default::default()
    };

    eframe::run_native(
        "hexveil-studio",
        options,
        Box::new(move |cc| {
            fonts::install_system_fonts(&cc.egui_ctx);
            let mut app = HexveilStudioApp::new(db);
            app.install_repaint_hook(&cc.egui_ctx);
            Ok(Box::new(app))
        }),
    )
}
