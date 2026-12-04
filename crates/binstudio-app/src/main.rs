//! Native GPU desktop entrypoint for `binstudio-app`.

use std::path::PathBuf;
use std::sync::Arc;

use binstudio_app::{BinStudioApp, EmbeddedMcpSession, fonts, theme};
use binstudio_db::BinDb;
use binstudio_loader::LoadOptions;

struct CliArgs {
    binary: Option<PathBuf>,
    wal: Option<PathBuf>,
    force_rebase: bool,
    no_mmap: bool,
    no_mcp: bool,
}

fn parse_args() -> Result<CliArgs, String> {
    let mut args = std::env::args_os().skip(1);
    let mut out = CliArgs {
        binary: None,
        wal: None,
        force_rebase: false,
        no_mmap: false,
        no_mcp: false,
    };

    while let Some(arg) = args.next() {
        let s = arg.to_string_lossy();
        match s.as_ref() {
            "--wal" => {
                let path = args
                    .next()
                    .ok_or_else(|| "--wal requires a file path".to_string())?;
                out.wal = Some(PathBuf::from(path));
            }
            "--force-rebase" => out.force_rebase = true,
            "--no-mmap" => out.no_mmap = true,
            "--no-mcp" => out.no_mcp = true,
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option `{flag}`"));
            }
            _ => {
                if out.binary.is_some() {
                    return Err(format!("unexpected positional argument `{s}`"));
                }
                out.binary = Some(PathBuf::from(arg));
            }
        }
    }
    Ok(out)
}

fn main() -> eframe::Result {
    // Spawn OS font enumeration on a background thread immediately so frame 1 paints without stutter.
    let _font_discovery = fonts::eager_start_font_discovery();

    let cli = match parse_args() {
        Ok(c) => c,
        Err(msg) => {
            eprintln!(
                "Usage: binstudio-app [<binary>] [--wal <path>] [--force-rebase] [--no-mmap] [--no-mcp]"
            );
            eprintln!("error: {msg}");
            std::process::exit(2);
        }
    };

    let mut rt: Option<tokio::runtime::Runtime> = None;
    let mut mcp_session: Option<EmbeddedMcpSession> = None;

    let db = cli.binary.as_ref().and_then(|path| {
        let load_opts = LoadOptions {
            no_mmap: cli.no_mmap,
            pdb_path: None,
        };
        match BinDb::open_binary(path, &load_opts, cli.wal.as_deref(), cli.force_rebase) {
            Ok(db) => {
                let db = Arc::new(db);
                if !cli.no_mcp {
                    match tokio::runtime::Runtime::new() {
                        Ok(runtime) => {
                            match runtime.block_on(EmbeddedMcpSession::start(
                                db.clone(),
                                path,
                                None,
                            )) {
                                Ok(session) => {
                                    eprintln!(
                                        "binstudio-app MCP listening at {} (session: {})",
                                        session.endpoint_url(),
                                        session.session_file_path().display()
                                    );
                                    mcp_session = Some(session);
                                    rt = Some(runtime);
                                }
                                Err(err) => {
                                    eprintln!("warning: failed to start embedded MCP: {err}");
                                }
                            }
                        }
                        Err(err) => {
                            eprintln!("warning: failed to start Tokio runtime for MCP: {err}");
                        }
                    }
                }
                Some(db)
            }
            Err(err) => {
                eprintln!("failed to open {}: {err}", path.display());
                None
            }
        }
    });

    let binary_label = cli.binary.as_ref().and_then(|p| {
        p.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .or_else(|| Some(p.to_string_lossy().into_owned()))
    });
    let endpoint_label = mcp_session.as_ref().map(|s| s.endpoint_url().to_string());

    let options = eframe::NativeOptions {
        renderer: eframe::Renderer::Wgpu,
        viewport: egui::ViewportBuilder::default()
            .with_title("BinStudio")
            .with_inner_size([1440.0, 900.0]),
        ..Default::default()
    };

    let gui_res = eframe::run_native(
        "BinStudio",
        options,
        Box::new(move |cc| {
            fonts::install_system_fonts(&cc.egui_ctx);
            theme::apply_monotone_dark_theme(&cc.egui_ctx);
            let mut app = BinStudioApp::with_context(db, &cc.egui_ctx);
            if let Some(label) = binary_label {
                app.set_binary_label(label);
            }
            if let Some(ep) = endpoint_label {
                app.set_mcp_endpoint(ep);
            }
            Ok(Box::new(app))
        }),
    );

    if let (Some(runtime), Some(session)) = (rt, mcp_session) {
        let _ = runtime.block_on(session.shutdown());
    }

    gui_res
}
