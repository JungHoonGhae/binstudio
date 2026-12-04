//! GPU-native 3-panel BinStudio Desktop UI built on `eframe`/`egui 0.38`, `wgpu 30`,
//! `egui_tiles 0.19`, and `egui_system_font_provider` with zero bundled default fonts.

pub mod app;
pub mod cfg_canvas;
pub mod code_view;
pub mod fonts;
pub mod gpu_probe;
pub mod selection;
pub mod session;
pub mod theme;

pub use app::{BinStudioApp, DisasmMode, McpActivityBanner, SidebarTab, StudioPane};
pub use cfg_canvas::{CfgCanvas, CfgFrameSnapshot};
pub use code_view::{
    CodeRowContent, CodeView, CodeViewSnapshot, StyledSpan, VIRTUAL_F64_ROW_THRESHOLD,
};
pub use fonts::{
    DiscoveredFontSample, eager_start_font_discovery, install_system_fonts, probe_system_fonts,
    shared_font_provider,
};
pub use gpu_probe::{
    GpuProbeError, OffscreenGpuReport, capture_offscreen_frames, run_offscreen_frames,
};
pub use selection::{CodeSelection, DocPos, SelectionSync};
pub use session::{
    EmbeddedMcpSession, SessionError, SessionInfo, default_sessions_dir, generate_bearer_token,
    write_session_file,
};
