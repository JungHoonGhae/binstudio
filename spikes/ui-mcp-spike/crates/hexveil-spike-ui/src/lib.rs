//! GPU-native 3-panel UI spike (`eframe 0.38` + `egui_tiles 0.19` + `wgpu 30.0.2`).

pub mod app;
pub mod cfg_canvas;
pub mod code_view;
pub mod fonts;
pub mod gpu_probe;
pub mod selection;

pub use app::{HexveilStudioApp, StudioPane};
pub use cfg_canvas::{CfgCanvas, CfgFrameSnapshot};
pub use code_view::{CodeRowContent, CodeView, CodeViewSnapshot, StyledSpan};
pub use fonts::{DiscoveredFontSample, install_system_fonts, probe_system_fonts};
pub use gpu_probe::{MetalOffscreenReport, run_metal_offscreen_frames};
pub use selection::{CodeSelection, DocPos, SelectionSync};
