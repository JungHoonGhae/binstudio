//! System font fallback installation (`fontique` via `egui_system_font_provider`)
//! with `epaint_default_fonts` completely disabled.

use std::sync::Arc;

use egui::epaint::text::{FallbackRequest, FontFamily, FontProvider};
use egui_system_font_provider::SystemFontProvider;

/// Installs `SystemFontProvider` once on `ctx` (if not already installed).
pub fn install_system_fonts(ctx: &egui::Context) {
    let id = egui::Id::unique("hexveil_system_fonts_installed");
    let already = ctx.data(|d| d.get_temp::<bool>(id).unwrap_or(false));
    if !already {
        ctx.add_font_provider(Arc::new(SystemFontProvider::new()));
        ctx.data_mut(|d| d.insert_temp(id, true));
    }
}

/// Summary of probing an installed OS fallback font for a representative character.
#[derive(Clone, Debug)]
pub struct DiscoveredFontSample {
    pub label: &'static str,
    pub sample_char: char,
    pub family: &'static str,
    pub font_name: Option<String>,
    pub bytes_len: usize,
}

/// Queries `SystemFontProvider` directly for Latin and CJK glyphs
/// to verify OS font fallback resolution without bundled default fonts.
pub fn probe_system_fonts() -> Vec<DiscoveredFontSample> {
    let provider = SystemFontProvider::new();
    let checks = [
        ("Latin Monospace", 'a', FontFamily::Monospace, "Monospace"),
        ("Korean Hangul", '키', FontFamily::Monospace, "Monospace"),
        (
            "Japanese Kanji",
            '制',
            FontFamily::Proportional,
            "Proportional",
        ),
        (
            "Chinese Han",
            '密',
            FontFamily::Proportional,
            "Proportional",
        ),
    ];

    checks
        .into_iter()
        .map(|(label, ch, family, fam_name)| {
            let mut buf = [0u8; 4];
            let cluster = ch.encode_utf8(&mut buf);
            let req = FallbackRequest {
                cluster,
                family: &family,
            };
            let found = provider.font_for(&req);
            DiscoveredFontSample {
                label,
                sample_char: ch,
                family: fam_name,
                font_name: found.as_ref().map(|f| f.name.clone()),
                bytes_len: found.as_ref().map(|f| f.data.bytes().len()).unwrap_or(0),
            }
        })
        .collect()
}
