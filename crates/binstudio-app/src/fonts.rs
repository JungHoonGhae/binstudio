//! System font fallback installation (`fontique` via `egui_system_font_provider`)
//! with `epaint_default_fonts` completely disabled.

use std::sync::{Arc, OnceLock};

use egui::epaint::text::{FallbackRequest, FontFamily, FontProvider};
use egui_system_font_provider::SystemFontProvider;

static SHARED_FONT_PROVIDER: OnceLock<Arc<SystemFontProvider>> = OnceLock::new();

/// Returns the process-wide `SystemFontProvider` singleton, spawning background
/// OS font discovery (`fontique`) on first access.
pub fn shared_font_provider() -> &'static Arc<SystemFontProvider> {
    SHARED_FONT_PROVIDER.get_or_init(|| Arc::new(SystemFontProvider::new()))
}

/// Eagerly starts background OS font discovery before window creation so frame 1
/// does not stall waiting on CoreText / DirectWrite / fontconfig enumeration.
pub fn eager_start_font_discovery() -> Arc<SystemFontProvider> {
    Arc::clone(shared_font_provider())
}

/// Installs `SystemFontProvider` once on `ctx` and pre-warms Latin `Monospace`
/// and `Proportional` system fonts during startup (`CreationContext`) to prevent
/// frame-1 enumeration stutter.
pub fn install_system_fonts(ctx: &egui::Context) {
    let id = egui::Id::unique("binstudio_system_fonts_installed");
    let already = ctx.data(|d| d.get_temp::<bool>(id).unwrap_or(false));
    if !already {
        let provider = eager_start_font_discovery();
        for family in [FontFamily::Monospace, FontFamily::Proportional] {
            let req = FallbackRequest {
                cluster: "a",
                family: &family,
            };
            if let Some(insert) = provider.font_for(&req) {
                ctx.add_font(insert);
            }
        }
        ctx.add_font_provider(provider);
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
    let provider = shared_font_provider();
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
