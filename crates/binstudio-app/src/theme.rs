//! Ultra-monotone Orca-inspired neutral palette for `BinStudioApp`.

use egui::epaint::{CornerRadius, Stroke};
use egui::{Color32, Context, Visuals};

pub const BG_CANVAS: Color32 = Color32::from_rgb(9, 9, 11); // #09090B
pub const BG_DEEP: Color32 = Color32::from_rgb(7, 7, 9); // #070709
pub const BG_SURFACE: Color32 = Color32::from_rgb(17, 17, 19); // #111113
pub const BG_PANEL: Color32 = Color32::from_rgb(20, 20, 22); // #141416
pub const BG_ELEVATED: Color32 = Color32::from_rgb(27, 27, 30); // #1B1B1E
pub const BG_HOVER: Color32 = Color32::from_rgb(32, 32, 36); // #202024
pub const BG_ACTIVE_ROW: Color32 = Color32::from_rgb(30, 30, 34); // #1E1E22
pub const BG_SELECTION: Color32 = Color32::from_rgb(36, 36, 41); // #242429

pub const BORDER_HAIRLINE: Color32 = Color32::from_rgb(35, 35, 39); // #232327
pub const BORDER_STRONG: Color32 = Color32::from_rgb(39, 39, 42); // #27272A
pub const BORDER_HOVER: Color32 = Color32::from_rgb(63, 63, 70); // #3F3F46
pub const BORDER_ACTIVE: Color32 = Color32::from_rgb(228, 228, 231); // #E4E4E7

pub const INK_PRIMARY: Color32 = Color32::from_rgb(250, 250, 250); // #FAFAFA
pub const INK_EMPHASIS: Color32 = Color32::from_rgb(228, 228, 231); // #E4E4E7
pub const INK_CODE: Color32 = Color32::from_rgb(212, 212, 216); // #D4D4D8
pub const INK_SECONDARY: Color32 = Color32::from_rgb(161, 161, 170); // #A1A1AA
pub const INK_MUTED: Color32 = Color32::from_rgb(113, 113, 122); // #71717A
pub const INK_ON_ACCENT: Color32 = Color32::from_rgb(9, 9, 11); // #09090B

pub const EDGE_UNCOND: Color32 = Color32::from_rgb(82, 82, 91); // #52525B
pub const EDGE_COND_FALSE: Color32 = Color32::from_rgb(113, 113, 122); // #71717A
pub const EDGE_BACK: Color32 = Color32::from_rgb(161, 161, 170); // #A1A1AA
pub const EDGE_HIGHLIGHT: Color32 = Color32::from_rgb(228, 228, 231); // #E4E4E7

pub const SCROLL_THUMB: Color32 = Color32::from_rgb(63, 63, 70); // #3F3F46
pub const SCROLL_THUMB_ACTIVE: Color32 = Color32::from_rgb(113, 113, 122); // #71717A

/// Sole chromatic token reserved strictly for the 6px live MCP indicator dot.
pub const STATUS_LIVE_DOT: Color32 = Color32::from_rgb(52, 211, 153); // #34D399

pub fn selection_fill() -> Color32 {
    Color32::from_rgba_unmultiplied(250, 250, 250, 38)
}

pub fn minimap_fill() -> Color32 {
    Color32::from_rgba_unmultiplied(9, 9, 11, 235)
}

/// Applies the ultra-monotone Orca-inspired neutral dark theme to `ctx`.
pub fn apply_monotone_dark_theme(ctx: &Context) {
    ctx.set_theme(egui::Theme::Dark);
    ctx.style_mut_of(egui::Theme::Dark, |style| {
        let mut visuals = Visuals::dark();
        visuals.dark_mode = true;
        visuals.panel_fill = BG_CANVAS;
        visuals.window_fill = BG_SURFACE;
        visuals.window_stroke = Stroke::new(1.0, BORDER_HAIRLINE);
        visuals.window_corner_radius = CornerRadius::same(6);
        visuals.menu_corner_radius = CornerRadius::same(6);
        visuals.extreme_bg_color = BG_DEEP;
        visuals.text_edit_bg_color = Some(BG_DEEP);
        visuals.faint_bg_color = BG_SURFACE;
        visuals.code.bg_color = BG_SURFACE;
        visuals.code.stroke = Stroke::new(1.0, BORDER_HAIRLINE);
        visuals.hyperlink_color = INK_PRIMARY;
        visuals.warn_fg_color = INK_EMPHASIS;
        visuals.error_fg_color = INK_PRIMARY;
        visuals.selection.bg_fill = BG_SELECTION;
        visuals.selection.stroke = Stroke::new(1.0, BORDER_ACTIVE);

        visuals.widgets.noninteractive.bg_fill = BG_SURFACE;
        visuals.widgets.noninteractive.weak_bg_fill = BG_SURFACE;
        visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER_HAIRLINE);
        visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, INK_SECONDARY);
        visuals.widgets.noninteractive.corner_radius = CornerRadius::same(6);

        visuals.widgets.inactive.bg_fill = BG_ELEVATED;
        visuals.widgets.inactive.weak_bg_fill = BG_ELEVATED;
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER_STRONG);
        visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, INK_CODE);
        visuals.widgets.inactive.corner_radius = CornerRadius::same(6);

        visuals.widgets.hovered.bg_fill = BG_HOVER;
        visuals.widgets.hovered.weak_bg_fill = BG_HOVER;
        visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, BORDER_HOVER);
        visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, INK_PRIMARY);
        visuals.widgets.hovered.corner_radius = CornerRadius::same(6);

        visuals.widgets.active.bg_fill = BG_SELECTION;
        visuals.widgets.active.weak_bg_fill = BG_SELECTION;
        visuals.widgets.active.bg_stroke = Stroke::new(1.0, BORDER_ACTIVE);
        visuals.widgets.active.fg_stroke = Stroke::new(1.0, INK_PRIMARY);
        visuals.widgets.active.corner_radius = CornerRadius::same(6);

        visuals.widgets.open.bg_fill = BG_ELEVATED;
        visuals.widgets.open.weak_bg_fill = BG_ELEVATED;
        visuals.widgets.open.bg_stroke = Stroke::new(1.0, BORDER_HOVER);
        visuals.widgets.open.fg_stroke = Stroke::new(1.0, INK_PRIMARY);
        visuals.widgets.open.corner_radius = CornerRadius::same(6);

        style.visuals = visuals;
        // Preserve item_spacing.y = 4.0 so CodeView row-click hit geometry remains exact.
        style.spacing.item_spacing = egui::vec2(8.0, 4.0);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_palette_is_strictly_achromatic_neutral() {
        let monochrome_tokens = [
            ("BG_CANVAS", BG_CANVAS),
            ("BG_DEEP", BG_DEEP),
            ("BG_SURFACE", BG_SURFACE),
            ("BG_PANEL", BG_PANEL),
            ("BG_ELEVATED", BG_ELEVATED),
            ("BG_HOVER", BG_HOVER),
            ("BG_ACTIVE_ROW", BG_ACTIVE_ROW),
            ("BG_SELECTION", BG_SELECTION),
            ("BORDER_HAIRLINE", BORDER_HAIRLINE),
            ("BORDER_STRONG", BORDER_STRONG),
            ("BORDER_HOVER", BORDER_HOVER),
            ("BORDER_ACTIVE", BORDER_ACTIVE),
            ("INK_PRIMARY", INK_PRIMARY),
            ("INK_EMPHASIS", INK_EMPHASIS),
            ("INK_CODE", INK_CODE),
            ("INK_SECONDARY", INK_SECONDARY),
            ("INK_MUTED", INK_MUTED),
            ("INK_ON_ACCENT", INK_ON_ACCENT),
            ("EDGE_UNCOND", EDGE_UNCOND),
            ("EDGE_COND_FALSE", EDGE_COND_FALSE),
            ("EDGE_BACK", EDGE_BACK),
            ("EDGE_HIGHLIGHT", EDGE_HIGHLIGHT),
            ("SCROLL_THUMB", SCROLL_THUMB),
            ("SCROLL_THUMB_ACTIVE", SCROLL_THUMB_ACTIVE),
        ];

        for (name, c) in monochrome_tokens {
            let max_c = c.r().max(c.g()).max(c.b());
            let min_c = c.r().min(c.g()).min(c.b());
            let spread = max_c - min_c;
            assert!(
                spread <= 9,
                "token {name} must stay neutral monochrome (spread={spread}, rgb={:?})",
                (c.r(), c.g(), c.b())
            );
        }

        assert!(STATUS_LIVE_DOT.g() > STATUS_LIVE_DOT.r());
        assert!(STATUS_LIVE_DOT.g() > STATUS_LIVE_DOT.b());
    }

    #[test]
    fn test_apply_monotone_dark_theme_sets_visuals_and_spacing() {
        let ctx = Context::default();
        apply_monotone_dark_theme(&ctx);
        let style = ctx.style_of(egui::Theme::Dark);
        assert_eq!(style.visuals.panel_fill, BG_CANVAS);
        assert_eq!(style.visuals.window_fill, BG_SURFACE);
        assert_eq!(style.visuals.selection.bg_fill, BG_SELECTION);
        assert_eq!(style.visuals.window_corner_radius, CornerRadius::same(6));
        assert_eq!(
            style.visuals.widgets.inactive.corner_radius,
            CornerRadius::same(6)
        );
        assert_eq!(style.spacing.item_spacing.y, 4.0);
    }
}
