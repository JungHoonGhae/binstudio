//! Cool urban architectural palette for `BinStudioApp`.

use egui::epaint::{CornerRadius, Stroke};
use egui::{Color32, Context, Visuals};

pub const BG_CANVAS: Color32 = Color32::from_rgb(10, 13, 18); // #0A0D12
pub const BG_DEEP: Color32 = Color32::from_rgb(7, 10, 14); // #070A0E
pub const BG_SURFACE: Color32 = Color32::from_rgb(17, 22, 31); // #11161F
pub const BG_ELEVATED: Color32 = Color32::from_rgb(24, 32, 44); // #18202C
pub const BG_HOVER: Color32 = Color32::from_rgb(30, 41, 59); // #1E293B
pub const BORDER_HAIRLINE: Color32 = Color32::from_rgb(36, 46, 61); // #242E3D

pub const INK_PRIMARY: Color32 = Color32::from_rgb(245, 247, 250); // #F5F7FA
pub const INK_CODE: Color32 = Color32::from_rgb(226, 232, 240); // #E2E8F0
pub const INK_SECONDARY: Color32 = Color32::from_rgb(139, 152, 171); // #8B98AB
pub const INK_MUTED: Color32 = Color32::from_rgb(85, 98, 117); // #556275

pub const ACCENT: Color32 = Color32::from_rgb(56, 189, 248); // #38BDF8
pub const ACCENT_SOFT: Color32 = Color32::from_rgb(125, 211, 252); // #7DD3FC
pub const ACCENT_BG: Color32 = Color32::from_rgb(14, 36, 51); // #0E2433
pub const ACCENT_BORDER: Color32 = Color32::from_rgb(29, 78, 107); // #1D4E6B

pub const EDGE_COND_FALSE: Color32 = Color32::from_rgb(100, 116, 139); // #64748B
pub const EDGE_UNCOND: Color32 = Color32::from_rgb(71, 85, 105); // #475569
pub const SCROLL_THUMB: Color32 = Color32::from_rgb(51, 65, 85); // #334155
pub const SCROLL_THUMB_ACTIVE: Color32 = Color32::from_rgb(71, 85, 105); // #475569

pub fn selection_fill() -> Color32 {
    Color32::from_rgba_unmultiplied(56, 189, 248, 56)
}

pub fn minimap_fill() -> Color32 {
    Color32::from_rgba_unmultiplied(10, 13, 18, 230)
}

/// Applies the cool urban obsidian-and-cyan theme to `ctx`.
pub fn apply_urban_dark_theme(ctx: &Context) {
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
        visuals.hyperlink_color = ACCENT;
        visuals.warn_fg_color = ACCENT_SOFT;
        visuals.error_fg_color = ACCENT;
        visuals.selection.bg_fill = ACCENT_BG;
        visuals.selection.stroke = Stroke::new(1.0, ACCENT);

        visuals.widgets.noninteractive.bg_fill = BG_SURFACE;
        visuals.widgets.noninteractive.weak_bg_fill = BG_SURFACE;
        visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER_HAIRLINE);
        visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, INK_SECONDARY);
        visuals.widgets.noninteractive.corner_radius = CornerRadius::same(4);

        visuals.widgets.inactive.bg_fill = BG_ELEVATED;
        visuals.widgets.inactive.weak_bg_fill = BG_ELEVATED;
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER_HAIRLINE);
        visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, INK_CODE);
        visuals.widgets.inactive.corner_radius = CornerRadius::same(4);

        visuals.widgets.hovered.bg_fill = BG_HOVER;
        visuals.widgets.hovered.weak_bg_fill = BG_HOVER;
        visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, ACCENT_BORDER);
        visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, INK_PRIMARY);
        visuals.widgets.hovered.corner_radius = CornerRadius::same(4);

        visuals.widgets.active.bg_fill = ACCENT_BG;
        visuals.widgets.active.weak_bg_fill = ACCENT_BG;
        visuals.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT);
        visuals.widgets.active.fg_stroke = Stroke::new(1.0, INK_PRIMARY);
        visuals.widgets.active.corner_radius = CornerRadius::same(4);

        visuals.widgets.open.bg_fill = BG_ELEVATED;
        visuals.widgets.open.weak_bg_fill = BG_ELEVATED;
        visuals.widgets.open.bg_stroke = Stroke::new(1.0, ACCENT_BORDER);
        visuals.widgets.open.fg_stroke = Stroke::new(1.0, INK_PRIMARY);
        visuals.widgets.open.corner_radius = CornerRadius::same(4);

        style.visuals = visuals;
        // Preserve item_spacing.y = 4.0 so CodeView row-click hit geometry remains exact.
        style.spacing.item_spacing = egui::vec2(8.0, 4.0);
    });
}
