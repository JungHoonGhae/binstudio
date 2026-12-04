//! Virtualized 1M+ line `CodeView` widget with dual virtualization:
//! - `egui::ScrollArea::show_rows` for function/segment views (`<= 500,000` rows)
//! - Custom `f64`-backed virtual scrollbar above `500,000` rows (preventing `f32`
//!   `2^24` ULP stepping degradation at 1M+ lines)
//!
//! Supports logical offscreen multi-row drag selection, clipboard copy, galley
//! LRU caching, double-click jump, and bidirectional `SelectionSync`.

use std::collections::{HashMap, VecDeque};
use std::ops::Range;
use std::sync::Arc;

use binstudio_db::Rva;
use egui::text::LayoutJob;
use egui::{
    Color32, FontId, Galley, Key, PointerButton, Rect, Response, Sense, Stroke, StrokeKind,
    TextFormat, Vec2, pos2, vec2,
};

use crate::selection::{CodeSelection, DocPos, SelectionSync};
use crate::theme;

/// Row count threshold above which `CodeView` switches from `f32` `ScrollArea`
/// to the custom `f64`-backed virtual scrollbar (`> 500,000` rows).
pub const VIRTUAL_F64_ROW_THRESHOLD: usize = 500_000;

const GALLEY_CACHE_CAP: usize = 512;
const SCROLLBAR_WIDTH: f32 = 14.0;

/// Styled span input for a single line in `CodeView`.
#[derive(Clone, Debug)]
pub struct StyledSpan {
    pub text: String,
    pub color: Color32,
}

/// Content descriptor for a single logical row in `CodeView`.
#[derive(Clone, Debug)]
pub struct CodeRowContent {
    pub rva: Option<Rva>,
    pub plain_text: String,
    pub spans: Vec<StyledSpan>,
    pub double_click_target: Option<Rva>,
}

/// Observable snapshot of the latest rendered frame for tests and diagnostics.
#[derive(Clone, Debug)]
pub struct CodeViewSnapshot {
    pub visible_rows: Range<usize>,
    pub rendered_lines: Vec<String>,
    pub last_copied: Option<String>,
    pub used_f64_virtual_scroll: bool,
    pub scroll_offset_y_f64: f64,
    pub selection_started_this_frame: bool,
    pub viewport_rect: Rect,
    pub scrollbar_rect: Option<Rect>,
}

impl Default for CodeViewSnapshot {
    fn default() -> Self {
        Self {
            visible_rows: 0..0,
            rendered_lines: Vec::new(),
            last_copied: None,
            used_f64_virtual_scroll: false,
            scroll_offset_y_f64: 0.0,
            selection_started_this_frame: false,
            viewport_rect: Rect::NOTHING,
            scrollbar_rect: None,
        }
    }
}

/// Virtualized code viewer supporting O(viewport) rendering on 1,000,000+ rows.
pub struct CodeView {
    id_salt: &'static str,
    row_height: f32,
    pub selection: CodeSelection,
    pub scroll_to_row: Option<usize>,
    pub forced_scroll_offset_y: Option<f32>,
    pub forced_scroll_offset_y_f64: Option<f64>,
    pub snapshot: CodeViewSnapshot,
    galley_cache: HashMap<(u64, usize), Arc<Galley>>,
    galley_lru: VecDeque<(u64, usize)>,
    last_cache_rev: u64,
    dragging: bool,
    scroll_offset_y_f64: f64,
    scroll_offset_x: f32,
    max_content_width: f32,
}

impl CodeView {
    /// Creates a new virtualized `CodeView` identified by `id_salt`.
    pub fn new(id_salt: &'static str) -> Self {
        Self {
            id_salt,
            row_height: 19.5,
            selection: CodeSelection::default(),
            scroll_to_row: None,
            forced_scroll_offset_y: None,
            forced_scroll_offset_y_f64: None,
            snapshot: CodeViewSnapshot::default(),
            galley_cache: HashMap::with_capacity(256),
            galley_lru: VecDeque::with_capacity(GALLEY_CACHE_CAP + 4),
            last_cache_rev: u64::MAX,
            dragging: false,
            scroll_offset_y_f64: 0.0,
            scroll_offset_x: 0.0,
            max_content_width: 720.0,
        }
    }

    /// Fixed pixel height of a single row (sans inter-row spacing).
    pub fn row_height(&self) -> f32 {
        self.row_height
    }

    /// Returns `true` when `total_rows` exceeds `VIRTUAL_F64_ROW_THRESHOLD`.
    #[inline]
    pub fn is_using_f64_virtual_scroll(&self, total_rows: usize) -> bool {
        total_rows > VIRTUAL_F64_ROW_THRESHOLD
    }

    /// Current vertical scroll offset in `f64` logical pixels.
    #[inline]
    pub fn scroll_offset_y_f64(&self) -> f64 {
        self.scroll_offset_y_f64
    }

    /// Sets vertical scroll offset in `f64` logical pixels for the next frame.
    #[inline]
    pub fn set_scroll_offset_y_f64(&mut self, offset: f64) {
        self.forced_scroll_offset_y_f64 = Some(offset.max(0.0));
    }

    /// Invalidates all cached text galleys (e.g. after an overlay mutation).
    pub fn invalidate(&mut self) {
        self.galley_cache.clear();
        self.galley_lru.clear();
    }

    fn get_or_build_galley(
        &mut self,
        ui: &egui::Ui,
        rev: u64,
        row_idx: usize,
        spans: &[StyledSpan],
    ) -> Arc<Galley> {
        if self.last_cache_rev != rev {
            self.galley_cache.clear();
            self.galley_lru.clear();
            self.last_cache_rev = rev;
        }
        let key = (rev, row_idx);
        if let Some(g) = self.galley_cache.get(&key) {
            return g.clone();
        }

        let mut job = LayoutJob::default();
        job.wrap.max_width = f32::INFINITY;
        let font = FontId::monospace(12.2);
        for span in spans {
            job.append(
                &span.text,
                0.0,
                TextFormat {
                    font_id: font.clone(),
                    color: span.color,
                    ..Default::default()
                },
            );
        }
        let galley = ui.fonts_mut(|f| f.layout_job(job));
        if self.galley_cache.len() >= GALLEY_CACHE_CAP
            && let Some(evict) = self.galley_lru.pop_front()
        {
            self.galley_cache.remove(&evict);
        }
        self.galley_cache.insert(key, galley.clone());
        self.galley_lru.push_back(key);
        galley
    }

    /// Renders only the visible viewport slice out of `total_rows` (`0..=millions`).
    pub fn show<F, P>(
        &mut self,
        ui: &mut egui::Ui,
        rev: u64,
        total_rows: usize,
        sync: &mut SelectionSync,
        mut row_at: F,
        mut plain_at: P,
    ) where
        F: FnMut(usize) -> CodeRowContent,
        P: FnMut(usize) -> String,
    {
        self.snapshot.rendered_lines.clear();
        self.snapshot.selection_started_this_frame = false;

        if total_rows == 0 {
            self.snapshot.visible_rows = 0..0;
            self.snapshot.used_f64_virtual_scroll = false;
            self.snapshot.scroll_offset_y_f64 = 0.0;
            ui.label("(empty)");
            return;
        }

        let spacing_y = ui.spacing().item_spacing.y;
        let stride = self.row_height + spacing_y;
        let copy_requested =
            ui.input(|i| i.events.iter().any(|ev| matches!(ev, egui::Event::Copy)));

        if self.is_using_f64_virtual_scroll(total_rows) {
            self.snapshot.used_f64_virtual_scroll = true;
            self.show_f64_virtualized(ui, rev, total_rows, stride, sync, &mut row_at);
        } else {
            self.snapshot.used_f64_virtual_scroll = false;
            self.show_scroll_area(ui, rev, total_rows, stride, sync, &mut row_at);
        }

        if copy_requested
            && !self.selection.is_empty()
            && let Some(copied) = self.selection.extract_text(total_rows, &mut plain_at)
        {
            self.snapshot.last_copied = Some(copied.clone());
            ui.ctx().copy_text(copied);
        }
    }

    fn show_scroll_area<F>(
        &mut self,
        ui: &mut egui::Ui,
        rev: u64,
        total_rows: usize,
        stride: f32,
        sync: &mut SelectionSync,
        row_at: &mut F,
    ) where
        F: FnMut(usize) -> CodeRowContent,
    {
        let mut scroll = egui::ScrollArea::both()
            .id_salt(self.id_salt)
            .auto_shrink([false, false]);

        if let Some(offset_y) = self.forced_scroll_offset_y_f64.take() {
            scroll = scroll.vertical_scroll_offset(offset_y as f32);
        } else if let Some(offset_y) = self.forced_scroll_offset_y.take() {
            scroll = scroll.vertical_scroll_offset(offset_y);
        } else if let Some(target_row) = self.scroll_to_row.take() {
            let clamped = target_row.min(total_rows.saturating_sub(1));
            scroll = scroll.vertical_scroll_offset((clamped as f32) * stride);
        }

        let scroll_out = scroll.show_rows(ui, self.row_height, total_rows, |ui, row_range| {
            self.snapshot.visible_rows = row_range.clone();
            let avail_w = ui.available_width().max(320.0);
            let slice_h = ((row_range.len() as f32) * stride).max(self.row_height);
            let top_y = ui.max_rect().top();
            let left_x = ui.max_rect().left();
            let slice_rect = Rect::from_min_size(pos2(left_x, top_y), vec2(avail_w, slice_h));
            self.snapshot.viewport_rect = slice_rect;
            self.snapshot.scrollbar_rect = None;

            let response = ui.allocate_rect(slice_rect, Sense::click_and_drag());
            let painter = ui.painter_at(slice_rect);

            self.render_row_slice(
                ui, &painter, &response, slice_rect, left_x, top_y, avail_w, stride, rev,
                row_range, sync, row_at,
            );
        });

        self.scroll_offset_y_f64 = scroll_out.state.clamped_offset().y as f64;
        self.snapshot.scroll_offset_y_f64 = self.scroll_offset_y_f64;
    }

    fn show_f64_virtualized<F>(
        &mut self,
        ui: &mut egui::Ui,
        rev: u64,
        total_rows: usize,
        stride: f32,
        sync: &mut SelectionSync,
        row_at: &mut F,
    ) where
        F: FnMut(usize) -> CodeRowContent,
    {
        let avail = ui.available_size().max(vec2(240.0, 120.0));
        let (_, full_rect) = ui.allocate_space(avail);

        let content_max_x = (full_rect.max.x - SCROLLBAR_WIDTH).max(full_rect.min.x + 120.0);
        let content_rect = Rect::from_min_max(full_rect.min, pos2(content_max_x, full_rect.max.y));
        let sb_rect = Rect::from_min_max(pos2(content_max_x, full_rect.min.y), full_rect.max);
        self.snapshot.viewport_rect = content_rect;
        self.snapshot.scrollbar_rect = Some(sb_rect);

        let stride_f64 = stride as f64;
        let viewport_h_f64 = (content_rect.height().max(self.row_height)) as f64;
        let total_height_f64 = (total_rows as f64) * stride_f64;
        let max_scroll_y_f64 = (total_height_f64 - viewport_h_f64).max(0.0);
        let max_scroll_x = (self.max_content_width - content_rect.width()).max(0.0);

        if let Some(offset) = self.forced_scroll_offset_y_f64.take() {
            self.scroll_offset_y_f64 = offset;
        } else if let Some(offset) = self.forced_scroll_offset_y.take() {
            self.scroll_offset_y_f64 = offset as f64;
        } else if let Some(target_row) = self.scroll_to_row.take() {
            let clamped = target_row.min(total_rows.saturating_sub(1));
            self.scroll_offset_y_f64 = (clamped as f64) * stride_f64;
        }
        self.scroll_offset_y_f64 = self.scroll_offset_y_f64.clamp(0.0, max_scroll_y_f64);

        let content_resp = ui.interact(
            content_rect,
            ui.scope_id().with((self.id_salt, "virt_content")),
            Sense::click_and_drag(),
        );
        let sb_resp = ui.interact(
            sb_rect,
            ui.scope_id().with((self.id_salt, "virt_scrollbar")),
            Sense::click_and_drag(),
        );

        // Mouse wheel / trackpad scrolling in f64 precision.
        if content_resp.hovered() || sb_resp.hovered() {
            let scroll_delta = ui.input(|i| i.smooth_scroll_delta);
            if scroll_delta.y.abs() > 0.0 {
                self.scroll_offset_y_f64 =
                    (self.scroll_offset_y_f64 - scroll_delta.y as f64).clamp(0.0, max_scroll_y_f64);
            }
            if scroll_delta.x.abs() > 0.0 {
                self.scroll_offset_x =
                    (self.scroll_offset_x - scroll_delta.x).clamp(0.0, max_scroll_x);
            }
        }

        // Keyboard navigation when focused.
        if content_resp.has_focus() {
            ui.input(|i| {
                if i.key_pressed(Key::ArrowDown) {
                    self.scroll_offset_y_f64 =
                        (self.scroll_offset_y_f64 + stride_f64).clamp(0.0, max_scroll_y_f64);
                }
                if i.key_pressed(Key::ArrowUp) {
                    self.scroll_offset_y_f64 =
                        (self.scroll_offset_y_f64 - stride_f64).clamp(0.0, max_scroll_y_f64);
                }
                if i.key_pressed(Key::PageDown) {
                    self.scroll_offset_y_f64 = (self.scroll_offset_y_f64 + viewport_h_f64 * 0.9)
                        .clamp(0.0, max_scroll_y_f64);
                }
                if i.key_pressed(Key::PageUp) {
                    self.scroll_offset_y_f64 = (self.scroll_offset_y_f64 - viewport_h_f64 * 0.9)
                        .clamp(0.0, max_scroll_y_f64);
                }
                if i.key_pressed(Key::Home) {
                    self.scroll_offset_y_f64 = 0.0;
                }
                if i.key_pressed(Key::End) {
                    self.scroll_offset_y_f64 = max_scroll_y_f64;
                }
            });
        }

        // Custom f64 scrollbar geometry and click/drag interaction.
        let min_thumb_h = 24.0_f32;
        let visible_frac = (viewport_h_f64 / total_height_f64.max(1.0)).clamp(0.0, 1.0) as f32;
        let thumb_h = (sb_rect.height() * visible_frac).clamp(min_thumb_h, sb_rect.height());
        let track_travel = (sb_rect.height() - thumb_h).max(1.0) as f64;

        if (sb_resp.clicked() || sb_resp.dragged())
            && let Some(pointer) = sb_resp.interact_pointer_pos()
        {
            let local_y =
                (pointer.y - sb_rect.min.y - thumb_h * 0.5).clamp(0.0, track_travel as f32);
            let frac = (local_y as f64) / track_travel;
            self.scroll_offset_y_f64 = (frac * max_scroll_y_f64).clamp(0.0, max_scroll_y_f64);
        }

        // Compute visible row range using f64 division + small f32 local offset.
        let first_row = ((self.scroll_offset_y_f64 / stride_f64).floor() as usize)
            .min(total_rows.saturating_sub(1));
        let sub_row_y = (self.scroll_offset_y_f64 - (first_row as f64) * stride_f64) as f32;
        let visible_count = ((content_rect.height() + sub_row_y) / stride)
            .ceil()
            .max(1.0) as usize
            + 1;
        let last_row = (first_row + visible_count).min(total_rows);
        let row_range = first_row..last_row;
        self.snapshot.visible_rows = row_range.clone();
        self.snapshot.scroll_offset_y_f64 = self.scroll_offset_y_f64;

        let top_y = content_rect.min.y - sub_row_y;
        let left_x = content_rect.min.x - self.scroll_offset_x;
        let row_w = content_rect.width().max(self.max_content_width);
        let content_painter = ui.painter_at(content_rect);

        self.render_row_slice(
            ui,
            &content_painter,
            &content_resp,
            content_rect,
            left_x,
            top_y,
            row_w,
            stride,
            rev,
            row_range,
            sync,
            row_at,
        );

        // Auto-scroll when pointer drags outside content bounds.
        if self.dragging
            && ui.input(|i| i.pointer.primary_down())
            && let Some(p) = ui.input(|i| i.pointer.hover_pos().or(i.pointer.interact_pos()))
        {
            if p.y < content_rect.min.y {
                self.scroll_offset_y_f64 =
                    (self.scroll_offset_y_f64 - stride_f64).clamp(0.0, max_scroll_y_f64);
            } else if p.y > content_rect.max.y {
                self.scroll_offset_y_f64 =
                    (self.scroll_offset_y_f64 + stride_f64).clamp(0.0, max_scroll_y_f64);
            }
        }

        // Paint f64-backed vertical scrollbar track + thumb.
        let sb_painter = ui.painter_at(sb_rect);
        sb_painter.rect_filled(sb_rect, 0.0, theme::BG_SURFACE);
        let scroll_frac = if max_scroll_y_f64 > 0.0 {
            self.scroll_offset_y_f64 / max_scroll_y_f64
        } else {
            0.0
        };
        let thumb_top = sb_rect.min.y + (scroll_frac * track_travel) as f32;
        let thumb_rect = Rect::from_min_size(
            pos2(sb_rect.min.x + 2.0, thumb_top),
            vec2((sb_rect.width() - 4.0).max(4.0), thumb_h),
        );
        let thumb_color = if sb_resp.dragged() || sb_resp.hovered() {
            theme::SCROLL_THUMB_ACTIVE
        } else {
            theme::SCROLL_THUMB
        };
        sb_painter.rect_filled(thumb_rect, 4.0, thumb_color);
    }

    #[expect(clippy::too_many_arguments)]
    fn render_row_slice<F>(
        &mut self,
        ui: &egui::Ui,
        painter: &egui::Painter,
        response: &Response,
        viewport_rect: Rect,
        left_x: f32,
        top_y: f32,
        row_width: f32,
        stride: f32,
        rev: u64,
        row_range: Range<usize>,
        sync: &mut SelectionSync,
        row_at: &mut F,
    ) where
        F: FnMut(usize) -> CodeRowContent,
    {
        let pad_x = 8.0_f32;
        let pointer_pos = ui.input(|i| i.pointer.hover_pos().or(i.pointer.interact_pos()));
        let primary_down = ui.input(|i| i.pointer.primary_down());
        let primary_pressed = ui.input(|i| i.pointer.primary_pressed());
        let primary_released = ui.input(|i| i.pointer.primary_released());
        let double_clicked = response.double_clicked_by(PointerButton::Primary);

        if primary_released {
            self.dragging = false;
        }

        let mut hovered_doc_pos: Option<DocPos> = None;

        for (offset, row_idx) in row_range.clone().enumerate() {
            let row_y = top_y + (offset as f32) * stride;
            let row_rect =
                Rect::from_min_size(pos2(left_x, row_y), vec2(row_width, self.row_height));
            let content = row_at(row_idx);
            self.snapshot
                .rendered_lines
                .push(content.plain_text.clone());

            let is_active = content.rva.is_some() && sync.active_rva == content.rva;
            let is_hovered = content.rva.is_some() && sync.hovered_rva == content.rva;
            if is_active {
                painter.rect_filled(row_rect, 0.0, theme::BG_ACTIVE_ROW);
                let bar_rect = Rect::from_min_size(
                    pos2(viewport_rect.min.x, row_y),
                    vec2(2.0, self.row_height),
                );
                painter.rect_filled(bar_rect, 0.0, theme::INK_PRIMARY);
            } else if is_hovered {
                painter.rect_filled(row_rect, 0.0, theme::BG_ELEVATED);
            }

            let galley = self.get_or_build_galley(ui, rev, row_idx, &content.spans);
            self.max_content_width = self
                .max_content_width
                .max(galley.size().x + pad_x * 2.0 + 32.0);

            let char_len = content.plain_text.chars().count();
            if let Some((c0, c1)) = self.selection.row_char_range(row_idx, char_len) {
                let x0 =
                    left_x + pad_x + galley.pos_from_cursor(egui::text::CCursor::new(c0)).min.x;
                let x1 =
                    left_x + pad_x + galley.pos_from_cursor(egui::text::CCursor::new(c1)).min.x;
                let sel_rect = Rect::from_min_max(
                    pos2(x0, row_y + 1.0),
                    pos2(x1.max(x0 + 4.0), row_y + self.row_height - 1.0),
                );
                painter.rect_filled(sel_rect, 2.0, theme::selection_fill());
            }

            painter.galley(
                pos2(left_x + pad_x, row_y + 2.5),
                galley.clone(),
                theme::INK_CODE,
            );

            if let Some(p) = pointer_pos
                && viewport_rect.contains(p)
                && row_rect.contains(p)
            {
                let rel = Vec2::new((p.x - (left_x + pad_x)).max(0.0), 4.0);
                let col: usize = galley.cursor_from_pos(rel).index.into();
                hovered_doc_pos = Some(DocPos {
                    row: row_idx,
                    char_col: col,
                });

                if response.hovered()
                    && let Some(rva) = content.rva
                {
                    sync.hovered_rva = Some(rva);
                }
                if primary_pressed {
                    response.request_focus();
                    self.dragging = true;
                    self.snapshot.selection_started_this_frame = true;
                    let pos = DocPos {
                        row: row_idx,
                        char_col: col,
                    };
                    self.selection.anchor = Some(pos);
                    self.selection.focus = Some(pos);
                    if let Some(rva) = content.rva {
                        sync.active_rva = Some(rva);
                    }
                }
                if double_clicked && let Some(target_rva) = content.double_click_target {
                    sync.jump_requested_rva = Some(target_rva);
                }
            }
        }

        if self.dragging && primary_down {
            if let Some(pos) = hovered_doc_pos {
                self.selection.focus = Some(pos);
            } else if let Some(p) = pointer_pos {
                let clamped_row = if p.y < top_y {
                    row_range.start
                } else {
                    row_range.end.saturating_sub(1)
                };
                let col = if p.x <= left_x + pad_x { 0 } else { 256 };
                self.selection.focus = Some(DocPos {
                    row: clamped_row,
                    char_col: col,
                });
            }
        }

        if !self.selection.is_empty() && response.has_focus() {
            painter.rect_stroke(
                viewport_rect,
                0.0,
                Stroke::new(1.0, theme::BORDER_HAIRLINE),
                StrokeKind::Inside,
            );
        }
    }
}
