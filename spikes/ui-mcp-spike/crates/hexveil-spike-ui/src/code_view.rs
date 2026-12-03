//! Virtualized 1M+ line `CodeView` widget (`ScrollArea::show_rows` + `Painter`)
//! with logical multi-row drag selection, clipboard copy, galley caching, and RVA sync.

use std::collections::{HashMap, VecDeque};
use std::ops::Range;
use std::sync::Arc;

use egui::text::LayoutJob;
use egui::{Color32, FontId, Galley, PointerButton, Pos2, Rect, Sense, Stroke, TextFormat, Vec2, vec2};

use hexveil_spike_db::Rva;

use crate::selection::{CodeSelection, DocPos, SelectionSync};

const GALLEY_CACHE_CAP: usize = 512;

/// Styled span input for a single line in `CodeView`.
#[derive(Clone, Debug)]
pub struct StyledSpan {
    pub text: String,
    pub color: Color32,
}

/// Content descriptor for a single logical row in `CodeView`.
#[derive(Clone, Debug)]
pub struct CodeRowContent {
    pub rva: Rva,
    pub plain_text: String,
    pub spans: Vec<StyledSpan>,
    pub double_click_target: Option<Rva>,
}

/// Observable snapshot of the latest rendered frame for tests and benchmarks.
#[derive(Clone, Debug, Default)]
pub struct CodeViewSnapshot {
    pub visible_rows: Range<usize>,
    pub rendered_lines: Vec<String>,
    pub last_copied: Option<String>,
}

/// Virtualized code viewer supporting O(viewport) rendering on 1,000,000+ rows.
pub struct CodeView {
    id_salt: &'static str,
    row_height: f32,
    pub selection: CodeSelection,
    pub scroll_to_row: Option<usize>,
    pub forced_scroll_offset_y: Option<f32>,
    pub snapshot: CodeViewSnapshot,
    galley_cache: HashMap<(u64, usize), Arc<Galley>>,
    galley_lru: VecDeque<(u64, usize)>,
    last_cache_rev: u64,
    dragging: bool,
}

impl CodeView {
    pub fn new(id_salt: &'static str) -> Self {
        Self {
            id_salt,
            row_height: 19.0,
            selection: CodeSelection::default(),
            scroll_to_row: None,
            forced_scroll_offset_y: None,
            snapshot: CodeViewSnapshot::default(),
            galley_cache: HashMap::with_capacity(256),
            galley_lru: VecDeque::with_capacity(GALLEY_CACHE_CAP + 4),
            last_cache_rev: u64::MAX,
            dragging: false,
        }
    }

    pub fn row_height(&self) -> f32 {
        self.row_height
    }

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
        let font = FontId::monospace(13.0);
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

    /// Renders only the viewport slice (`40..80` rows) out of `total_rows` (up to `1_000_000+`).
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

        let spacing_y = ui.spacing().item_spacing.y;
        let stride = self.row_height + spacing_y;

        let mut scroll = egui::ScrollArea::both()
            .id_salt(self.id_salt)
            .auto_shrink([false, false]);

        if let Some(offset_y) = self.forced_scroll_offset_y.take() {
            scroll = scroll.vertical_scroll_offset(offset_y);
        } else if let Some(target_row) = self.scroll_to_row.take() {
            scroll = scroll.vertical_scroll_offset((target_row as f32) * stride);
        }

        let pad_x = 8.0f32;
        let mut copy_requested = false;
        ui.input(|i| {
            for ev in &i.events {
                if matches!(ev, egui::Event::Copy) {
                    copy_requested = true;
                }
            }
        });

        scroll.show_rows(ui, self.row_height, total_rows, |ui, row_range| {
            self.snapshot.visible_rows = row_range.clone();
            let avail_w = ui.available_width().max(720.0);
            let slice_h = (row_range.len() as f32 * stride).max(self.row_height);
            let top_y = ui.max_rect().top();
            let left_x = ui.max_rect().left();
            let slice_rect = Rect::from_min_size(Pos2::new(left_x, top_y), vec2(avail_w, slice_h));

            let response = ui.allocate_rect(slice_rect, Sense::click_and_drag());
            let painter = ui.painter_at(slice_rect);

            let pointer_pos = ui.input(|i| i.pointer.hover_pos().or(i.pointer.interact_pos()));
            let primary_down = ui.input(|i| i.pointer.primary_down());
            let primary_pressed = ui.input(|i| i.pointer.primary_pressed());
            let primary_released = ui.input(|i| i.pointer.primary_released());

            if primary_released {
                self.dragging = false;
            }

            let mut hovered_doc_pos: Option<DocPos> = None;

            for (offset, row_idx) in row_range.clone().enumerate() {
                let row_y = top_y + (offset as f32) * stride;
                let row_rect = Rect::from_min_size(
                    Pos2::new(left_x, row_y),
                    vec2(avail_w, self.row_height),
                );
                let content = row_at(row_idx);
                self.snapshot.rendered_lines.push(content.plain_text.clone());

                let is_active = sync.active_rva == Some(content.rva);
                let is_hovered = sync.hovered_rva == Some(content.rva);
                if is_active {
                    painter.rect_filled(row_rect, 0.0, Color32::from_rgb(40, 56, 86));
                } else if is_hovered {
                    painter.rect_filled(row_rect, 0.0, Color32::from_rgb(32, 39, 54));
                }

                let galley = self.get_or_build_galley(ui, rev, row_idx, &content.spans);

                // Selection highlight for this row (even if anchor/focus are off-screen).
                let char_len = content.plain_text.chars().count();
                if let Some((c0, c1)) = self.selection.row_char_range(row_idx, char_len) {
                    let x0 = left_x + pad_x + galley.pos_from_cursor(egui::text::CCursor::new(c0)).min.x;
                    let x1 = left_x + pad_x + galley.pos_from_cursor(egui::text::CCursor::new(c1)).min.x;
                    let sel_rect = Rect::from_min_max(
                        Pos2::new(x0, row_y + 1.0),
                        Pos2::new(x1.max(x0 + 4.0), row_y + self.row_height - 1.0),
                    );
                    painter.rect_filled(sel_rect, 2.0, Color32::from_rgba_unmultiplied(72, 130, 210, 95));
                }

                painter.galley(
                    Pos2::new(left_x + pad_x, row_y + 2.0),
                    galley.clone(),
                    Color32::LIGHT_GRAY,
                );

                if let Some(p) = pointer_pos
                    && row_rect.contains(p)
                {
                    let rel = Vec2::new((p.x - (left_x + pad_x)).max(0.0), 4.0);
                    let col: usize = galley.cursor_from_pos(rel).index.into();
                    hovered_doc_pos = Some(DocPos { row: row_idx, char_col: col });

                    if response.hovered() {
                        sync.hovered_rva = Some(content.rva);
                    }
                    if primary_pressed {
                        self.dragging = true;
                        let pos = DocPos { row: row_idx, char_col: col };
                        self.selection.anchor = Some(pos);
                        self.selection.focus = Some(pos);
                        sync.active_rva = Some(content.rva);
                    }
                    if response.double_clicked_by(PointerButton::Primary)
                        && let Some(target_rva) = content.double_click_target
                    {
                        sync.jump_requested_rva = Some(target_rva);
                    }
                }
            }

            // Support drag continuation even if pointer moves slightly within/outside slice.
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
                    slice_rect,
                    0.0,
                    Stroke::new(1.0, Color32::from_rgb(70, 90, 120)),
                    egui::StrokeKind::Inside,
                );
            }
        });

        if copy_requested
            && let Some(copied) = self.selection.extract_text(total_rows, &mut plain_at)
        {
            self.snapshot.last_copied = Some(copied.clone());
            ui.ctx().copy_text(copied);
        }
    }
}
