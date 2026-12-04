//! 60fps CFG canvas built on `egui::Scene` + `egui::Painter` with frustum culling,
//! 3-tier zoom LOD, cached `Arc<Galley>` block text, `(FuncId, func_rev)` LRU cache,
//! and interactive corner minimap.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use binstudio_cfg_layout::{
    CfgBlockInput, CfgEdgeInput, CfgGraph, CfgLayout, EdgeKind, LayoutConfig, LayoutError, LodTier,
    Point2, Rect2, Size2, layout_cfg,
};
use binstudio_db::{BinDb, CommentKind, FuncId, OverlaySnapshot, Rva};
use binstudio_decompile::{CfgBranchKind, FunctionCfg};
use binstudio_loader::BinaryIndex;
use egui::text::LayoutJob;
use egui::{
    Color32, FontId, Galley, Pos2, Rect, Sense, Stroke, StrokeKind, TextFormat, Vec2, pos2, vec2,
};

use crate::selection::SelectionSync;
use crate::theme;

const CFG_CACHE_CAP: usize = 64;

/// Observable frame telemetry for automated tests and benchmarks.
#[derive(Clone, Debug, Default)]
pub struct CfgFrameSnapshot {
    pub func_id: FuncId,
    pub overlay_rev: u64,
    pub total_blocks: usize,
    pub total_edges: usize,
    pub visible_blocks: usize,
    pub visible_edges: usize,
    pub lod: Option<LodTier>,
    pub zoom: f32,
    pub rendered_headers: Vec<String>,
    pub rendered_comments: Vec<String>,
    pub complexity_guard_message: Option<String>,
}

struct BlockVisualMeta {
    start_va: u64,
    end_va: u64,
    title: String,
    galley: Arc<Galley>,
    comments: Vec<String>,
}

enum CachedLayoutState {
    Ready(Arc<CfgLayout>),
    ComplexityExceeded(String),
}

struct CachedCfg {
    func_rev: u64,
    overlay_rev: u64,
    layout: CachedLayoutState,
    block_meta: HashMap<u32, BlockVisualMeta>,
}

/// Interactive pan/zoom CFG canvas with `(FuncId, func_rev, overlay_rev)` LRU caching.
pub struct CfgCanvas {
    pub scene_rect: Rect,
    pub layout_config: LayoutConfig,
    cached: HashMap<FuncId, CachedCfg>,
    cache_lru: VecDeque<FuncId>,
    last_func_id: Option<FuncId>,
    pub forced_zoom_override: Option<f32>,
    pub forced_pan_offset: Vec2,
    pub snapshot: CfgFrameSnapshot,
}

impl Default for CfgCanvas {
    fn default() -> Self {
        Self::new()
    }
}

impl CfgCanvas {
    /// Creates an empty `CfgCanvas` with default layout configuration.
    pub fn new() -> Self {
        Self {
            scene_rect: Rect::from_min_size(pos2(-20.0, -20.0), vec2(1200.0, 900.0)),
            layout_config: LayoutConfig::default(),
            cached: HashMap::new(),
            cache_lru: VecDeque::new(),
            last_func_id: None,
            forced_zoom_override: None,
            forced_pan_offset: Vec2::ZERO,
            snapshot: CfgFrameSnapshot::default(),
        }
    }

    /// Evicts cached layout and text galleys for `func_id`.
    pub fn invalidate_func(&mut self, func_id: FuncId) {
        self.cached.remove(&func_id);
        self.cache_lru.retain(|&id| id != func_id);
    }

    /// Clears all cached CFG layouts and block galleys.
    pub fn invalidate_all(&mut self) {
        self.cached.clear();
        self.cache_lru.clear();
    }

    /// Fits the viewport rectangle to `layout.content_bounds`.
    pub fn reset_view_to_fit(&mut self, layout: &CfgLayout) {
        let cb = layout.content_bounds;
        self.scene_rect = Rect::from_min_size(
            pos2(cb.x, cb.y),
            vec2(cb.width.max(320.0), cb.height.max(240.0)),
        );
    }

    /// Fits the viewport to the currently cached function's CFG if ready.
    pub fn fit_active_func(&mut self, func_id: FuncId) {
        if let Some(entry) = self.cached.get(&func_id)
            && let CachedLayoutState::Ready(ref layout) = entry.layout
        {
            let layout = Arc::clone(layout);
            self.reset_view_to_fit(&layout);
        }
    }

    fn touch_lru(&mut self, func_id: FuncId) {
        self.cache_lru.retain(|&id| id != func_id);
        self.cache_lru.push_back(func_id);
        while self.cached.len() > CFG_CACHE_CAP {
            if let Some(evict) = self.cache_lru.pop_front() {
                self.cached.remove(&evict);
            } else {
                break;
            }
        }
    }

    /// Ensures the CFG layout and per-block `Arc<Galley>` cache are up-to-date for `cfg`.
    pub fn ensure_cached(
        &mut self,
        ui: &egui::Ui,
        base: &BinaryIndex,
        snap: &OverlaySnapshot,
        cfg: &FunctionCfg,
    ) {
        let func_rev = snap.func_rev(cfg.func_id);
        let needs_rebuild = match self.cached.get(&cfg.func_id) {
            Some(entry) => entry.func_rev != func_rev || entry.overlay_rev != snap.revision,
            None => true,
        };
        if !needs_rebuild {
            self.touch_lru(cfg.func_id);
            return;
        }

        let mut block_inputs = Vec::with_capacity(cfg.blocks.len());
        let mut block_meta = HashMap::with_capacity(cfg.blocks.len());

        let header_font = FontId::monospace(12.5);
        let insn_font = FontId::monospace(11.5);
        let func_name = snap.func_name(base, cfg.func_id);

        for bb in &cfg.blocks {
            let title = if bb.id == cfg.entry_block {
                format!("{func_name} ({:#x})", bb.start_va)
            } else {
                format!("loc_{:x}", bb.start_va)
            };

            let mut job = LayoutJob::default();
            job.wrap.max_width = f32::INFINITY;
            job.append(
                &format!("{title}\n"),
                0.0,
                TextFormat {
                    font_id: header_font.clone(),
                    color: if bb.id == cfg.entry_block {
                        theme::INK_PRIMARY
                    } else {
                        theme::INK_EMPHASIS
                    },
                    ..Default::default()
                },
            );

            let mut comments = Vec::new();
            if let Some(plate) = snap.comment_at(bb.start_va)
                && (plate.kind == CommentKind::Plate || bb.insns.is_empty())
            {
                let cmt_line = format!("// {}\n", plate.text);
                comments.push(plate.text.clone());
                job.append(
                    &cmt_line,
                    0.0,
                    TextFormat {
                        font_id: insn_font.clone(),
                        color: theme::INK_SECONDARY,
                        ..Default::default()
                    },
                );
            }

            for insn in &bb.insns {
                let mut ops = insn.operands.clone();
                let mut is_named_call = false;
                if let Some(target_va) = insn.call_target
                    && let Some(target_name) = snap.func_name_at(base, target_va)
                {
                    ops = format!("{target_name} ; {target_va:#x}");
                    is_named_call = !target_name.starts_with("sub_");
                }
                let comment_suffix = if let Some(cmt) = snap.comment_at(insn.va) {
                    if !comments.contains(&cmt.text) {
                        comments.push(cmt.text.clone());
                    }
                    format!("  // {}", cmt.text)
                } else {
                    String::new()
                };

                job.append(
                    &format!("{:#x} ", insn.va),
                    0.0,
                    TextFormat {
                        font_id: insn_font.clone(),
                        color: theme::INK_MUTED,
                        ..Default::default()
                    },
                );
                job.append(
                    &format!("{:<6} ", insn.mnemonic),
                    0.0,
                    TextFormat {
                        font_id: insn_font.clone(),
                        color: theme::INK_PRIMARY,
                        ..Default::default()
                    },
                );
                job.append(
                    &ops,
                    0.0,
                    TextFormat {
                        font_id: insn_font.clone(),
                        color: if is_named_call {
                            theme::INK_EMPHASIS
                        } else {
                            theme::INK_CODE
                        },
                        ..Default::default()
                    },
                );
                if !comment_suffix.is_empty() {
                    job.append(
                        &comment_suffix,
                        0.0,
                        TextFormat {
                            font_id: insn_font.clone(),
                            color: theme::INK_SECONDARY,
                            ..Default::default()
                        },
                    );
                }
                job.append(
                    "\n",
                    0.0,
                    TextFormat {
                        font_id: insn_font.clone(),
                        color: Color32::TRANSPARENT,
                        ..Default::default()
                    },
                );
            }

            let galley = ui.fonts_mut(|f| f.layout_job(job));
            let w = (galley.size().x + 22.0).clamp(200.0, 620.0);
            let h = (galley.size().y + 14.0).clamp(44.0, 900.0);

            block_inputs.push(CfgBlockInput {
                id: bb.id,
                label: title.clone(),
                size: Size2::new(w, h),
            });

            let computed_end = bb
                .insns
                .last()
                .map(|i| i.va + i.bytes.len().max(1) as u64)
                .unwrap_or(bb.start_va + 4)
                .max(bb.end_va);
            block_meta.insert(
                bb.id,
                BlockVisualMeta {
                    start_va: bb.start_va,
                    end_va: computed_end,
                    title,
                    galley,
                    comments,
                },
            );
        }

        let edges: Vec<CfgEdgeInput> = cfg
            .edges
            .iter()
            .map(|e| CfgEdgeInput {
                from: e.from,
                to: e.to,
                kind: match e.kind {
                    CfgBranchKind::Unconditional => EdgeKind::Unconditional,
                    CfgBranchKind::True => EdgeKind::ConditionalTrue,
                    CfgBranchKind::False => EdgeKind::ConditionalFalse,
                },
            })
            .collect();

        let layout = match layout_cfg(
            &CfgGraph {
                entry: cfg.entry_block,
                blocks: block_inputs,
                edges,
            },
            &self.layout_config,
        ) {
            Ok(res) => {
                let arc = Arc::new(res);
                if self.last_func_id != Some(cfg.func_id) {
                    self.reset_view_to_fit(&arc);
                    self.last_func_id = Some(cfg.func_id);
                }
                CachedLayoutState::Ready(arc)
            }
            Err(LayoutError::ComplexityGuardExceeded {
                blocks,
                edges,
                max_blocks,
                max_edges,
            }) => CachedLayoutState::ComplexityExceeded(format!(
                "CFG complexity guard triggered ({blocks} blocks / {edges} edges; limit {max_blocks} blocks / {max_edges} edges). Use Disassembly or C Pseudocode view."
            )),
            Err(err) => {
                CachedLayoutState::ComplexityExceeded(format!("CFG layout unavailable: {err}"))
            }
        };

        self.cached.insert(
            cfg.func_id,
            CachedCfg {
                func_rev,
                overlay_rev: snap.revision,
                layout,
                block_meta,
            },
        );
        self.touch_lru(cfg.func_id);
    }

    /// Shows the CFG for `func_id` fetched from `BinDb`.
    pub fn show_db_function(
        &mut self,
        ui: &mut egui::Ui,
        db: &BinDb,
        snap: &OverlaySnapshot,
        func_id: FuncId,
        sync: &mut SelectionSync,
    ) {
        match db.function_cfg(func_id) {
            Ok(cfg) => self.show_cfg(ui, &db.base, snap, &cfg, sync),
            Err(err) => {
                ui.label(format!("CFG error: {err}"));
            }
        }
    }

    /// Renders an explicit `FunctionCfg` (shared by `show_db_function` and stress benchmarks).
    pub fn show_cfg(
        &mut self,
        ui: &mut egui::Ui,
        base: &BinaryIndex,
        snap: &OverlaySnapshot,
        cfg: &FunctionCfg,
        sync: &mut SelectionSync,
    ) {
        self.ensure_cached(ui, base, snap, cfg);
        let Some(entry) = self.cached.get(&cfg.func_id) else {
            return;
        };

        let layout = match &entry.layout {
            CachedLayoutState::Ready(layout) => Arc::clone(layout),
            CachedLayoutState::ComplexityExceeded(msg) => {
                self.snapshot = CfgFrameSnapshot {
                    func_id: cfg.func_id,
                    overlay_rev: snap.revision,
                    total_blocks: cfg.blocks.len(),
                    total_edges: cfg.edges.len(),
                    complexity_guard_message: Some(msg.clone()),
                    ..Default::default()
                };
                ui.colored_label(theme::INK_SECONDARY, msg);
                return;
            }
        };

        let outer_size = ui.available_size().max(vec2(320.0, 240.0));
        if let Some(zoom) = self.forced_zoom_override {
            let view_w = (outer_size.x / zoom.max(0.05)).max(64.0);
            let view_h = (outer_size.y / zoom.max(0.05)).max(64.0);
            let cb = layout.content_bounds;
            let center = pos2(
                cb.center_x() + self.forced_pan_offset.x,
                cb.y + view_h * 0.45 + self.forced_pan_offset.y,
            );
            self.scene_rect = Rect::from_center_size(center, vec2(view_w, view_h));
        }

        let current_zoom = (outer_size.x / self.scene_rect.width().max(1.0)).clamp(0.08, 3.0);
        let lod = LodTier::from_zoom_with_config(current_zoom, &self.layout_config);

        self.snapshot = CfgFrameSnapshot {
            func_id: cfg.func_id,
            overlay_rev: snap.revision,
            total_blocks: layout.blocks.len(),
            total_edges: layout.edges.len(),
            visible_blocks: 0,
            visible_edges: 0,
            lod: Some(lod),
            zoom: current_zoom,
            rendered_headers: Vec::new(),
            rendered_comments: Vec::new(),
            complexity_guard_message: None,
        };

        let mut clicked_rva: Option<Rva> = None;
        let mut hovered_rva: Option<Rva> = None;
        let active_block_id = sync.active_rva.and_then(|r| {
            entry
                .block_meta
                .iter()
                .find(|(_, m)| r >= m.start_va && r < m.end_va)
                .map(|(id, _)| *id)
        });

        let panel_rect = ui.available_rect_before_wrap();
        egui::Scene::new()
            .zoom_range(0.08..=3.0)
            .scroll_zooms(true)
            .show(ui, &mut self.scene_rect, |scene_ui| {
                let cb = layout.content_bounds;
                let world_bounds = Rect::from_min_size(pos2(cb.x, cb.y), vec2(cb.width, cb.height));
                scene_ui.expand_to_include_rect(world_bounds);

                let clip = scene_ui.clip_rect();
                let view_world = Rect2::from_min_max(
                    Point2::new(clip.min.x - 40.0, clip.min.y - 40.0),
                    Point2::new(clip.max.x + 40.0, clip.max.y + 40.0),
                );
                let painter = scene_ui.painter();
                let to_scene = scene_ui
                    .ctx()
                    .layer_transform_from_global(scene_ui.layer_id())
                    .unwrap_or_default();
                let pointer_scene = scene_ui
                    .input(|i| i.pointer.hover_pos().or(i.pointer.interact_pos()))
                    .map(|p| to_scene * p);
                let primary_clicked = scene_ui.input(|i| i.pointer.primary_clicked());

                // 1. Draw visible orthogonal edges + oriented arrowheads.
                for e_idx in layout.visible_edge_indices(view_world) {
                    self.snapshot.visible_edges += 1;
                    let edge = &layout.edges[e_idx];
                    let is_highlighted = active_block_id
                        .is_some_and(|id| id == edge.from || id == edge.to)
                        || edge.kind == EdgeKind::ConditionalTrue;
                    let (color, width) = if is_highlighted {
                        (theme::EDGE_HIGHLIGHT, 1.7)
                    } else if edge.is_back_edge || edge.kind == EdgeKind::BackEdge {
                        (theme::EDGE_BACK, 1.5)
                    } else if edge.kind == EdgeKind::ConditionalFalse {
                        (theme::EDGE_COND_FALSE, 1.5)
                    } else {
                        (theme::EDGE_UNCOND, 1.5)
                    };
                    let stroke = Stroke::new(width, color);
                    for win in edge.points.windows(2) {
                        painter.line_segment(
                            [pos2(win[0].x, win[0].y), pos2(win[1].x, win[1].y)],
                            stroke,
                        );
                    }
                    if edge.points.len() >= 2 {
                        let prev = edge.points[edge.points.len() - 2];
                        let tip = edge.points[edge.points.len() - 1];
                        let dx = tip.x - prev.x;
                        let dy = tip.y - prev.y;
                        let len = (dx * dx + dy * dy).sqrt().max(1e-4);
                        let ux = dx / len;
                        let uy = dy / len;
                        let nx = -uy;
                        let ny = ux;
                        let tip_p = pos2(tip.x, tip.y);
                        let left_p = pos2(tip.x - ux * 7.0 + nx * 4.5, tip.y - uy * 7.0 + ny * 4.5);
                        let right_p =
                            pos2(tip.x - ux * 7.0 - nx * 4.5, tip.y - uy * 7.0 - ny * 4.5);
                        painter.line_segment([tip_p, left_p], stroke);
                        painter.line_segment([tip_p, right_p], stroke);
                    }
                }

                // 2. Draw visible basic blocks at the selected LOD tier.
                let header_font = FontId::monospace(12.0);
                for b_idx in layout.visible_block_indices(view_world) {
                    self.snapshot.visible_blocks += 1;
                    let lb = &layout.blocks[b_idx];
                    let rect = Rect::from_min_size(
                        pos2(lb.rect.x, lb.rect.y),
                        vec2(lb.rect.width, lb.rect.height),
                    );
                    let Some(meta) = entry.block_meta.get(&lb.id) else {
                        continue;
                    };

                    let active_in_block = sync
                        .active_rva
                        .is_some_and(|r| r >= meta.start_va && r < meta.end_va);
                    let hovered_in_block = sync
                        .hovered_rva
                        .is_some_and(|r| r >= meta.start_va && r < meta.end_va);

                    let fill = if active_in_block {
                        theme::BG_SELECTION
                    } else if hovered_in_block {
                        theme::BG_HOVER
                    } else {
                        theme::BG_SURFACE
                    };
                    let border_color = if active_in_block {
                        theme::BORDER_ACTIVE
                    } else if hovered_in_block {
                        theme::BORDER_HOVER
                    } else {
                        theme::BORDER_STRONG
                    };

                    painter.rect(
                        rect,
                        6.0,
                        fill,
                        Stroke::new(if active_in_block { 1.5 } else { 1.0 }, border_color),
                        StrokeKind::Inside,
                    );

                    self.snapshot.rendered_headers.push(meta.title.clone());
                    for cmt in &meta.comments {
                        self.snapshot.rendered_comments.push(cmt.clone());
                    }

                    match lod {
                        LodTier::Overview => {
                            // Blocks + edges only, zero text shaping/drawing.
                        }
                        LodTier::CompactHeaders => {
                            let header_color = if meta.title.starts_with("loc_") {
                                theme::INK_EMPHASIS
                            } else {
                                theme::INK_PRIMARY
                            };
                            painter.text(
                                pos2(rect.min.x + 8.0, rect.min.y + 6.0),
                                egui::Align2::LEFT_TOP,
                                &meta.title,
                                header_font.clone(),
                                header_color,
                            );
                            let mut sy = rect.min.y + 26.0;
                            while sy + 6.0 < rect.max.y {
                                let bar = Rect::from_min_size(
                                    pos2(rect.min.x + 10.0, sy),
                                    vec2((rect.width() - 28.0).max(20.0), 4.0),
                                );
                                painter.rect_filled(bar, 1.5, theme::BORDER_STRONG);
                                sy += 12.0;
                            }
                        }
                        LodTier::FullText => {
                            painter.galley(
                                pos2(rect.min.x + 8.0, rect.min.y + 6.0),
                                meta.galley.clone(),
                                theme::INK_CODE,
                            );
                        }
                    }

                    if let Some(p) = pointer_scene
                        && rect.contains(p)
                    {
                        hovered_rva = Some(meta.start_va);
                        if primary_clicked {
                            clicked_rva = Some(meta.start_va);
                        }
                    }
                }
            });

        if let Some(rva) = hovered_rva {
            sync.hovered_rva = Some(rva);
        }
        if let Some(rva) = clicked_rva {
            sync.active_rva = Some(rva);
        }

        // 3. Corner minimap (180x140px) for larger multi-block CFGs.
        let mm_size = vec2(180.0, 140.0);
        let mm_rect = Rect::from_min_size(
            pos2(
                panel_rect.max.x - mm_size.x - 12.0,
                panel_rect.max.y - mm_size.y - 12.0,
            ),
            mm_size,
        );
        if layout.blocks.len() > 16 && panel_rect.width() > 320.0 && panel_rect.height() > 220.0 {
            let mm_resp = ui.allocate_rect(mm_rect, Sense::click_and_drag());
            let mm_painter = ui.painter_at(mm_rect);
            mm_painter.rect(
                mm_rect,
                6.0,
                theme::minimap_fill(),
                Stroke::new(1.0, theme::BORDER_STRONG),
                StrokeKind::Inside,
            );
            let cb = layout.content_bounds;
            let bw = cb.width.max(1.0);
            let bh = cb.height.max(1.0);
            let scale = ((mm_size.x - 12.0) / bw).min((mm_size.y - 12.0) / bh);
            let origin = pos2(mm_rect.min.x + 6.0, mm_rect.min.y + 6.0);
            let to_mm = |wx: f32, wy: f32| -> Pos2 {
                pos2(
                    origin.x + (wx - cb.x) * scale,
                    origin.y + (wy - cb.y) * scale,
                )
            };
            let step = (layout.blocks.len() / 250).max(1);
            for lb in layout.blocks.iter().step_by(step) {
                let p0 = to_mm(lb.rect.x, lb.rect.y);
                let p1 = to_mm(lb.rect.right(), lb.rect.bottom());
                let r = Rect::from_min_max(p0, pos2(p1.x.max(p0.x + 1.5), p1.y.max(p0.y + 1.5)));
                mm_painter.rect_filled(r, 0.0, theme::EDGE_UNCOND);
            }
            let vp0 = to_mm(self.scene_rect.min.x, self.scene_rect.min.y);
            let vp1 = to_mm(self.scene_rect.max.x, self.scene_rect.max.y);
            mm_painter.rect_stroke(
                Rect::from_min_max(vp0, vp1).intersect(mm_rect),
                1.0,
                Stroke::new(1.5, theme::INK_EMPHASIS),
                StrokeKind::Inside,
            );
            if (mm_resp.clicked() || mm_resp.dragged())
                && let Some(pos) = mm_resp.interact_pointer_pos()
            {
                let world_x = cb.x + (pos.x - origin.x) / scale.max(1e-4);
                let world_y = cb.y + (pos.y - origin.y) / scale.max(1e-4);
                let sz = self.scene_rect.size();
                self.scene_rect = Rect::from_center_size(pos2(world_x, world_y), sz);
            }
        }
    }
}
