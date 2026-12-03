//! 60fps CFG canvas built on `egui::Scene` + `egui::Painter` with frustum culling,
//! 3-tier zoom LOD, cached `Arc<Galley>` block text, and corner minimap.

use std::collections::HashMap;
use std::sync::Arc;

use egui::text::LayoutJob;
use egui::{Color32, FontId, Galley, Pos2, Rect, Sense, Stroke, StrokeKind, TextFormat, Vec2, pos2, vec2};

use hexveil_spike_cfg_layout::{
    CfgGraphInput, CfgLayoutResult, EdgeKind, LayoutBlockInput, LayoutConfig, LayoutEdgeInput,
    LodTier, Rect2, Size2, layout_cfg,
};
use hexveil_spike_db::{BinaryIndex, BranchKind, FuncId, FunctionMeta, OverlaySnapshot, Rva};

use crate::selection::SelectionSync;

/// Observable frame state for automated tests and benchmarks.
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
}

struct CachedCfg {
    func_rev: u64,
    overlay_rev: u64,
    layout: Arc<CfgLayoutResult>,
    block_titles: HashMap<u32, String>,
    block_galleys: HashMap<u32, Arc<Galley>>,
    block_comments: HashMap<u32, String>,
}

/// Interactive pan/zoom CFG canvas with `(FuncId, func_rev)` layout caching.
pub struct CfgCanvas {
    pub scene_rect: Rect,
    cached: HashMap<FuncId, CachedCfg>,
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
    pub fn new() -> Self {
        Self {
            scene_rect: Rect::from_min_size(pos2(-20.0, -20.0), vec2(1200.0, 900.0)),
            cached: HashMap::new(),
            last_func_id: None,
            forced_zoom_override: None,
            forced_pan_offset: Vec2::ZERO,
            snapshot: CfgFrameSnapshot::default(),
        }
    }

    pub fn invalidate_func(&mut self, func_id: FuncId) {
        self.cached.remove(&func_id);
    }

    pub fn invalidate_all(&mut self) {
        self.cached.clear();
    }

    pub fn reset_view_to_fit(&mut self, layout: &CfgLayoutResult) {
        self.scene_rect = Rect::from_min_max(
            pos2(layout.bounds.min.x, layout.bounds.min.y),
            pos2(layout.bounds.max.x, layout.bounds.max.y),
        );
    }

    /// Computes or retrieves cached `CfgLayoutResult` and block galleys for `func`.
    pub fn ensure_cached(
        &mut self,
        ui: &egui::Ui,
        base: &BinaryIndex,
        snap: &OverlaySnapshot,
        func: &FunctionMeta,
    ) {
        let func_rev = snap.func_rev(func.id);
        let needs_rebuild = match self.cached.get(&func.id) {
            Some(entry) => entry.func_rev != func_rev || entry.overlay_rev != snap.revision,
            None => true,
        };
        if !needs_rebuild {
            return;
        }

        let mut block_inputs = Vec::with_capacity(func.blocks.len());
        let mut block_titles = HashMap::with_capacity(func.blocks.len());
        let mut block_galleys = HashMap::with_capacity(func.blocks.len());
        let mut block_comments = HashMap::with_capacity(func.blocks.len());

        let header_font = FontId::monospace(12.5);
        let insn_font = FontId::monospace(11.5);
        let func_name = snap.func_name(func);

        for bb in &func.blocks {
            let title = if bb.id == 0 {
                format!("{func_name} ({:#x})", bb.start_rva)
            } else {
                format!("loc_{:x}", bb.start_rva)
            };
            block_titles.insert(bb.id, title.clone());

            let mut job = LayoutJob::default();
            job.wrap.max_width = f32::INFINITY;
            job.append(
                &format!("{title}\n"),
                0.0,
                TextFormat {
                    font_id: header_font.clone(),
                    color: Color32::from_rgb(138, 198, 255),
                    ..Default::default()
                },
            );

            let mut max_chars = title.chars().count();
            for insn in &bb.insns {
                let mut ops = insn.operands.clone();
                if let Some(target_rva) = insn.call_target
                    && let Some(target_name) = snap.func_name_at(base, target_rva)
                {
                    ops = format!("{target_name} ; {target_rva:#x}");
                }
                let comment_suffix = if let Some(cmt) = snap.comment_at(insn.rva) {
                    block_comments.insert(bb.id, cmt.text.clone());
                    format!("  // {}", cmt.text)
                } else {
                    String::new()
                };
                let line = format!("{:x}  {} {}{}", insn.rva, insn.mnemonic, ops, comment_suffix);
                max_chars = max_chars.max(line.chars().count());

                job.append(
                    &format!("{:#x} ", insn.rva),
                    0.0,
                    TextFormat {
                        font_id: insn_font.clone(),
                        color: Color32::from_rgb(120, 134, 158),
                        ..Default::default()
                    },
                );
                job.append(
                    &format!("{:<6} ", insn.mnemonic),
                    0.0,
                    TextFormat {
                        font_id: insn_font.clone(),
                        color: Color32::from_rgb(240, 198, 116),
                        ..Default::default()
                    },
                );
                job.append(
                    &ops,
                    0.0,
                    TextFormat {
                        font_id: insn_font.clone(),
                        color: Color32::from_rgb(214, 222, 235),
                        ..Default::default()
                    },
                );
                if !comment_suffix.is_empty() {
                    job.append(
                        &comment_suffix,
                        0.0,
                        TextFormat {
                            font_id: insn_font.clone(),
                            color: Color32::from_rgb(128, 203, 140),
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
            let w = (max_chars as f32 * 7.2 + 24.0).clamp(210.0, 560.0);
            let h = 28.0 + (bb.insns.len() as f32) * 16.5;
            block_inputs.push(LayoutBlockInput {
                id: bb.id,
                size: Size2::new(w, h),
            });
            block_galleys.insert(bb.id, galley);
        }

        let edges: Vec<LayoutEdgeInput> = func
            .edges
            .iter()
            .map(|e| LayoutEdgeInput {
                from: e.from,
                to: e.to,
                kind: match e.kind {
                    BranchKind::Unconditional => EdgeKind::Unconditional,
                    BranchKind::True => EdgeKind::TrueBranch,
                    BranchKind::False => EdgeKind::FalseBranch,
                },
            })
            .collect();

        let entry_block = func.blocks.first().map(|b| b.id).unwrap_or(0);
        let layout = Arc::new(
            layout_cfg(
                &CfgGraphInput {
                    entry_block,
                    blocks: block_inputs,
                    edges,
                },
                &LayoutConfig::default(),
            )
            .unwrap_or_else(|_| CfgLayoutResult {
                blocks: Vec::new(),
                block_index_by_id: HashMap::new(),
                edges: Vec::new(),
                bounds: Rect2::from_min_size(
                    hexveil_spike_cfg_layout::Point2::new(0.0, 0.0),
                    Size2::new(400.0, 200.0),
                ),
                layer_count: 0,
                dummy_count: 0,
                stage_timings_us: Default::default(),
            }),
        );

        if self.last_func_id != Some(func.id) {
            self.reset_view_to_fit(&layout);
            self.last_func_id = Some(func.id);
        }

        self.cached.insert(
            func.id,
            CachedCfg {
                func_rev,
                overlay_rev: snap.revision,
                layout,
                block_titles,
                block_galleys,
                block_comments,
            },
        );
    }

    /// Shows the interactive CFG canvas (or a specific `FunctionMeta` for stress benchmarking).
    pub fn show_function(
        &mut self,
        ui: &mut egui::Ui,
        base: &BinaryIndex,
        snap: &OverlaySnapshot,
        func: &FunctionMeta,
        sync: &mut SelectionSync,
    ) {
        self.ensure_cached(ui, base, snap, func);
        let Some(entry) = self.cached.get(&func.id) else {
            return;
        };
        let layout = entry.layout.clone();

        let outer_size = ui.available_size().max(vec2(320.0, 240.0));
        if let Some(zoom) = self.forced_zoom_override {
            let view_w = (outer_size.x / zoom.max(0.05)).max(64.0);
            let view_h = (outer_size.y / zoom.max(0.05)).max(64.0);
            let center = pos2(
                layout.bounds.center().x + self.forced_pan_offset.x,
                layout.bounds.min.y + view_h * 0.45 + self.forced_pan_offset.y,
            );
            self.scene_rect = Rect::from_center_size(center, vec2(view_w, view_h));
        }

        let current_zoom = (outer_size.x / self.scene_rect.width().max(1.0)).clamp(0.08, 3.0);
        let lod = LodTier::from_zoom(current_zoom);

        self.snapshot = CfgFrameSnapshot {
            func_id: func.id,
            overlay_rev: snap.revision,
            total_blocks: layout.blocks.len(),
            total_edges: layout.edges.len(),
            visible_blocks: 0,
            visible_edges: 0,
            lod: Some(lod),
            zoom: current_zoom,
            rendered_headers: Vec::new(),
            rendered_comments: Vec::new(),
        };

        let mut clicked_rva: Option<Rva> = None;
        let mut hovered_rva: Option<Rva> = None;

        let panel_rect = ui.available_rect_before_wrap();
        egui::Scene::new()
            .zoom_range(0.08..=3.0)
            .scroll_zooms(true)
            .show(ui, &mut self.scene_rect, |scene_ui| {
                let world_bounds = Rect::from_min_max(
                    pos2(layout.bounds.min.x, layout.bounds.min.y),
                    pos2(layout.bounds.max.x, layout.bounds.max.y),
                );
                scene_ui.expand_to_include_rect(world_bounds);

                let clip = scene_ui.clip_rect();
                let view_world = Rect2::from_min_max(
                    hexveil_spike_cfg_layout::Point2::new(clip.min.x - 40.0, clip.min.y - 40.0),
                    hexveil_spike_cfg_layout::Point2::new(clip.max.x + 40.0, clip.max.y + 40.0),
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

                // 1. Draw visible orthogonal edges + arrowheads
                for e_idx in layout.visible_edge_indices(view_world) {
                    self.snapshot.visible_edges += 1;
                    let edge = &layout.edges[e_idx];
                    let color = if edge.is_back_edge {
                        Color32::from_rgb(235, 179, 64)
                    } else {
                        match edge.kind {
                            EdgeKind::TrueBranch => Color32::from_rgb(78, 201, 120),
                            EdgeKind::FalseBranch => Color32::from_rgb(228, 96, 96),
                            EdgeKind::Unconditional => Color32::from_rgb(122, 162, 218),
                        }
                    };
                    let stroke = Stroke::new(1.6, color);
                    for win in edge.points.windows(2) {
                        painter.line_segment(
                            [pos2(win[0].x, win[0].y), pos2(win[1].x, win[1].y)],
                            stroke,
                        );
                    }
                    if let Some(&tip) = edge.points.last() {
                        let arrow = [
                            pos2(tip.x, tip.y),
                            pos2(tip.x - 4.5, tip.y - 7.0),
                            pos2(tip.x + 4.5, tip.y - 7.0),
                        ];
                        painter.line_segment([arrow[0], arrow[1]], stroke);
                        painter.line_segment([arrow[0], arrow[2]], stroke);
                    }
                }

                // 2. Draw visible basic blocks at the selected LOD tier
                let header_font = FontId::monospace(12.0);
                for b_idx in layout.visible_block_indices(view_world) {
                    self.snapshot.visible_blocks += 1;
                    let lb = &layout.blocks[b_idx];
                    let rect = Rect::from_min_max(
                        pos2(lb.rect.min.x, lb.rect.min.y),
                        pos2(lb.rect.max.x, lb.rect.max.y),
                    );
                    let bb = &func.blocks[lb.id as usize];
                    let bb_end_rva = bb
                        .insns
                        .last()
                        .map(|i| i.rva + 4)
                        .unwrap_or(bb.start_rva + 4);
                    let active_in_block = sync
                        .active_rva
                        .is_some_and(|r| r >= bb.start_rva && r < bb_end_rva);
                    let hovered_in_block = sync
                        .hovered_rva
                        .is_some_and(|r| r >= bb.start_rva && r < bb_end_rva);

                    let fill = if active_in_block {
                        Color32::from_rgb(35, 48, 72)
                    } else if hovered_in_block {
                        Color32::from_rgb(29, 36, 52)
                    } else {
                        Color32::from_rgb(23, 27, 36)
                    };
                    let border_color = if active_in_block {
                        Color32::from_rgb(104, 178, 255)
                    } else {
                        Color32::from_rgb(66, 78, 100)
                    };

                    painter.rect(
                        rect,
                        4.0,
                        fill,
                        Stroke::new(if active_in_block { 2.0 } else { 1.0 }, border_color),
                        StrokeKind::Inside,
                    );

                    if let Some(title) = entry.block_titles.get(&lb.id) {
                        self.snapshot.rendered_headers.push(title.clone());
                    }
                    if let Some(cmt) = entry.block_comments.get(&lb.id) {
                        self.snapshot.rendered_comments.push(cmt.clone());
                    }

                    match lod {
                        LodTier::Overview => {
                            // Blocks + edges only, zero text shaping/drawing.
                        }
                        LodTier::HeadersOnly => {
                            let title = entry
                                .block_titles
                                .get(&lb.id)
                                .map(String::as_str)
                                .unwrap_or("bb");
                            painter.text(
                                pos2(rect.min.x + 8.0, rect.min.y + 6.0),
                                egui::Align2::LEFT_TOP,
                                title,
                                header_font.clone(),
                                Color32::from_rgb(138, 198, 255),
                            );
                            // Draw lightweight skeleton lines for instructions.
                            let mut sy = rect.min.y + 26.0;
                            while sy + 6.0 < rect.max.y {
                                let bar = Rect::from_min_size(
                                    pos2(rect.min.x + 10.0, sy),
                                    vec2((rect.width() - 28.0).max(20.0), 4.0),
                                );
                                painter.rect_filled(bar, 1.5, Color32::from_rgb(64, 74, 92));
                                sy += 12.0;
                            }
                        }
                        LodTier::FullText => {
                            if let Some(galley) = entry.block_galleys.get(&lb.id) {
                                painter.galley(
                                    pos2(rect.min.x + 8.0, rect.min.y + 6.0),
                                    galley.clone(),
                                    Color32::LIGHT_GRAY,
                                );
                            }
                        }
                    }

                    if let Some(p) = pointer_scene
                        && rect.contains(p)
                    {
                        hovered_rva = Some(bb.start_rva);
                        if primary_clicked {
                            clicked_rva = Some(bb.start_rva);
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

        // 3. Corner minimap (180x140px) showing total CFG bounds and live viewport indicator
        let mm_size = vec2(180.0, 140.0);
        let mm_rect = Rect::from_min_size(
            pos2(
                panel_rect.max.x - mm_size.x - 12.0,
                panel_rect.max.y - mm_size.y - 12.0,
            ),
            mm_size,
        );
        if panel_rect.width() > 240.0 && panel_rect.height() > 200.0 {
            let mm_resp = ui.allocate_rect(mm_rect, Sense::click_and_drag());
            let mm_painter = ui.painter_at(mm_rect);
            mm_painter.rect(
                mm_rect,
                4.0,
                Color32::from_rgba_unmultiplied(14, 17, 24, 215),
                Stroke::new(1.0, Color32::from_rgb(66, 78, 100)),
                StrokeKind::Inside,
            );
            let bw = layout.bounds.width().max(1.0);
            let bh = layout.bounds.height().max(1.0);
            let scale = ((mm_size.x - 12.0) / bw).min((mm_size.y - 12.0) / bh);
            let origin = pos2(mm_rect.min.x + 6.0, mm_rect.min.y + 6.0);
            let to_mm = |wx: f32, wy: f32| -> Pos2 {
                pos2(
                    origin.x + (wx - layout.bounds.min.x) * scale,
                    origin.y + (wy - layout.bounds.min.y) * scale,
                )
            };
            // Draw downsampled block dots/rects in minimap
            let step = (layout.blocks.len() / 250).max(1);
            for lb in layout.blocks.iter().step_by(step) {
                let p0 = to_mm(lb.rect.min.x, lb.rect.min.y);
                let p1 = to_mm(lb.rect.max.x, lb.rect.max.y);
                let r = Rect::from_min_max(p0, pos2(p1.x.max(p0.x + 1.5), p1.y.max(p0.y + 1.5)));
                mm_painter.rect_filled(r, 0.0, Color32::from_rgb(98, 134, 186));
            }
            let vp0 = to_mm(self.scene_rect.min.x, self.scene_rect.min.y);
            let vp1 = to_mm(self.scene_rect.max.x, self.scene_rect.max.y);
            mm_painter.rect_stroke(
                Rect::from_min_max(vp0, vp1).intersect(mm_rect),
                1.0,
                Stroke::new(1.5, Color32::from_rgb(245, 196, 81)),
                StrokeKind::Inside,
            );
            if (mm_resp.clicked() || mm_resp.dragged())
                && let Some(pos) = mm_resp.interact_pointer_pos()
            {
                let world_x = layout.bounds.min.x + (pos.x - origin.x) / scale.max(1e-4);
                let world_y = layout.bounds.min.y + (pos.y - origin.y) / scale.max(1e-4);
                let sz = self.scene_rect.size();
                self.scene_rect = Rect::from_center_size(pos2(world_x, world_y), sz);
            }
        }
    }
}
