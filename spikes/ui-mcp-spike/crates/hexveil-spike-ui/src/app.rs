//! Docked 3-panel `HexveilStudioApp` (`egui_tiles 0.19` + `eframe 0.38`) wired to `HexDb`.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use egui::{Color32, RichText, Ui, WidgetText};
use egui_tiles::{Behavior, TileId, Tree, UiResponse};
use hexveil_spike_db::synth::{decompile_function, format_disasm_row, format_disasm_row_text};
use hexveil_spike_db::{ChangeAuthor, CommentKind, HexDb, OverlayOp, OverlaySnapshot};

use crate::cfg_canvas::CfgCanvas;
use crate::code_view::{CodeRowContent, CodeView, StyledSpan};
use crate::fonts::install_system_fonts;
use crate::selection::SelectionSync;

/// The 3 core reverse-engineering studio panels inside `egui_tiles`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StudioPane {
    CfgGraph,
    Disassembly,
    Pseudocode,
}

/// Interactive 3-panel studio application backed by wait-free `HexDb` snapshots.
pub struct HexveilStudioApp {
    pub db: Arc<HexDb>,
    pub sync: SelectionSync,
    pub cfg_canvas: CfgCanvas,
    pub disasm_view: CodeView,
    pub pseudocode_view: CodeView,
    pub tree: Tree<StudioPane>,
    pub symbol_filter: String,
    pub comment_draft: String,
    pub repaint_notifications: Arc<AtomicU64>,
    pub last_seen_rev: u64,
    pub last_frame_sidebar_names: Vec<String>,
    pub last_frame_pseudocode_lines: Vec<String>,
    pub mcp_endpoint_label: Option<String>,
}

impl HexveilStudioApp {
    pub fn new(db: Arc<HexDb>, ctx: &egui::Context) -> Self {
        install_system_fonts(ctx);
        let repaint_notifications = Arc::new(AtomicU64::new(0));
        let counter_clone = repaint_notifications.clone();
        let ctx_clone = ctx.clone();
        db.set_repaint_hook(Arc::new(move || {
            counter_clone.fetch_add(1, Ordering::SeqCst);
            ctx_clone.request_repaint();
        }));

        let active_rva = db.base.functions.first().map(|f| f.rva);
        let tree = Tree::new_horizontal(
            egui::Id::unique("hexveil_studio_dock"),
            vec![
                StudioPane::CfgGraph,
                StudioPane::Disassembly,
                StudioPane::Pseudocode,
            ],
        );

        Self {
            db,
            sync: SelectionSync {
                active_func: 0,
                active_rva,
                hovered_rva: None,
                jump_requested_rva: None,
            },
            cfg_canvas: CfgCanvas::new(),
            disasm_view: CodeView::new("disasm_code_view"),
            pseudocode_view: CodeView::new("pseudocode_code_view"),
            tree,
            symbol_filter: String::new(),
            comment_draft: String::new(),
            repaint_notifications,
            last_seen_rev: 0,
            last_frame_sidebar_names: Vec::new(),
            last_frame_pseudocode_lines: Vec::new(),
            mcp_endpoint_label: None,
        }
    }

    /// Renders one complete studio frame (shared by live `eframe` and headless tests).
    pub fn render_ui(&mut self, ui: &mut Ui) {
        install_system_fonts(ui.ctx());
        let snap = self.db.overlay();

        if snap.revision != self.last_seen_rev {
            self.disasm_view.invalidate();
            self.pseudocode_view.invalidate();
            self.last_seen_rev = snap.revision;
        }

        if let Some(jump_rva) = self.sync.jump_requested_rva.take()
            && let Some(target_func) = self.db.base.func_by_rva(jump_rva)
        {
            self.sync.active_func = target_func.id;
            self.sync.active_rva = Some(target_func.rva);
            if let Some(pos) = self
                .db
                .base
                .functions
                .iter()
                .position(|f| f.id == target_func.id)
            {
                self.disasm_view.scroll_to_row = Some(pos * 16);
            }
        }

        egui::Panel::top("hexveil_top_bar").show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new("hexveil")
                        .strong()
                        .color(Color32::from_rgb(138, 198, 255)),
                );
                ui.separator();
                ui.label(format!("arch: {}", self.db.base.arch));
                ui.separator();
                ui.label(format!("overlay rev: {}", snap.revision));
                ui.separator();
                if let Some(func) = self.db.base.func_by_id(self.sync.active_func) {
                    ui.label(format!(
                        "fn: {} ({:#x})",
                        snap.func_name(func),
                        func.rva
                    ));
                }
                if let Some(rva) = self.sync.active_rva {
                    ui.separator();
                    ui.label(format!("rva: {rva:#x}"));
                }
                if let Some(lod) = self.cfg_canvas.snapshot.lod {
                    ui.separator();
                    ui.label(format!("CFG LOD: {lod:?}"));
                }
                if let Some(ep) = &self.mcp_endpoint_label {
                    ui.separator();
                    ui.label(format!("MCP: {ep}"));
                }
            });
        });

        egui::Panel::left("hexveil_symbol_sidebar")
            .default_size(240.0)
            .resizable(true)
            .show(ui, |ui| {
                ui.heading("Symbols");
                ui.add(
                    egui::TextEdit::singleline(&mut self.symbol_filter)
                        .hint_text("Filter symbols...")
                        .desired_width(f32::INFINITY),
                );
                ui.separator();

                self.last_frame_sidebar_names.clear();
                let filter_lc = self.symbol_filter.to_lowercase();
                let mut selected_jump: Option<(u32, u64, usize)> = None;

                egui::ScrollArea::vertical()
                    .id_salt("symbol_list_scroll")
                    .max_height((ui.available_height() - 90.0).max(120.0))
                    .show(ui, |ui| {
                        for (idx, func) in self.db.base.functions.iter().take(200).enumerate() {
                            let name = snap.func_name(func).to_string();
                            if !filter_lc.is_empty()
                                && !name.to_lowercase().contains(&filter_lc)
                            {
                                continue;
                            }
                            self.last_frame_sidebar_names.push(name.clone());
                            let selected = self.sync.active_func == func.id;
                            let label = format!("{name}  {:#x}", func.rva);
                            if ui.selectable_label(selected, label).clicked() {
                                selected_jump = Some((func.id, func.rva, idx * 16));
                            }
                        }
                    });

                if let Some((fid, frva, row)) = selected_jump {
                    self.sync.active_func = fid;
                    self.sync.active_rva = Some(frva);
                    self.disasm_view.scroll_to_row = Some(row);
                }

                ui.separator();
                ui.label("Comment @ active RVA (UTF-8 / IME):");
                ui.add(
                    egui::TextEdit::singleline(&mut self.comment_draft)
                        .id(egui::Id::unique("korean_comment_input"))
                        .hint_text("키 스케줄 초기화...")
                        .desired_width(f32::INFINITY),
                );
                if ui.button("Apply Comment").clicked()
                    && let Some(rva) = self.sync.active_rva
                {
                    let text = if self.comment_draft.trim().is_empty() {
                        None
                    } else {
                        Some(self.comment_draft.clone())
                    };
                    let _ = self.db.commit_batch(
                        ChangeAuthor::User,
                        vec![OverlayOp::SetComment {
                            rva,
                            text,
                            kind: CommentKind::Line,
                        }],
                    );
                }
            });

        let base = self.db.base.clone();
        let snap_owned = Arc::clone(&snap);
        let mut tree = std::mem::replace(
            &mut self.tree,
            Tree::empty(egui::Id::unique("hexveil_studio_dock_tmp")),
        );

        egui::CentralPanel::default().show(ui, |ui| {
            let mut behavior = StudioBehavior {
                base: &base,
                snap: &snap_owned,
                sync: &mut self.sync,
                cfg_canvas: &mut self.cfg_canvas,
                disasm_view: &mut self.disasm_view,
                pseudocode_view: &mut self.pseudocode_view,
                pseudocode_lines_out: &mut self.last_frame_pseudocode_lines,
            };
            tree.ui(&mut behavior, ui);
        });

        self.tree = tree;
    }
}

impl eframe::App for HexveilStudioApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.render_ui(ui);
    }
}

struct StudioBehavior<'a> {
    base: &'a hexveil_spike_db::BinaryIndex,
    snap: &'a OverlaySnapshot,
    sync: &'a mut SelectionSync,
    cfg_canvas: &'a mut CfgCanvas,
    disasm_view: &'a mut CodeView,
    pseudocode_view: &'a mut CodeView,
    pseudocode_lines_out: &'a mut Vec<String>,
}

impl Behavior<StudioPane> for StudioBehavior<'_> {
    fn tab_title_for_pane(&mut self, pane: &StudioPane) -> WidgetText {
        match pane {
            StudioPane::CfgGraph => "CFG Graph".into(),
            StudioPane::Disassembly => "Disassembly (1M+ lines)".into(),
            StudioPane::Pseudocode => "C Pseudocode".into(),
        }
    }

    fn pane_ui(&mut self, ui: &mut Ui, _tile_id: TileId, pane: &mut StudioPane) -> UiResponse {
        match pane {
            StudioPane::CfgGraph => {
                if let Some(func) = self.base.func_by_id(self.sync.active_func) {
                    self.cfg_canvas
                        .show_function(ui, self.base, self.snap, func, self.sync);
                }
            }
            StudioPane::Disassembly => {
                let total_rows = self.base.total_disasm_lines;
                let base = self.base;
                let snap = self.snap;
                self.disasm_view.show(
                    ui,
                    snap.revision,
                    total_rows,
                    self.sync,
                    |row_idx| {
                        let row = format_disasm_row(base, snap, row_idx);
                        let plain_text = format_disasm_row_text(&row);
                        let mut spans = vec![
                            StyledSpan {
                                text: format!("{:#012x}  ", row.rva),
                                color: Color32::from_rgb(120, 134, 158),
                            },
                            StyledSpan {
                                text: format!("{:<8}  ", row.bytes_hex),
                                color: Color32::from_rgb(100, 110, 128),
                            },
                            StyledSpan {
                                text: format!("{:<8} ", row.mnemonic),
                                color: if row.is_func_header {
                                    Color32::from_rgb(138, 198, 255)
                                } else {
                                    Color32::from_rgb(240, 198, 116)
                                },
                            },
                            StyledSpan {
                                text: row.operands,
                                color: Color32::from_rgb(214, 222, 235),
                            },
                        ];
                        if let Some(cmt) = row.comment {
                            spans.push(StyledSpan {
                                text: format!("  // {cmt}"),
                                color: Color32::from_rgb(128, 203, 140),
                            });
                        }
                        CodeRowContent {
                            rva: row.rva,
                            plain_text,
                            spans,
                            double_click_target: row.call_target,
                        }
                    },
                    |row_idx| {
                        let row = format_disasm_row(base, snap, row_idx);
                        format_disasm_row_text(&row)
                    },
                );
            }
            StudioPane::Pseudocode => {
                self.pseudocode_lines_out.clear();
                if let Some(dec) = decompile_function(self.base, self.snap, self.sync.active_func)
                {
                    let total_rows = dec.lines.len();
                    for l in &dec.lines {
                        self.pseudocode_lines_out.push(l.text.clone());
                    }
                    let lines = &dec.lines;
                    self.pseudocode_view.show(
                        ui,
                        self.snap.revision ^ ((dec.func_id as u64) << 32),
                        total_rows,
                        self.sync,
                        |idx| {
                            let line = &lines[idx];
                            let is_comment = line.text.trim_start().starts_with("//");
                            CodeRowContent {
                                rva: line.rva,
                                plain_text: line.text.clone(),
                                spans: vec![
                                    StyledSpan {
                                        text: format!("{:>3} │ ", idx + 1),
                                        color: Color32::from_rgb(100, 110, 128),
                                    },
                                    StyledSpan {
                                        text: line.text.clone(),
                                        color: if is_comment {
                                            Color32::from_rgb(128, 203, 140)
                                        } else {
                                            Color32::from_rgb(218, 226, 240)
                                        },
                                    },
                                ],
                                double_click_target: None,
                            }
                        },
                        |idx| lines[idx].text.clone(),
                    );
                }
            }
        }
        UiResponse::None
    }
}
