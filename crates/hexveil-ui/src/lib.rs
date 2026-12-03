//! GPU-native 3-panel Hexveil Studio UI built on `eframe`/`egui 0.38`, `wgpu 30`,
//! `egui_tiles 0.19`, and `egui_system_font_provider` with zero bundled default fonts.

pub mod fonts;

use std::sync::Arc;

use egui::epaint::StrokeKind;
use hexveil_cfg_layout::{
    CfgBlockInput, CfgEdgeInput, CfgGraph, EdgeKind, LayoutConfig, Size2, layout_cfg,
};
use hexveil_db::{FuncId, HexDb};
use hexveil_decompile::CfgBranchKind;

/// Dockable workspace panes inside `HexveilStudioApp`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StudioPane {
    Disasm,
    Decompile,
    Cfg,
}

impl StudioPane {
    /// Human-readable tab label.
    pub fn title(self) -> &'static str {
        match self {
            Self::Disasm => "Disasm",
            Self::Decompile => "Decompile",
            Self::Cfg => "CFG",
        }
    }
}

/// Top-level `eframe::App` shell wired to `Arc<HexDb>` and `egui_tiles`.
pub struct HexveilStudioApp {
    db: Option<Arc<HexDb>>,
    selected_func: Option<FuncId>,
    func_filter: String,
    tree: egui_tiles::Tree<StudioPane>,
    repaint_hook_installed: bool,
}

impl Default for HexveilStudioApp {
    fn default() -> Self {
        Self::new(None)
    }
}

impl HexveilStudioApp {
    /// Construct a new studio shell optionally attached to an open [`HexDb`].
    pub fn new(db: Option<Arc<HexDb>>) -> Self {
        let selected_func = db
            .as_ref()
            .and_then(|d| (!d.base.functions.is_empty()).then_some(0));
        let tree = egui_tiles::Tree::new_horizontal(
            egui::Id::unique("hexveil_studio_tiles"),
            vec![StudioPane::Disasm, StudioPane::Decompile, StudioPane::Cfg],
        );
        Self {
            db,
            selected_func,
            func_filter: String::new(),
            tree,
            repaint_hook_installed: false,
        }
    }

    /// Attach or replace the active reactive database and select function 0 if present.
    pub fn set_db(&mut self, db: Arc<HexDb>) {
        self.selected_func = (!db.base.functions.is_empty()).then_some(0);
        self.repaint_hook_installed = false;
        self.db = Some(db);
    }

    /// Currently selected function ID, if any.
    pub fn selected_func(&self) -> Option<FuncId> {
        self.selected_func
    }

    /// Registers `ctx.request_repaint()` with `HexDb` once so external MCP/WAL
    /// writes wake the GPU UI loop without polling.
    pub fn install_repaint_hook(&mut self, ctx: &egui::Context) {
        if self.repaint_hook_installed {
            return;
        }
        if let Some(ref db) = self.db {
            let egui_ctx = ctx.clone();
            db.set_repaint_hook(Arc::new(move || {
                egui_ctx.request_repaint();
            }));
            self.repaint_hook_installed = true;
        }
    }

    /// Renders one frame of the 3-panel studio inside `ui` (used by `eframe::App::ui`
    /// and headless smoke tests).
    pub fn render_ui(&mut self, ui: &mut egui::Ui) {
        fonts::install_system_fonts(ui.ctx());
        self.install_repaint_hook(ui.ctx());

        egui::Panel::top("hexveil_top_bar").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading("hexveil studio");
                ui.separator();
                if let Some(ref db) = self.db {
                    let rev = db.overlay().revision;
                    ui.label(format!(
                        "{} | {} funcs | overlay rev {rev}",
                        db.base.arch_label(),
                        db.base.stats.function_count
                    ));
                } else {
                    ui.label("No binary loaded");
                }
            });
        });

        egui::Panel::left("hexveil_functions_panel")
            .default_size(240.0)
            .show(ui, |ui| {
                ui.heading("Functions");
                ui.text_edit_singleline(&mut self.func_filter);
                ui.separator();
                if let Some(ref db) = self.db {
                    let overlay = db.overlay();
                    let base = &db.base;
                    let filter_lower = self.func_filter.to_ascii_lowercase();
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        for (idx, func) in base.functions.iter().enumerate().take(250) {
                            let id = idx as FuncId;
                            let name = overlay.func_name(base, id);
                            if !filter_lower.is_empty()
                                && !name.to_ascii_lowercase().contains(&filter_lower)
                            {
                                continue;
                            }
                            let selected = self.selected_func == Some(id);
                            let label = format!("{:#x}  {}", func.start_va, name);
                            if ui.selectable_label(selected, label).clicked() {
                                self.selected_func = Some(id);
                            }
                        }
                    });
                } else {
                    ui.label("Open a Mach-O, ELF, or PE binary from CLI args.");
                }
            });

        egui::CentralPanel::default().show(ui, |ui| {
            let mut behavior = StudioBehavior {
                db: self.db.as_ref(),
                selected_func: self.selected_func,
            };
            self.tree.ui(&mut behavior, ui);
        });
    }
}

impl eframe::App for HexveilStudioApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.render_ui(ui);
    }
}

struct StudioBehavior<'a> {
    db: Option<&'a Arc<HexDb>>,
    selected_func: Option<FuncId>,
}

impl egui_tiles::Behavior<StudioPane> for StudioBehavior<'_> {
    fn pane_ui(
        &mut self,
        ui: &mut egui::Ui,
        _tile_id: egui_tiles::TileId,
        pane: &mut StudioPane,
    ) -> egui_tiles::UiResponse {
        match (pane, self.db, self.selected_func) {
            (StudioPane::Disasm, Some(db), Some(func_id)) => {
                let insns = db.base.disassemble_function(func_id, 200);
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for insn in insns {
                        ui.monospace(format!(
                            "{:#010x}  {:<12} {} {}",
                            insn.va,
                            insn.bytes_hex(),
                            insn.mnemonic,
                            insn.operands
                        ));
                    }
                });
            }
            (StudioPane::Decompile, Some(db), Some(func_id)) => {
                match db.decompile_function(func_id) {
                    Ok(dec) => {
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            ui.monospace(&dec.c_code);
                        });
                    }
                    Err(err) => {
                        ui.label(format!("Decompile error: {err}"));
                    }
                }
            }
            (StudioPane::Cfg, Some(db), Some(func_id)) => match db.function_cfg(func_id) {
                Ok(cfg) => {
                    let blocks: Vec<CfgBlockInput> = cfg
                        .blocks
                        .iter()
                        .map(|b| CfgBlockInput {
                            id: b.id,
                            label: format!("bb_{} @ {:#x}", b.id, b.start_va),
                            size: Size2::new(180.0, 48.0),
                        })
                        .collect();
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
                    let graph = CfgGraph {
                        entry: cfg.entry_block,
                        blocks,
                        edges,
                    };
                    if let Ok(layout) = layout_cfg(&graph, &LayoutConfig::default()) {
                        let desired = egui::vec2(
                            layout.bounds.width.max(240.0),
                            layout.bounds.height.max(180.0),
                        );
                        egui::ScrollArea::both().show(ui, |ui| {
                            let (rect, _resp) =
                                ui.allocate_exact_size(desired, egui::Sense::hover());
                            let painter = ui.painter_at(rect);
                            let origin = rect.min.to_vec2();
                            for edge in &layout.edges {
                                let pts: Vec<egui::Pos2> = edge
                                    .points
                                    .iter()
                                    .map(|p| egui::pos2(p.x, p.y) + origin)
                                    .collect();
                                if pts.len() >= 2 {
                                    painter.add(egui::Shape::line(
                                        pts,
                                        egui::Stroke::new(1.5, egui::Color32::GRAY),
                                    ));
                                }
                            }
                            for block in &layout.blocks {
                                let brect = egui::Rect::from_min_size(
                                    egui::pos2(block.rect.x, block.rect.y) + origin,
                                    egui::vec2(block.rect.width, block.rect.height),
                                );
                                painter.rect_stroke(
                                    brect,
                                    4.0,
                                    egui::Stroke::new(1.0, egui::Color32::LIGHT_GRAY),
                                    StrokeKind::Inside,
                                );
                            }
                        });
                    }
                }
                Err(err) => {
                    ui.label(format!("CFG error: {err}"));
                }
            },
            _ => {
                ui.label("Select a function to inspect.");
            }
        }
        egui_tiles::UiResponse::None
    }

    fn tab_title_for_pane(&mut self, pane: &StudioPane) -> egui::WidgetText {
        pane.title().into()
    }
}
