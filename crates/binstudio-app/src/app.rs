//! Docked 3-panel `BinStudioApp` (`egui_tiles 0.19` + `eframe 0.38`) wired to `BinDb`.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use binstudio_db::{
    BinDb, CommentKind, CommitAuthor, DbEvent, FuncId, OverlayOp, OverlaySnapshot, Rva,
};
use binstudio_loader::{BinaryArch, BinaryIndex, DecodedInsn, disassemble_slice};
use egui::text::LayoutJob;
use egui::{
    Color32, FontId, HighlightState, Rect, RichText, Sense, Stroke, StrokeKind, TextFormat, Ui,
    WidgetText, pos2, vec2,
};
use egui_tiles::{Behavior, TileId, Tiles, Tree, UiResponse};
use tokio::sync::broadcast;

use crate::cfg_canvas::CfgCanvas;
use crate::code_view::{CodeRowContent, CodeView, StyledSpan};
use crate::fonts;
use crate::selection::SelectionSync;
use crate::theme;

/// Dockable workspace panes inside `BinStudioApp`.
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
            Self::Disasm => "Disassembly",
            Self::Decompile => "C Pseudocode",
            Self::Cfg => "CFG Graph",
        }
    }
}

/// Active sidebar navigation tab.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum SidebarTab {
    #[default]
    Functions,
    Strings,
}

/// Structured in-frame activity bar driven by live MCP calls or workspace state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpActivityBanner {
    pub badge: String,
    pub headline: String,
    pub detail: String,
    pub active_accent: bool,
}

/// Active disassembly display mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum DisasmMode {
    #[default]
    Function,
    Linear,
}

#[derive(Clone, Debug)]
struct LinearArm64Segment {
    va: u64,
    row_start: usize,
    row_count: usize,
}

#[derive(Clone, Debug, Default)]
struct LinearDisasmIndex {
    arm64_segments: Vec<LinearArm64Segment>,
    x86_insns: Vec<DecodedInsn>,
    total_rows: usize,
    is_arm64: bool,
}

impl LinearDisasmIndex {
    fn build(base: &BinaryIndex) -> Self {
        match base.arch {
            BinaryArch::Arm64 => {
                let mut arm64_segments = Vec::new();
                let mut total_rows = 0usize;
                for sec in &base.sections {
                    if !sec.executable {
                        continue;
                    }
                    let count = sec.file_size / 4;
                    if count == 0 {
                        continue;
                    }
                    arm64_segments.push(LinearArm64Segment {
                        va: sec.va,
                        row_start: total_rows,
                        row_count: count,
                    });
                    total_rows = total_rows.saturating_add(count);
                }
                Self {
                    arm64_segments,
                    x86_insns: Vec::new(),
                    total_rows,
                    is_arm64: true,
                }
            }
            BinaryArch::X86_64 => {
                let mut x86_insns = Vec::new();
                for sec in &base.sections {
                    if !sec.executable || sec.file_size == 0 {
                        continue;
                    }
                    if let Some(bytes) = base.read_bytes_at_va(sec.va, sec.file_size) {
                        let max_insns = sec.file_size.saturating_add(1);
                        let decoded =
                            disassemble_slice(BinaryArch::X86_64, sec.va, bytes, max_insns);
                        x86_insns.extend(decoded);
                    }
                }
                let total_rows = x86_insns.len();
                Self {
                    arm64_segments: Vec::new(),
                    x86_insns,
                    total_rows,
                    is_arm64: false,
                }
            }
        }
    }

    fn decode_row(&self, base: &BinaryIndex, row_idx: usize) -> Option<DecodedInsn> {
        if self.is_arm64 {
            let seg_idx = self
                .arm64_segments
                .partition_point(|s| s.row_start.saturating_add(s.row_count) <= row_idx);
            let seg = self.arm64_segments.get(seg_idx)?;
            let local = row_idx.checked_sub(seg.row_start)?;
            if local >= seg.row_count {
                return None;
            }
            let va = seg.va.saturating_add((local as u64) * 4);
            let bytes = base.read_bytes_at_va(va, 4)?;
            disassemble_slice(BinaryArch::Arm64, va, bytes, 1)
                .into_iter()
                .next()
        } else {
            self.x86_insns.get(row_idx).cloned()
        }
    }

    fn row_for_va(&self, va: u64) -> Option<usize> {
        if self.is_arm64 {
            for seg in &self.arm64_segments {
                let end_va = seg.va.saturating_add((seg.row_count as u64) * 4);
                if va >= seg.va && va < end_va {
                    let local = ((va - seg.va) / 4) as usize;
                    return Some(seg.row_start + local);
                }
            }
            None
        } else {
            let idx = self.x86_insns.partition_point(|i| i.va < va);
            self.x86_insns
                .get(idx)
                .and_then(|i| (i.va == va).then_some(idx))
        }
    }
}

struct CachedFuncDisasm {
    func_id: FuncId,
    insns: Vec<DecodedInsn>,
    va_to_row: HashMap<Rva, usize>,
}

/// Top-level `eframe::App` shell wired to `Arc<BinDb>` and `egui_tiles`.
pub struct BinStudioApp {
    db: Option<Arc<BinDb>>,
    pub sync: SelectionSync,
    pub cfg_canvas: CfgCanvas,
    pub disasm_view: CodeView,
    pub pseudocode_view: CodeView,
    pub tree: Tree<StudioPane>,
    pub sidebar_tab: SidebarTab,
    pub disasm_mode: DisasmMode,
    pub symbol_filter: String,
    pub rename_draft: String,
    pub comment_draft: String,
    pub status_message: Option<String>,
    pub binary_label: Option<String>,
    pub mcp_endpoint_label: Option<String>,
    pub last_mcp_activity: Option<(u64, String, String)>,
    pub mcp_banner: Option<McpActivityBanner>,
    pub show_sidebar_editors: bool,
    pub show_top_undo_redo: bool,
    pub sidebar_width: f32,
    pub repaint_notifications: Arc<AtomicU64>,
    pub last_seen_rev: u64,
    pub last_frame_sidebar_names: Vec<String>,
    pub last_frame_pseudocode_lines: Vec<String>,
    theme_applied: bool,
    repaint_hook_installed: bool,
    db_events: Option<broadcast::Receiver<DbEvent>>,
    cached_func_disasm: Option<CachedFuncDisasm>,
    linear_index: Option<LinearDisasmIndex>,
    sidebar_cache_rev: u64,
    sidebar_cache_filter: String,
    sidebar_cache_tab: SidebarTab,
    sidebar_func_rows: Vec<(FuncId, Rva, String)>,
    sidebar_string_rows: Vec<(Rva, String)>,
}

impl Default for BinStudioApp {
    fn default() -> Self {
        Self::new(None)
    }
}

impl BinStudioApp {
    /// Construct a new studio shell optionally attached to an open [`BinDb`].
    pub fn new(db: Option<Arc<BinDb>>) -> Self {
        let selected_func = db
            .as_ref()
            .and_then(|d| (!d.base.functions.is_empty()).then_some(0));
        let active_rva = db
            .as_ref()
            .and_then(|d| d.base.functions.first().map(|f| f.start_va));

        let mut tree = Tree::new_horizontal(
            egui::Id::unique("binstudio_app_tiles"),
            vec![StudioPane::Cfg, StudioPane::Disasm, StudioPane::Decompile],
        );
        if let Some(root_id) = tree.root()
            && let Some(egui_tiles::Tile::Container(egui_tiles::Container::Linear(lin))) =
                tree.tiles.get_mut(root_id)
            && lin.children.len() == 3
        {
            lin.shares[lin.children[0]] = 0.24;
            lin.shares[lin.children[1]] = 0.37;
            lin.shares[lin.children[2]] = 0.39;
        }
        let db_events = db.as_ref().map(|d| d.subscribe());

        Self {
            db,
            sync: SelectionSync {
                active_func: selected_func,
                active_rva,
                hovered_rva: None,
                jump_requested_rva: None,
            },
            cfg_canvas: CfgCanvas::new(),
            disasm_view: CodeView::new("disasm_code_view"),
            pseudocode_view: CodeView::new("pseudocode_code_view"),
            tree,
            sidebar_tab: SidebarTab::Functions,
            disasm_mode: DisasmMode::Function,
            symbol_filter: String::new(),
            rename_draft: String::new(),
            comment_draft: String::new(),
            status_message: None,
            binary_label: None,
            mcp_endpoint_label: None,
            last_mcp_activity: None,
            mcp_banner: None,
            show_sidebar_editors: true,
            show_top_undo_redo: true,
            sidebar_width: 216.0,
            repaint_notifications: Arc::new(AtomicU64::new(0)),
            last_seen_rev: 0,
            last_frame_sidebar_names: Vec::new(),
            last_frame_pseudocode_lines: Vec::new(),
            theme_applied: false,
            repaint_hook_installed: false,
            db_events,
            cached_func_disasm: None,
            linear_index: None,
            sidebar_cache_rev: u64::MAX,
            sidebar_cache_filter: String::new(),
            sidebar_cache_tab: SidebarTab::Functions,
            sidebar_func_rows: Vec::new(),
            sidebar_string_rows: Vec::new(),
        }
    }

    /// Construct a new studio shell and eagerly bind `ctx` fonts, theme + `repaint_hook`.
    pub fn with_context(db: Option<Arc<BinDb>>, ctx: &egui::Context) -> Self {
        fonts::install_system_fonts(ctx);
        theme::apply_monotone_dark_theme(ctx);
        let mut app = Self::new(db);
        app.theme_applied = true;
        app.install_repaint_hook(ctx);
        app
    }

    /// Attach or replace the active reactive database and select function 0 if present.
    pub fn set_db(&mut self, db: Arc<BinDb>) {
        let selected_func = (!db.base.functions.is_empty()).then_some(0);
        let active_rva = db.base.functions.first().map(|f| f.start_va);
        self.sync = SelectionSync {
            active_func: selected_func,
            active_rva,
            hovered_rva: None,
            jump_requested_rva: None,
        };
        self.repaint_hook_installed = false;
        self.cached_func_disasm = None;
        self.linear_index = None;
        self.sidebar_cache_rev = u64::MAX;
        self.cfg_canvas.invalidate_all();
        self.disasm_view.invalidate();
        self.pseudocode_view.invalidate();
        self.last_seen_rev = db.overlay().revision;
        self.last_mcp_activity = None;
        self.db_events = Some(db.subscribe());
        self.db = Some(db);
    }

    /// Sets the display label for the loaded binary shown in the top & bottom bars.
    pub fn set_binary_label(&mut self, label: impl Into<String>) {
        self.binary_label = Some(label.into());
    }

    /// Configures the horizontal split panes and normalized width shares.
    pub fn set_workspace_panes(&mut self, panes: Vec<StudioPane>, shares: &[f32]) {
        let mut tree = Tree::new_horizontal(egui::Id::unique("binstudio_app_tiles"), panes);
        if let Some(root_id) = tree.root()
            && let Some(egui_tiles::Tile::Container(egui_tiles::Container::Linear(lin))) =
                tree.tiles.get_mut(root_id)
        {
            for (idx, child) in lin.children.iter().enumerate() {
                if let Some(&w) = shares.get(idx) {
                    lin.shares[*child] = w;
                }
            }
        }
        self.tree = tree;
    }

    /// Sets or clears the structured bottom MCP activity banner.
    pub fn set_mcp_banner(&mut self, banner: Option<McpActivityBanner>) {
        self.mcp_banner = banner;
    }

    /// Selects `func_id`, updates `active_rva` to its entry VA, and scrolls Disasm to row 0.
    pub fn focus_function(&mut self, func_id: FuncId) {
        self.sync.active_func = Some(func_id);
        self.sync.active_rva = self
            .db
            .as_ref()
            .and_then(|d| d.base.function_by_id(func_id).map(|f| f.start_va));
        self.disasm_view.scroll_to_row = Some(0);
    }

    /// Sets the live embedded MCP endpoint URL shown in the top bar.
    pub fn set_mcp_endpoint(&mut self, endpoint: impl Into<String>) {
        self.mcp_endpoint_label = Some(endpoint.into());
    }

    /// Currently selected function ID, if any.
    pub fn selected_func(&self) -> Option<FuncId> {
        self.sync.active_func
    }

    /// Registers `ctx.request_repaint()` with `BinDb` once so external MCP/WAL
    /// writes wake the GPU UI loop without polling.
    pub fn install_repaint_hook(&mut self, ctx: &egui::Context) {
        if self.repaint_hook_installed {
            return;
        }
        if let Some(ref db) = self.db {
            let egui_ctx = ctx.clone();
            let counter = self.repaint_notifications.clone();
            db.set_repaint_hook(Arc::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
                egui_ctx.request_repaint();
            }));
            self.repaint_hook_installed = true;
        }
    }

    fn ensure_func_disasm<'a>(
        &'a mut self,
        base: &BinaryIndex,
        func_id: FuncId,
    ) -> &'a CachedFuncDisasm {
        let needs_rebuild = match &self.cached_func_disasm {
            Some(c) => c.func_id != func_id,
            None => true,
        };
        if needs_rebuild {
            let insns = base.disassemble_function(func_id, 50_000);
            let mut va_to_row = HashMap::with_capacity(insns.len());
            for (idx, insn) in insns.iter().enumerate() {
                va_to_row.insert(insn.va, idx + 1);
            }
            self.cached_func_disasm = Some(CachedFuncDisasm {
                func_id,
                insns,
                va_to_row,
            });
        }
        self.cached_func_disasm.as_ref().expect("populated above")
    }

    fn ensure_linear_index(&mut self, base: &BinaryIndex) {
        if self.linear_index.is_none() {
            self.linear_index = Some(LinearDisasmIndex::build(base));
        }
    }

    fn refresh_sidebar_cache(&mut self, base: &BinaryIndex, snap: &OverlaySnapshot) {
        if self.sidebar_cache_rev == snap.revision
            && self.sidebar_cache_filter == self.symbol_filter
            && self.sidebar_cache_tab == self.sidebar_tab
        {
            return;
        }
        let filter_lower = self.symbol_filter.to_ascii_lowercase();

        self.sidebar_func_rows.clear();
        for (idx, func) in base.functions.iter().enumerate() {
            let id = idx as FuncId;
            let name = snap.func_name(base, id).into_owned();
            if !filter_lower.is_empty() && !name.to_ascii_lowercase().contains(&filter_lower) {
                continue;
            }
            self.sidebar_func_rows.push((id, func.start_va, name));
        }

        if self.sidebar_tab == SidebarTab::Strings {
            self.sidebar_string_rows.clear();
            for s in &base.strings {
                let Some(val) = base.string_value(s) else {
                    continue;
                };
                if !filter_lower.is_empty() && !val.to_ascii_lowercase().contains(&filter_lower) {
                    continue;
                }
                self.sidebar_string_rows.push((s.va, val.to_string()));
            }
        }

        self.sidebar_cache_rev = snap.revision;
        self.sidebar_cache_filter = self.symbol_filter.clone();
        self.sidebar_cache_tab = self.sidebar_tab;
    }

    /// Applies any pending double-click or cross-panel navigation jump.
    fn process_pending_jump(&mut self, db: &Arc<BinDb>) {
        let Some(jump_rva) = self.sync.jump_requested_rva.take() else {
            return;
        };
        let target_func = db
            .base
            .function_by_va(jump_rva)
            .map(|(id, _)| id)
            .or_else(|| db.base.find_function(jump_rva));

        if let Some(fid) = target_func {
            self.sync.active_func = Some(fid);
            self.sync.active_rva = Some(jump_rva);
            match self.disasm_mode {
                DisasmMode::Function => {
                    let cached = self.ensure_func_disasm(&db.base, fid);
                    let row = cached.va_to_row.get(&jump_rva).copied().unwrap_or(0);
                    self.disasm_view.scroll_to_row = Some(row);
                }
                DisasmMode::Linear => {
                    self.ensure_linear_index(&db.base);
                    if let Some(ref lin) = self.linear_index
                        && let Some(row) = lin.row_for_va(jump_rva)
                    {
                        self.disasm_view.scroll_to_row = Some(row);
                    }
                }
            }
        } else {
            self.sync.active_rva = Some(jump_rva);
        }
    }

    /// Renders one frame of the 3-panel studio inside `ui` (used by `eframe::App::ui`
    /// and headless integration tests).
    pub fn render_ui(&mut self, ui: &mut egui::Ui) {
        fonts::install_system_fonts(ui.ctx());
        if !self.theme_applied {
            theme::apply_monotone_dark_theme(ui.ctx());
            self.theme_applied = true;
        }
        self.install_repaint_hook(ui.ctx());

        let db_opt = self.db.clone();
        let snap_opt = db_opt.as_ref().map(|d| d.overlay());

        if let Some(ref mut rx) = self.db_events {
            while let Ok(ev) = rx.try_recv() {
                if let CommitAuthor::McpAgent(agent) = ev.author {
                    self.last_mcp_activity = Some((ev.new_revision, agent, ev.summary));
                }
            }
        }

        if let Some(ref snap) = snap_opt
            && snap.revision != self.last_seen_rev
        {
            self.disasm_view.invalidate();
            self.pseudocode_view.invalidate();
            self.last_seen_rev = snap.revision;
        }

        if let Some(ref db) = db_opt {
            self.process_pending_jump(db);
        }

        // Top Bar
        egui::Panel::top("binstudio_top_bar")
            .frame(
                egui::Frame::NONE
                    .fill(theme::BG_SURFACE)
                    .inner_margin(egui::Margin::symmetric(12, 7))
                    .stroke(Stroke::new(1.0, theme::BORDER_HAIRLINE)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let (mark_rect, _) =
                        ui.allocate_exact_size(vec2(16.0, 16.0), Sense::hover());
                    let p = ui.painter();
                    p.rect(
                        mark_rect,
                        3.5,
                        theme::BG_ELEVATED,
                        Stroke::new(1.0, theme::BORDER_STRONG),
                        StrokeKind::Inside,
                    );
                    let ox = mark_rect.min.x;
                    let oy = mark_rect.min.y;
                    p.rect_filled(
                        Rect::from_min_max(pos2(ox + 4.0, oy + 4.0), pos2(ox + 7.0, oy + 12.0)),
                        0.5,
                        theme::INK_PRIMARY,
                    );
                    p.add(egui::Shape::convex_polygon(
                        vec![
                            pos2(ox + 8.5, oy + 4.0),
                            pos2(ox + 12.5, oy + 8.0),
                            pos2(ox + 8.5, oy + 12.0),
                        ],
                        theme::INK_EMPHASIS,
                        Stroke::NONE,
                    ));
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("BinStudio")
                            .strong()
                            .size(13.5)
                            .color(theme::INK_PRIMARY),
                    );
                    ui.label(RichText::new("·").color(theme::INK_MUTED));
                    if let (Some(db), Some(snap)) = (db_opt.as_ref(), snap_opt.as_ref()) {
                        let bin_name = self.binary_label.as_deref().unwrap_or("binary");
                        ui.label(
                            RichText::new(format!(
                                "{bin_name} ({}) · {} functions · indexed {:.1} ms · Zero Java · 60fps",
                                db.base.arch_label(),
                                db.base.stats.function_count,
                                db.base.timings.total_ms,
                            ))
                            .size(12.0)
                            .color(theme::INK_SECONDARY),
                        );

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if self.mcp_endpoint_label.is_some() {
                                egui::Frame::NONE
                                    .fill(theme::BG_ELEVATED)
                                    .stroke(Stroke::new(1.0, theme::BORDER_STRONG))
                                    .corner_radius(6.0)
                                    .inner_margin(egui::Margin::symmetric(8, 2))
                                    .show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            ui.spacing_mut().item_spacing.x = 6.0;
                                            paint_live_dot(ui);
                                            ui.label(
                                                RichText::new(format!(
                                                    "MCP LIVE · rev {}",
                                                    snap.revision
                                                ))
                                                .small()
                                                .strong()
                                                .monospace()
                                                .color(theme::INK_EMPHASIS),
                                            );
                                        });
                                    });
                            }
                            if self.show_top_undo_redo {
                                if ui
                                    .add_enabled(db.can_redo(), egui::Button::new("Redo"))
                                    .clicked()
                                {
                                    match db.redo() {
                                        Ok(_) => self.status_message = None,
                                        Err(err) => {
                                            self.status_message = Some(format!("Redo error: {err}"))
                                        }
                                    }
                                }
                                if ui
                                    .add_enabled(db.can_undo(), egui::Button::new("Undo"))
                                    .clicked()
                                {
                                    match db.undo() {
                                        Ok(_) => self.status_message = None,
                                        Err(err) => {
                                            self.status_message = Some(format!("Undo error: {err}"))
                                        }
                                    }
                                }
                            }
                            if let Some(ref msg) = self.status_message {
                                ui.label(RichText::new(msg).small().color(theme::INK_EMPHASIS));
                            }
                        });
                    } else {
                        ui.label(
                            RichText::new("No binary loaded - pass <binary> on CLI")
                                .size(12.0)
                                .color(theme::INK_SECONDARY),
                        );
                    }
                });
            });

        // Bottom MCP Activity Bar (Edge-to-edge for clear storytelling & live status)
        let bottom_margin = if self.mcp_banner.is_some() {
            egui::Margin::symmetric(12, 8)
        } else {
            egui::Margin::symmetric(12, 5)
        };
        egui::Panel::bottom("binstudio_status_bar")
            .frame(
                egui::Frame::NONE
                    .fill(theme::BG_SURFACE)
                    .inner_margin(bottom_margin)
                    .stroke(Stroke::new(1.0, theme::BORDER_HAIRLINE)),
            )
            .show(ui, |ui| {
                if let Some(ref banner) = self.mcp_banner {
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            let pill_fill = if banner.active_accent {
                                theme::INK_PRIMARY
                            } else {
                                theme::BG_ELEVATED
                            };
                            let pill_stroke = if banner.active_accent {
                                theme::INK_PRIMARY
                            } else {
                                theme::BORDER_STRONG
                            };
                            let pill_fg = if banner.active_accent {
                                theme::INK_ON_ACCENT
                            } else {
                                theme::INK_CODE
                            };
                            egui::Frame::NONE
                                .fill(pill_fill)
                                .stroke(Stroke::new(1.0, pill_stroke))
                                .corner_radius(6.0)
                                .inner_margin(egui::Margin::symmetric(8, 2))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(&banner.badge)
                                            .size(11.2)
                                            .strong()
                                            .monospace()
                                            .color(pill_fg),
                                    );
                                });
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(&banner.headline)
                                    .size(13.0)
                                    .strong()
                                    .color(theme::INK_PRIMARY),
                            );
                        });
                        ui.add_space(2.0);
                        ui.label(
                            RichText::new(&banner.detail)
                                .size(11.8)
                                .monospace()
                                .color(if banner.active_accent {
                                    theme::INK_CODE
                                } else {
                                    theme::INK_SECONDARY
                                }),
                        );
                    });
                } else {
                    ui.horizontal(|ui| {
                        if let (Some(db), Some(snap)) = (db_opt.as_ref(), snap_opt.as_ref()) {
                            let bin_name = self.binary_label.as_deref().unwrap_or("binary");
                            ui.label(
                                RichText::new(format!(
                                    "{bin_name} ({}) · indexed in {:.1} ms · WAL rev {}",
                                    db.base.arch_label(),
                                    db.base.timings.total_ms,
                                    snap.revision,
                                ))
                                .small()
                                .color(theme::INK_SECONDARY),
                            );
                        } else {
                            ui.label(RichText::new("Ready").small().color(theme::INK_SECONDARY));
                        }

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if let Some((rev, ref agent, ref summary)) = self.last_mcp_activity {
                                egui::Frame::NONE
                                    .fill(theme::BG_SELECTION)
                                    .stroke(Stroke::new(1.0, theme::BORDER_STRONG))
                                    .corner_radius(6.0)
                                    .inner_margin(egui::Margin::symmetric(8, 2))
                                    .show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            ui.spacing_mut().item_spacing.x = 6.0;
                                            paint_live_dot(ui);
                                            ui.label(
                                                RichText::new(format!(
                                                    "MCP SYNC (1 frame) · rev {rev} · {agent}: {summary}"
                                                ))
                                                .small()
                                                .strong()
                                                .color(theme::INK_PRIMARY),
                                            );
                                        });
                                    });
                            } else if self.mcp_endpoint_label.is_some() {
                                egui::Frame::NONE
                                    .fill(theme::BG_ELEVATED)
                                    .stroke(Stroke::new(1.0, theme::BORDER_STRONG))
                                    .corner_radius(6.0)
                                    .inner_margin(egui::Margin::symmetric(8, 2))
                                    .show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            ui.spacing_mut().item_spacing.x = 6.0;
                                            paint_live_dot(ui);
                                            ui.label(
                                                RichText::new("MCP LIVE · waiting for agent call")
                                                    .small()
                                                    .color(theme::INK_SECONDARY),
                                            );
                                        });
                                    });
                            }
                        });
                    });
                }
            });

        // Left Symbol Sidebar (Functions / Strings + Optional Interactive Rename & Comment)
        egui::Panel::left("binstudio_functions_panel")
            .frame(
                egui::Frame::NONE
                    .fill(theme::BG_SURFACE)
                    .inner_margin(egui::Margin::symmetric(8, 8))
                    .stroke(Stroke::new(1.0, theme::BORDER_HAIRLINE)),
            )
            .default_size(self.sidebar_width)
            .resizable(true)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if monotone_tab_button(
                        ui,
                        self.sidebar_tab == SidebarTab::Functions,
                        "Functions",
                    )
                    .clicked()
                    {
                        self.sidebar_tab = SidebarTab::Functions;
                    }
                    if monotone_tab_button(ui, self.sidebar_tab == SidebarTab::Strings, "Strings")
                        .clicked()
                    {
                        self.sidebar_tab = SidebarTab::Strings;
                    }
                });
                ui.add_space(2.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.symbol_filter)
                        .id(egui::Id::unique("symbol_filter_input"))
                        .hint_text("Filter symbols or strings...")
                        .desired_width(f32::INFINITY),
                );
                ui.separator();

                self.last_frame_sidebar_names.clear();
                if let (Some(db), Some(snap)) = (db_opt.as_ref(), snap_opt.as_ref()) {
                    self.refresh_sidebar_cache(&db.base, snap);
                    let list_h = if self.show_sidebar_editors {
                        (ui.available_height() - 150.0).max(120.0)
                    } else {
                        ui.available_height().max(120.0)
                    };

                    match self.sidebar_tab {
                        SidebarTab::Functions => {
                            for (_, _, name) in self.sidebar_func_rows.iter().take(250) {
                                self.last_frame_sidebar_names.push(name.clone());
                            }
                            let count = self.sidebar_func_rows.len();
                            let mut clicked_func: Option<(FuncId, Rva)> = None;
                            egui::ScrollArea::vertical()
                                .id_salt("sidebar_functions_scroll")
                                .max_height(list_h)
                                .show_rows(ui, 20.0, count, |ui, range| {
                                    for idx in range {
                                        let (id, rva, ref name) = self.sidebar_func_rows[idx];
                                        let selected = self.sync.active_func == Some(id);
                                        let addr = if self.show_sidebar_editors {
                                            format!("{rva:#x}  ")
                                        } else {
                                            format!("{:x}  ", rva & 0xffff_ffff)
                                        };
                                        if render_sidebar_row(ui, &addr, name, selected) {
                                            clicked_func = Some((id, rva));
                                        }
                                    }
                                });
                            if let Some((fid, rva)) = clicked_func {
                                self.sync.active_func = Some(fid);
                                self.sync.active_rva = Some(rva);
                                self.disasm_view.scroll_to_row = Some(0);
                            }
                        }
                        SidebarTab::Strings => {
                            for (_, val) in self.sidebar_string_rows.iter().take(250) {
                                self.last_frame_sidebar_names.push(val.clone());
                            }
                            let count = self.sidebar_string_rows.len();
                            let mut clicked_str: Option<Rva> = None;
                            egui::ScrollArea::vertical()
                                .id_salt("sidebar_strings_scroll")
                                .max_height(list_h)
                                .show_rows(ui, 20.0, count, |ui, range| {
                                    for idx in range {
                                        let (rva, ref val) = self.sidebar_string_rows[idx];
                                        let selected = self.sync.active_rva == Some(rva);
                                        let preview: String = val.chars().take(36).collect();
                                        let addr = format!("{rva:#x}  ");
                                        let display = format!("{preview:?}");
                                        if render_sidebar_row(ui, &addr, &display, selected) {
                                            clicked_str = Some(rva);
                                        }
                                    }
                                });
                            if let Some(str_va) = clicked_str {
                                self.sync.active_rva = Some(str_va);
                                if let Some(first_xref) = db.base.xrefs_to(str_va).first() {
                                    self.sync.jump_requested_rva = Some(first_xref.from_va());
                                }
                            }
                        }
                    }

                    if self.show_sidebar_editors {
                        ui.separator();
                        ui.label("Rename Active Function:");
                        let rename_resp = ui.add(
                            egui::TextEdit::singleline(&mut self.rename_draft)
                                .id(egui::Id::unique("rename_function_input"))
                                .hint_text("new_function_name")
                                .desired_width(f32::INFINITY),
                        );
                        let rename_submitted = (rename_resp.lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                            || ui.button("Apply Rename").clicked();
                        if rename_submitted
                            && let Some(fid) = self.sync.active_func
                            && let Some(rec) = db.base.function_by_id(fid)
                        {
                            let trimmed = self.rename_draft.trim().to_string();
                            if !trimmed.is_empty() {
                                match db.commit_batch(
                                    CommitAuthor::User,
                                    vec![OverlayOp::RenameFunction {
                                        rva: rec.start_va,
                                        name: trimmed,
                                    }],
                                ) {
                                    Ok(_) => self.status_message = None,
                                    Err(err) => {
                                        self.status_message = Some(format!("Rename error: {err}"));
                                    }
                                }
                            }
                        }

                        ui.add_space(4.0);
                        ui.label("Comment @ active RVA (UTF-8 / IME):");
                        let comment_resp = ui.add(
                            egui::TextEdit::singleline(&mut self.comment_draft)
                                .id(egui::Id::unique("korean_comment_input"))
                                .hint_text("키 스케줄 초기화...")
                                .desired_width(f32::INFINITY),
                        );
                        let comment_submitted = (comment_resp.lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                            || ui.button("Apply Comment").clicked();
                        if comment_submitted && let Some(rva) = self.sync.active_rva {
                            let text = if self.comment_draft.trim().is_empty() {
                                None
                            } else {
                                Some(self.comment_draft.clone())
                            };
                            match db.commit_batch(
                                CommitAuthor::User,
                                vec![OverlayOp::SetComment {
                                    rva,
                                    text,
                                    kind: CommentKind::Line,
                                }],
                            ) {
                                Ok(_) => self.status_message = None,
                                Err(err) => {
                                    self.status_message = Some(format!("Comment error: {err}"));
                                }
                            }
                        }
                    }
                } else {
                    ui.label("Open a Mach-O, ELF, or PE binary from CLI args.");
                }
            });

        // Pre-populate per-pane backing data outside `StudioBehavior` borrow conflicts.
        if let Some(ref db) = db_opt {
            match self.disasm_mode {
                DisasmMode::Function => {
                    if let Some(fid) = self.sync.active_func {
                        let _ = self.ensure_func_disasm(&db.base, fid);
                    }
                }
                DisasmMode::Linear => {
                    self.ensure_linear_index(&db.base);
                }
            }
        }

        let mut tree = std::mem::replace(
            &mut self.tree,
            Tree::empty(egui::Id::unique("binstudio_app_tiles_tmp")),
        );

        let snap_ref = snap_opt.as_ref().map(|g| &***g);
        let func_disasm_ref = self.cached_func_disasm.as_ref();
        let linear_ref = self.linear_index.as_ref();

        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(theme::BG_CANVAS))
            .show(ui, |ui| {
                let mut behavior = StudioBehavior {
                    db: db_opt.as_ref(),
                    snap: snap_ref,
                    sync: &mut self.sync,
                    disasm_mode: &mut self.disasm_mode,
                    cfg_canvas: &mut self.cfg_canvas,
                    disasm_view: &mut self.disasm_view,
                    pseudocode_view: &mut self.pseudocode_view,
                    func_disasm: func_disasm_ref,
                    linear_index: linear_ref,
                    pseudocode_lines_out: &mut self.last_frame_pseudocode_lines,
                };
                tree.ui(&mut behavior, ui);
            });

        self.tree = tree;

        // Keep only the active selection when the user clicks inside another CodeView.
        if self.disasm_view.snapshot.selection_started_this_frame {
            self.pseudocode_view.selection.clear();
        } else if self.pseudocode_view.snapshot.selection_started_this_frame {
            self.disasm_view.selection.clear();
        }
    }
}

impl eframe::App for BinStudioApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.render_ui(ui);
    }
}

struct StudioBehavior<'a> {
    db: Option<&'a Arc<BinDb>>,
    snap: Option<&'a OverlaySnapshot>,
    sync: &'a mut SelectionSync,
    disasm_mode: &'a mut DisasmMode,
    cfg_canvas: &'a mut CfgCanvas,
    disasm_view: &'a mut CodeView,
    pseudocode_view: &'a mut CodeView,
    func_disasm: Option<&'a CachedFuncDisasm>,
    linear_index: Option<&'a LinearDisasmIndex>,
    pseudocode_lines_out: &'a mut Vec<String>,
}

impl Behavior<StudioPane> for StudioBehavior<'_> {
    fn tab_title_for_pane(&mut self, pane: &StudioPane) -> WidgetText {
        pane.title().into()
    }

    fn tab_bar_color(&self, _visuals: &egui::Visuals) -> Color32 {
        theme::BG_SURFACE
    }

    fn tab_bg_color(
        &self,
        _visuals: &egui::Visuals,
        _tiles: &Tiles<StudioPane>,
        _tile_id: TileId,
        state: &egui_tiles::TabState,
    ) -> Color32 {
        if state.active {
            theme::BG_CANVAS
        } else {
            Color32::TRANSPARENT
        }
    }

    fn tab_outline_stroke(
        &self,
        _visuals: &egui::Visuals,
        _tiles: &Tiles<StudioPane>,
        _tile_id: TileId,
        state: &egui_tiles::TabState,
    ) -> Stroke {
        if state.active {
            Stroke::new(1.0, theme::BORDER_STRONG)
        } else {
            Stroke::NONE
        }
    }

    fn tab_bar_hline_stroke(&self, _visuals: &egui::Visuals) -> Stroke {
        Stroke::new(1.0, theme::BORDER_HAIRLINE)
    }

    fn tab_text_color(
        &self,
        _visuals: &egui::Visuals,
        _tiles: &Tiles<StudioPane>,
        _tile_id: TileId,
        state: &egui_tiles::TabState,
    ) -> Color32 {
        if state.active {
            theme::INK_PRIMARY
        } else {
            theme::INK_SECONDARY
        }
    }

    fn resize_stroke(&self, ui: &Ui, resize_id: egui::Id, resize_state: HighlightState) -> Stroke {
        ui.resize_line_stroke(
            resize_id,
            resize_state,
            Stroke::new(self.gap_width(ui.style()), theme::BORDER_HAIRLINE),
        )
    }

    fn pane_ui(&mut self, ui: &mut Ui, _tile_id: TileId, pane: &mut StudioPane) -> UiResponse {
        egui::Frame::NONE
            .fill(theme::BG_CANVAS)
            .inner_margin(egui::Margin::symmetric(8, 6))
            .show(ui, |ui| {
                self.render_pane_contents(ui, pane);
            });
        UiResponse::None
    }
}

impl StudioBehavior<'_> {
    fn render_pane_contents(&mut self, ui: &mut Ui, pane: &mut StudioPane) {
        let (Some(db), Some(snap)) = (self.db, self.snap) else {
            ui.label("Open a Mach-O, ELF, or PE binary to inspect.");
            return;
        };

        match pane {
            StudioPane::Cfg => {
                if let Some(func_id) = self.sync.active_func {
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("Fit View").clicked() {
                            self.cfg_canvas.fit_active_func(func_id);
                        }
                        if self.cfg_canvas.snapshot.lod.is_some() {
                            ui.label(
                                RichText::new(format!(
                                    "{} blocks · {} edges · {:.2}x",
                                    self.cfg_canvas.snapshot.total_blocks,
                                    self.cfg_canvas.snapshot.total_edges,
                                    self.cfg_canvas.snapshot.zoom,
                                ))
                                .color(theme::INK_SECONDARY),
                            );
                        }
                    });
                    ui.separator();
                    self.cfg_canvas
                        .show_db_function(ui, db, snap, func_id, self.sync);
                } else {
                    ui.label("Select a function to view its CFG.");
                }
            }
            StudioPane::Disasm => {
                ui.horizontal(|ui| {
                    if monotone_tab_button(
                        ui,
                        *self.disasm_mode == DisasmMode::Function,
                        "Function",
                    )
                    .clicked()
                    {
                        *self.disasm_mode = DisasmMode::Function;
                    }
                    if monotone_tab_button(
                        ui,
                        *self.disasm_mode == DisasmMode::Linear,
                        "Linear Stream",
                    )
                    .clicked()
                    {
                        *self.disasm_mode = DisasmMode::Linear;
                    }
                    if *self.disasm_mode == DisasmMode::Linear
                        && let Some(lin) = self.linear_index
                    {
                        ui.separator();
                        ui.label(format!("{} instructions", lin.total_rows));
                    }
                });
                ui.separator();

                let base = &db.base;
                match *self.disasm_mode {
                    DisasmMode::Function => {
                        let Some(func_id) = self.sync.active_func else {
                            ui.label("Select a function to disassemble.");
                            return;
                        };
                        let Some(rec) = base.function_by_id(func_id) else {
                            ui.label("Function not found.");
                            return;
                        };
                        let Some(cached) = self.func_disasm else {
                            return;
                        };
                        let insns = &cached.insns;
                        let total_rows = 1 + insns.len();
                        let rev = snap.revision ^ ((func_id as u64) << 32);

                        self.disasm_view.show(
                            ui,
                            rev,
                            total_rows,
                            self.sync,
                            |row_idx| {
                                if row_idx == 0 {
                                    format_func_header_row(base, snap, func_id, rec.start_va)
                                } else {
                                    format_insn_row(base, snap, &insns[row_idx - 1])
                                }
                            },
                            |row_idx| {
                                if row_idx == 0 {
                                    format_func_header_row(base, snap, func_id, rec.start_va)
                                        .plain_text
                                } else {
                                    format_insn_row(base, snap, &insns[row_idx - 1]).plain_text
                                }
                            },
                        );
                    }
                    DisasmMode::Linear => {
                        let Some(lin) = self.linear_index else {
                            return;
                        };
                        let rev = snap.revision ^ 0x4c49_4e45_4152_0000;
                        self.disasm_view.show(
                            ui,
                            rev,
                            lin.total_rows,
                            self.sync,
                            |row_idx| match lin.decode_row(base, row_idx) {
                                Some(insn) => format_insn_row(base, snap, &insn),
                                None => CodeRowContent {
                                    rva: None,
                                    plain_text: String::new(),
                                    spans: Vec::new(),
                                    double_click_target: None,
                                },
                            },
                            |row_idx| match lin.decode_row(base, row_idx) {
                                Some(insn) => format_insn_row(base, snap, &insn).plain_text,
                                None => String::new(),
                            },
                        );
                    }
                }
            }
            StudioPane::Decompile => {
                self.pseudocode_lines_out.clear();
                let Some(func_id) = self.sync.active_func else {
                    ui.label("Select a function to decompile.");
                    return;
                };
                let fn_name = snap.func_name(db.base.as_ref(), func_id);
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("C Pseudocode")
                            .strong()
                            .color(theme::INK_SECONDARY),
                    );
                    ui.label(RichText::new("·").color(theme::INK_MUTED));
                    ui.label(
                        RichText::new(fn_name.as_ref())
                            .monospace()
                            .strong()
                            .color(theme::INK_PRIMARY),
                    );
                });
                ui.separator();
                match db.decompile_function(func_id) {
                    Ok(dec) => {
                        if !dec.warnings.is_empty() {
                            let n = dec.warnings.len();
                            ui.label(
                                RichText::new(format!(
                                    "{n} warning{}: the C is incomplete where it says WARNING",
                                    if n == 1 { "" } else { "s" }
                                ))
                                .strong()
                                .color(theme::INK_EMPHASIS),
                            )
                            .on_hover_text(dec.warnings.join("\n"));
                            ui.separator();
                        }
                        for line in &dec.lines {
                            self.pseudocode_lines_out.push(line.text.clone());
                        }
                        let total_rows = dec.lines.len();
                        let rev = snap.revision ^ ((func_id as u64) << 32) ^ 0xD000_0000;
                        let lines = &dec.lines;
                        self.pseudocode_view.show(
                            ui,
                            rev,
                            total_rows,
                            self.sync,
                            |idx| {
                                let line = &lines[idx];
                                format_pseudocode_row(idx, line.rva, &line.text)
                            },
                            |idx| lines[idx].text.clone(),
                        );
                    }
                    Err(err) => {
                        ui.label(format!("Decompile error: {err}"));
                    }
                }
            }
        }
    }
}

fn paint_live_dot(ui: &mut Ui) {
    let (dot_rect, _) = ui.allocate_exact_size(vec2(6.0, 6.0), Sense::hover());
    ui.painter()
        .circle_filled(dot_rect.center(), 3.0, theme::STATUS_LIVE_DOT);
}

fn monotone_tab_button(ui: &mut Ui, active: bool, label: &str) -> egui::Response {
    let text = if active {
        RichText::new(label)
            .size(12.0)
            .strong()
            .color(theme::INK_ON_ACCENT)
    } else {
        RichText::new(label).size(12.0).color(theme::INK_SECONDARY)
    };
    let fill = if active {
        theme::INK_PRIMARY
    } else {
        Color32::TRANSPARENT
    };
    let stroke = if active {
        Stroke::new(1.0, theme::INK_PRIMARY)
    } else {
        Stroke::NONE
    };
    ui.add(
        egui::Button::new(text)
            .fill(fill)
            .stroke(stroke)
            .corner_radius(6.0),
    )
}

fn render_sidebar_row(ui: &mut Ui, addr_prefix: &str, name: &str, selected: bool) -> bool {
    let row_w = ui.available_width().max(80.0);
    let (row_rect, resp) = ui.allocate_exact_size(vec2(row_w, 20.0), Sense::click());
    let row_painter = ui.painter_at(row_rect);

    if selected {
        row_painter.rect_filled(row_rect, 4.0, theme::BG_SELECTION);
        let edge_rect = Rect::from_min_size(row_rect.min, vec2(2.0, row_rect.height()));
        row_painter.rect_filled(edge_rect, 0.0, theme::BORDER_ACTIVE);
    } else if resp.hovered() {
        row_painter.rect_filled(row_rect, 4.0, theme::BG_HOVER);
    }

    let font = FontId::monospace(11.6);
    let mut job = LayoutJob::default();
    job.wrap.max_width = f32::INFINITY;
    job.append(
        addr_prefix,
        0.0,
        TextFormat {
            font_id: font.clone(),
            color: if selected {
                theme::INK_SECONDARY
            } else {
                theme::INK_MUTED
            },
            ..Default::default()
        },
    );
    job.append(
        name,
        0.0,
        TextFormat {
            font_id: font,
            color: if selected {
                theme::INK_PRIMARY
            } else {
                theme::INK_CODE
            },
            ..Default::default()
        },
    );
    let galley = ui.fonts_mut(|f| f.layout_job(job));
    let text_y = row_rect.min.y + ((row_rect.height() - galley.size().y) * 0.5).max(0.0);
    row_painter.galley(pos2(row_rect.min.x + 8.0, text_y), galley, theme::INK_CODE);
    resp.clicked()
}

fn format_func_header_row(
    base: &BinaryIndex,
    snap: &OverlaySnapshot,
    func_id: FuncId,
    start_va: Rva,
) -> CodeRowContent {
    let fn_name = snap.func_name(base, func_id);
    let plate = snap
        .comment_at(start_va)
        .filter(|c| c.kind == CommentKind::Plate);
    let mut plain_text = format!("{start_va:#x}  fn {fn_name}");
    let mut spans = vec![
        StyledSpan {
            text: format!("{start_va:#x}  "),
            color: theme::INK_MUTED,
        },
        StyledSpan {
            text: format!("fn {fn_name}"),
            color: theme::INK_PRIMARY,
        },
    ];
    if let Some(cmt) = plate {
        let suffix = format!("  // {}", cmt.text);
        plain_text.push_str(&suffix);
        spans.push(StyledSpan {
            text: suffix,
            color: theme::INK_SECONDARY,
        });
    }
    CodeRowContent {
        rva: Some(start_va),
        plain_text,
        spans,
        double_click_target: None,
    }
}

fn format_insn_row(
    base: &BinaryIndex,
    snap: &OverlaySnapshot,
    insn: &DecodedInsn,
) -> CodeRowContent {
    let bytes_hex = insn.bytes_hex();
    let mut operands = insn.operands.clone();
    let mut is_named_call = false;
    if let Some(target_va) = insn.call_target
        && let Some(target_name) = snap.func_name_at(base, target_va)
    {
        is_named_call = !target_name.starts_with("sub_");
        operands = target_name.into_owned();
    }

    let comment = snap.comment_at(insn.va).map(|c| c.text.as_str());
    let mut plain_text = format!(
        "{:#x}  {:<9} {:<7} {}",
        insn.va, bytes_hex, insn.mnemonic, operands
    );
    let mut spans = vec![
        StyledSpan {
            text: format!("{:#x}  ", insn.va),
            color: theme::INK_MUTED,
        },
        StyledSpan {
            text: format!("{:<9}", bytes_hex),
            color: theme::INK_MUTED,
        },
        StyledSpan {
            text: format!("{:<7}", insn.mnemonic),
            color: theme::INK_PRIMARY,
        },
        StyledSpan {
            text: operands,
            color: if is_named_call {
                theme::INK_EMPHASIS
            } else {
                theme::INK_CODE
            },
        },
    ];
    if let Some(cmt_text) = comment {
        let suffix = format!("  // {cmt_text}");
        plain_text.push_str(&suffix);
        spans.push(StyledSpan {
            text: suffix,
            color: theme::INK_SECONDARY,
        });
    }

    CodeRowContent {
        rva: Some(insn.va),
        plain_text,
        spans,
        double_click_target: insn.call_target.or(insn.branch_target),
    }
}

fn push_colored_span(spans: &mut Vec<StyledSpan>, text: &str, color: Color32) {
    if text.is_empty() {
        return;
    }
    if let Some(last) = spans.last_mut()
        && last.color == color
    {
        last.text.push_str(text);
        return;
    }
    spans.push(StyledSpan {
        text: text.to_string(),
        color,
    });
}

fn find_line_comment_start(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut i = 0;
    let mut in_quote: Option<u8> = None;
    while i + 1 < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_quote = Some(b);
            i += 1;
            continue;
        }
        if b == b'/' && bytes[i + 1] == b'/' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn is_c_control_keyword(ident: &str) -> bool {
    matches!(
        ident,
        "if" | "else"
            | "while"
            | "for"
            | "do"
            | "switch"
            | "case"
            | "default"
            | "return"
            | "break"
            | "continue"
            | "goto"
    )
}

fn is_c_type_or_qualifier(ident: &str) -> bool {
    matches!(
        ident,
        "void"
            | "bool"
            | "char"
            | "short"
            | "int"
            | "long"
            | "float"
            | "double"
            | "signed"
            | "unsigned"
            | "const"
            | "volatile"
            | "static"
            | "extern"
            | "struct"
            | "union"
            | "enum"
            | "typedef"
            | "size_t"
            | "ssize_t"
            | "int8_t"
            | "int16_t"
            | "int32_t"
            | "int64_t"
            | "uint8_t"
            | "uint16_t"
            | "uint32_t"
            | "uint64_t"
            | "intptr_t"
            | "uintptr_t"
            | "sqlite3"
    ) || ident.ends_with("_t")
}

fn append_monochrome_c_tokens(spans: &mut Vec<StyledSpan>, code: &str) {
    let bytes = code.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let q = b;
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                let ch = bytes[i];
                i += 1;
                if ch == q {
                    break;
                }
            }
            push_colored_span(spans, &code[start..i], theme::INK_CODE);
        } else if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &code[start..i];
            let color = if is_c_control_keyword(ident) {
                theme::INK_PRIMARY
            } else if is_c_type_or_qualifier(ident) {
                theme::INK_SECONDARY
            } else {
                theme::INK_CODE
            };
            push_colored_span(spans, ident, color);
        } else {
            let start = i;
            i += 1;
            while i < bytes.len() {
                let nb = bytes[i];
                if nb == b'"' || nb == b'\'' || nb.is_ascii_alphabetic() || nb == b'_' {
                    break;
                }
                i += 1;
            }
            push_colored_span(spans, &code[start..i], theme::INK_CODE);
        }
    }
}

fn format_pseudocode_row(idx: usize, rva: Option<Rva>, text: &str) -> CodeRowContent {
    let mut spans = vec![StyledSpan {
        text: format!("{:>3} │ ", idx + 1),
        color: theme::INK_MUTED,
    }];
    let trimmed = text.trim_start();
    let is_signature = trimmed.contains('(')
        && trimmed.ends_with('{')
        && !trimmed.starts_with("if ")
        && !trimmed.starts_with("while ")
        && !trimmed.starts_with("for ")
        && !trimmed.starts_with("do ");

    if trimmed.starts_with("//") {
        push_colored_span(&mut spans, text, theme::INK_SECONDARY);
    } else {
        let (code_part, cmt_part) = match find_line_comment_start(text) {
            Some(pos) => (&text[..pos], Some(&text[pos..])),
            None => (text, None),
        };
        if is_signature {
            push_colored_span(&mut spans, code_part, theme::INK_PRIMARY);
        } else {
            append_monochrome_c_tokens(&mut spans, code_part);
        }
        if let Some(cmt) = cmt_part {
            push_colored_span(&mut spans, cmt, theme::INK_SECONDARY);
        }
    }

    CodeRowContent {
        rva,
        plain_text: text.to_string(),
        spans,
        double_click_target: rva,
    }
}
