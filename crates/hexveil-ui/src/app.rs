//! Docked 3-panel `HexveilStudioApp` (`egui_tiles 0.19` + `eframe 0.38`) wired to `HexDb`.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use egui::{Color32, RichText, Ui, WidgetText};
use egui_tiles::{Behavior, TileId, Tree, UiResponse};
use hexveil_db::{CommentKind, CommitAuthor, FuncId, HexDb, OverlayOp, OverlaySnapshot, Rva};
use hexveil_loader::{BinaryArch, BinaryIndex, DecodedInsn, disassemble_slice};

use crate::cfg_canvas::CfgCanvas;
use crate::code_view::{CodeRowContent, CodeView, StyledSpan};
use crate::fonts;
use crate::selection::SelectionSync;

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

/// Top-level `eframe::App` shell wired to `Arc<HexDb>` and `egui_tiles`.
pub struct HexveilStudioApp {
    db: Option<Arc<HexDb>>,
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
    pub mcp_endpoint_label: Option<String>,
    pub repaint_notifications: Arc<AtomicU64>,
    pub last_seen_rev: u64,
    pub last_frame_sidebar_names: Vec<String>,
    pub last_frame_pseudocode_lines: Vec<String>,
    repaint_hook_installed: bool,
    cached_func_disasm: Option<CachedFuncDisasm>,
    linear_index: Option<LinearDisasmIndex>,
    sidebar_cache_rev: u64,
    sidebar_cache_filter: String,
    sidebar_cache_tab: SidebarTab,
    sidebar_func_rows: Vec<(FuncId, Rva, String)>,
    sidebar_string_rows: Vec<(Rva, String)>,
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
        let active_rva = db
            .as_ref()
            .and_then(|d| d.base.functions.first().map(|f| f.start_va));

        let tree = Tree::new_horizontal(
            egui::Id::unique("hexveil_studio_tiles"),
            vec![StudioPane::Cfg, StudioPane::Disasm, StudioPane::Decompile],
        );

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
            mcp_endpoint_label: None,
            repaint_notifications: Arc::new(AtomicU64::new(0)),
            last_seen_rev: 0,
            last_frame_sidebar_names: Vec::new(),
            last_frame_pseudocode_lines: Vec::new(),
            repaint_hook_installed: false,
            cached_func_disasm: None,
            linear_index: None,
            sidebar_cache_rev: u64::MAX,
            sidebar_cache_filter: String::new(),
            sidebar_cache_tab: SidebarTab::Functions,
            sidebar_func_rows: Vec::new(),
            sidebar_string_rows: Vec::new(),
        }
    }

    /// Construct a new studio shell and eagerly bind `ctx` fonts + `repaint_hook`.
    pub fn with_context(db: Option<Arc<HexDb>>, ctx: &egui::Context) -> Self {
        fonts::install_system_fonts(ctx);
        let mut app = Self::new(db);
        app.install_repaint_hook(ctx);
        app
    }

    /// Attach or replace the active reactive database and select function 0 if present.
    pub fn set_db(&mut self, db: Arc<HexDb>) {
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
        self.db = Some(db);
    }

    /// Sets the live embedded MCP endpoint URL shown in the top bar.
    pub fn set_mcp_endpoint(&mut self, endpoint: impl Into<String>) {
        self.mcp_endpoint_label = Some(endpoint.into());
    }

    /// Currently selected function ID, if any.
    pub fn selected_func(&self) -> Option<FuncId> {
        self.sync.active_func
    }

    /// Registers `ctx.request_repaint()` with `HexDb` once so external MCP/WAL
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
    fn process_pending_jump(&mut self, db: &Arc<HexDb>) {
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
        self.install_repaint_hook(ui.ctx());

        let db_opt = self.db.clone();
        let snap_opt = db_opt.as_ref().map(|d| d.overlay());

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
        egui::Panel::top("hexveil_top_bar").show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new("hexveil")
                        .strong()
                        .color(Color32::from_rgb(138, 198, 255)),
                );
                ui.separator();
                if let (Some(db), Some(snap)) = (db_opt.as_ref(), snap_opt.as_ref()) {
                    ui.label(format!(
                        "{} | {} funcs | {} strings | overlay rev {}",
                        db.base.arch_label(),
                        db.base.stats.function_count,
                        db.base.stats.string_count,
                        snap.revision
                    ));
                    if let Some(fid) = self.sync.active_func {
                        ui.separator();
                        let fn_name = snap.func_name(&db.base, fid);
                        let fn_rva = db.base.function_by_id(fid).map(|f| f.start_va).unwrap_or(0);
                        ui.label(format!("fn: {fn_name} ({fn_rva:#x})"));
                    }
                    if let Some(rva) = self.sync.active_rva {
                        ui.separator();
                        ui.label(format!("rva: {rva:#x}"));
                    }
                    if let Some(lod) = self.cfg_canvas.snapshot.lod {
                        ui.separator();
                        ui.label(format!("CFG LOD: {lod:?}"));
                    }
                    ui.separator();
                    if ui
                        .add_enabled(db.can_undo(), egui::Button::new("Undo"))
                        .clicked()
                    {
                        match db.undo() {
                            Ok(_) => self.status_message = None,
                            Err(err) => self.status_message = Some(format!("Undo error: {err}")),
                        }
                    }
                    if ui
                        .add_enabled(db.can_redo(), egui::Button::new("Redo"))
                        .clicked()
                    {
                        match db.redo() {
                            Ok(_) => self.status_message = None,
                            Err(err) => self.status_message = Some(format!("Redo error: {err}")),
                        }
                    }
                } else {
                    ui.label("No binary loaded — pass <binary> on CLI");
                }
                if let Some(ref ep) = self.mcp_endpoint_label {
                    ui.separator();
                    ui.label(format!("MCP: {ep}"));
                }
                if let Some(ref msg) = self.status_message {
                    ui.separator();
                    ui.colored_label(Color32::from_rgb(240, 198, 116), msg);
                }
            });
        });

        // Left Symbol Sidebar (Functions / Strings + Interactive Rename & Comment)
        egui::Panel::left("hexveil_functions_panel")
            .default_size(260.0)
            .resizable(true)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.sidebar_tab, SidebarTab::Functions, "Functions");
                    ui.selectable_value(&mut self.sidebar_tab, SidebarTab::Strings, "Strings");
                });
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
                    let list_h = (ui.available_height() - 150.0).max(120.0);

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
                                        let label = format!("{rva:#x}  {name}");
                                        if ui.selectable_label(selected, label).clicked() {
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
                                        let label = format!("{rva:#x}  {preview:?}");
                                        if ui.selectable_label(selected, label).clicked() {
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
            Tree::empty(egui::Id::unique("hexveil_studio_tiles_tmp")),
        );

        let snap_ref = snap_opt.as_ref().map(|g| &***g);
        let func_disasm_ref = self.cached_func_disasm.as_ref();
        let linear_ref = self.linear_index.as_ref();

        egui::CentralPanel::default().show(ui, |ui| {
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

impl eframe::App for HexveilStudioApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.render_ui(ui);
    }
}

struct StudioBehavior<'a> {
    db: Option<&'a Arc<HexDb>>,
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

    fn pane_ui(&mut self, ui: &mut Ui, _tile_id: TileId, pane: &mut StudioPane) -> UiResponse {
        let (Some(db), Some(snap)) = (self.db, self.snap) else {
            ui.label("Open a Mach-O, ELF, or PE binary to inspect.");
            return UiResponse::None;
        };

        match pane {
            StudioPane::Cfg => {
                if let Some(func_id) = self.sync.active_func {
                    ui.horizontal(|ui| {
                        if ui.button("Fit View").clicked() {
                            self.cfg_canvas.fit_active_func(func_id);
                        }
                        if let Some(lod) = self.cfg_canvas.snapshot.lod {
                            ui.label(format!(
                                "Blocks: {}/{} | Edges: {}/{} | Zoom: {:.2}x ({lod:?})",
                                self.cfg_canvas.snapshot.visible_blocks,
                                self.cfg_canvas.snapshot.total_blocks,
                                self.cfg_canvas.snapshot.visible_edges,
                                self.cfg_canvas.snapshot.total_edges,
                                self.cfg_canvas.snapshot.zoom,
                            ));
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
                    ui.selectable_value(self.disasm_mode, DisasmMode::Function, "Function");
                    ui.selectable_value(self.disasm_mode, DisasmMode::Linear, "Linear Stream");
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
                            return UiResponse::None;
                        };
                        let Some(rec) = base.function_by_id(func_id) else {
                            ui.label("Function not found.");
                            return UiResponse::None;
                        };
                        let Some(cached) = self.func_disasm else {
                            return UiResponse::None;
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
                            return UiResponse::None;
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
                    return UiResponse::None;
                };
                match db.decompile_function(func_id) {
                    Ok(dec) => {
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
        UiResponse::None
    }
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
    let mut plain_text = format!("{start_va:#012x}  fn {fn_name}");
    let mut spans = vec![
        StyledSpan {
            text: format!("{start_va:#012x}  "),
            color: Color32::from_rgb(120, 134, 158),
        },
        StyledSpan {
            text: format!("fn {fn_name}"),
            color: Color32::from_rgb(138, 198, 255),
        },
    ];
    if let Some(cmt) = plate {
        let suffix = format!("  // {}", cmt.text);
        plain_text.push_str(&suffix);
        spans.push(StyledSpan {
            text: suffix,
            color: Color32::from_rgb(128, 203, 140),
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
    if let Some(target_va) = insn.call_target
        && let Some(target_name) = snap.func_name_at(base, target_va)
    {
        operands = format!("{target_name} ; {target_va:#x}");
    }

    let comment = snap.comment_at(insn.va).map(|c| c.text.as_str());
    let mut plain_text = format!(
        "{:#012x}  {:<10} {:<8} {}",
        insn.va, bytes_hex, insn.mnemonic, operands
    );
    let mut spans = vec![
        StyledSpan {
            text: format!("{:#012x}  ", insn.va),
            color: Color32::from_rgb(120, 134, 158),
        },
        StyledSpan {
            text: format!("{:<10} ", bytes_hex),
            color: Color32::from_rgb(100, 110, 128),
        },
        StyledSpan {
            text: format!("{:<8} ", insn.mnemonic),
            color: Color32::from_rgb(240, 198, 116),
        },
        StyledSpan {
            text: operands,
            color: Color32::from_rgb(214, 222, 235),
        },
    ];
    if let Some(cmt_text) = comment {
        let suffix = format!("  // {cmt_text}");
        plain_text.push_str(&suffix);
        spans.push(StyledSpan {
            text: suffix,
            color: Color32::from_rgb(128, 203, 140),
        });
    }

    CodeRowContent {
        rva: Some(insn.va),
        plain_text,
        spans,
        double_click_target: insn.call_target.or(insn.branch_target),
    }
}

fn format_pseudocode_row(idx: usize, rva: Option<Rva>, text: &str) -> CodeRowContent {
    let mut spans = vec![StyledSpan {
        text: format!("{:>3} │ ", idx + 1),
        color: Color32::from_rgb(100, 110, 128),
    }];
    let trimmed = text.trim_start();
    if trimmed.starts_with("//") {
        spans.push(StyledSpan {
            text: text.to_string(),
            color: Color32::from_rgb(128, 203, 140),
        });
    } else if let Some(cmt_pos) = text.find(" // ") {
        spans.push(StyledSpan {
            text: text[..cmt_pos].to_string(),
            color: Color32::from_rgb(218, 226, 240),
        });
        spans.push(StyledSpan {
            text: text[cmt_pos..].to_string(),
            color: Color32::from_rgb(128, 203, 140),
        });
    } else {
        spans.push(StyledSpan {
            text: text.to_string(),
            color: Color32::from_rgb(218, 226, 240),
        });
    }
    CodeRowContent {
        rva,
        plain_text: text.to_string(),
        spans,
        double_click_target: rva,
    }
}
