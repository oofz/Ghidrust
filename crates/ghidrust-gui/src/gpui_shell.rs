//! GPUI window for the surfaces the egui shell already runs.
//!
//! Light is the default. IPS is not turned on here. Quarantine runs only from a click.
//! Agent is the real Grok PTY (`GrokTermSession`), not a chat transcript.
//! `cargo run -p ghidrust-gui` opens this window. The egui binary remains `ghidrust-gui`.

use crate::agent_pane::start_pty_session_with_repaint;
use crate::app::load_skill_body;
use crate::debugger::DebuggerState;
use crate::grok_term::GrokTermSession;
use crate::network::{self, NetworkState};
use ghidrust_agent::{ProgramFacts, ProjectFileFact, SectionFact, FunctionFact, ImportFact, SelectionFact};
use crate::decrypt_ui::DecryptPaneState;
use crate::menu_actions::ListingSelection;
use ghidrust_core::{self, AppearanceTheme, Program, Project};

#[path = "gpui_extra.rs"]
mod extra;
#[path = "gpui_frame.rs"]
mod frame;
use crate::gpui_icons as marks;
#[path = "gpui_menu.rs"]
mod menu;
use crate::gpui_layout::{
    DESKTOP_BAR_H, DESKTOP_BODY, DESKTOP_DIALOG_RADIUS, DESKTOP_DIALOG_W, DESKTOP_HIT,
    DESKTOP_INSET, DESKTOP_LABEL, DESKTOP_LIST_ROW_H, DESKTOP_MENU_ROW_H, DESKTOP_RADIUS,
    DESKTOP_RAIL_W, DESKTOP_SPACE, DESKTOP_TITLE,
};
use gpui::{
    canvas, AnyElement, AnyView, App, Application, Bounds, Context, FocusHandle, FontWeight,
    KeyDownEvent, MouseButton, MouseUpEvent, SharedString, TitlebarOptions, Window, WindowBounds,
    WindowOptions, div, prelude::*, px, rgb, size,
};
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

const RAIL_MAIN: [Workspace; 4] = [
    Workspace::Reverse,
    Workspace::Defend,
    Workspace::Debug,
    Workspace::Project,
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Workspace {
    Project,
    Reverse,
    Defend,
    Debug,
    Agent,
    Search,
    Settings,
    Specialty,
}

impl Workspace {
    fn label(self) -> &'static str {
        match self {
            Workspace::Project => "Project",
            Workspace::Reverse => "Reverse",
            Workspace::Defend => "Defend",
            Workspace::Debug => "Debug",
            Workspace::Agent => "Agent",
            Workspace::Search => "Search",
            Workspace::Settings => "Settings",
            Workspace::Specialty => "Specialty",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LastSearch {
    Memory,
    Text,
    Scalars,
    Insn,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dialog {
    Goto,
    Analyze,
    Launch,
    Bookmark,
    Equate,
    Processor,
    Decode,
    Gpu,
    ApplyType,
}

#[derive(Clone, Copy)]
struct Ink {
    surface: u32,
    low: u32,
    container: u32,
    high: u32,
    on_surface: u32,
    variant: u32,
    bar: u32,
    selected: u32,
    on_selected: u32,
    outline: u32,
    outline_strong: u32,
    status: u32,
    status_ink: u32,
    primary: u32,
    on_primary: u32,
    primary_hover: u32,
    error: u32,
    on_error: u32,
    inverse: u32,
    inverse_on: u32,
    /// Listing, decompiler, and terminal surface. Distinct from page and chrome panels.
    code: u32,
    /// M3 8% on-surface hover state layer over a surface/panel.
    hover: u32,
    /// Semantic success / analyzed accent + soft tonal badge fill.
    ok: u32,
    ok_bg: u32,
    /// Semantic warning / unanalyzed accent + soft tonal badge fill.
    warn: u32,
    warn_bg: u32,
    /// Decompiler syntax highlighting tokens from `ThemeSpec::semantics`.
    syntax_keyword: u32,
    syntax_function: u32,
    syntax_label: u32,
    syntax_address: u32,
    syntax_constant: u32,
    syntax_comment: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PendingFocus {
    Shell,
    Grok,
}

struct Shell {
    focus: FocusHandle,
    grok_focus: FocusHandle,
    pending_focus: Option<PendingFocus>,
    dark: bool,
    workspace: Workspace,
    dialog: Option<Dialog>,
    status: String,
    project: Option<Project>,
    program: Option<Arc<Program>>,
    binary_path: Option<PathBuf>,
    listing_va: Option<u64>,
    decomp: Option<String>,
    goto_buf: String,
    analyze_on: Vec<(String, bool)>,
    analyze_summary: String,
    analysis_gpu: bool,
    analysis_gpu_batch_after: bool,
    network: NetworkState,
    defend_synced: bool,
    debugger: DebuggerState,
    grok: Option<GrokTermSession>,
    grok_note: String,
    appearance: AppearanceTheme,
    capture_line: bool,
    line: String,
    hits: Vec<String>,
    last_search: Option<LastSearch>,
    search_case: bool,
    decode: crate::listing::DecodeUiOpts,
    selection: ListingSelection,
    undo_stack: Vec<ListingSelection>,
    redo_stack: Vec<ListingSelection>,
    palette_open: bool,
    pdb_path: Option<PathBuf>,
    recipe: Vec<String>,
    graph_boxes: Vec<(f32, f32, f32, f32, String)>,
    graph_edges: Vec<(usize, usize, String)>,
    program_gen: u64,
    next_job_id: u64,
    decomp_gen: u64,
    search_gen: u64,
    analysis_job: Option<crate::gpui_jobs::AnalysisJobHandle>,
    load_job: Option<crate::gpui_jobs::LoadJobHandle>,
    decomp_job: Option<crate::gpui_jobs::DecompJobHandle>,
    gpu_batch_job: Option<crate::gpui_jobs::GpuBatchJobHandle>,
    cache_job: Option<crate::gpui_jobs::CacheJobHandle>,
    search_job: Option<crate::gpui_jobs::SearchJobHandle>,
    debug_job: Option<crate::gpui_jobs::DebugJobHandle>,
    gpu_backend: Option<ghidrust_decomp::GpuBackendInfo>,
    gpu_batch_report: Option<ghidrust_decomp::GpuDecompileBatchReport>,
    gpu_analyze_first: bool,
    gpu_scope_all: bool,
    gpu_batch_cap: Option<usize>,
    analysis_done_banner: Option<String>,
    gear_open: bool,
    decrypt: DecryptPaneState,
    workspace_ready: bool,
    recent: Vec<String>,
    quit_requested: bool,
    grok_proceed: bool,
    nav: crate::nav::NavHistory,
    selected_type: String,
    overview_key: Option<(String, u64, usize)>,
    overview_lines: Vec<String>,
    bytes_follow: bool,
    bytes_anchor: Option<u64>,
    il2cpp_methods: Vec<String>,
    editor: crate::scripts::TextEditorState,
    repl: crate::scripts::MacropadReplState,
    pane_cache_key: Option<(String, u64, usize)>,
    cached_entropy: Vec<crate::gpui_panes::PaneLine>,
    cached_relocs: Vec<crate::gpui_panes::PaneLine>,
    cached_strings: Vec<crate::gpui_panes::PaneLine>,
    cached_data: Vec<crate::gpui_panes::PaneLine>,
    /// One Search tool. Empty shows the search list.
    tool: String,
    console: Vec<String>,
    setup_open: bool,
    pending_dialog: Option<PendingDialog>,
    /// Left navigator tab in Reverse ("functions", "strings", "imports", "sections").
    left_tab: String,
    /// Live filter text for the active Reverse left navigator tab.
    nav_filter: String,
    /// True after Auto Analysis completed (or saved analysis loaded) for the open binary.
    analyzed: bool,
    /// Preferred decompiler engine (`Stage1`, `Stage0`, `Gpu`).
    decomp_engine: crate::gpui_panes::DecompEngine,
    /// Structured decompile metadata for the currently displayed function.
    decomp_record: Option<crate::gpui_panes::DecompRecord>,
    /// Per-function decompile cache keyed by function entry VA.
    decompiled_cache: HashMap<u64, crate::gpui_panes::DecompRecord>,
    /// Cache key for derived Reverse stats, strings, and imports.
    reverse_cache_key: Option<(String, u64, usize, usize, usize, usize, bool)>,
    cached_reverse_stats: Option<crate::gpui_panes::ProgramReverseStats>,
    cached_nav_strings: Vec<crate::gpui_panes::StringNavRow>,
    cached_nav_imports: Vec<crate::gpui_panes::ImportNavRow>,
    /// Grok or Console in the bottom dock.
    bottom_tab: String,
    /// Bottom dock grows when the user focuses it. Agent mode forces this.
    bottom_focus: bool,
    /// One Settings page: Appearance, Plugins, Layouts, Preferences, Help, About.
    settings_page: String,
    /// Open menu title. Empty means the menu bar is closed.
    menu_open: String,
    /// Left edge of each menu label, the gear, and the search field. Written in prepaint.
    anchors: Rc<RefCell<HashMap<String, f32>>>,
    /// Floating right-click context menu for Defend connections / interface binaries / alerts.
    conn_ctx_menu: Option<ConnContextMenu>,
    /// Floating right-click context menu for Reverse Listing rows and Functions list.
    reverse_ctx_menu: Option<ReverseContextMenu>,
}

#[derive(Clone)]
pub(super) struct ReverseContextMenu {
    pub x: f32,
    pub y: f32,
    pub va: u64,
    pub fn_entry: u64,
    pub fn_name: String,
    pub insn_text: Option<String>,
}

#[derive(Clone)]
pub(super) struct ConnContextMenu {
    pub x: f32,
    pub y: f32,
    pub conn_index: Option<usize>,
    pub binary_name: String,
    pub exe_path: Option<String>,
    pub pid: u32,
    pub interface_name: String,
    pub local: String,
    pub remote: String,
    pub proto: String,
    pub state: String,
    pub peer_binary: Option<String>,
    pub peer_pid: Option<u32>,
    pub peer_path: Option<String>,
}

struct PendingDialog {
    id: &'static str,
    many: bool,
    rx: std::sync::mpsc::Receiver<Vec<PathBuf>>,
}

impl Shell {
    fn new(cx: &mut Context<Self>) -> Self {
        cx.spawn(async move |this, cx| {
            loop {
                let busy = this.update(cx, |shell, cx| {
                    if shell.poll_background() {
                        cx.notify();
                    }
                    shell.has_active_background_work()
                });
                let Ok(busy) = busy else {
                    break;
                };
                let interval = if busy {
                    Duration::from_millis(50)
                } else {
                    Duration::from_millis(120)
                };
                gpui::Timer::after(interval).await;
            }
        })
        .detach();
        Self {
            focus: cx.focus_handle(),
            grok_focus: cx.focus_handle(),
            pending_focus: None,
            dark: false,
            workspace: Workspace::Project,
            dialog: None,
            status: "Open a project to start".into(),
            project: None,
            program: None,
            binary_path: None,
            listing_va: None,
            decomp: None,
            goto_buf: String::new(),
            analyze_on: Vec::new(),
            analyze_summary: String::new(),
            analysis_gpu: false,
            analysis_gpu_batch_after: false,
            network: NetworkState::default(),
            defend_synced: false,
            debugger: DebuggerState::default(),
            grok: None,
            grok_note: String::new(),
            appearance: AppearanceTheme::Quiet,
            capture_line: false,
            line: String::new(),
            hits: Vec::new(),
            last_search: None,
            search_case: true,
            decode: crate::listing::DecodeUiOpts::default(),
            selection: ListingSelection::clear(),
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            palette_open: false,
            pdb_path: None,
            recipe: Vec::new(),
            graph_boxes: Vec::new(),
            graph_edges: Vec::new(),
            program_gen: 0,
            next_job_id: 0,
            decomp_gen: 0,
            search_gen: 0,
            analysis_job: None,
            load_job: None,
            decomp_job: None,
            gpu_batch_job: None,
            cache_job: None,
            search_job: None,
            debug_job: None,
            gpu_backend: None,
            gpu_batch_report: None,
            gpu_analyze_first: true,
            gpu_scope_all: true,
            gpu_batch_cap: None,
            analysis_done_banner: None,
            gear_open: false,
            decrypt: DecryptPaneState::default(),
            workspace_ready: false,
            recent: crate::gpui_actions::load_recent(),
            quit_requested: false,
            grok_proceed: false,
            nav: crate::nav::NavHistory::default(),
            selected_type: String::new(),
            overview_key: None,
            overview_lines: Vec::new(),
            bytes_follow: true,
            bytes_anchor: None,
            il2cpp_methods: Vec::new(),
            editor: crate::scripts::TextEditorState::default(),
            repl: crate::scripts::MacropadReplState::default(),
            pane_cache_key: None,
            cached_entropy: Vec::new(),
            cached_relocs: Vec::new(),
            cached_strings: Vec::new(),
            cached_data: Vec::new(),
            tool: String::new(),
            console: vec!["No program open".into()],
            setup_open: false,
            pending_dialog: None,
            left_tab: "functions".into(),
            nav_filter: String::new(),
            analyzed: false,
            decomp_engine: crate::gpui_panes::DecompEngine::Stage1,
            decomp_record: None,
            decompiled_cache: HashMap::new(),
            reverse_cache_key: None,
            cached_reverse_stats: None,
            cached_nav_strings: Vec::new(),
            cached_nav_imports: Vec::new(),
            bottom_tab: "grok".into(),
            bottom_focus: false,
            settings_page: "Appearance".into(),
            menu_open: String::new(),
            anchors: Rc::new(RefCell::new(HashMap::new())),
            conn_ctx_menu: None,
            reverse_ctx_menu: None,
        }
    }

    /// Native dialogs nest a message loop. Running one on the GPUI thread aborts
    /// the process, so the picker runs on its own thread and the poll applies it.
    fn begin_dialog(
        &mut self,
        id: &'static str,
        many: bool,
        job: impl FnOnce() -> Vec<PathBuf> + Send + 'static,
    ) {
        if self.pending_dialog.is_some() {
            self.note("A file dialog is already open");
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(job());
        });
        self.pending_dialog = Some(PendingDialog { id, many, rx });
    }

    fn poll_dialog(&mut self) -> bool {
        let Some(pending) = self.pending_dialog.take() else {
            return false;
        };
        match pending.rx.try_recv() {
            Ok(paths) => {
                self.apply_dialog(pending.id, pending.many, paths);
                true
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                self.pending_dialog = Some(pending);
                false
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.apply_dialog(pending.id, pending.many, Vec::new());
                true
            }
        }
    }

    fn apply_dialog(&mut self, id: &'static str, many: bool, paths: Vec<PathBuf>) {
        if many {
            let joined = paths
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join("\n");
            self.act_line(id, joined);
        } else {
            self.act_picked(id, paths.into_iter().next());
        }
    }

    fn push_console(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        if self.console.last().map(String::as_str) == Some(text) {
            return;
        }
        self.console.push(text.to_string());
        if self.console.len() > 200 {
            let drop_n = self.console.len() - 200;
            self.console.drain(0..drop_n);
        }
    }

    fn focus_listing(&mut self, va: u64, status: impl Into<String>) {
        self.nav.push(crate::nav::NavLocation::new(va));
        self.listing_va = Some(va);
        self.reverse_ctx_menu = None;
        self.request_decompile(va, self.decomp_engine, false);
        self.note(status);
    }

    /// Non-blocking decompile request: hits `decompiled_cache` instantaneously (0 ms)
    /// or spawns a generation-guarded background worker on `"ghidrust-gpui-decomp"`.
    pub(super) fn request_decompile(
        &mut self,
        va: u64,
        engine: crate::gpui_panes::DecompEngine,
        force: bool,
    ) {
        let Some(prog) = self.program.as_ref().map(Arc::clone) else {
            return;
        };
        let entry = crate::menu_actions::decompile_entry_for_va(&prog, va);
        if !force {
            if let Some(cached) = self.decompiled_cache.get(&entry).cloned() {
                if cached.engine == engine {
                    self.decomp = Some(cached.pseudo_c.clone());
                    self.decomp_record = Some(cached);
                    if self
                        .decomp_job
                        .as_ref()
                        .map(|j| j.entry_va != entry)
                        .unwrap_or(false)
                    {
                        self.decomp_gen = self.decomp_gen.wrapping_add(1);
                        self.decomp_job = None;
                    }
                    return;
                }
            }
            if let Some(in_flight) = self.decomp_job.as_ref() {
                if in_flight.entry_va == entry && in_flight.engine == engine {
                    return;
                }
            }
        }
        self.decomp_gen = self.decomp_gen.wrapping_add(1);
        let gen_id = self.decomp_gen;
        match crate::gpui_jobs::DecompJobHandle::spawn(
            self.program_gen,
            gen_id,
            prog,
            entry,
            engine,
        ) {
            Ok(job) => {
                self.decomp_job = Some(job);
            }
            Err(e) => {
                self.decomp = Some(format!("// decompile unavailable at {va:#x}: {e}"));
                self.decomp_record = None;
                self.decomp_job = None;
            }
        }
    }

    /// Non-blocking Reverse cache check: never scans strings on the UI thread.
    /// Populates cheap O(sections + imports) stats immediately and spawns a background
    /// `"ghidrust-gpui-cache"` worker if the full string/import bundle is stale.
    pub(super) fn ensure_reverse_cache(&mut self) {
        let Some(prog) = self.program.as_ref().map(Arc::clone) else {
            self.reverse_cache_key = None;
            self.cached_reverse_stats = None;
            self.cached_nav_strings.clear();
            self.cached_nav_imports.clear();
            return;
        };
        let key = crate::gpui_jobs::reverse_cache_key(&prog, self.analyzed);
        if self.reverse_cache_key.as_ref() == Some(&key) {
            return;
        }
        // Populate fast non-scanning metadata immediately so headers never stall.
        if self.cached_reverse_stats.is_none() {
            self.cached_reverse_stats = Some(crate::gpui_panes::quick_reverse_stats(&prog, 0));
        }
        let already_running = self
            .cache_job
            .as_ref()
            .map(|j| j.want_reverse)
            .unwrap_or(false);
        if !already_running {
            let need_pane = self.pane_cache_key.as_ref()
                != Some(&crate::gpui_jobs::pane_cache_key(&prog));
            if let Ok(job) = crate::gpui_jobs::CacheJobHandle::spawn(
                self.program_gen,
                prog,
                self.analyzed,
                true,
                need_pane,
            ) {
                self.cache_job = Some(job);
            }
        }
    }

    /// Non-blocking Pane cache check (`Entropy`, `Relocations`, `Defined Strings`, `Defined Data`).
    pub(super) fn request_pane_cache(&mut self) {
        let Some(prog) = self.program.as_ref().map(Arc::clone) else {
            return;
        };
        let key = crate::gpui_jobs::pane_cache_key(&prog);
        if self.pane_cache_key.as_ref() == Some(&key) {
            return;
        }
        let already_running = self
            .cache_job
            .as_ref()
            .map(|j| j.want_pane)
            .unwrap_or(false);
        if !already_running {
            let need_rev = self.reverse_cache_key.as_ref()
                != Some(&crate::gpui_jobs::reverse_cache_key(&prog, self.analyzed));
            if let Ok(job) = crate::gpui_jobs::CacheJobHandle::spawn(
                self.program_gen,
                prog,
                self.analyzed,
                need_rev,
                true,
            ) {
                self.cache_job = Some(job);
            }
        }
    }

    fn ink(&self) -> Ink {
        let mode = if self.dark {
            ghidrust_core::ThemeMode::Dark
        } else {
            ghidrust_core::ThemeMode::Light
        };
        let spec = ghidrust_core::theme_spec(self.appearance, mode);
        let tokens = spec.colors;
        let sem = spec.semantics;
        let variant = pack_rgb(tokens.on_surface_variant);
        let primary_container = pack_rgb(tokens.primary_container);
        let on_primary_container = pack_rgb(tokens.on_primary_container);
        let error = pack_rgb(tokens.error);
        let code = if self.dark {
            pack_rgb(tokens.surface_container_lowest)
        } else {
            pack_rgb(tokens.surface_container_high)
        };
        let badge_mix = if self.dark { 0.24 } else { 0.14 };
        Ink {
            surface: pack_rgb(tokens.surface),
            low: pack_rgb(tokens.surface_container_low),
            container: pack_rgb(tokens.surface_container),
            high: pack_rgb(tokens.surface_container_high),
            on_surface: pack_rgb(tokens.on_surface),
            variant,
            bar: pack_rgb(tokens.surface),
            selected: primary_container,
            on_selected: on_primary_container,
            outline: pack_rgb(tokens.outline_variant),
            outline_strong: pack_rgb(tokens.outline),
            status: pack_rgb(tokens.surface_container_high),
            status_ink: variant,
            primary: pack_rgb(tokens.primary),
            on_primary: pack_rgb(tokens.on_primary),
            primary_hover: pack_rgb(mix_rgb(tokens.primary, tokens.on_primary, 0.10)),
            error,
            on_error: pack_rgb(tokens.on_error),
            inverse: pack_rgb(tokens.inverse_surface),
            inverse_on: pack_rgb(tokens.inverse_on_surface),
            code,
            hover: pack_rgb(mix_rgb(tokens.surface_container, tokens.on_surface, 0.08)),
            ok: pack_rgb(sem.ok),
            ok_bg: pack_rgb(mix_rgb(tokens.surface_container, sem.ok, badge_mix)),
            warn: pack_rgb(sem.warn),
            warn_bg: pack_rgb(mix_rgb(tokens.surface_container, sem.warn, badge_mix + 0.02)),
            syntax_keyword: pack_rgb(sem.syntax_keyword),
            syntax_function: pack_rgb(sem.syntax_function),
            syntax_label: pack_rgb(sem.syntax_label),
            syntax_address: pack_rgb(sem.syntax_address),
            syntax_constant: pack_rgb(sem.syntax_constant),
            syntax_comment: pack_rgb(sem.syntax_comment),
        }
    }

    fn has_active_background_work(&self) -> bool {
        self.analysis_job.is_some()
            || self.load_job.is_some()
            || self.decomp_job.is_some()
            || self.gpu_batch_job.is_some()
            || self.cache_job.is_some()
            || self.search_job.is_some()
            || self.debug_job.is_some()
            || self.network.is_network_busy()
            || self.pending_dialog.is_some()
            || self.grok.is_some()
    }

    fn poll_background(&mut self) -> bool {
        let mut dirty = false;
        let was_net_busy = self.network.is_network_busy();
        let still_net_busy = self.network.poll_network_job();
        if was_net_busy || still_net_busy {
            dirty = true;
        }
        if let Some(session) = &mut self.grok {
            if session.poll_exited() {
                self.grok = None;
                self.pending_focus = Some(PendingFocus::Shell);
                self.grok_note = "Grok exited. Start Grok opens a new session.".into();
                self.status = self.grok_note.clone();
                return true;
            }
            dirty = true;
        }
        if self.poll_load_job() {
            dirty = true;
        }
        if self.poll_analysis_job() {
            dirty = true;
        }
        if self.poll_decomp_job() {
            dirty = true;
        }
        if self.poll_gpu_batch_job() {
            dirty = true;
        }
        if self.poll_cache_job() {
            dirty = true;
        }
        if self.poll_search_job() {
            dirty = true;
        }
        if self.poll_debug_job() {
            dirty = true;
        }
        if self.poll_dialog() {
            dirty = true;
        }
        // Keep elapsed-time displays & progress bars alive while any background job runs.
        if self.analysis_job.is_some()
            || self.load_job.is_some()
            || self.decomp_job.is_some()
            || self.gpu_batch_job.is_some()
            || self.cache_job.is_some()
            || self.search_job.is_some()
        {
            dirty = true;
        }
        dirty
    }

    fn cancel_all_program_jobs(&mut self) {
        self.program_gen = self.program_gen.wrapping_add(1);
        self.decomp_gen = self.decomp_gen.wrapping_add(1);
        self.search_gen = self.search_gen.wrapping_add(1);
        if let Some(mut job) = self.analysis_job.take() {
            job.request_cancel();
        }
        if let Some(job) = self.load_job.take() {
            job.request_cancel();
        }
        if let Some(mut job) = self.gpu_batch_job.take() {
            job.request_cancel();
        }
        if let Some(job) = self.search_job.take() {
            job.request_cancel();
        }
        self.decomp_job = None;
        self.cache_job = None;
        self.gpu_batch_report = None;
    }

    fn next_id(&mut self) -> u64 {
        self.next_job_id = self.next_job_id.wrapping_add(1);
        self.next_job_id
    }

    fn note(&mut self, text: impl Into<String>) {
        let text = text.into();
        self.push_console(&text);
        self.status = text;
    }

    fn act(&mut self, id: &str) {
        self.act_picked(id, None);
    }

    fn act_line(&mut self, id: &str, line: String) {
        self.menu_open.clear();
        let mut st = self.take_click();
        st.line = line;
        st.arm_os = true;
        crate::gpui_click::perform(id, &mut st);
        self.put_click(st);
    }

    fn act_picked(&mut self, id: &str, picked: Option<PathBuf>) {
        self.menu_open.clear();
        let mut st = self.take_click();
        if picked.is_some() {
            st.picked = picked;
        }
        st.arm_os = true;
        crate::gpui_click::perform(id, &mut st);
        self.put_click(st);
    }

    fn take_click(&mut self) -> crate::gpui_click::ClickState {
        let snap = self.analysis_job.as_ref().map(|j| j.snapshot.clone());
        crate::gpui_click::ClickState {
            status: std::mem::take(&mut self.status),
            workspace: self.workspace.label().into(),
            dialog: self.dialog.map(dialog_name).map(str::to_string),
            line: std::mem::take(&mut self.line),
            hits: std::mem::take(&mut self.hits),
            listing_va: self.listing_va,
            program: self.program.take(),
            project: self.project.take(),
            network: std::mem::replace(&mut self.network, NetworkState::default()),
            debugger: std::mem::replace(&mut self.debugger, DebuggerState::default()),
            grok_alive: self.grok.is_some(),
            grok_note: std::mem::take(&mut self.grok_note),
            grok_proceed: false,
            dark: self.dark,
            appearance: self.appearance.id().into(),
            last_search: self.last_search.map(last_search_name).map(str::to_string),
            search_case: self.search_case,
            goto_buf: std::mem::take(&mut self.goto_buf),
            analyze_on: std::mem::take(&mut self.analyze_on),
            recipe: std::mem::take(&mut self.recipe),
            decrypt: std::mem::take(&mut self.decrypt),
            picked: None,
            binary_path: self.binary_path.take(),
            workspace_ready: self.workspace_ready,
            recent: std::mem::take(&mut self.recent),
            selection: self.selection,
            undo_stack: std::mem::take(&mut self.undo_stack),
            redo_stack: std::mem::take(&mut self.redo_stack),
            decode: self.decode.clone(),
            graph_boxes: std::mem::take(&mut self.graph_boxes),
            graph_edges: std::mem::take(&mut self.graph_edges),
            decomp: self.decomp.take(),
            pdb_path: self.pdb_path.take(),
            analysis_active: snap.is_some(),
            analysis_names: Vec::new(),
            analysis_index: snap.as_ref().map(|s| s.current_stage_index).unwrap_or(0),
            analysis_finished: snap.as_ref().map(|s| s.completed_stages).unwrap_or(0),
            analysis_file: snap.as_ref().map(|s| s.file_label.clone()).unwrap_or_default(),
            analysis_gpu: self.analysis_gpu,
            analysis_gpu_batch_after: self.analysis_gpu_batch_after,
            analysis_elapsed_secs: snap.as_ref().map(|s| s.elapsed_secs()).unwrap_or(0.0),
            analysis_live_functions: snap.as_ref().map(|s| s.functions_found).unwrap_or(0),
            analysis_live_strings: snap.as_ref().map(|s| s.strings_found).unwrap_or(0),
            analysis_live_xrefs: snap.as_ref().map(|s| s.xrefs_found).unwrap_or(0),
            analysis_cancelling: snap.as_ref().map(|s| s.cancelling).unwrap_or(false),
            banner: self.analysis_done_banner.take(),
            defend_synced: self.defend_synced,
            palette_open: self.palette_open,
            gear_open: self.gear_open,
            capture_line: self.capture_line,
            quit: false,
            index: 0,
            arm_os: false,
            nav: self.nav.clone(),
            selected_type: std::mem::take(&mut self.selected_type),
            bytes_follow: self.bytes_follow,
            bytes_anchor: self.bytes_anchor,
            il2cpp_methods: std::mem::take(&mut self.il2cpp_methods),
            editor: std::mem::take(&mut self.editor),
            repl: std::mem::take(&mut self.repl),
            tool: std::mem::take(&mut self.tool),
            bottom_tab: self.bottom_tab.clone(),
            console_clear: false,
            analyzed: self.analyzed,
            decomp_engine: self.decomp_engine,
            decomp_record: self.decomp_record.take(),
            decompiled_cache: std::mem::take(&mut self.decompiled_cache),
            left_tab: self.left_tab.clone(),
            nav_filter: std::mem::take(&mut self.nav_filter),
            gpu_backend: self.gpu_backend.clone(),
            gpu_batch_active: self.gpu_batch_job.is_some(),
            gpu_batch_done: self
                .gpu_batch_job
                .as_ref()
                .map(|j| j.snapshot.completed_functions)
                .unwrap_or(0),
            gpu_batch_total: self
                .gpu_batch_job
                .as_ref()
                .map(|j| j.snapshot.total_functions)
                .unwrap_or(0),
            gpu_batch_cancelling: self
                .gpu_batch_job
                .as_ref()
                .map(|j| j.snapshot.cancelling)
                .unwrap_or(false),
            gpu_batch_report: self.gpu_batch_report.take(),
            gpu_export_path: None,
            gpu_analyze_first: self.gpu_analyze_first,
            gpu_scope_all: self.gpu_scope_all,
            gpu_batch_cap: self.gpu_batch_cap,
            pending_jobs: Vec::new(),
        }
    }

    fn put_click(&mut self, st: crate::gpui_click::ClickState) {
        let prev_workspace = self.workspace;
        let status_now = st.status.clone();
        let pending_jobs = st.pending_jobs;
        let program_closed = st.program.is_none() && status_now == "Program closed";
        let grok_alive = st.grok_alive;
        let bottom_tab_grok = st.bottom_tab == "grok";
        self.status = st.status;
        self.workspace = workspace_from(&st.workspace);
        self.dialog = st.dialog.as_deref().and_then(dialog_from);
        self.line = st.line;
        self.hits = st.hits;
        self.listing_va = st.listing_va;
        self.program = st.program;
        self.project = st.project;
        self.network = st.network;
        self.debugger = st.debugger;
        if !st.grok_alive {
            self.grok = None;
        }
        self.grok_note = st.grok_note;
        self.grok_proceed = st.grok_proceed;
        self.dark = st.dark;
        self.appearance = AppearanceTheme::from_id(&st.appearance);
        self.last_search = st.last_search.as_deref().and_then(last_search_from);
        self.search_case = st.search_case;
        self.goto_buf = st.goto_buf;
        self.analyze_on = st.analyze_on;
        self.analysis_gpu = st.analysis_gpu;
        self.analysis_gpu_batch_after = st.analysis_gpu_batch_after;
        self.recipe = st.recipe;
        self.decrypt = st.decrypt;
        self.binary_path = st.binary_path;
        self.workspace_ready = st.workspace_ready;
        self.recent = st.recent;
        self.selection = st.selection;
        self.undo_stack = st.undo_stack;
        self.redo_stack = st.redo_stack;
        self.decode = st.decode;
        self.graph_boxes = st.graph_boxes;
        self.graph_edges = st.graph_edges;
        self.decomp = st.decomp;
        self.pdb_path = st.pdb_path;
        self.analysis_done_banner = st.banner;
        self.defend_synced = st.defend_synced;
        self.palette_open = st.palette_open;
        self.gear_open = st.gear_open;
        self.capture_line = st.capture_line;
        self.quit_requested = st.quit;
        self.nav = st.nav;
        self.selected_type = st.selected_type;
        self.bytes_follow = st.bytes_follow;
        self.bytes_anchor = st.bytes_anchor;
        self.il2cpp_methods = st.il2cpp_methods;
        self.editor = st.editor;
        self.repl = st.repl;
        self.tool = st.tool;
        self.analyzed = st.analyzed;
        self.decomp_engine = st.decomp_engine;
        self.decomp_record = st.decomp_record;
        self.decompiled_cache = st.decompiled_cache;
        if st.gpu_backend.is_some() {
            self.gpu_backend = st.gpu_backend;
        }
        self.gpu_batch_report = st.gpu_batch_report;
        self.gpu_analyze_first = st.gpu_analyze_first;
        self.gpu_scope_all = st.gpu_scope_all;
        self.gpu_batch_cap = st.gpu_batch_cap;
        if !st.left_tab.is_empty() {
            self.left_tab = st.left_tab;
        }
        self.nav_filter = st.nav_filter;
        if !st.bottom_tab.is_empty() {
            self.bottom_tab = st.bottom_tab;
        }
        if st.console_clear {
            self.console.clear();
        }
        if program_closed {
            self.cancel_all_program_jobs();
            self.reverse_cache_key = None;
            self.cached_reverse_stats = None;
            self.cached_nav_strings.clear();
            self.cached_nav_imports.clear();
            self.pane_cache_key = None;
            self.overview_key = None;
        }
        if self.tool == "program" {
            self.left_tab = "sections".into();
        } else if self.tool == "symbol" {
            self.left_tab = "functions".into();
        }
        if matches!(
            status_now.as_str(),
            "Appearance" | "Plugins" | "Layouts" | "Preferences" | "Help"
        ) {
            self.settings_page = status_now.clone();
        }
        if status_now == "Show log" {
            self.settings_page = "Help".into();
            let mut log_lines: Vec<String> = self.console.iter().rev().take(24).cloned().collect();
            log_lines.reverse();
            if !log_lines.is_empty() {
                self.hits = log_lines;
            }
        }
        if st.workspace == "Settings" && status_now.starts_with("Ghidrust ") {
            self.settings_page = "About".into();
        }
        if pending_jobs
            .iter()
            .any(|req| matches!(req, crate::gpui_jobs::PendingJobRequest::Decompile { .. }))
        {
            self.bottom_focus = false;
        }
        self.dispatch_pending_jobs(pending_jobs);
        if self.capture_line || self.palette_open || self.dialog.is_some() || !grok_alive {
            self.pending_focus = Some(PendingFocus::Shell);
        } else if self.workspace == Workspace::Agent
            && self.grok.is_some()
            && (prev_workspace != Workspace::Agent || bottom_tab_grok)
        {
            self.pending_focus = Some(PendingFocus::Grok);
        } else if prev_workspace == Workspace::Agent && self.workspace != Workspace::Agent {
            self.pending_focus = Some(PendingFocus::Shell);
        }
        let status = self.status.clone();
        self.push_console(&status);
    }

    fn dispatch_pending_jobs(&mut self, jobs: Vec<crate::gpui_jobs::PendingJobRequest>) {
        use crate::gpui_jobs::PendingJobRequest;
        for req in jobs {
            match req {
                PendingJobRequest::StartAnalysis {
                    names,
                    use_gpu,
                    mark_analyzed,
                    focus_left_tab,
                    gpu_batch_after,
                } => {
                    self.start_analysis_job(
                        names,
                        use_gpu,
                        mark_analyzed,
                        focus_left_tab,
                        gpu_batch_after,
                    );
                }
                PendingJobRequest::CancelAnalysis => {
                    if let Some(job) = self.analysis_job.as_mut() {
                        job.request_cancel();
                        self.note("Cancelling analysis…");
                    }
                }
                PendingJobRequest::LoadPath {
                    path,
                    label,
                    run_decomp,
                    auto_analyze,
                } => {
                    let fname = path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("binary")
                        .to_string();
                    self.start_load_job(
                        fname,
                        crate::gpui_jobs::LoadKind::Path {
                            path,
                            label,
                            run_decomp,
                            auto_analyze,
                        },
                    );
                }
                PendingJobRequest::LoadProjectFile {
                    file_id,
                    post_action,
                } => {
                    let Some(project) = self.project.clone() else {
                        self.note("Open a project first");
                        continue;
                    };
                    let display = project
                        .meta
                        .files
                        .iter()
                        .find(|f| f.id == file_id)
                        .map(|f| f.display_name.clone())
                        .unwrap_or_else(|| file_id.clone());
                    self.start_load_job(
                        display,
                        crate::gpui_jobs::LoadKind::ProjectFile {
                            project,
                            file_id,
                            post_action,
                        },
                    );
                }
                PendingJobRequest::ImportProjectFiles { paths } => {
                    let Some(project) = self.project.clone() else {
                        self.note("Open a project first");
                        continue;
                    };
                    let label = paths
                        .last()
                        .and_then(|p| p.file_name())
                        .and_then(|s| s.to_str())
                        .unwrap_or("binary")
                        .to_string();
                    self.start_load_job(
                        label,
                        crate::gpui_jobs::LoadKind::ImportProjectFiles { project, paths },
                    );
                }
                PendingJobRequest::Decompile { va, engine, force } => {
                    self.request_decompile(va, engine, force);
                }
                PendingJobRequest::StartGpuBatch {
                    max_bytes,
                    max_functions,
                } => {
                    self.start_gpu_batch_job(max_bytes, max_functions);
                }
                PendingJobRequest::CancelGpuBatch => {
                    if let Some(job) = self.gpu_batch_job.as_mut() {
                        job.request_cancel();
                        self.note("Cancelling GPU batch decompile…");
                    }
                }
                PendingJobRequest::RunSearch { kind } => {
                    self.start_search_job(kind);
                }
                PendingJobRequest::CancelSearch => {
                    self.search_gen = self.search_gen.wrapping_add(1);
                    if let Some(job) = self.search_job.take() {
                        job.request_cancel();
                    }
                }
                PendingJobRequest::RefreshDefend { include_ifaces } => {
                    self.network.refresh_defend_async(include_ifaces);
                }
                PendingJobRequest::RefreshDebugTargets => {
                    if self.debug_job.is_none() {
                        match crate::gpui_jobs::DebugJobHandle::spawn_process_list() {
                            Ok(job) => self.debug_job = Some(job),
                            Err(e) => self.note(format!("error: {e}")),
                        }
                    }
                }
                PendingJobRequest::DebugWaitStop {
                    session_id,
                    timeout_ms,
                } => {
                    if self.debug_job.is_none() {
                        match crate::gpui_jobs::DebugJobHandle::spawn_wait_stop(
                            session_id, timeout_ms,
                        ) {
                            Ok(job) => self.debug_job = Some(job),
                            Err(e) => self.note(format!("error: {e}")),
                        }
                    }
                }
            }
        }
    }

    fn open_project(&mut self) {
        self.begin_dialog("file.open_project", false, || {
            rfd::FileDialog::new().pick_folder().into_iter().collect()
        });
    }

    fn open_project_at(&mut self, dir: std::path::PathBuf) {
        self.act_picked("start.recent", Some(dir));
    }

    fn new_project(&mut self) {
        self.begin_dialog("file.new_project", false, || {
            rfd::FileDialog::new().pick_folder().into_iter().collect()
        });
    }

    fn import_more(&mut self, many: bool) {
        let id = if many {
            "file.batch_import"
        } else {
            "file.add_to_program"
        };
        self.begin_dialog(id, true, move || {
            if many {
                rfd::FileDialog::new().pick_files().unwrap_or_default()
            } else {
                rfd::FileDialog::new().pick_file().into_iter().collect()
            }
        });
    }

    fn import_file(&mut self) {
        if self.project.is_none() {
            self.act("file.import");
            return;
        }
        self.begin_dialog("file.import", false, || {
            rfd::FileDialog::new().pick_file().into_iter().collect()
        });
    }

    fn load_tree_file(&mut self, id: String) {
        self.act_line("project.file", id);
    }

    fn open_binary(&mut self) {
        self.begin_dialog("file.load", false, || {
            rfd::FileDialog::new().pick_file().into_iter().collect()
        });
    }

    fn ensure_defend(&mut self) {
        if self.defend_synced {
            return;
        }
        self.defend_synced = true;
        self.network.sync_ips_from_os();
        self.network.refresh_vault();
        if !self.network.is_network_busy() {
            self.network.refresh_defend_async(true);
        }
        self.network.status = network::ips_toggle_reason(self.network.ips_elevated).into();
    }

    fn set_ips(&mut self, on: bool) {
        self.act(if on { "ips-on" } else { "ips-off" });
    }

    fn quarantine(&mut self, id: String) {
        self.act_line("quarantine", id);
    }

    fn decompile_connection_target(&mut self, path: &str, label: &str) {
        self.conn_ctx_menu = None;
        self.act_line("net.decompile_target", format!("{path}\n{label}"));
    }

    fn inspect_connection_target(&mut self, path: &str, label: &str) {
        self.conn_ctx_menu = None;
        self.act_line("net.inspect_target", format!("{path}\n{label}"));
    }

    fn run_analyze(&mut self) {
        self.act("analyze-run");
    }

    fn start_analysis_job(
        &mut self,
        names: Vec<String>,
        use_gpu: bool,
        mark_analyzed: bool,
        focus_left_tab: Option<String>,
        gpu_batch_after: bool,
    ) {
        if self.analysis_job.is_some() {
            self.note("Analysis already running - click Cancel to stop");
            return;
        }
        let Some(prog) = self.program.as_ref().map(Arc::clone) else {
            self.note("No program open");
            return;
        };
        if names.is_empty() {
            self.note("No analyzers selected");
            return;
        }
        let job_id = self.next_id();
        let project_save = self.project.as_ref().and_then(|proj| {
            proj.meta
                .active_id
                .clone()
                .map(|id| (proj.clone(), id, self.decode.clone()))
        });
        let spec = crate::gpui_jobs::AnalysisJobSpec {
            job_id,
            program: prog,
            names: names.clone(),
            use_gpu,
            mark_analyzed,
            focus_left_tab,
            gpu_batch_after,
            focus_va: self.listing_va,
            decomp_engine: self.decomp_engine,
            project_save,
        };
        match crate::gpui_jobs::AnalysisJobHandle::spawn(spec) {
            Ok(handle) => {
                let total = handle.snapshot.total_stages;
                let file = handle.snapshot.file_label.clone();
                self.analysis_done_banner = None;
                self.analysis_job = Some(handle);
                self.note(format!(
                    "Analyzing {file} ({total} analyzer(s)) in background…"
                ));
            }
            Err(e) => {
                self.note(format!("error: {e}"));
            }
        }
    }

    fn start_default_analysis_job(&mut self) {
        let defaults: Vec<String> = ghidrust_core::analyzer_catalog()
            .into_iter()
            .filter(|a| a.default_enabled)
            .map(|a| a.name)
            .collect();
        self.analyze_on = ghidrust_core::analyzer_catalog()
            .into_iter()
            .map(|a| (a.name, a.default_enabled))
            .collect();
        self.start_analysis_job(
            defaults,
            self.analysis_gpu,
            true,
            None,
            self.analysis_gpu_batch_after,
        );
    }

    fn start_load_job(&mut self, label: String, kind: crate::gpui_jobs::LoadKind) {
        if let Some(prev) = self.load_job.take() {
            prev.request_cancel();
        }
        let job_id = self.next_id();
        match crate::gpui_jobs::LoadJobHandle::spawn(job_id, label.clone(), kind, self.decomp_engine)
        {
            Ok(handle) => {
                self.load_job = Some(handle);
                self.note(format!("Loading {label}…"));
            }
            Err(e) => self.note(format!("error: {e}")),
        }
    }

    fn start_search_job(&mut self, kind: crate::gpui_jobs::SearchJobKind) {
        let Some(prog) = self.program.as_ref().map(Arc::clone) else {
            self.note("No program open");
            return;
        };
        if let Some(prev) = self.search_job.take() {
            prev.request_cancel();
        }
        self.search_gen = self.search_gen.wrapping_add(1);
        let sgen = self.search_gen;
        let label = kind.label();
        match crate::gpui_jobs::SearchJobHandle::spawn(self.program_gen, sgen, prog, kind) {
            Ok(handle) => {
                self.search_job = Some(handle);
                self.note(format!("{label}…"));
            }
            Err(e) => self.note(format!("error: {e}")),
        }
    }

    fn apply_reverse_cache_bundle(&mut self, bundle: crate::gpui_jobs::ReverseCacheBundle) {
        self.reverse_cache_key = Some(bundle.key);
        self.cached_reverse_stats = Some(bundle.stats);
        self.cached_nav_strings = bundle.strings;
        self.cached_nav_imports = bundle.imports;
        self.overview_key = Some(bundle.overview_key);
        self.overview_lines = bundle.overview_lines;
    }

    fn apply_pane_cache_bundle(&mut self, bundle: crate::gpui_jobs::PaneCacheBundle) {
        self.pane_cache_key = Some(bundle.key);
        self.cached_entropy = bundle.entropy;
        self.cached_relocs = bundle.relocs;
        self.cached_strings = bundle.strings;
        self.cached_data = bundle.data;
    }

    fn poll_load_job(&mut self) -> bool {
        let Some(job) = self.load_job.as_ref() else {
            return false;
        };
        let active_id = job.job_id;
        match job.try_recv() {
            Ok(Some(msg)) => {
                self.load_job = None;
                match msg {
                    crate::gpui_jobs::LoadMsg::Finished {
                        job_id,
                        program,
                        binary_path,
                        updated_project,
                        has_saved_analysis,
                        post_action,
                        source_label,
                        imported,
                        run_decomp,
                        reverse_cache,
                        decomp_record,
                        ..
                    } => {
                        if job_id != active_id {
                            return true;
                        }
                        self.cancel_all_program_jobs();
                        if let Some(proj) = updated_project {
                            self.project = Some(proj);
                            self.workspace_ready = true;
                        }
                        let name = program.name.clone();
                        let entry = program
                            .entry
                            .or_else(|| program.sections.first().map(|s| s.va));
                        self.nav = crate::nav::NavHistory::default();
                        if let Some(va) = entry {
                            self.nav.push(crate::nav::NavLocation::new(va));
                        }
                        self.listing_va = entry;
                        self.binary_path = binary_path;
                        self.program = Some(program);
                        self.analyzed = has_saved_analysis;
                        self.analysis_done_banner = None;
                        self.decompiled_cache.clear();
                        self.pane_cache_key = None;
                        self.left_tab = "functions".into();
                        self.nav_filter.clear();
                        self.tool.clear();
                        self.dialog = None;
                        self.palette_open = false;
                        self.capture_line = false;
                        self.workspace = Workspace::Reverse;
                        self.apply_reverse_cache_bundle(reverse_cache);
                        if let Some(rec) = decomp_record {
                            self.decomp = Some(rec.pseudo_c.clone());
                            self.decompiled_cache.insert(rec.entry_va, rec.clone());
                            self.decomp_record = Some(rec);
                        } else {
                            self.decomp = None;
                            self.decomp_record = None;
                        }
                        let status = if imported {
                            if has_saved_analysis {
                                format!("Imported & loaded {name} with saved analysis")
                            } else {
                                format!(
                                    "Imported & loaded {name} - click Choose Analyzers or Quick Auto Analyze"
                                )
                            }
                        } else if !source_label.is_empty() {
                            if run_decomp {
                                format!("Loaded & decompiled {name} from {source_label}")
                            } else {
                                format!("Loaded {name} from {source_label} in Reverse")
                            }
                        } else if post_action == crate::gpui_jobs::PostLoadAction::OpenAnalyzeDialog
                        {
                            format!(
                                "Loaded {name} - configure analyzers & GPU options, then click Run Analysis"
                            )
                        } else if post_action == crate::gpui_jobs::PostLoadAction::GpuBatchDecompile
                        {
                            format!("Loaded {name} - starting GPU Batch Decompile…")
                        } else if has_saved_analysis {
                            format!("Loaded {name} with saved analysis")
                        } else {
                            format!(
                                "Loaded {name} - not analyzed yet (click Choose Analyzers or Quick Auto Analyze)"
                            )
                        };
                        self.note(status);
                        match post_action {
                            crate::gpui_jobs::PostLoadAction::None => {}
                            crate::gpui_jobs::PostLoadAction::AutoAnalyze => {
                                if !has_saved_analysis {
                                    self.start_default_analysis_job();
                                }
                            }
                            crate::gpui_jobs::PostLoadAction::OpenAnalyzeDialog => {
                                if self.analyze_on.is_empty() {
                                    self.analyze_on = ghidrust_core::analyzer_catalog()
                                        .into_iter()
                                        .map(|info| (info.name, info.default_enabled))
                                        .collect();
                                }
                                self.dialog = Some(Dialog::Analyze);
                            }
                            crate::gpui_jobs::PostLoadAction::GpuBatchDecompile => {
                                self.dialog = Some(Dialog::Gpu);
                                self.start_gpu_batch_job(256, None);
                            }
                        }
                    }
                    crate::gpui_jobs::LoadMsg::Cancelled { job_id } => {
                        if job_id == active_id {
                            self.note("Load cancelled");
                        }
                    }
                    crate::gpui_jobs::LoadMsg::Error { job_id, error } => {
                        if job_id == active_id {
                            self.note(error);
                        }
                    }
                }
                true
            }
            Ok(None) => false,
            Err(e) => {
                self.load_job = None;
                self.note(format!("error: {e}"));
                true
            }
        }
    }

    fn poll_analysis_job(&mut self) -> bool {
        let msgs = {
            let Some(job) = self.analysis_job.as_ref() else {
                return false;
            };
            match job.drain_messages() {
                Ok(msgs) => msgs,
                Err(e) => {
                    self.analysis_job = None;
                    self.note(format!("error: {e}"));
                    return true;
                }
            }
        };
        if msgs.is_empty() {
            return false;
        }
        for msg in msgs {
            match msg {
                crate::gpui_jobs::AnalysisMsg::StageStarted {
                    job_id,
                    index,
                    total,
                    analyzer_name,
                    worker_thread,
                } => {
                    if let Some(job) = self.analysis_job.as_mut() {
                        if job.snapshot.job_id == job_id {
                            job.snapshot.current_stage_index = index;
                            job.snapshot.total_stages = total;
                            job.snapshot.current_analyzer = analyzer_name.clone();
                            job.snapshot.worker_thread = Some(worker_thread);
                            let label = job.snapshot.file_label.clone();
                            let step = index + 1;
                            self.status = format!(
                                "Analyzing {label} - {step}/{total} · {analyzer_name}"
                            );
                        }
                    }
                }
                crate::gpui_jobs::AnalysisMsg::StageFinished {
                    job_id,
                    index,
                    analyzer_name,
                    detail,
                    functions_found,
                    strings_found,
                    xrefs_found,
                    rtti_found,
                    worker_thread,
                    ..
                } => {
                    let mut log_line = None;
                    if let Some(job) = self.analysis_job.as_mut() {
                        if job.snapshot.job_id == job_id {
                            job.snapshot.completed_stages = index + 1;
                            job.snapshot.detail = detail.clone();
                            job.snapshot.functions_found = functions_found;
                            job.snapshot.strings_found = strings_found;
                            job.snapshot.xrefs_found = xrefs_found;
                            job.snapshot.rtti_found = rtti_found;
                            job.snapshot.worker_thread = Some(worker_thread);
                            log_line = Some(format!(
                                "[{}/{}] {} - {}",
                                index + 1,
                                job.snapshot.total_stages,
                                analyzer_name,
                                if detail.is_empty() { "ok" } else { &detail }
                            ));
                        }
                    }
                    if let Some(line) = log_line {
                        self.push_console(&line);
                    }
                }
                crate::gpui_jobs::AnalysisMsg::Finalizing { job_id, detail } => {
                    if let Some(job) = self.analysis_job.as_mut() {
                        if job.snapshot.job_id == job_id {
                            job.snapshot.finalizing = true;
                            job.snapshot.detail = detail.clone();
                            self.status = detail;
                        }
                    }
                }
                crate::gpui_jobs::AnalysisMsg::Finished {
                    job_id,
                    mut program,
                    outputs_count,
                    use_gpu,
                    reverse_cache,
                    pane_cache,
                    decomp_record,
                    elapsed_ms,
                    saved_to_project,
                    ..
                } => {
                    let Some(active) = self.analysis_job.as_ref() else {
                        continue;
                    };
                    if active.snapshot.job_id != job_id {
                        continue;
                    }
                    let label = active.snapshot.file_label.clone();
                    let mark_analyzed = active.snapshot.mark_analyzed;
                    let focus_left_tab = active.snapshot.focus_left_tab.clone();
                    let gpu_batch_after = active.snapshot.gpu_batch_after;
                    self.analysis_job = None;

                    // Preserve any edits made by the user on the UI thread while analyzing.
                    if let Some(prev) = self.program.as_ref() {
                        let prev_edits = &prev.edits;
                        let new_edits = &program.edits;
                        if prev_edits.renames.len() > new_edits.renames.len()
                            || prev_edits.comments.len() > new_edits.comments.len()
                            || prev_edits.retypes.len() > new_edits.retypes.len()
                            || prev_edits.equates.len() > new_edits.equates.len()
                        {
                            let merged = Arc::make_mut(&mut program);
                            for (k, v) in &prev_edits.renames {
                                merged.edits.renames.entry(*k).or_insert_with(|| v.clone());
                            }
                            for (k, v) in &prev_edits.comments {
                                merged.edits.comments.entry(*k).or_insert_with(|| v.clone());
                            }
                            for (k, v) in &prev_edits.retypes {
                                merged.edits.retypes.entry(*k).or_insert_with(|| v.clone());
                            }
                        }
                    }

                    self.program_gen = self.program_gen.wrapping_add(1);
                    self.decomp_gen = self.decomp_gen.wrapping_add(1);
                    self.decomp_job = None;
                    self.cache_job = None;
                    if let Some(entry) = program.entry {
                        if self.listing_va.is_none() {
                            self.listing_va = Some(entry);
                        }
                    }
                    self.program = Some(program);
                    if mark_analyzed {
                        self.analyzed = true;
                    }
                    if let Some(tab) = focus_left_tab {
                        self.left_tab = tab;
                    }
                    self.decompiled_cache.clear();
                    self.gpu_batch_report = None;
                    if let Some(rec) = decomp_record {
                        self.decomp = Some(rec.pseudo_c.clone());
                        self.decompiled_cache.insert(rec.entry_va, rec.clone());
                        self.decomp_record = Some(rec);
                    } else {
                        self.decomp = None;
                        self.decomp_record = None;
                    }
                    let counts = reverse_cache.stats.counts_summary();
                    self.apply_reverse_cache_bundle(reverse_cache);
                    self.apply_pane_cache_bundle(pane_cache);
                    let secs = elapsed_ms as f32 / 1000.0;
                    let banner = format!(
                        "Analyzed {label} ({outputs_count} analyzer(s) in {secs:.1}s): {counts}{}{}",
                        if use_gpu { " · GPU experimental" } else { "" },
                        if saved_to_project { " · Saved" } else { "" }
                    );
                    self.analysis_done_banner = Some(banner.clone());
                    self.note(banner);
                    if self.workspace == Workspace::Project {
                        self.workspace = Workspace::Reverse;
                    }
                    if gpu_batch_after {
                        self.dialog = Some(Dialog::Gpu);
                        self.start_gpu_batch_job(256, self.gpu_batch_cap);
                    }
                }
                crate::gpui_jobs::AnalysisMsg::Cancelled {
                    job_id,
                    completed_stages,
                    total_stages,
                    partial_program,
                    reverse_cache,
                    elapsed_ms,
                    ..
                } => {
                    let matches = self
                        .analysis_job
                        .as_ref()
                        .map(|j| j.snapshot.job_id == job_id)
                        .unwrap_or(false);
                    if !matches {
                        continue;
                    }
                    self.analysis_job = None;
                    if let Some(partial) = partial_program {
                        self.program_gen = self.program_gen.wrapping_add(1);
                        self.program = Some(partial);
                        self.gpu_batch_report = None;
                        if let Some(cache) = reverse_cache {
                            self.apply_reverse_cache_bundle(cache);
                        } else {
                            self.reverse_cache_key = None;
                        }
                    }
                    let secs = elapsed_ms as f32 / 1000.0;
                    self.note(format!(
                        "Analysis cancelled ({completed_stages}/{total_stages} completed in {secs:.1}s)"
                    ));
                }
                crate::gpui_jobs::AnalysisMsg::Error {
                    job_id,
                    error,
                    elapsed_ms,
                    ..
                } => {
                    let matches = self
                        .analysis_job
                        .as_ref()
                        .map(|j| j.snapshot.job_id == job_id)
                        .unwrap_or(false);
                    if !matches {
                        continue;
                    }
                    self.analysis_job = None;
                    let secs = elapsed_ms as f32 / 1000.0;
                    self.note(format!("Analysis error ({secs:.1}s): {error}"));
                }
            }
        }
        true
    }

    fn poll_decomp_job(&mut self) -> bool {
        let Some(job) = self.decomp_job.as_ref() else {
            return false;
        };
        match job.try_recv() {
            Ok(Some(msg)) => {
                self.decomp_job = None;
                match msg {
                    crate::gpui_jobs::DecompMsg::Done {
                        program_gen,
                        decomp_gen,
                        record,
                        ..
                    } => {
                        if program_gen != self.program_gen || decomp_gen != self.decomp_gen {
                            // Stale out-of-order response from an earlier function click or program.
                            return true;
                        }
                        let badge = record.badge_label();
                        let name = record.fn_name.clone();
                        let entry = record.entry_va;
                        if let Some(info) = &record.gpu_backend {
                            self.gpu_backend = Some(info.clone());
                        }
                        self.decomp = Some(record.pseudo_c.clone());
                        self.decompiled_cache.insert(entry, record.clone());
                        self.decomp_record = Some(record);
                        self.push_console(&format!("{badge}: {name} at {entry:#x}"));
                    }
                    crate::gpui_jobs::DecompMsg::Error {
                        program_gen,
                        decomp_gen,
                        entry_va,
                        error,
                    } => {
                        if program_gen != self.program_gen || decomp_gen != self.decomp_gen {
                            return true;
                        }
                        self.decomp = Some(format!("// decompile unavailable at {entry_va:#x}: {error}"));
                        self.decomp_record = None;
                        self.push_console(&format!("Decompile unavailable at {entry_va:#x}: {error}"));
                    }
                }
                true
            }
            Ok(None) => false,
            Err(e) => {
                self.decomp_job = None;
                self.push_console(&format!("Decompile worker error: {e}"));
                true
            }
        }
    }

    pub(super) fn ensure_gpu_backend(&mut self) -> ghidrust_decomp::GpuBackendInfo {
        if let Some(info) = &self.gpu_backend {
            return info.clone();
        }
        let info = ghidrust_decomp::probe_gpu_backend();
        self.gpu_backend = Some(info.clone());
        info
    }

    pub(super) fn export_gpu_gdecomp(&mut self) {
        if self.program.is_none() {
            self.note("No program open");
            return;
        }
        let default_name = self
            .program
            .as_ref()
            .map(|p| format!("{}.gdecomp", p.name))
            .unwrap_or_else(|| "ghidrust.gdecomp".into());
        self.begin_dialog("gpu.export", false, move || {
            rfd::FileDialog::new()
                .set_file_name(&default_name)
                .add_filter("Ghidrust GPU Decompile", &["gdecomp", "c", "txt"])
                .save_file()
                .into_iter()
                .collect()
        });
    }

    fn start_gpu_batch_job(&mut self, max_bytes: usize, max_functions: Option<usize>) {
        if self.gpu_batch_job.is_some() {
            self.note("GPU batch decompile already running - click Cancel to stop");
            return;
        }
        let Some(prog) = self.program.as_ref().map(Arc::clone) else {
            self.note("No program open");
            return;
        };
        let job_id = self.next_id();
        match crate::gpui_jobs::GpuBatchJobHandle::spawn(
            job_id,
            self.program_gen,
            prog,
            max_bytes,
            max_functions,
        ) {
            Ok(handle) => {
                let total = handle.snapshot.total_functions;
                let file = handle.snapshot.binary_name.clone();
                self.gpu_batch_job = Some(handle);
                self.note(format!(
                    "GPU Batch decompiling {file} ({total} function(s)) in background…"
                ));
            }
            Err(e) => self.note(format!("error: {e}")),
        }
    }

    fn poll_gpu_batch_job(&mut self) -> bool {
        let msgs = {
            let Some(job) = self.gpu_batch_job.as_mut() else {
                return false;
            };
            job.drain()
        };
        if msgs.is_empty() {
            return false;
        }
        let active_entry = self.program.as_deref().and_then(|prog| {
            self.listing_va
                .or(prog.entry)
                .map(|va| crate::menu_actions::decompile_entry_for_va(prog, va))
        });
        for msg in msgs {
            match msg {
                crate::gpui_jobs::GpuBatchMsg::Started { backend, .. } => {
                    self.gpu_backend = Some(backend);
                }
                crate::gpui_jobs::GpuBatchMsg::FunctionDone {
                    program_gen,
                    record,
                    ..
                } => {
                    if program_gen != self.program_gen {
                        continue;
                    }
                    let entry = record.entry_va;
                    self.decompiled_cache.insert(entry, record.clone());
                    if active_entry == Some(entry) || self.decomp_record.is_none() {
                        self.decomp_engine = crate::gpui_panes::DecompEngine::Gpu;
                        self.decomp = Some(record.pseudo_c.clone());
                        self.decomp_record = Some(record);
                    }
                }
                crate::gpui_jobs::GpuBatchMsg::Finished {
                    job_id,
                    program_gen,
                    report,
                    records,
                    ..
                } => {
                    let matches = self
                        .gpu_batch_job
                        .as_ref()
                        .map(|j| j.snapshot.job_id == job_id)
                        .unwrap_or(false);
                    if matches {
                        self.gpu_batch_job = None;
                    }
                    if program_gen != self.program_gen {
                        continue;
                    }
                    let backend = ghidrust_decomp::GpuBackendInfo {
                        mode: report.backend_mode,
                        backend: report.backend.clone(),
                        adapter: report.adapter.clone(),
                        api: report.api.clone(),
                        hardware_gpu: report.hardware_gpu,
                        summary: if report.hardware_gpu {
                            format!("Detected device: {} ({})", report.adapter, report.api)
                        } else {
                            "CPU fallback: no hardware GPU adapter detected; runs identical parallel batch pipeline on CPU".into()
                        },
                        fallback_reason: report.fallback_reason.clone(),
                    };
                    self.gpu_backend = Some(backend);
                    for rec in records {
                        let entry = rec.entry_va;
                        if active_entry == Some(entry) || self.decomp_record.is_none() {
                            self.decomp_engine = crate::gpui_panes::DecompEngine::Gpu;
                            self.decomp = Some(rec.pseudo_c.clone());
                            self.decomp_record = Some(rec.clone());
                        }
                        self.decompiled_cache.insert(entry, rec);
                    }
                    let done = report.functions_decompiled;
                    let total = report.total_functions;
                    let timing = crate::gpui_click::format_gpu_timing(
                        done,
                        report.elapsed_ms,
                        report.functions_per_sec,
                    );
                    let cancelled = report.cancelled;
                    self.gpu_batch_report = Some(report);
                    if cancelled {
                        self.note(format!(
                            "GPU Batch cancelled after {done}/{total} function(s) ({timing})"
                        ));
                    } else {
                        self.note(format!(
                            "GPU Batch complete: {done}/{total} function(s) in {timing}"
                        ));
                    }
                }
                crate::gpui_jobs::GpuBatchMsg::Error {
                    job_id,
                    program_gen,
                    error,
                } => {
                    let matches = self
                        .gpu_batch_job
                        .as_ref()
                        .map(|j| j.snapshot.job_id == job_id)
                        .unwrap_or(false);
                    if matches {
                        self.gpu_batch_job = None;
                    }
                    if program_gen == self.program_gen {
                        self.note(format!("GPU Batch error: {error}"));
                    }
                }
            }
        }
        true
    }

    fn poll_cache_job(&mut self) -> bool {
        let Some(job) = self.cache_job.as_ref() else {
            return false;
        };
        match job.try_recv() {
            Ok(Some(res)) => {
                self.cache_job = None;
                if res.program_gen != self.program_gen {
                    return true;
                }
                if let Some(rev) = res.reverse {
                    self.apply_reverse_cache_bundle(rev);
                }
                if let Some(pane) = res.pane {
                    self.apply_pane_cache_bundle(pane);
                }
                true
            }
            Ok(None) => false,
            Err(_) => {
                self.cache_job = None;
                true
            }
        }
    }

    fn poll_search_job(&mut self) -> bool {
        let Some(job) = self.search_job.as_ref() else {
            return false;
        };
        match job.try_recv() {
            Ok(Some(res)) => {
                self.search_job = None;
                if res.program_gen != self.program_gen || res.search_gen != self.search_gen {
                    return true;
                }
                self.hits = res.hits;
                if let Some(tag) = res.last_search {
                    self.last_search = last_search_from(tag);
                }
                if self.tool.is_empty() {
                    self.tool = res.tool.to_string();
                }
                self.note(res.status);
                true
            }
            Ok(None) => false,
            Err(e) => {
                self.search_job = None;
                self.note(format!("Search error: {e}"));
                true
            }
        }
    }

    fn poll_debug_job(&mut self) -> bool {
        let Some(job) = self.debug_job.as_ref() else {
            return false;
        };
        match job.try_recv() {
            Ok(Some(msg)) => {
                self.debug_job = None;
                match msg {
                    crate::gpui_jobs::DebugJobMsg::ProcessList(Ok(procs)) => {
                        let n = procs.len();
                        self.debugger.live_error = None;
                        self.debugger.process_list_cache = procs;
                        self.note(format!("Targets {n}"));
                    }
                    crate::gpui_jobs::DebugJobMsg::ProcessList(Err(e)) => {
                        self.debugger.live_error = Some(e.clone());
                        self.note(e);
                    }
                    crate::gpui_jobs::DebugJobMsg::WaitStop(Ok(wr)) => {
                        if let Some(ev) = wr.event {
                            let summary = format!(
                                "Stop {} tid={} rip={:#x}",
                                ev.reason, ev.thread_id, ev.rip
                            );
                            self.debugger.active_thread_id = Some(ev.thread_id);
                            if let Some(regs) = &ev.registers {
                                self.debugger.registers_cache = Some(regs.clone());
                            }
                            if self.debugger.follow_pc {
                                self.debugger.mem_bytes_va_input = format!("{:#x}", ev.rip);
                            }
                            self.debugger.last_stop = Some(ev);
                            self.debugger.live_error = None;
                            self.debugger.refresh_debug_views();
                            self.note(summary);
                        } else if !wr.ok && wr.code.as_deref() != Some("wait_timeout") {
                            let err = wr.message.or(wr.code).unwrap_or_else(|| "wait failed".into());
                            self.debugger.live_error = Some(err.clone());
                            self.note(err);
                        } else {
                            self.note("Wait stop timed out (no stop event)");
                        }
                    }
                    crate::gpui_jobs::DebugJobMsg::WaitStop(Err(e)) => {
                        self.debugger.live_error = Some(e.clone());
                        self.note(e);
                    }
                }
                true
            }
            Ok(None) => false,
            Err(e) => {
                self.debug_job = None;
                self.note(format!("Debugger worker error: {e}"));
                true
            }
        }
    }

    pub(super) fn analysis_fraction(&self) -> Option<(String, f32, bool)> {
        let snap = &self.analysis_job.as_ref()?.snapshot;
        Some((snap.stage_label(), snap.fraction(), snap.cancelling))
    }

    fn go_to_buf(&mut self) {
        self.act("hex-go");
    }

    fn program_facts(&self) -> ProgramFacts {
        let project_files = self
            .project
            .as_ref()
            .map(|project| {
                project
                    .list_files()
                    .iter()
                    .map(|file| ProjectFileFact {
                        id: file.id.clone(),
                        display_name: file.display_name.clone(),
                        has_saved_analysis: project.has_saved_analysis(&file.id),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let (program, format, image_base, entry_va, sections, functions, top_functions, imports) =
            if let Some(prog) = &self.program {
                (
                    Some(prog.name.clone()),
                    Some(prog.format.clone()),
                    Some(format!("{:#x}", prog.image_base)),
                    prog.entry.map(|va| format!("{va:#x}")),
                    prog.sections
                        .iter()
                        .map(|section| SectionFact {
                            name: section.name.clone(),
                            va: format!("{:#x}", section.va),
                            size: section.virtual_size,
                        })
                        .collect(),
                    Some(prog.analysis.functions.len()),
                    prog.analysis
                        .functions
                        .iter()
                        .take(24)
                        .map(|func| FunctionFact {
                            va: format!("{:#x}", func.entry),
                            name: func.name.clone(),
                        })
                        .collect(),
                    prog.imports
                        .iter()
                        .filter_map(|imp| {
                            imp.name.as_ref().map(|name| ImportFact {
                                dll: imp.dll.clone(),
                                name: name.clone(),
                            })
                        })
                        .take(24)
                        .collect(),
                )
            } else {
                (
                    None,
                    None,
                    None,
                    None,
                    Vec::new(),
                    None,
                    Vec::new(),
                    Vec::new(),
                )
            };
        ProgramFacts {
            project_name: self.project.as_ref().map(|p| p.meta.name.clone()),
            project_root: self.project.as_ref().map(|p| p.root.display().to_string()),
            project_files,
            active_file_id: self.project.as_ref().and_then(|p| p.meta.active_id.clone()),
            program,
            format,
            arch: None,
            image_base,
            entry_va,
            sections,
            analyzers_run: Vec::new(),
            functions,
            strings: None,
            top_functions,
            imports_sample: imports,
            current_selection: self.listing_va.map(|va| SelectionFact {
                va: format!("{va:#x}"),
                name: self
                    .program
                    .as_ref()
                    .and_then(|prog| prog.function_at(va).map(|f| f.name.clone())),
            }),
        }
    }

    fn start_grok(&mut self, window: &mut Window) {
        self.act("grok-start");
        if !self.grok_proceed {
            return;
        }
        self.grok_proceed = false;
        self.grok_note.clear();
        let bin_ok = ghidrust_agent::grok_binary_path().is_some();
        let cli_ok = ghidrust_agent::resolve_ghidrust_cli_bin()
            .as_ref()
            .map(|p| p.is_file())
            .unwrap_or(false);
        if let Some(msg) = crate::gpui_actions::grok_blockers(bin_ok, cli_ok) {
            self.grok_note = msg.clone();
            self.note(msg);
            return;
        }
        let bin = match ghidrust_agent::grok_binary_path() {
            Some(path) => path,
            None => {
                self.grok_note = "Grok not found. Open Setup in the egui GUI or install grok.exe."
                    .into();
                self.note(self.grok_note.clone());
                return;
            }
        };
        let project_root = self
            .project
            .as_ref()
            .map(|p| p.root.clone())
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        let Some(ghidrust_bin) = ghidrust_agent::resolve_ghidrust_cli_bin() else {
            self.grok_note = "ghidrust CLI not found next to the GUI or on PATH".into();
            self.note(self.grok_note.clone());
            return;
        };
        if !ghidrust_bin.is_file() {
            self.grok_note = format!("ghidrust CLI missing at {}", ghidrust_bin.display());
            self.note(self.grok_note.clone());
            return;
        }
        let (_body, skill_source) = load_skill_body();
        let facts = self.program_facts();
        self.grok = None;
        match start_pty_session_with_repaint(
            &bin,
            &project_root,
            &ghidrust_bin,
            skill_source.as_deref(),
            &facts,
            100,
            32,
            || {},
        ) {
            Ok(session) => {
                self.note(format!(
                    "Grok TUI started · {} · {}",
                    project_root.display(),
                    bin.display()
                ));
                self.grok = Some(session);
                self.capture_line = false;
                self.palette_open = false;
                self.pending_focus = None;
                self.grok_focus.focus(window);
            }
            Err(e) => {
                self.grok_note = e.clone();
                self.note(e);
            }
        }
    }

    fn stop_grok(&mut self) {
        self.act("grok-stop");
    }

    fn grok_accepts_keys(&self) -> bool {
        crate::gpui_actions::grok_accepts_keys(
            self.grok.is_some(),
            self.capture_line,
            self.palette_open,
            self.dialog.is_some(),
            !self.menu_open.is_empty(),
            self.gear_open,
            self.conn_ctx_menu.is_some() || self.reverse_ctx_menu.is_some(),
        )
    }

    fn paste_grok(&mut self, cx: &mut Context<Self>) -> bool {
        let Some(text) = cx
            .read_from_clipboard()
            .and_then(|item| item.text())
            .filter(|t| !t.is_empty())
        else {
            return false;
        };
        if let Some(session) = &mut self.grok {
            session.clear_selection();
            session.write_paste(&text);
            self.note(format!("Pasted {} chars to Grok", text.len()));
            true
        } else {
            false
        }
    }

    fn handle_grok_key(&mut self, key: &gpui::Keystroke, cx: &mut Context<Self>) -> bool {
        if !self.grok_accepts_keys() {
            return false;
        }
        let name = key.key.as_str();
        let mods = key.modifiers;
        let ctrl = mods.control || mods.platform;

        // Leave system close-window chord to the OS window manager.
        if mods.alt && !ctrl && !mods.shift && name == "f4" {
            return false;
        }

        // Terminal copy chords: Ctrl+Shift+C always copies; Ctrl+Insert copies when selected.
        if ctrl && mods.shift && !mods.alt && name == "c" {
            self.copy_terminal(cx);
            return true;
        }
        if ctrl
            && !mods.shift
            && !mods.alt
            && name == "insert"
            && self.grok.as_ref().and_then(|s| s.selection_text()).is_some()
        {
            self.copy_terminal(cx);
            return true;
        }

        // Terminal paste chords: Ctrl+Shift+V and Shift+Insert always paste clipboard text.
        if ctrl && mods.shift && !mods.alt && name == "v" {
            let _ = self.paste_grok(cx);
            return true;
        }
        if mods.shift && !ctrl && !mods.alt && name == "insert" {
            if !self.paste_grok(cx) {
                if let Some(session) = &mut self.grok {
                    session.clear_selection();
                    session.write_bytes(&[0x16]);
                }
            }
            return true;
        }

        // Ctrl+V pastes clipboard text when available, else forwards 0x16 to Grok
        // (matching grok_term/view.rs for image-paste / verbatim-next).
        if ctrl && !mods.shift && !mods.alt && name == "v" && self.paste_grok(cx) {
            return true;
        }

        if let Some(bytes) = pty_bytes(key) {
            if let Some(session) = &mut self.grok {
                session.clear_selection();
                session.write_bytes(&bytes);
            }
            return true;
        }
        false
    }

    fn chrome_bar(&mut self, ink: Ink, cx: &mut Context<Self>) -> AnyElement {
        let menus = self.menu_titles(ink, cx);
        let alerts_n = self.network.alerts.len();
        let badge = if alerts_n == 0 {
            None
        } else if alerts_n > 9 {
            Some("9+".to_string())
        } else {
            Some(alerts_n.to_string())
        };
        div()
            .id("chrome-bar")
            .flex()
            .items_center()
            .w_full()
            .h(px(DESKTOP_BAR_H))
            .px(px(DESKTOP_SPACE))
            .gap(px(DESKTOP_SPACE))
            .bg(rgb(ink.surface))
            .border_b_1()
            .border_color(rgb(ink.outline))
            .child(
                div()
                    .id("title")
                    .flex()
                    .flex_none()
                    .items_center()
                    .gap(px(6.))
                    .h(px(DESKTOP_HIT))
                    .px(px(6.))
                    .rounded(px(DESKTOP_RADIUS))
                    .text_size(px(DESKTOP_BODY))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(ink.on_surface))
                    .cursor(gpui::CursorStyle::PointingHand)
                    .hover(|style| style.bg(rgb(ink.hover)))
                    .child(marks::glyph_sized(marks::Glyph::Hex, 18., ink.primary))
                    .child("Ghidrust")
                    .on_mouse_up(
                        MouseButton::Left,
                        cx.listener(|this, _: &MouseUpEvent, window, cx| {
                            this.menu_open.clear();
                            this.palette_open = false;
                            this.gear_open = false;
                            this.conn_ctx_menu = None;
                            this.reverse_ctx_menu = None;
                            this.dialog = None;
                            this.tool.clear();
                            this.workspace = if this.program.is_some() {
                                Workspace::Reverse
                            } else {
                                Workspace::Project
                            };
                            this.pending_focus = None;
                            this.focus.focus(window);
                            cx.notify();
                        }),
                    ),
            )
            .child(
                div()
                    .id("menu-scroll")
                    .flex()
                    .flex_1()
                    .items_center()
                    .gap(px(2.))
                    .overflow_x_scroll()
                    .children(menus),
            )
            .child(self.search_field(ink, cx))
            .child(icon_button(
                "alerts",
                marks::Glyph::Bell,
                "Alerts",
                badge,
                ink,
                self.workspace == Workspace::Defend && self.network.active_tab == crate::network::NetworkPane::Alerts,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.menu_open.clear();
                    this.gear_open = false;
                    this.act("net.show_alerts");
                    cx.notify();
                }),
            ))
            .child(self.gear_slot(ink, cx))
            .into_any_element()
    }

    fn gear_slot(&mut self, ink: Ink, cx: &mut Context<Self>) -> AnyElement {
        let open = self.gear_open;
        let button = icon_button(
            "gear",
            marks::Glyph::Gear,
            "Settings",
            None,
            ink,
            open || self.workspace == Workspace::Settings,
            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                this.menu_open.clear();
                this.act("chrome.gear");
                cx.notify();
            }),
        );
        div()
            .id("gear-slot")
            .relative()
            .child(button)
            .child(anchor_probe("gear", &self.anchors))
            .into_any_element()
    }

    /// Popup whose top is the bar bottom and whose left is the measured control.
    fn float_at(&self, key: &str, child: AnyElement) -> Option<AnyElement> {
        let left = self.anchors.borrow().get(key).copied()?;
        let (x, y) = crate::gpui_layout::menu_popup_origin(left, DESKTOP_BAR_H);
        Some(
            div()
                .absolute()
                .left(px(x))
                .top(px(y))
                .occlude()
                .child(child)
                .into_any_element(),
        )
    }

    fn gear_float(&mut self, ink: Ink, cx: &mut Context<Self>) -> Option<AnyElement> {
        if !self.gear_open {
            return None;
        }
        let panel = self.gear_popup(ink, cx).into_iter().next()?;
        Some(
            div()
                .absolute()
                .right(px(DESKTOP_SPACE))
                .top(px(DESKTOP_BAR_H))
                .occlude()
                .child(panel)
                .into_any_element(),
        )
    }

    fn search_field(&mut self, ink: Ink, cx: &mut Context<Self>) -> AnyElement {
        let empty = self.line.is_empty();
        let shown = if empty {
            "Search".to_string()
        } else {
            self.line.clone()
        };
        let color = if empty { ink.variant } else { ink.on_surface };
        let focused = self.palette_open || self.capture_line;
        let border_col = if focused { ink.primary } else { ink.outline };
        let mut field = div()
            .id("search-field")
            .flex()
            .flex_none()
            .items_center()
            .w(px(228.))
            .h(px(30.))
            .px(px(10.))
            .gap(px(6.))
            .rounded_full()
            .bg(rgb(ink.high))
            .border_1()
            .border_color(rgb(border_col))
            .cursor(gpui::CursorStyle::IBeam)
            .child(marks::glyph_sized(marks::Glyph::Search, 16., ink.variant))
            .child(
                div()
                    .flex_1()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_size(px(13.))
                    .text_color(rgb(color))
                    .child(shown),
            );
        if empty {
            field = field.child(
                div()
                    .flex_none()
                    .text_size(px(11.))
                    .text_color(rgb(ink.variant))
                    .child("Ctrl+K"),
            );
        }
        field
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _: &MouseUpEvent, window, cx| {
                    this.menu_open.clear();
                    this.gear_open = false;
                    this.act("chrome.palette");
                    this.focus.focus(window);
                    cx.notify();
                }),
            )
            .into_any_element()
    }

    fn rail(&mut self, ink: Ink, cx: &mut Context<Self>) -> AnyElement {
        let current = self.workspace;
        let mut items = Vec::new();
        for workspace in RAIL_MAIN {
            items.push(self.rail_button(workspace, current, ink, cx));
        }
        items.push(div().flex_1().into_any_element());
        items.push(self.rail_button(Workspace::Agent, current, ink, cx));
        div()
            .flex()
            .flex_col()
            .items_center()
            .w(px(DESKTOP_RAIL_W))
            .h_full()
            .bg(rgb(ink.surface))
            .border_r_1()
            .border_color(rgb(ink.outline))
            .py(px(12.))
            .gap(px(6.))
            .children(items)
            .into_any_element()
    }

    fn rail_button(
        &mut self,
        workspace: Workspace,
        current: Workspace,
        ink: Ink,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let label = workspace.label();
        let on = current == workspace && self.dialog.is_none();
        let glyph = match workspace {
            Workspace::Project => marks::Glyph::Folder,
            Workspace::Reverse => marks::Glyph::Chip,
            Workspace::Defend => marks::Glyph::Shield,
            Workspace::Debug => marks::Glyph::Play,
            Workspace::Agent => marks::Glyph::Spark,
            _ => marks::Glyph::Folder,
        };
        let icon_ink = if on { ink.on_selected } else { ink.variant };
        let label_ink = if on { ink.on_surface } else { ink.variant };
        let alert_count = if workspace == Workspace::Defend {
            self.network.alerts.len()
        } else {
            0
        };
        let mut pill = div()
            .relative()
            .flex()
            .items_center()
            .justify_center()
            .w(px(56.))
            .h(px(DESKTOP_HIT))
            .rounded_full()
            .child(marks::glyph(glyph, icon_ink));
        if on {
            pill = pill.bg(rgb(ink.selected));
        } else {
            pill = pill.hover(|style| style.bg(rgb(ink.hover)));
        }
        if alert_count > 0 {
            let badge_txt = if alert_count > 9 {
                "9+".to_string()
            } else {
                alert_count.to_string()
            };
            pill = pill.child(
                div()
                    .absolute()
                    .top(px(2.))
                    .right(px(8.))
                    .h(px(14.))
                    .min_w(px(14.))
                    .px(px(3.))
                    .rounded_full()
                    .bg(rgb(ink.error))
                    .text_color(rgb(ink.on_error))
                    .text_size(px(9.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(badge_txt),
            );
        }
        div()
            .id(SharedString::from(format!("rail-{label}")))
            .flex()
            .flex_col()
            .items_center()
            .w(px(DESKTOP_RAIL_W))
            .py(px(2.))
            .gap(px(4.))
            .cursor(gpui::CursorStyle::PointingHand)
            .child(pill)
            .child(
                div()
                    .text_size(px(DESKTOP_LABEL))
                    .font_weight(if on { FontWeight::MEDIUM } else { FontWeight::NORMAL })
                    .text_color(rgb(label_ink))
                    .child(label),
            )
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(move |this, _: &MouseUpEvent, window, cx| {
                    let id = match workspace {
                        Workspace::Project => "rail-Project",
                        Workspace::Reverse => "rail-Reverse",
                        Workspace::Defend => "rail-Defend",
                        Workspace::Debug => "rail-Debug",
                        Workspace::Agent => "rail-Agent",
                        _ => "rail-Project",
                    };
                    this.palette_open = false;
                    this.act(id);
                    if workspace == Workspace::Agent && this.grok_accepts_keys() {
                        this.pending_focus = None;
                        this.grok_focus.focus(window);
                    } else if workspace != Workspace::Agent {
                        this.pending_focus = None;
                        this.focus.focus(window);
                    }
                    cx.notify();
                }),
            )
            .into_any_element()
    }

    fn center(&mut self, ink: Ink, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        if let Some(dialog) = self.dialog {
            return self.dialog_view(dialog, ink, cx);
        }
        let kind = crate::gpui_layout::body(
            self.workspace_ready,
            self.program.is_some(),
            self.workspace.label(),
            self.palette_open,
            &self.tool,
        );
        self.paint_body(kind, ink, window, cx)
    }

    fn connection_rows(&mut self, rows: &mut Vec<AnyElement>, ink: Ink, cx: &mut Context<Self>) {
        if self.network.iface_infos.is_empty() && !self.network.is_network_busy() {
            self.network.refresh_defend_async(true);
        }
        let enriched_all = self.network.enriched_connections();
        let usages = crate::network::correlate_interfaces(&self.network.iface_infos, &enriched_all);
        let filtered = crate::network::filter_enriched_connections(
            &enriched_all,
            &self.network.conn_filter_query,
            &self.network.conn_filter_iface,
            self.network.conn_listening_only,
        );
        let total_n = enriched_all.len();
        let shown_n = filtered.len();
        let active_query = self.network.conn_filter_query.clone();
        let active_iface = self.network.conn_filter_iface.clone();
        let listen_only = self.network.conn_listening_only;
        let has_filters = !active_query.is_empty() || !active_iface.is_empty() || listen_only;
        let filter_focused = self.capture_line
            && self.workspace == Workspace::Defend
            && self.network.active_tab == crate::network::NetworkPane::Connections;

        // 1. Filter & Refresh bar
        let mut filter_bar = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap(px(8.))
            .px(px(12.))
            .py(px(8.))
            .bg(rgb(ink.low))
            .border_b_1()
            .border_color(rgb(ink.outline))
            .child(
                div()
                    .id("conn-filter-box")
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .w(px(300.))
                    .h(px(30.))
                    .px(px(10.))
                    .rounded(px(DESKTOP_RADIUS))
                    .bg(rgb(ink.surface))
                    .border_1()
                    .border_color(rgb(if filter_focused { ink.primary } else { ink.outline_strong }))
                    .cursor(gpui::CursorStyle::IBeam)
                    .child(marks::glyph_sized(marks::Glyph::Search, 14., ink.variant))
                    .child(
                        div()
                            .flex_1()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_size(px(crate::gpui_layout::DESKTOP_MENU))
                            .text_color(rgb(if active_query.is_empty() {
                                ink.variant
                            } else {
                                ink.on_surface
                            }))
                            .child(if active_query.is_empty() {
                                if filter_focused {
                                    "Type to filter binary, PID, IP, interface…|".to_string()
                                } else {
                                    "Filter binary, path, PID, IP, interface…".to_string()
                                }
                            } else if filter_focused {
                                format!("{active_query}|")
                            } else {
                                active_query.clone()
                            }),
                    )
                    .on_mouse_up(
                        MouseButton::Left,
                        cx.listener(|this, _: &MouseUpEvent, window, cx| {
                            this.capture_line = true;
                            this.line = this.network.conn_filter_query.clone();
                            this.focus.focus(window);
                            cx.notify();
                        }),
                    ),
            )
            .child(frame::compact_action(
                "conn-listen",
                "Listening only",
                ink,
                listen_only,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.network.conn_listening_only = !this.network.conn_listening_only;
                    cx.notify();
                }),
            ))
            .child(frame::compact_action(
                "refresh-conns",
                if self.network.is_network_busy() {
                    "Refreshing…"
                } else {
                    "Refresh"
                },
                ink,
                self.network.is_network_busy(),
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.network.refresh_defend_async(true);
                    cx.notify();
                }),
            ));
        if has_filters {
            filter_bar = filter_bar.child(frame::compact_action(
                "conn-clear-filters",
                "Clear filters",
                ink,
                false,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.line.clear();
                    this.act("conn-clear-filters");
                    cx.notify();
                }),
            ));
        }
        filter_bar = filter_bar.child(
            div()
                .ml_auto()
                .text_size(px(DESKTOP_LABEL))
                .text_color(rgb(ink.variant))
                .child(format!(
                    "{shown_n} of {total_n} connections · Right-click any row to decompile or trace"
                )),
        );
        rows.push(filter_bar.into_any_element());

        // 2. Interfaces Strip (friendly adapter names + active named binaries)
        let mut iface_chips: Vec<AnyElement> = Vec::new();
        iface_chips.push(frame::compact_action(
            "iface-chip-all",
            format!("All ({total_n})"),
            ink,
            active_iface.is_empty(),
            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                this.network.conn_filter_iface.clear();
                cx.notify();
            }),
        ));
        for (idx, u) in usages
            .iter()
            .filter(|u| u.iface.kind != "replay")
            .take(8)
            .enumerate()
        {
            let iface_name = u.iface.name.clone();
            let on = active_iface.eq_ignore_ascii_case(&iface_name);
            let ip_tag = u
                .iface
                .ipv4
                .as_deref()
                .or_else(|| u.iface.ips.first().map(String::as_str))
                .unwrap_or(if u.iface.up { "up" } else { "down" });
            let bin_preview: String = u
                .binaries
                .iter()
                .take(2)
                .map(|b| b.name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            let label = if bin_preview.is_empty() {
                format!("{} · {} ({})", iface_name, ip_tag, u.conn_count)
            } else {
                format!(
                    "{} · {} ({}) · {}",
                    iface_name, ip_tag, u.conn_count, bin_preview
                )
            };
            let filter_target = iface_name.clone();
            iface_chips.push(frame::compact_action(
                SharedString::from(format!("iface-chip-{idx}")),
                label,
                ink,
                on,
                cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    if this
                        .network
                        .conn_filter_iface
                        .eq_ignore_ascii_case(&filter_target)
                    {
                        this.network.conn_filter_iface.clear();
                    } else {
                        this.network.conn_filter_iface = filter_target.clone();
                    }
                    cx.notify();
                }),
            ));
        }
        rows.push(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(6.))
                .px(px(12.))
                .py(px(6.))
                .bg(rgb(ink.surface))
                .border_b_1()
                .border_color(rgb(ink.outline))
                .child(tracked_label("Interfaces", ink))
                .children(iface_chips)
                .into_any_element(),
        );

        // 3. Selected Connection Detail Card (when a row is selected)
        if let Some(sel_idx) = self.network.selected_conn {
            if let Some(sel) = enriched_all.iter().find(|r| r.index == sel_idx).cloned() {
                let path_display = sel
                    .exe_path
                    .clone()
                    .unwrap_or_else(|| format!("({})", sel.short_dir));
                let mut detail_lines = vec![
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(10.))
                        .child(
                            div()
                                .text_size(px(DESKTOP_BODY))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(ink.on_surface))
                                .child(format!("Source: {} (PID {})", sel.binary_name, sel.pid)),
                        )
                        .child(
                            div()
                                .px(px(6.))
                                .py(px(1.))
                                .rounded(px(4.))
                                .bg(rgb(ink.selected))
                                .text_size(px(DESKTOP_LABEL))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(rgb(ink.on_selected))
                                .child(sel.origin),
                        )
                        .child(
                            div()
                                .text_size(px(DESKTOP_LABEL))
                                .text_color(rgb(ink.variant))
                                .child(format!(
                                    "Interface: {} ({})",
                                    sel.interface_name, sel.local_ip
                                )),
                        )
                        .into_any_element(),
                    div()
                        .font_family("Consolas")
                        .text_size(px(DESKTOP_LABEL))
                        .text_color(rgb(ink.variant))
                        .child(format!(
                            "Path: {path_display}   ·   Endpoint: {} → {} ({} {})",
                            sel.local,
                            sel.remote,
                            sel.proto.to_ascii_uppercase(),
                            sel.state.to_ascii_uppercase()
                        ))
                        .into_any_element(),
                ];
                if let Some(peer_bin) = &sel.peer_binary {
                    let peer_pid_s = sel
                        .peer_pid
                        .map(|p| format!("PID {p}"))
                        .unwrap_or_else(|| "local".into());
                    let peer_path_s = sel
                        .peer_path
                        .as_deref()
                        .unwrap_or("protected / path unavailable");
                    detail_lines.push(
                        div()
                            .font_family("Consolas")
                            .text_size(px(DESKTOP_LABEL))
                            .text_color(rgb(ink.primary))
                            .child(format!(
                                "Peer target: {peer_bin} ({peer_pid_s}) · {peer_path_s}"
                            ))
                            .into_any_element(),
                    );
                }

                let mut sel_actions: Vec<AnyElement> = Vec::new();
                if let Some(exe_p) = sel.exe_path.clone() {
                    let lbl = format!("connection {} (PID {})", sel.binary_name, sel.pid);
                    sel_actions.push(frame::filled_compact(
                        "sel-decompile",
                        format!("Decompile {}", sel.binary_name),
                        ink,
                        cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                            this.decompile_connection_target(&exe_p, &lbl);
                            cx.notify();
                        }),
                    ));
                } else {
                    sel_actions.push(frame::compact_action(
                        "sel-decompile-unavailable",
                        "Binary path protected",
                        ink,
                        false,
                        cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                            this.act("net.conn.decompile");
                            cx.notify();
                        }),
                    ));
                }
                if let (Some(peer_p), Some(peer_bin)) =
                    (sel.peer_path.clone(), sel.peer_binary.clone())
                {
                    let peer_lbl = format!(
                        "peer {} (PID {})",
                        peer_bin,
                        sel.peer_pid.unwrap_or(0)
                    );
                    sel_actions.push(frame::filled_compact(
                        "sel-decompile-peer",
                        format!("Decompile peer ({peer_bin})"),
                        ink,
                        cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                            this.decompile_connection_target(&peer_p, &peer_lbl);
                            cx.notify();
                        }),
                    ));
                }
                let attach_pid = sel.pid;
                sel_actions.push(frame::compact_action(
                    "sel-attach",
                    format!("Attach Debug (PID {attach_pid})"),
                    ink,
                    false,
                    cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                        this.act_line("net.conn.attach", attach_pid.to_string());
                        cx.notify();
                    }),
                ));
                sel_actions.push(frame::compact_action(
                    "sel-dig",
                    "Dig remote",
                    ink,
                    false,
                    cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                        this.network.dig_from_connection(sel_idx);
                        this.note(this.network.status.clone());
                        cx.notify();
                    }),
                ));
                sel_actions.push(frame::compact_action(
                    "sel-allow-once",
                    "Allow once",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("tray-allow");
                        cx.notify();
                    }),
                ));
                sel_actions.push(frame::compact_action(
                    "sel-always-allow",
                    "Always allow",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("tray-always");
                        cx.notify();
                    }),
                ));
                sel_actions.push(frame::compact_action(
                    "sel-quarantine",
                    "Quarantine",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("tray-quarantine");
                        cx.notify();
                    }),
                ));
                sel_actions.push(frame::compact_action(
                    "sel-block-peer",
                    "Block peer",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("block-peer");
                        cx.notify();
                    }),
                ));
                detail_lines.push(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(6.))
                        .pt(px(2.))
                        .children(sel_actions)
                        .into_any_element(),
                );
                rows.push(
                    div()
                        .id("conn-detail-card")
                        .flex()
                        .flex_col()
                        .gap(px(4.))
                        .mx(px(12.))
                        .my(px(8.))
                        .p(px(12.))
                        .rounded(px(DESKTOP_RADIUS))
                        .bg(rgb(ink.container))
                        .border_1()
                        .border_color(rgb(ink.outline_strong))
                        .children(detail_lines)
                        .into_any_element(),
                );
            }
        }

        // 4. Aligned tabular Connections header
        rows.push(
            div()
                .flex()
                .items_center()
                .w_full()
                .h(px(DESKTOP_MENU_ROW_H))
                .px(px(12.))
                .gap(px(8.))
                .bg(rgb(ink.container))
                .border_t_1()
                .border_b_1()
                .border_color(rgb(ink.outline))
                .child(div().w(px(230.)).flex_none().child(tracked_label("Binary / Process", ink)))
                .child(div().w(px(165.)).flex_none().child(tracked_label("Origin / Interface", ink)))
                .child(div().w(px(145.)).flex_none().child(tracked_label("Local", ink)))
                .child(div().flex_1().min_w(px(180.)).child(tracked_label("Remote / Target", ink)))
                .child(div().w(px(115.)).flex_none().child(tracked_label("Proto / State", ink)))
                .child(div().w(px(96.)).flex_none().child(tracked_label("Action", ink)))
                .into_any_element(),
        );

        if filtered.is_empty() {
            rows.push(support(
                if total_n == 0 {
                    "No connections loaded - click Refresh to query host sockets."
                } else {
                    "No connections match the current filter."
                },
                ink,
            ));
            return;
        }

        let selected = self.network.selected_conn;
        for (vis_i, row) in filtered.into_iter().take(120).enumerate() {
            let orig_idx = row.index;
            let hot = selected == Some(orig_idx);
            let fg = if hot { ink.on_selected } else { ink.on_surface };
            let sub_fg = if hot { ink.on_selected } else { ink.variant };
            let ctx_template = ConnContextMenu {
                x: 0.0,
                y: 0.0,
                conn_index: Some(orig_idx),
                binary_name: row.binary_name.clone(),
                exe_path: row.exe_path.clone(),
                pid: row.pid,
                interface_name: row.interface_name.clone(),
                local: row.local.clone(),
                remote: row.remote.clone(),
                proto: row.proto.clone(),
                state: row.state.clone(),
                peer_binary: row.peer_binary.clone(),
                peer_pid: row.peer_pid,
                peer_path: row.peer_path.clone(),
            };
            let remote_sub = if let Some(peer) = &row.peer_binary {
                format!(
                    "→ {} (PID {})",
                    peer,
                    row.peer_pid.unwrap_or(0)
                )
            } else if let Some(svc) = row.service_hint {
                svc.to_string()
            } else {
                String::new()
            };
            let action_el = if let Some(exe_p) = row.exe_path.clone() {
                let lbl = format!("connection {} (PID {})", row.binary_name, row.pid);
                div()
                    .id(SharedString::from(format!("conn-dec-{vis_i}")))
                    .flex()
                    .items_center()
                    .justify_center()
                    .h(px(24.))
                    .px(px(10.))
                    .rounded(px(6.))
                    .bg(rgb(ink.primary))
                    .hover(|s| s.bg(rgb(ink.primary_hover)))
                    .text_color(rgb(ink.on_primary))
                    .text_size(px(DESKTOP_LABEL))
                    .font_weight(FontWeight::MEDIUM)
                    .cursor(gpui::CursorStyle::PointingHand)
                    .child("Decompile")
                    .on_mouse_up(
                        MouseButton::Left,
                        cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                            cx.stop_propagation();
                            this.network.select_connection_fast(orig_idx);
                            this.decompile_connection_target(&exe_p, &lbl);
                            cx.notify();
                        }),
                    )
                    .into_any_element()
            } else {
                div()
                    .text_size(px(DESKTOP_LABEL))
                    .text_color(rgb(sub_fg))
                    .child(if row.pid == 0 || row.pid == 4 {
                        "Kernel"
                    } else {
                        "Protected"
                    })
                    .into_any_element()
            };

            let mut item = div()
                .id(SharedString::from(format!("conn-{orig_idx}")))
                .flex()
                .items_center()
                .w_full()
                .h(px(44.))
                .px(px(12.))
                .gap(px(8.))
                .border_b_1()
                .border_color(rgb(ink.outline))
                .cursor(gpui::CursorStyle::PointingHand)
                .child(
                    div()
                        .w(px(230.))
                        .flex_none()
                        .flex()
                        .flex_col()
                        .overflow_hidden()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(6.))
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .child(
                                    div()
                                        .text_size(px(crate::gpui_layout::DESKTOP_MENU))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(rgb(fg))
                                        .child(row.binary_name.clone()),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(rgb(sub_fg))
                                        .child(format!("PID {}", row.pid)),
                                ),
                        )
                        .child(
                            div()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_size(px(11.))
                                .text_color(rgb(sub_fg))
                                .child(row.short_dir.clone()),
                        ),
                )
                .child(
                    div()
                        .w(px(165.))
                        .flex_none()
                        .flex()
                        .flex_col()
                        .overflow_hidden()
                        .child(
                            div()
                                .text_size(px(11.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(rgb(if hot { ink.on_selected } else { ink.primary }))
                                .whitespace_nowrap()
                                .child(row.origin),
                        )
                        .child(
                            div()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_size(px(DESKTOP_LABEL))
                                .text_color(rgb(fg))
                                .child(row.interface_name.clone()),
                        ),
                )
                .child(
                    div()
                        .w(px(145.))
                        .flex_none()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .font_family("Consolas")
                        .text_size(px(DESKTOP_LABEL))
                        .text_color(rgb(fg))
                        .child(row.local.clone()),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w(px(180.))
                        .flex()
                        .flex_col()
                        .overflow_hidden()
                        .child(
                            div()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .font_family("Consolas")
                                .text_size(px(DESKTOP_LABEL))
                                .text_color(rgb(fg))
                                .child(row.remote.clone()),
                        )
                        .when(!remote_sub.is_empty(), |el| {
                            el.child(
                                div()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_size(px(11.))
                                    .font_weight(if row.peer_binary.is_some() {
                                        FontWeight::MEDIUM
                                    } else {
                                        FontWeight::NORMAL
                                    })
                                    .text_color(rgb(if row.peer_binary.is_some() && !hot {
                                        ink.primary
                                    } else {
                                        sub_fg
                                    }))
                                    .child(remote_sub),
                            )
                        }),
                )
                .child(
                    div()
                        .w(px(115.))
                        .flex_none()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .font_family("Consolas")
                        .text_size(px(DESKTOP_LABEL))
                        .text_color(rgb(sub_fg))
                        .child(if row.proto.eq_ignore_ascii_case(&row.state) {
                            row.proto.to_ascii_uppercase()
                        } else {
                            format!(
                                "{} {}",
                                row.proto.to_ascii_uppercase(),
                                row.state.to_ascii_uppercase()
                            )
                        }),
                )
                .child(
                    div()
                        .w(px(96.))
                        .flex_none()
                        .flex()
                        .items_center()
                        .child(action_el),
                )
                .on_mouse_up(
                    MouseButton::Left,
                    cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                        this.conn_ctx_menu = None;
                        this.network.select_connection_fast(orig_idx);
                        cx.notify();
                    }),
                )
                .on_mouse_down(
                    MouseButton::Right,
                    cx.listener(move |this, ev: &gpui::MouseDownEvent, _, cx| {
                        cx.stop_propagation();
                        this.menu_open.clear();
                        this.gear_open = false;
                        this.network.select_connection_fast(orig_idx);
                        let mut m = ctx_template.clone();
                        m.x = f32::from(ev.position.x);
                        m.y = f32::from(ev.position.y);
                        this.conn_ctx_menu = Some(m);
                        cx.notify();
                    }),
                );
            if hot {
                item = item.bg(rgb(ink.selected));
            } else {
                item = item.hover(|style| style.bg(rgb(ink.hover)));
            }
            rows.push(item.into_any_element());
        }
    }

    fn capture_rows(&mut self, rows: &mut Vec<AnyElement>, ink: Ink, cx: &mut Context<Self>) {
        if self.network.iface_infos.is_empty() && !self.network.is_network_busy() {
            self.network.refresh_defend_async(true);
        }
        let enriched = self.network.enriched_connections();
        let usages = crate::network::correlate_interfaces(&self.network.iface_infos, &enriched);
        rows.push(section_head("Network Interfaces & Capture", ink));
        rows.push(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(8.))
                .px(px(12.))
                .py(px(8.))
                .bg(rgb(ink.low))
                .border_b_1()
                .border_color(rgb(ink.outline))
                .child(
                    div()
                        .text_size(px(crate::gpui_layout::DESKTOP_MENU))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(rgb(ink.on_surface))
                        .child(format!("Selected: {}", self.network.iface)),
                )
                .child(frame::compact_action(
                    "refresh-ifaces",
                    if self.network.is_network_busy() {
                        "Refreshing…"
                    } else {
                        "Refresh interfaces"
                    },
                    ink,
                    self.network.is_network_busy(),
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.network.refresh_defend_async(true);
                        cx.notify();
                    }),
                ))
                .child(frame::compact_action(
                    "cap-browse",
                    "Browse replay…",
                    ink,
                    false,
                    cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                        cx.defer_in(window, |this, _, cx| {
                            this.begin_dialog("net.capture.browse", false, || {
                                rfd::FileDialog::new()
                                    .add_filter("Capture", &["grncap", "pcap"])
                                    .pick_file()
                                    .into_iter()
                                    .collect()
                            });
                            cx.notify();
                        });
                    }),
                ))
                .child(frame::filled_compact(
                    "cap-start",
                    "Start capture",
                    ink,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.network.start_capture();
                        this.note(
                            this.network
                                .last_error
                                .clone()
                                .unwrap_or_else(|| this.network.status.clone()),
                        );
                        cx.notify();
                    }),
                ))
                .child(frame::compact_action(
                    "cap-stop",
                    "Stop capture",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.network.stop_capture();
                        this.note(
                            this.network
                                .last_error
                                .clone()
                                .unwrap_or_else(|| this.network.status.clone()),
                        );
                        cx.notify();
                    }),
                ))
                .child(frame::compact_action(
                    "cap-flows",
                    "Refresh flows",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.network.refresh_flows();
                        cx.notify();
                    }),
                ))
                .child(frame::compact_action(
                    "cap-detect",
                    "Detect",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("net.capture.detect");
                        cx.notify();
                    }),
                ))
                .child(frame::compact_action(
                    "cap-pivots",
                    "Pivots",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("net.capture.pivots");
                        cx.notify();
                    }),
                ))
                .into_any_element(),
        );

        let current = self.network.iface.clone();
        for (i, u) in usages.into_iter().enumerate() {
            let name = u.iface.name.clone();
            let hot = name == current;
            let status_txt = if u.iface.kind == "replay" {
                "REPLAY"
            } else if u.iface.loopback {
                "LOOPBACK"
            } else if u.iface.up {
                "UP"
            } else {
                "DOWN"
            };
            let ip_list = if u.iface.ips.is_empty() {
                u.iface
                    .ipv4
                    .clone()
                    .unwrap_or_else(|| "No IP assigned".into())
            } else {
                u.iface.ips.iter().take(3).cloned().collect::<Vec<_>>().join("  ·  ")
            };
            let mut bin_chips: Vec<AnyElement> = Vec::new();
            for (bi, b) in u.binaries.iter().take(8).enumerate() {
                let b_name = b.name.clone();
                let b_pid = b.pid;
                let b_path = b.exe_path.clone();
                let iface_for_chip = name.clone();
                let chip_label = format!("{} ({})", b.name, b.conn_count);
                let chip_ctx = ConnContextMenu {
                    x: 0.0,
                    y: 0.0,
                    conn_index: None,
                    binary_name: b_name.clone(),
                    exe_path: b_path.clone(),
                    pid: b_pid,
                    interface_name: iface_for_chip.clone(),
                    local: u.iface.ipv4.clone().unwrap_or_default(),
                    remote: String::new(),
                    proto: "tcp".into(),
                    state: "active".into(),
                    peer_binary: None,
                    peer_pid: None,
                    peer_path: None,
                };
                bin_chips.push(
                    div()
                        .id(SharedString::from(format!("iface-{i}-bin-{bi}")))
                        .flex()
                        .items_center()
                        .h(px(22.))
                        .px(px(8.))
                        .rounded_full()
                        .bg(rgb(ink.high))
                        .border_1()
                        .border_color(rgb(ink.outline))
                        .hover(|s| s.bg(rgb(ink.selected)))
                        .text_size(px(11.))
                        .text_color(rgb(ink.on_surface))
                        .cursor(gpui::CursorStyle::PointingHand)
                        .child(chip_label)
                        .on_mouse_up(
                            MouseButton::Left,
                            cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                                cx.stop_propagation();
                                this.network.conn_filter_iface = iface_for_chip.clone();
                                this.network.conn_filter_query = b_name.clone();
                                this.network.focus_tab(crate::network::NetworkPane::Connections);
                                this.note(format!("Filtered {} on {}", b_name, iface_for_chip));
                                cx.notify();
                            }),
                        )
                        .on_mouse_down(
                            MouseButton::Right,
                            cx.listener(move |this, ev: &gpui::MouseDownEvent, _, cx| {
                                cx.stop_propagation();
                                this.menu_open.clear();
                                this.gear_open = false;
                                let mut m = chip_ctx.clone();
                                m.x = f32::from(ev.position.x);
                                m.y = f32::from(ev.position.y);
                                this.conn_ctx_menu = Some(m);
                                cx.notify();
                            }),
                        )
                        .into_any_element(),
                );
            }
            let click_name = name.clone();
            let mut card = div()
                .id(SharedString::from(format!("iface-card-{i}")))
                .flex()
                .flex_col()
                .gap(px(4.))
                .mx(px(12.))
                .my(px(4.))
                .p(px(10.))
                .rounded(px(DESKTOP_RADIUS))
                .border_1()
                .border_color(rgb(if hot { ink.primary } else { ink.outline }))
                .cursor(gpui::CursorStyle::PointingHand)
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.))
                                .child(
                                    div()
                                        .text_size(px(DESKTOP_BODY))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgb(if hot {
                                            ink.on_selected
                                        } else {
                                            ink.on_surface
                                        }))
                                        .child(name.clone()),
                                )
                                .child(
                                    div()
                                        .px(px(6.))
                                        .py(px(1.))
                                        .rounded(px(4.))
                                        .bg(rgb(if u.iface.up { ink.selected } else { ink.high }))
                                        .text_size(px(10.))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(rgb(if u.iface.up {
                                            ink.on_selected
                                        } else {
                                            ink.variant
                                        }))
                                        .child(status_txt),
                                )
                                .when(!u.iface.description.is_empty(), |el| {
                                    el.child(
                                        div()
                                            .text_size(px(DESKTOP_LABEL))
                                            .text_color(rgb(ink.variant))
                                            .child(u.iface.description.clone()),
                                    )
                                }),
                        )
                        .child(
                            div()
                                .text_size(px(DESKTOP_LABEL))
                                .text_color(rgb(ink.variant))
                                .child(format!("{} active conn(s)", u.conn_count)),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(12.))
                        .font_family("Consolas")
                        .text_size(px(DESKTOP_LABEL))
                        .text_color(rgb(ink.variant))
                        .child(ip_list)
                        .when_some(u.iface.guid.clone(), |el, guid| {
                            el.child(div().text_size(px(11.)).child(guid))
                        }),
                )
                .when(!bin_chips.is_empty(), |el| {
                    el.child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap(px(6.))
                            .pt(px(2.))
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(rgb(ink.variant))
                                    .child("Active binaries:"),
                            )
                            .children(bin_chips),
                    )
                })
                .on_mouse_up(
                    MouseButton::Left,
                    cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                        this.network.iface = click_name.clone();
                        this.note(format!("Selected capture interface {}", click_name));
                        cx.notify();
                    }),
                );
            if hot {
                card = card.bg(rgb(ink.selected));
            } else {
                card = card.bg(rgb(ink.container)).hover(|s| s.bg(rgb(ink.hover)));
            }
            rows.push(card.into_any_element());
        }

        if let Some(info) = &self.network.session_info {
            rows.push(text_line(
                format!(
                    "Session {} · running {} · {} bytes",
                    info.session_id, info.running, info.bytes_written
                ),
                ink,
            ));
        } else if let Some(id) = &self.network.session_id {
            rows.push(text_line(format!("Session {id}"), ink));
        }
        rows.push(support(
            format!("{} flows cached", self.network.flows_cache.len()),
            ink,
        ));
    }

    fn alert_rows(&mut self, rows: &mut Vec<AnyElement>, ink: Ink, cx: &mut Context<Self>) {
        rows.push(section_head("Alerts", ink));
        rows.push(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(8.))
                .px(px(12.))
                .py(px(8.))
                .child(frame::compact_action(
                    "refresh-alerts",
                    "Refresh alerts",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.network.refresh_alerts_from_buffer();
                        cx.notify();
                    }),
                ))
                .child(frame::compact_action(
                    "alerts-detect-cap",
                    "Detect on capture",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("net.alerts.detect_capture");
                        cx.notify();
                    }),
                ))
                .child(frame::compact_action(
                    "alerts-detect-file",
                    "Detect file…",
                    ink,
                    false,
                    cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                        cx.defer_in(window, |this, _, cx| {
                            this.begin_dialog("net.alerts.detect_file", false, || {
                                rfd::FileDialog::new()
                                    .add_filter("Capture", &["grncap", "pcap", "bin"])
                                    .pick_file()
                                    .into_iter()
                                    .collect()
                            });
                            cx.notify();
                        });
                    }),
                ))
                .into_any_element(),
        );
        let alerts = self.network.alerts.clone();
        if alerts.is_empty() {
            rows.push(support("No alerts", ink));
            return;
        }
        let selected_alert = self.network.selected_alert;
        for (i, alert) in alerts.into_iter().take(60).enumerate() {
            let hot = selected_alert == Some(i);
            let owner_path = alert
                .owner
                .as_ref()
                .and_then(|o| o.image_path.clone())
                .filter(|s| !s.trim().is_empty());
            let owner_pid = alert.owner.as_ref().map(|o| o.pid).unwrap_or(0);
            let owner_name = owner_path
                .as_deref()
                .and_then(|p| std::path::Path::new(p).file_name().and_then(|s| s.to_str()))
                .unwrap_or("unknown")
                .to_string();
            let remote = alert
                .flow_key
                .as_ref()
                .map(|fk| format!("{}:{}", fk.dst, fk.dst_port))
                .or_else(|| alert.host.clone())
                .unwrap_or_default();
            let local = alert
                .flow_key
                .as_ref()
                .map(|fk| format!("{}:{}", fk.src, fk.src_port))
                .unwrap_or_default();
            let ctx_template = ConnContextMenu {
                x: 0.0,
                y: 0.0,
                conn_index: None,
                binary_name: owner_name.clone(),
                exe_path: owner_path.clone(),
                pid: owner_pid,
                interface_name: String::new(),
                local,
                remote,
                proto: alert
                    .flow_key
                    .as_ref()
                    .map(|fk| fk.proto.clone())
                    .unwrap_or_else(|| "tcp".into()),
                state: alert.action.clone(),
                peer_binary: None,
                peer_pid: None,
                peer_path: None,
            };
            let mut row = div()
                .id(SharedString::from(format!("alert-{i}")))
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.))
                .w_full()
                .h(px(36.))
                .px(px(12.))
                .border_b_1()
                .border_color(rgb(ink.outline))
                .cursor(gpui::CursorStyle::PointingHand)
                .child(
                    div()
                        .flex_1()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_size(px(crate::gpui_layout::DESKTOP_MENU))
                        .text_color(rgb(if hot { ink.on_selected } else { ink.on_surface }))
                        .child(format!(
                            "[{}] s{} SID {} · {} · {}",
                            alert.action.to_ascii_uppercase(),
                            alert.severity,
                            alert.sid,
                            owner_name,
                            alert.msg
                        )),
                )
                .when_some(owner_path.clone(), |el, path| {
                    let lbl = format!("alert SID {} ({})", alert.sid, owner_name);
                    el.child(frame::compact_action(
                        SharedString::from(format!("alert-dec-{i}")),
                        "Decompile",
                        ink,
                        false,
                        cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                            cx.stop_propagation();
                            this.decompile_connection_target(&path, &lbl);
                            cx.notify();
                        }),
                    ))
                })
                .on_mouse_up(
                    MouseButton::Left,
                    cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                        this.network.selected_alert = Some(i);
                        cx.notify();
                    }),
                )
                .on_mouse_down(
                    MouseButton::Right,
                    cx.listener(move |this, ev: &gpui::MouseDownEvent, _, cx| {
                        cx.stop_propagation();
                        this.network.selected_alert = Some(i);
                        let mut m = ctx_template.clone();
                        m.x = f32::from(ev.position.x);
                        m.y = f32::from(ev.position.y);
                        this.conn_ctx_menu = Some(m);
                        cx.notify();
                    }),
                );
            if hot {
                row = row.bg(rgb(ink.selected));
            } else {
                row = row.hover(|s| s.bg(rgb(ink.hover)));
            }
            rows.push(row.into_any_element());
        }
    }

    fn rules_rows(&mut self, rows: &mut Vec<AnyElement>, ink: Ink, cx: &mut Context<Self>) {
        rows.push(section_head("Rules", ink));
        rows.push(text_line(self.network.rules_path.clone(), ink));
        rows.push(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(8.))
                .px(px(12.))
                .py(px(8.))
                .child(frame::compact_action(
                    "rules-install-mini",
                    "Install mini ET Open",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("net.rules.install_mini");
                        cx.notify();
                    }),
                ))
                .child(frame::compact_action(
                    "rules-browse",
                    "Browse rules…",
                    ink,
                    false,
                    cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                        cx.defer_in(window, |this, _, cx| {
                            this.begin_dialog("net.rules.browse", false, || {
                                rfd::FileDialog::new()
                                    .add_filter("Rules", &["rules", "txt"])
                                    .pick_file()
                                    .into_iter()
                                    .collect()
                            });
                            cx.notify();
                        });
                    }),
                ))
                .child(frame::filled_compact(
                    "check-rules",
                    "Check rules",
                    ink,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.network.check_rules();
                        this.note(
                            this.network
                                .last_error
                                .clone()
                                .unwrap_or_else(|| this.network.status.clone()),
                        );
                        cx.notify();
                    }),
                ))
                .into_any_element(),
        );
        if let Some(ok) = self.network.rules_check_ok {
            rows.push(text_line(if ok { "Rules check OK" } else { "Rules check failed" }, ink));
        }
        if self.network.rules_check_ok == Some(true) && !self.network.status.is_empty() {
            rows.push(support(self.network.status.clone(), ink));
        } else if let Some(err) = self.network.last_error.clone() {
            rows.push(support(err, ink));
        }
        for warning in self.network.rules_warnings.iter().take(20).cloned() {
            rows.push(text_line(warning, ink));
        }
    }

    fn dig_rows(&mut self, rows: &mut Vec<AnyElement>, ink: Ink, cx: &mut Context<Self>) {
        rows.push(section_head("Dig", ink));
        let path = if self.network.dig_path.is_empty() {
            self.binary_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "(none)".into())
        } else {
            self.network.dig_path.clone()
        };
        rows.push(text_line(
            format!(
                "Target: {path}  ·  Host: {}  ·  PID: {}",
                if self.network.dig_host.is_empty() { "-" } else { &self.network.dig_host },
                if self.network.dig_pid.is_empty() { "-" } else { &self.network.dig_pid },
            ),
            ink,
        ));
        rows.push(self.line_input_row("dig-line", "Enter host or PID for Dig…", ink, cx));
        rows.push(support(
            "Dig attach-live stays off until enabled. Execute runs the compiled offline playbook.",
            ink,
        ));
        rows.push(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(8.))
                .px(px(12.))
                .py(px(8.))
                .child(frame::compact_action(
                    "dig-browse",
                    "Browse binary…",
                    ink,
                    false,
                    cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                        cx.defer_in(window, |this, _, cx| {
                            this.begin_dialog("net.dig.browse", false, || {
                                rfd::FileDialog::new().pick_file().into_iter().collect()
                            });
                            cx.notify();
                        });
                    }),
                ))
                .child(frame::compact_action(
                    "dig-use-program",
                    "Use open program",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("dig-use-program");
                        cx.notify();
                    }),
                ))
                .child(frame::compact_action(
                    "dig-host",
                    "Set host from line",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("dig-host");
                        cx.notify();
                    }),
                ))
                .child(frame::compact_action(
                    "dig-pid",
                    "Set PID from line",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("dig-pid");
                        cx.notify();
                    }),
                ))
                .child(frame::compact_action(
                    "dig-compile",
                    "Compile playbook",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("dig-compile");
                        cx.notify();
                    }),
                ))
                .child(frame::filled_compact(
                    "dig-exec",
                    "Execute dig",
                    ink,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("dig-exec");
                        cx.notify();
                    }),
                ))
                .child(frame::compact_action(
                    "dig-open-reverse",
                    "Decompile in Reverse",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("net.dig.open_listing");
                        cx.notify();
                    }),
                ))
                .into_any_element(),
        );
        if let Some(result) = &self.network.dig_result {
            rows.push(text_line(
                format!("{} · {} findings", result.status, result.findings.len()),
                ink,
            ));
            for finding in result.findings.iter().take(20) {
                rows.push(text_line(format!("{} {}", finding.kind, finding.detail), ink));
            }
        } else if self.network.dig_plan.is_some() {
            rows.push(support("Playbook compiled", ink));
        }
    }

    fn conn_ctx_menu_float(
        &mut self,
        ink: Ink,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let menu = self.conn_ctx_menu.clone()?;
        let mut items: Vec<AnyElement> = Vec::new();
        let make_item = |id: &'static str,
                         label: String,
                         emphasize: bool,
                         enabled: bool,
                         on_up: Box<dyn Fn(&MouseUpEvent, &mut Window, &mut App)>|
         -> AnyElement {
            let fg = if !enabled {
                ink.variant
            } else if emphasize {
                ink.primary
            } else {
                ink.on_surface
            };
            let mut row = div()
                .id(id)
                .flex()
                .items_center()
                .h(px(DESKTOP_MENU_ROW_H))
                .w_full()
                .px(px(12.))
                .text_size(px(crate::gpui_layout::DESKTOP_MENU))
                .font_weight(if emphasize {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::NORMAL
                })
                .text_color(rgb(fg))
                .overflow_hidden()
                .whitespace_nowrap()
                .child(label);
            if enabled {
                row = row
                    .cursor(gpui::CursorStyle::PointingHand)
                    .hover(|s| s.bg(rgb(ink.hover)))
                    .on_mouse_up(MouseButton::Left, move |ev, w, app| on_up(ev, w, app));
            }
            row.into_any_element()
        };

        // 1. Decompile target binary
        if let Some(exe_p) = menu.exe_path.clone() {
            let lbl = format!("connection {} (PID {})", menu.binary_name, menu.pid);
            let bin = menu.binary_name.clone();
            items.push(make_item(
                "ctx-decompile",
                format!("Decompile target binary ({bin})"),
                true,
                true,
                Box::new(cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.decompile_connection_target(&exe_p, &lbl);
                    cx.notify();
                })),
            ));
        } else {
            let bin = menu.binary_name.clone();
            items.push(make_item(
                "ctx-decompile-none",
                format!("Decompile unavailable ({bin} protected)"),
                false,
                false,
                Box::new(|_, _, _| {}),
            ));
        }

        // 2. Decompile peer binary (if local peer correlated)
        if let (Some(peer_p), Some(peer_bin)) = (menu.peer_path.clone(), menu.peer_binary.clone()) {
            let lbl = format!("peer {} (PID {})", peer_bin, menu.peer_pid.unwrap_or(0));
            items.push(make_item(
                "ctx-decompile-peer",
                format!("Decompile peer binary ({peer_bin})"),
                true,
                true,
                Box::new(cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.decompile_connection_target(&peer_p, &lbl);
                    cx.notify();
                })),
            ));
        }

        // 3. Inspect disassembly in Reverse
        if let Some(exe_p) = menu.exe_path.clone() {
            let lbl = format!("connection {} (PID {})", menu.binary_name, menu.pid);
            items.push(make_item(
                "ctx-inspect-reverse",
                "Inspect disassembly in Reverse".into(),
                false,
                true,
                Box::new(cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.inspect_connection_target(&exe_p, &lbl);
                    cx.notify();
                })),
            ));
        }

        // 4. Attach Debugger
        if menu.pid > 0 {
            let pid = menu.pid;
            items.push(make_item(
                "ctx-attach-dbg",
                format!("Attach Debugger (PID {pid})"),
                false,
                true,
                Box::new(cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.conn_ctx_menu = None;
                    this.act_line("net.conn.attach", pid.to_string());
                    cx.notify();
                })),
            ));
        }

        // 5. Dig remote target
        if let Some(conn_idx) = menu.conn_index {
            let remote_lbl = if menu.remote.is_empty() {
                "target".to_string()
            } else {
                menu.remote.clone()
            };
            items.push(make_item(
                "ctx-dig-remote",
                format!("Dig remote target ({remote_lbl})"),
                false,
                true,
                Box::new(cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.conn_ctx_menu = None;
                    this.network.dig_from_connection(conn_idx);
                    this.note(this.network.status.clone());
                    cx.notify();
                })),
            ));
        }

        // 6. Filter by binary / interface
        {
            let bin = menu.binary_name.clone();
            items.push(make_item(
                "ctx-filter-bin",
                format!("Filter by binary ({bin})"),
                false,
                true,
                Box::new(cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.conn_ctx_menu = None;
                    this.network.conn_filter_query = bin.clone();
                    this.network.focus_tab(crate::network::NetworkPane::Connections);
                    this.note(format!("Filtered connections by {bin}"));
                    cx.notify();
                })),
            ));
        }
        if !menu.interface_name.is_empty() {
            let iface = menu.interface_name.clone();
            items.push(make_item(
                "ctx-filter-iface",
                format!("Filter by interface ({iface})"),
                false,
                true,
                Box::new(cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.conn_ctx_menu = None;
                    this.network.conn_filter_iface = iface.clone();
                    this.network.focus_tab(crate::network::NetworkPane::Connections);
                    this.note(format!("Filtered connections on {iface}"));
                    cx.notify();
                })),
            ));
        }

        // 7. Copy binary path & copy connection details
        if let Some(exe_p) = menu.exe_path.clone() {
            items.push(make_item(
                "ctx-copy-path",
                "Copy binary path".into(),
                false,
                true,
                Box::new(cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.conn_ctx_menu = None;
                    cx.write_to_clipboard(gpui::ClipboardItem::new_string(exe_p.clone()));
                    this.note(format!("Copied {exe_p}"));
                    cx.notify();
                })),
            ));
        }
        {
            let details = format!(
                "{} (PID {}) | {} | {} -> {} | {} {} | {}",
                menu.binary_name,
                menu.pid,
                menu.interface_name,
                menu.local,
                menu.remote,
                menu.proto,
                menu.state,
                menu.exe_path.as_deref().unwrap_or("protected")
            );
            items.push(make_item(
                "ctx-copy-details",
                "Copy connection details".into(),
                false,
                true,
                Box::new(cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.conn_ctx_menu = None;
                    cx.write_to_clipboard(gpui::ClipboardItem::new_string(details.clone()));
                    this.note("Copied connection details");
                    cx.notify();
                })),
            ));
        }

        // Separator
        items.push(
            div()
                .w_full()
                .h(px(1.))
                .my(px(4.))
                .bg(rgb(ink.outline))
                .into_any_element(),
        );

        // 8. Policy / Enforcement actions
        items.push(make_item(
            "ctx-allow-once",
            "Allow once".into(),
            false,
            true,
            Box::new(cx.listener(|this, _: &MouseUpEvent, _, cx| {
                this.conn_ctx_menu = None;
                this.act("tray-allow");
                cx.notify();
            })),
        ));
        items.push(make_item(
            "ctx-always-allow",
            "Always allow this program".into(),
            false,
            true,
            Box::new(cx.listener(|this, _: &MouseUpEvent, _, cx| {
                this.conn_ctx_menu = None;
                this.act("tray-always");
                cx.notify();
            })),
        ));
        items.push(make_item(
            "ctx-quarantine",
            "Quarantine".into(),
            false,
            true,
            Box::new(cx.listener(|this, _: &MouseUpEvent, _, cx| {
                this.conn_ctx_menu = None;
                this.act("tray-quarantine");
                cx.notify();
            })),
        ));

        let mw = 328.0_f32;
        let mh = (items.len() as f32) * DESKTOP_MENU_ROW_H + 16.0;
        let vp = window.viewport_size();
        let vw = f32::from(vp.width).max(640.0);
        let vh = f32::from(vp.height).max(480.0);
        let x = menu.x.clamp(8.0, (vw - mw - 8.0).max(8.0));
        let y = menu.y.clamp(DESKTOP_BAR_H, (vh - mh - 36.0).max(DESKTOP_BAR_H));

        Some(
            div()
                .id("conn-ctx-menu")
                .absolute()
                .left(px(x))
                .top(px(y))
                .w(px(mw))
                .py(px(4.))
                .rounded(px(DESKTOP_RADIUS))
                .bg(rgb(ink.container))
                .border_1()
                .border_color(rgb(ink.outline_strong))
                .shadow_lg()
                .occlude()
                .flex()
                .flex_col()
                .children(items)
                .into_any_element(),
        )
    }

    fn reverse_ctx_menu_float(
        &mut self,
        ink: Ink,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let menu = self.reverse_ctx_menu.clone()?;
        let mut items: Vec<AnyElement> = Vec::new();
        let make_item = |id: &'static str,
                         label: String,
                         emphasize: bool,
                         on_up: Box<dyn Fn(&MouseUpEvent, &mut Window, &mut App)>|
         -> AnyElement {
            let fg = if emphasize { ink.primary } else { ink.on_surface };
            div()
                .id(id)
                .flex()
                .items_center()
                .h(px(DESKTOP_MENU_ROW_H))
                .w_full()
                .px(px(12.))
                .text_size(px(crate::gpui_layout::DESKTOP_MENU))
                .font_weight(if emphasize {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::NORMAL
                })
                .text_color(rgb(fg))
                .overflow_hidden()
                .whitespace_nowrap()
                .cursor(gpui::CursorStyle::PointingHand)
                .hover(|s| s.bg(rgb(ink.hover)))
                .child(label)
                .on_mouse_up(MouseButton::Left, move |ev, w, app| on_up(ev, w, app))
                .into_any_element()
        };

        let va_hex = format!("{:#x}", menu.va);
        let entry_hex = format!("{:#x}", menu.fn_entry);
        let fn_name = menu.fn_name.clone();

        {
            let entry_hex = entry_hex.clone();
            items.push(make_item(
                "rev-ctx-decompile",
                format!("Decompile function ({fn_name})"),
                true,
                Box::new(cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.reverse_ctx_menu = None;
                    this.act_line("reverse.ctx.decompile", entry_hex.clone());
                    cx.notify();
                })),
            ));
        }
        {
            let entry_hex = entry_hex.clone();
            items.push(make_item(
                "rev-ctx-decompile-full",
                "Full Decompile · Stage-1 C".into(),
                true,
                Box::new(cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.reverse_ctx_menu = None;
                    this.act_line("reverse.ctx.decompile_full", entry_hex.clone());
                    cx.notify();
                })),
            ));
        }
        {
            let entry_hex = entry_hex.clone();
            items.push(make_item(
                "rev-ctx-graph",
                "Open Function Graph".into(),
                false,
                Box::new(cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.reverse_ctx_menu = None;
                    this.act_line("reverse.ctx.graph", entry_hex.clone());
                    cx.notify();
                })),
            ));
        }
        {
            let va_hex = va_hex.clone();
            items.push(make_item(
                "rev-ctx-xrefs",
                "Show Cross-References (Xrefs)".into(),
                false,
                Box::new(cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.reverse_ctx_menu = None;
                    this.act_line("reverse.ctx.xrefs", va_hex.clone());
                    cx.notify();
                })),
            ));
        }

        items.push(
            div()
                .w_full()
                .h(px(1.))
                .my(px(4.))
                .bg(rgb(ink.outline))
                .into_any_element(),
        );

        {
            let entry_hex = entry_hex.clone();
            items.push(make_item(
                "rev-ctx-rename",
                "Rename function / label (L)".into(),
                false,
                Box::new(cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.reverse_ctx_menu = None;
                    this.act_line("reverse.ctx.rename", entry_hex.clone());
                    cx.notify();
                })),
            ));
        }
        {
            let va_hex = va_hex.clone();
            items.push(make_item(
                "rev-ctx-bookmark",
                "Add Bookmark / Comment".into(),
                false,
                Box::new(cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.reverse_ctx_menu = None;
                    this.act_line("reverse.ctx.bookmark", va_hex.clone());
                    cx.notify();
                })),
            ));
        }

        items.push(
            div()
                .w_full()
                .h(px(1.))
                .my(px(4.))
                .bg(rgb(ink.outline))
                .into_any_element(),
        );

        {
            let va_copy = va_hex.clone();
            items.push(make_item(
                "rev-ctx-copy-va",
                format!("Copy address ({va_copy})"),
                false,
                Box::new(cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.reverse_ctx_menu = None;
                    cx.write_to_clipboard(gpui::ClipboardItem::new_string(va_copy.clone()));
                    this.note(format!("Copied {va_copy}"));
                    cx.notify();
                })),
            ));
        }
        if let Some(insn_text) = menu.insn_text.clone() {
            items.push(make_item(
                "rev-ctx-copy-insn",
                "Copy instruction".into(),
                false,
                Box::new(cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.reverse_ctx_menu = None;
                    cx.write_to_clipboard(gpui::ClipboardItem::new_string(insn_text.clone()));
                    this.note(format!("Copied {insn_text}"));
                    cx.notify();
                })),
            ));
        }

        let mw = 336.0_f32;
        let mh = (items.len() as f32) * DESKTOP_MENU_ROW_H + 16.0;
        let vp = window.viewport_size();
        let vw = f32::from(vp.width).max(640.0);
        let vh = f32::from(vp.height).max(480.0);
        let x = menu.x.clamp(8.0, (vw - mw - 8.0).max(8.0));
        let y = menu.y.clamp(DESKTOP_BAR_H, (vh - mh - 36.0).max(DESKTOP_BAR_H));

        Some(
            div()
                .id("reverse-ctx-menu")
                .absolute()
                .left(px(x))
                .top(px(y))
                .w(px(mw))
                .py(px(4.))
                .rounded(px(DESKTOP_RADIUS))
                .bg(rgb(ink.container))
                .border_1()
                .border_color(rgb(ink.outline_strong))
                .shadow_lg()
                .occlude()
                .flex()
                .flex_col()
                .children(items)
                .into_any_element(),
        )
    }

    fn dialog_view(&mut self, dialog: Dialog, ink: Ink, cx: &mut Context<Self>) -> AnyElement {
        let mut pinned = Vec::new();
        let mut rows = Vec::new();
        let dismiss_label = match dialog {
            Dialog::Gpu | Dialog::Processor | Dialog::Decode => "Close",
            Dialog::Analyze if self.analysis_job.is_some() => "Close",
            _ => "Cancel",
        };
        let mut actions = vec![text_action(
            "dlg-close",
            dismiss_label,
            ink,
            false,
            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                this.dialog = None;
                cx.notify();
            }),
        )];
        match dialog {
            Dialog::Goto => {
                rows.push(support(
                    format!("Address {}", display_hex(&self.goto_buf)),
                    ink,
                ));
                let mut keys = Vec::new();
                for ch in [
                    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
                ] {
                    keys.push(button(
                        SharedString::from(format!("hex-{ch}")),
                        ch.to_string(),
                        ink,
                        false,
                        cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                            this.goto_buf.push(ch);
                            cx.notify();
                        }),
                    ));
                }
                rows.push(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_1()
                        .children(keys)
                        .into_any_element(),
                );
                rows.push(button(
                    "hex-bs",
                    "Backspace",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.goto_buf.pop();
                        cx.notify();
                    }),
                ));
                actions.push(text_action(
                    "hex-go",
                    "Go",
                    ink,
                    true,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.go_to_buf();
                        cx.notify();
                    }),
                ));
                if self.program.as_ref().and_then(|p| p.entry).is_some() {
                    rows.push(button(
                        "hex-entry",
                        "Entry",
                        ink,
                        false,
                        cx.listener(|this, _: &MouseUpEvent, _, cx| {
                            if let Some(va) = this.program.as_ref().and_then(|p| p.entry) {
                                this.goto_buf = format!("{va:x}");
                                this.go_to_buf();
                            }
                            cx.notify();
                        }),
                    ));
                }
            }
            Dialog::Analyze => {
                if self.analyze_on.is_empty() {
                    self.analyze_on = ghidrust_core::analyzer_catalog()
                        .into_iter()
                        .map(|info| (info.name, info.default_enabled))
                        .collect();
                }
                let backend = self.ensure_gpu_backend();
                let gpu_summary = if backend.hardware_gpu {
                    format!("{} ({})", backend.adapter, backend.api)
                } else {
                    "CPU fallback".to_string()
                };
                let loading_info = self
                    .load_job
                    .as_ref()
                    .map(|j| (j.label.clone(), j.started_at.elapsed().as_secs_f32()));
                let active_name = self.program.as_ref().map(|p| p.name.clone());
                let project_files: Vec<(String, String, bool)> = self
                    .project
                    .as_ref()
                    .map(|project| {
                        project
                            .tree_rows()
                            .files
                            .into_iter()
                            .map(|row| (row.id, row.display_name, row.has_saved_analysis))
                            .collect()
                    })
                    .unwrap_or_default();

                pinned.push(
                    div()
                        .w_full()
                        .min_w_0()
                        .px(px(2.))
                        .text_size(px(DESKTOP_BODY))
                        .text_color(rgb(ink.variant))
                        .child(match &active_name {
                            Some(name) => format!(
                                "Target: {name} · Default analyzers start selected. Analysis does not start until you click Run Analysis."
                            ),
                            None => "Default analyzers start selected. Select a binary below, then click Run Analysis.".into(),
                        })
                        .into_any_element(),
                );

                if let Some((load_label, load_secs)) = loading_info {
                    pinned.push(
                        div()
                            .id("analyze-loading-banner")
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(8.))
                            .w_full()
                            .min_w_0()
                            .p(px(10.))
                            .rounded(px(DESKTOP_RADIUS))
                            .bg(rgb(ink.selected))
                            .border_1()
                            .border_color(rgb(ink.primary))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(px(DESKTOP_LABEL))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(ink.on_selected))
                                    .child(format!(
                                        "Loading {load_label}… ({load_secs:.1}s). This dialog stays open when ready."
                                    )),
                            )
                            .child(frame::compact_action(
                                "analyze-cancel-load",
                                "Cancel Load",
                                ink,
                                false,
                                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                    if let Some(job) = this.load_job.take() {
                                        job.request_cancel();
                                        this.note("Load cancelled");
                                    }
                                    cx.notify();
                                }),
                            ))
                            .into_any_element(),
                    );
                }

                // Compact project binary selector when no binary is open yet
                if active_name.is_none() {
                    if !project_files.is_empty() {
                        let mut file_pills = Vec::new();
                        for (i, (file_id, display_name, has_saved)) in
                            project_files.into_iter().enumerate()
                        {
                            let status_suffix = if has_saved { " (Analyzed)" } else { "" };
                            file_pills.push(frame::compact_action(
                                SharedString::from(format!("analyze-load-file-{i}")),
                                format!("Load {display_name}{status_suffix}"),
                                ink,
                                false,
                                cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                                    this.act_line("analysis.dlg.load_file", file_id.clone());
                                    cx.notify();
                                }),
                            ));
                        }
                        pinned.push(
                            div()
                                .id("analyze-project-picker")
                                .flex()
                                .flex_col()
                                .gap(px(6.))
                                .w_full()
                                .min_w_0()
                                .p(px(10.))
                                .rounded(px(DESKTOP_RADIUS))
                                .bg(rgb(ink.low))
                                .border_1()
                                .border_color(rgb(ink.warn))
                                .child(
                                    div()
                                        .w_full()
                                        .min_w_0()
                                        .text_size(px(DESKTOP_LABEL))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgb(ink.on_surface))
                                        .child("Select a project binary to analyze (keeps this dialog open):"),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_wrap()
                                        .w_full()
                                        .min_w_0()
                                        .items_center()
                                        .gap(px(6.))
                                        .children(file_pills),
                                )
                                .into_any_element(),
                        );
                    } else {
                        pinned.push(
                            div()
                                .id("analyze-no-binary")
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap(px(8.))
                                .w_full()
                                .min_w_0()
                                .p(px(10.))
                                .rounded(px(DESKTOP_RADIUS))
                                .bg(rgb(ink.warn_bg))
                                .border_1()
                                .border_color(rgb(ink.warn))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_size(px(DESKTOP_LABEL))
                                        .text_color(rgb(ink.on_surface))
                                        .child("No binary open yet: open a binary to run analysis."),
                                )
                                .child(frame::filled_compact(
                                    "analyze-open-binary",
                                    "Open Binary…",
                                    ink,
                                    cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                                        cx.defer_in(window, |this, _, cx| {
                                            this.run_menu("file.open");
                                            cx.notify();
                                        });
                                    }),
                                ))
                                .into_any_element(),
                        );
                    }
                }

                // GPU & Decompilation card right above analyzer checkboxes
                let gpu_on = self.analysis_gpu;
                let gpu_batch_after = self.analysis_gpu_batch_after;
                let gpu_pill = if backend.hardware_gpu {
                    frame::status_badge(gpu_summary, ink.ok_bg, ink.ok, true)
                } else {
                    frame::status_badge(gpu_summary, ink.selected, ink.on_selected, false)
                };
                pinned.push(
                    div()
                        .id("analyze-gpu-card")
                        .flex()
                        .flex_col()
                        .gap(px(6.))
                        .w_full()
                        .min_w_0()
                        .p(px(10.))
                        .rounded(px(DESKTOP_RADIUS))
                        .bg(rgb(ink.low))
                        .border_1()
                        .border_color(rgb(ink.outline))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap(px(8.))
                                .w_full()
                                .min_w_0()
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_size(px(DESKTOP_LABEL))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgb(ink.on_surface))
                                        .child("GPU & Decompilation"),
                                )
                                .child(gpu_pill),
                        )
                        .child(button(
                            "analysis-dlg-gpu",
                            format!(
                                "{}  Use GPU acceleration for analyzers",
                                if gpu_on { "[x]" } else { "[ ]" }
                            ),
                            ink,
                            gpu_on,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("analysis.dlg.gpu");
                                cx.notify();
                            }),
                        ))
                        .child(button(
                            "analysis-dlg-gpu-batch-after",
                            format!(
                                "{}  Run GPU Batch Decompile after analysis",
                                if gpu_batch_after { "[x]" } else { "[ ]" }
                            ),
                            ink,
                            gpu_batch_after,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("analysis.dlg.gpu_batch_after");
                                cx.notify();
                            }),
                        ))
                        .into_any_element(),
                );

                // Analyzer selection helpers (pinned above scrollable list)
                pinned.push(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.))
                        .child(frame::compact_action(
                            "analysis-defaults",
                            "Defaults",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("analysis.dlg.defaults");
                                cx.notify();
                            }),
                        ))
                        .child(frame::compact_action(
                            "analysis-all",
                            "All",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("analysis.dlg.all");
                                cx.notify();
                            }),
                        ))
                        .child(frame::compact_action(
                            "analysis-clear",
                            "None",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("analysis.dlg.clear");
                                cx.notify();
                            }),
                        ))
                        .into_any_element(),
                );
                if !self.analyze_summary.is_empty() {
                    for (i, line) in self.analyze_summary.lines().take(12).enumerate() {
                        rows.push(text_line(format!("as{i} {line}"), ink));
                    }
                }
                let toggles = self.analyze_on.clone();
                for (name, on) in toggles {
                    let mark = if on { "on" } else { "off" };
                    rows.push(button(
                        SharedString::from(format!("az-{name}")),
                        format!("{mark}  {name}"),
                        ink,
                        on,
                        cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                            if let Some(slot) = this.analyze_on.iter_mut().find(|(n, _)| n == &name)
                            {
                                slot.1 = !slot.1;
                            }
                            cx.notify();
                        }),
                    ));
                }
                actions.push(text_action(
                    "analyze-run",
                    "Run Analysis",
                    ink,
                    true,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.run_analyze();
                        cx.notify();
                    }),
                ));
            }
            Dialog::Launch => {
                let image = if self.debugger.launch_image.is_empty() {
                    "No image".to_string()
                } else {
                    self.debugger.launch_image.clone()
                };
                rows.push(support(format!("Image: {image}"), ink));
                rows.push(support(
                    format!(
                        "Args: {}  ·  CWD: {}",
                        if self.debugger.launch_args.is_empty() {
                            "-"
                        } else {
                            &self.debugger.launch_args
                        },
                        if self.debugger.launch_cwd.is_empty() {
                            "-"
                        } else {
                            &self.debugger.launch_cwd
                        }
                    ),
                    ink,
                ));
                rows.push(self.line_input_row("launch-line", "Type launch args or working directory…", ink, cx));
                rows.push(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(6.))
                        .child(frame::compact_action(
                            "launch-pick",
                            "Pick executable…",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.begin_dialog("launch-pick", false, || {
                                    rfd::FileDialog::new().pick_file().into_iter().collect()
                                });
                                cx.notify();
                            }),
                        ))
                        .child(frame::compact_action(
                            "launch-mode",
                            format!("Mode: {}", self.debugger.attach_mode.as_str()),
                            ink,
                            self.debugger.attach_mode == ghidrust_core::process::SessionMode::Debug,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("dbg-mode");
                                cx.notify();
                            }),
                        ))
                        .child(frame::compact_action(
                            "launch-set-args",
                            "Set args",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("dbg-launch-args");
                                cx.notify();
                            }),
                        ))
                        .child(frame::compact_action(
                            "launch-set-cwd",
                            "Set CWD",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("dbg-launch-cwd");
                                cx.notify();
                            }),
                        ))
                        .into_any_element(),
                );
                actions.push(text_action(
                    "launch-go",
                    "Launch",
                    ink,
                    true,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("launch-go");
                        cx.notify();
                    }),
                ));
            }
            Dialog::Bookmark | Dialog::Equate | Dialog::Processor | Dialog::Decode | Dialog::Gpu | Dialog::ApplyType => {
                self.fill_extra_dialog(dialog, &mut pinned, &mut rows, ink, cx);
            }
        }
        let card_w = if matches!(dialog, Dialog::Gpu | Dialog::Analyze) {
            640.0
        } else {
            DESKTOP_DIALOG_W
        };
        dialog_card(dialog_title(dialog), card_w, pinned, rows, actions, ink)
    }

    fn status_text(&self) -> String {
        if let Some(load) = &self.load_job {
            let secs = load.started_at.elapsed().as_secs_f32();
            return format!(
                "{} · Loading {}… ({secs:.1}s)",
                self.workspace.label(),
                load.label
            );
        }
        if let Some((label, frac, cancelling)) = self.analysis_fraction() {
            let prefix = if cancelling { "Cancelling" } else { "Analyzing" };
            return format!(
                "{} · {prefix} · {label} · {:.0}%",
                self.workspace.label(),
                frac * 100.0
            );
        }
        if let Some(batch) = &self.gpu_batch_job {
            return format!(
                "{} · {}",
                self.workspace.label(),
                batch.snapshot.progress_label()
            );
        }
        if let Some(decomp) = &self.decomp_job {
            let secs = decomp.started_at.elapsed().as_secs_f32();
            return format!(
                "{} · Decompiling {} ({:#x})… ({secs:.1}s)",
                self.workspace.label(),
                decomp.fn_name,
                decomp.entry_va
            );
        }
        if let Some(search) = &self.search_job {
            let secs = search.started_at.elapsed().as_secs_f32();
            return format!(
                "{} · {}… ({secs:.1}s)",
                self.workspace.label(),
                search.label
            );
        }
        if let Some(banner) = &self.analysis_done_banner {
            return format!("{} · {banner}", self.workspace.label());
        }
        format!("{} · {}", self.workspace.label(), self.status)
    }

    fn gear_popup(&mut self, ink: Ink, cx: &mut Context<Self>) -> Vec<AnyElement> {
        if !self.gear_open {
            return Vec::new();
        }
        let mut rows = Vec::new();
        for (label, id) in [
            ("Appearance", "appearance"),
            ("Plugins", "plugins"),
            ("Layouts", "layouts"),
            ("Preferences", "preferences"),
            ("Help", "help"),
            ("About", "about"),
            ("Exit", "exit"),
        ] {
            if id == "exit" {
                rows.push(
                    div()
                        .w_full()
                        .h(px(1.))
                        .my(px(4.))
                        .bg(rgb(ink.outline))
                        .into_any_element(),
                );
            }
            rows.push(button(
                SharedString::from(format!("gear-{id}")),
                label,
                ink,
                false,
                cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.gear_open = false;
                    if id != "exit" {
                        this.settings_page = match id {
                            "plugins" => "Plugins",
                            "layouts" => "Layouts",
                            "preferences" => "Preferences",
                            "help" => "Help",
                            "about" => "About",
                            _ => "Appearance",
                        }
                        .to_string();
                    }
                    let action = match id {
                        "exit" => "gear-exit",
                        "about" => "gear-about",
                        "plugins" => "gear-plugins",
                        "layouts" => "gear-layouts",
                        "preferences" => "gear-preferences",
                        "help" => "gear-help",
                        _ => "gear-appearance",
                    };
                    this.act(action);
                    if this.quit_requested {
                        cx.quit();
                    }
                    cx.notify();
                }),
            ));
        }
        vec![div()
            .flex()
            .flex_col()
            .w(px(220.))
            .py(px(4.))
            .rounded(px(DESKTOP_RADIUS))
            .bg(rgb(ink.container))
            .border_1()
            .border_color(rgb(ink.outline))
            .overflow_hidden()
            .shadow_md()
            .children(rows)
            .into_any_element()]
    }

    fn analysis_strip(&mut self, ink: Ink, cx: &mut Context<Self>) -> Vec<AnyElement> {
        // Reverse renders its own integrated Program & Analysis Status Bar directly.
        if self.workspace == Workspace::Reverse && self.program.is_some() && self.dialog.is_none() {
            return Vec::new();
        }
        if let Some((label, frac, cancelling)) = self.analysis_fraction() {
            let file_label = self
                .analysis_job
                .as_ref()
                .map(|j| j.snapshot.file_label.clone())
                .unwrap_or_default();
            let width = (frac.clamp(0.0, 1.0) * 200.0).max(8.0);
            return vec![div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(10.))
                .px(px(12.))
                .py(px(6.))
                .bg(rgb(ink.bar))
                .border_b_1()
                .border_color(rgb(ink.outline))
                .child(
                    div()
                        .flex()
                        .flex_1()
                        .items_center()
                        .gap(px(10.))
                        .overflow_hidden()
                        .child(
                            div()
                                .px(px(8.))
                                .py(px(2.))
                                .rounded_full()
                                .bg(rgb(if cancelling { ink.warn_bg } else { ink.selected }))
                                .border_1()
                                .border_color(rgb(if cancelling { ink.warn } else { ink.primary }))
                                .text_size(px(11.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(if cancelling { ink.warn } else { ink.on_selected }))
                                .whitespace_nowrap()
                                .child(if cancelling {
                                    "Cancelling…"
                                } else {
                                    "Analyzing…"
                                }),
                        )
                        .child(
                            div()
                                .flex_1()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_size(px(DESKTOP_LABEL))
                                .text_color(rgb(ink.on_surface))
                                .child(format!("{file_label} · {label}")),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_none()
                        .items_center()
                        .gap(px(8.))
                        .child(
                            div()
                                .w(px(200.))
                                .h(px(7.))
                                .rounded_full()
                                .bg(rgb(ink.outline))
                                .overflow_hidden()
                                .child(
                                    div()
                                        .w(px(width))
                                        .h(px(7.))
                                        .rounded_full()
                                        .bg(rgb(ink.primary)),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(DESKTOP_LABEL))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(rgb(ink.primary))
                                .child(format!("{:.0}%", frac * 100.0)),
                        )
                        .child(frame::compact_action(
                            "strip-cancel-analysis",
                            if cancelling { "Cancelling…" } else { "Cancel" },
                            ink,
                            cancelling,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("reverse.cancel_analysis");
                                cx.notify();
                            }),
                        )),
                )
                .into_any_element()];
        }
        let Some(banner) = self.analysis_done_banner.clone() else {
            return Vec::new();
        };
        vec![div()
            .flex()
            .items_center()
            .gap_2()
            .px(px(12.))
            .py(px(8.))
            .bg(rgb(ink.bar))
            .border_b_1()
            .border_color(rgb(ink.outline))
            .child(text_line(banner, ink))
            .child(button(
                "banner-dismiss",
                "Dismiss",
                ink,
                false,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.analysis_done_banner = None;
                    cx.notify();
                }),
            ))
            .child(button(
                "banner-overview",
                "Overview",
                ink,
                false,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.analysis_done_banner = None;
                    this.act("overview.show");
                    cx.notify();
                }),
            ))
            .into_any_element()]
    }

    fn status_bar(&self, ink: Ink) -> AnyElement {
        div()
            .flex()
            .items_center()
            .w_full()
            .h(px(28.))
            .px(px(12.))
            .bg(rgb(ink.status))
            .text_color(rgb(ink.status_ink))
            .text_size(px(12.))
            .border_t_1()
            .border_color(rgb(ink.outline))
            .child(SharedString::from(self.status_text()))
            .into_any_element()
    }
}

impl Render for Shell {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if let Some(target) = self.pending_focus.take() {
            match target {
                PendingFocus::Grok if self.grok_accepts_keys() => {
                    self.grok_focus.focus(window);
                }
                PendingFocus::Grok | PendingFocus::Shell => {
                    self.focus.focus(window);
                }
            }
        }
        let ink = self.ink();
        let bar = self.chrome_bar(ink, cx);
        let menu = self.menu_float(ink, cx);
        let gear = self.gear_float(ink, cx);
        let ctx_menu = self.conn_ctx_menu_float(ink, window, cx);
        let rev_ctx_menu = self.reverse_ctx_menu_float(ink, window, cx);
        let popup =
            menu.is_some() || gear.is_some() || ctx_menu.is_some() || rev_ctx_menu.is_some();
        let banner = self.analysis_strip(ink, cx);
        let kind = crate::gpui_layout::body(
            self.workspace_ready,
            self.program.is_some(),
            self.workspace.label(),
            self.palette_open,
            &self.tool,
        );
        let show_rail = self.workspace_ready
            || self.program.is_some()
            || matches!(
                kind,
                crate::gpui_layout::Body::CodeBrowser
                    | crate::gpui_layout::Body::Tool
                    | crate::gpui_layout::Body::Settings
                    | crate::gpui_layout::Body::Defend
                    | crate::gpui_layout::Body::Debug
                    | crate::gpui_layout::Body::Agent
            );
        let body = if show_rail {
            let rail = self.rail(ink, cx);
            let center = self.center(ink, window, cx);
            div()
                .flex()
                .flex_1()
                .w_full()
                .overflow_hidden()
                .child(rail)
                .child(center)
                .into_any_element()
        } else {
            self.center(ink, window, cx)
        };
        let status = self.status_bar(ink);
        div()
            .track_focus(&self.focus)
            .flex()
            .flex_col()
            .size_full()
            .relative()
            .bg(rgb(ink.surface))
            .text_color(rgb(ink.on_surface))
            .text_size(px(DESKTOP_BODY))
            .on_key_down(cx.listener(|this, ev: &KeyDownEvent, window, cx| {
                let key = ev.keystroke.key.as_str();
                let ctrl = ev.keystroke.modifiers.control || ev.keystroke.modifiers.platform;
                if ctrl && key == "k" {
                    this.conn_ctx_menu = None;
                    this.reverse_ctx_menu = None;
                    this.act("chrome.palette");
                    this.pending_focus = None;
                    this.focus.focus(window);
                    cx.notify();
                    return;
                }
                if key == "escape" {
                    let mut dismissed = true;
                    if this.conn_ctx_menu.is_some() || this.reverse_ctx_menu.is_some() {
                        this.conn_ctx_menu = None;
                        this.reverse_ctx_menu = None;
                    } else if !this.menu_open.is_empty() {
                        this.menu_open.clear();
                    } else if this.palette_open {
                        this.palette_open = false;
                        this.capture_line = false;
                    } else if this.gear_open {
                        this.gear_open = false;
                    } else if this.dialog.is_some() {
                        this.dialog = None;
                    } else if !this.tool.is_empty() {
                        this.tool.clear();
                        if this.program.is_some() {
                            this.workspace = Workspace::Reverse;
                        }
                    } else if this.capture_line {
                        this.capture_line = false;
                    } else {
                        dismissed = false;
                    }
                    if !dismissed
                        && this.workspace == Workspace::Agent
                        && this.tool.is_empty()
                        && this.grok_accepts_keys()
                    {
                        this.grok_focus.focus(window);
                        if this.handle_grok_key(&ev.keystroke, cx) {
                            cx.stop_propagation();
                        }
                    } else if dismissed
                        && this.workspace == Workspace::Agent
                        && this.tool.is_empty()
                        && this.grok_accepts_keys()
                    {
                        this.grok_focus.focus(window);
                    }
                    cx.notify();
                    return;
                }
                if this.dialog == Some(Dialog::Goto) {
                    if key == "backspace" {
                        this.goto_buf.pop();
                        cx.notify();
                        return;
                    }
                    if key == "enter" || key == "return" {
                        this.go_to_buf();
                        cx.notify();
                        return;
                    }
                    if let Some(ch) = &ev.keystroke.key_char {
                        for c in ch.chars() {
                            if c.is_ascii_hexdigit() {
                                this.goto_buf.push(c.to_ascii_lowercase());
                            }
                        }
                        cx.notify();
                        return;
                    }
                }
                if this.capture_line {
                    if key == "enter" || key == "return" {
                        this.submit_captured_line();
                        if this.quit_requested {
                            cx.quit();
                            return;
                        }
                        cx.notify();
                        return;
                    }
                    this.type_line(&ev.keystroke);
                    if this.workspace == Workspace::Defend
                        && this.network.active_tab == crate::network::NetworkPane::Connections
                    {
                        this.network.conn_filter_query = this.line.clone();
                    } else if this.workspace == Workspace::Reverse
                        && this.tool.is_empty()
                        && !this.palette_open
                        && this.dialog.is_none()
                    {
                        this.nav_filter = this.line.clone();
                    }
                    cx.notify();
                    return;
                }
                // Industry-standard single-key shortcuts inside Reverse when not typing
                if !ctrl
                    && !ev.keystroke.modifiers.alt
                    && this.workspace == Workspace::Reverse
                    && this.program.is_some()
                    && this.dialog.is_none()
                    && !this.palette_open
                    && this.tool.is_empty()
                {
                    match key {
                        "g" => {
                            this.act("nav.address");
                            cx.notify();
                        }
                        "l" => {
                            this.run_menu("listing.ctx.rename");
                            cx.notify();
                        }
                        "x" => {
                            this.act("search.direct_refs");
                            cx.notify();
                        }
                        _ => {}
                    }
                    return;
                }
                // Safety net: in full-screen Agent workspace with Grok running and no
                // overlay/input active, forward keys straight to Grok and lock focus.
                if this.workspace == Workspace::Agent
                    && this.tool.is_empty()
                    && this.grok_accepts_keys()
                {
                    this.grok_focus.focus(window);
                    if this.handle_grok_key(&ev.keystroke, cx) {
                        cx.stop_propagation();
                        cx.notify();
                    }
                }
            }))
            .child(bar)
            .children(banner)
            .child(body)
            .child(status)
            .when(popup, |this| {
                this.child(
                    div()
                        .id("popup-dismiss")
                        .absolute()
                        .top(px(DESKTOP_BAR_H))
                        .left(px(0.))
                        .size_full()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _: &gpui::MouseDownEvent, window, cx| {
                                this.menu_open.clear();
                                this.gear_open = false;
                                this.conn_ctx_menu = None;
                                this.reverse_ctx_menu = None;
                                if this.workspace == Workspace::Agent
                                    && this.tool.is_empty()
                                    && this.grok_accepts_keys()
                                {
                                    this.grok_focus.focus(window);
                                }
                                cx.notify();
                            }),
                        )
                        .on_mouse_down(
                            MouseButton::Right,
                            cx.listener(|this, _: &gpui::MouseDownEvent, window, cx| {
                                this.menu_open.clear();
                                this.gear_open = false;
                                this.conn_ctx_menu = None;
                                this.reverse_ctx_menu = None;
                                if this.workspace == Workspace::Agent
                                    && this.tool.is_empty()
                                    && this.grok_accepts_keys()
                                {
                                    this.grok_focus.focus(window);
                                }
                                cx.notify();
                            }),
                        ),
                )
            })
            .children(menu)
            .children(gear)
            .children(ctx_menu)
            .children(rev_ctx_menu)
    }
}

fn anchor_probe(key: &str, anchors: &Rc<RefCell<HashMap<String, f32>>>) -> AnyElement {
    let key = key.to_string();
    let anchors = anchors.clone();
    canvas(
        move |bounds, _, _| {
            if let Ok(mut map) = anchors.try_borrow_mut() {
                map.insert(key.clone(), f32::from(bounds.origin.x));
            }
        },
        |_, _, _, _| {},
    )
    .absolute()
    .left(px(0.))
    .top(px(0.))
    .into_any_element()
}

pub fn run() {
    Application::new().with_assets(marks::IconAssets).run(|cx: &mut App| {
        let bounds = Bounds::centered(None, size(px(1280.), px(800.)), cx);
        cx.on_window_closed(|cx| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    title: Some("Ghidrust".into()),
                    ..Default::default()
                }),
                window_min_size: Some(size(px(800.), px(560.))),
                ..Default::default()
            },
            |_, cx| cx.new(Shell::new),
        )
        .unwrap();
        cx.activate(true);
    });
}

fn button(
    id: impl Into<gpui::ElementId>,
    label: impl Into<SharedString>,
    ink: Ink,
    selected: bool,
    on_up: impl Fn(&MouseUpEvent, &mut Window, &mut App) + 'static,
) -> AnyElement {
    let fg = if selected { ink.on_selected } else { ink.on_surface };
    let mut row = div()
        .id(id)
        .flex()
        .items_center()
        .h(px(DESKTOP_MENU_ROW_H))
        .px(px(12.))
        .rounded(px(DESKTOP_RADIUS))
        .cursor(gpui::CursorStyle::PointingHand)
        .text_color(rgb(fg))
        .text_size(px(DESKTOP_BODY));
    if selected {
        row = row.bg(rgb(ink.selected));
    } else {
        row = row.hover(|style| style.bg(rgb(ink.hover)));
    }
    row.child(label.into())
        .on_mouse_up(MouseButton::Left, on_up)
        .into_any_element()
}

fn text_action(
    id: impl Into<gpui::ElementId>,
    label: impl Into<SharedString>,
    ink: Ink,
    emphasize: bool,
    on_up: impl Fn(&MouseUpEvent, &mut Window, &mut App) + 'static,
) -> AnyElement {
    div()
        .id(id)
        .flex()
        .items_center()
        .h(px(DESKTOP_LIST_ROW_H))
        .px(px(12.))
        .rounded(px(DESKTOP_RADIUS))
        .cursor(gpui::CursorStyle::PointingHand)
        .text_size(px(DESKTOP_BODY))
        .text_color(rgb(if emphasize { ink.primary } else { ink.variant }))
        .child(label.into())
        .on_mouse_up(MouseButton::Left, on_up)
        .into_any_element()
}

fn icon_button(
    id: impl Into<gpui::ElementId>,
    glyph: marks::Glyph,
    tip: &'static str,
    badge: Option<String>,
    ink: Ink,
    selected: bool,
    on_up: impl Fn(&MouseUpEvent, &mut Window, &mut App) + 'static,
) -> AnyElement {
    let color = if selected { ink.on_selected } else { ink.variant };
    let mut hit = div()
        .id(id)
        .relative()
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .w(px(DESKTOP_HIT))
        .h(px(DESKTOP_HIT))
        .rounded_full()
        .cursor(gpui::CursorStyle::PointingHand)
        .child(marks::glyph(glyph, color))
        .tooltip(hover_tip(tip, ink.inverse, ink.inverse_on))
        .on_mouse_up(MouseButton::Left, on_up);
    if selected {
        hit = hit.bg(rgb(ink.selected));
    } else {
        hit = hit.hover(|style| style.bg(rgb(ink.hover)));
    }
    if let Some(badge) = badge {
        hit = hit.child(
            div()
                .absolute()
                .top(px(0.))
                .right(px(0.))
                .h(px(15.))
                .min_w(px(15.))
                .px(px(3.))
                .rounded_full()
                .bg(rgb(ink.error))
                .text_color(rgb(ink.on_error))
                .text_size(px(9.))
                .flex()
                .items_center()
                .justify_center()
                .child(badge),
        );
    }
    hit.into_any_element()
}

fn hover_tip(
    label: &'static str,
    bg: u32,
    fg: u32,
) -> impl Fn(&mut Window, &mut App) -> AnyView + 'static {
    move |_, cx| {
        AnyView::from(cx.new(|_| HoverTip {
            label: label.into(),
            bg,
            fg,
        }))
    }
}

struct HoverTip {
    label: SharedString,
    bg: u32,
    fg: u32,
}

impl gpui::Render for HoverTip {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl gpui::IntoElement {
        div()
            .px(px(8.))
            .py(px(4.))
            .rounded(px(4.))
            .bg(rgb(self.bg))
            .text_color(rgb(self.fg))
            .text_size(px(DESKTOP_LABEL))
            .child(self.label.clone())
    }
}

fn dialog_card(
    title: &str,
    card_w: f32,
    pinned: Vec<AnyElement>,
    body: Vec<AnyElement>,
    actions: Vec<AnyElement>,
    ink: Ink,
) -> AnyElement {
    let mut card = div()
        .id("dialog-card")
        .flex()
        .flex_col()
        .w(px(card_w))
        .max_w_full()
        .max_h(px(700.))
        .overflow_hidden()
        .p(px(24.))
        .gap(px(DESKTOP_INSET))
        .rounded(px(DESKTOP_DIALOG_RADIUS))
        .bg(rgb(ink.high))
        .border_1()
        .border_color(rgb(ink.outline))
        .child(
            div()
                .flex_none()
                .w_full()
                .min_w_0()
                .text_size(px(DESKTOP_TITLE))
                .text_color(rgb(ink.on_surface))
                .child(title.to_string()),
        );
    if !pinned.is_empty() {
        card = card.child(
            div()
                .id("dialog-pinned")
                .flex()
                .flex_col()
                .flex_none()
                .w_full()
                .min_w_0()
                .gap(px(DESKTOP_SPACE))
                .children(pinned),
        );
    }
    if !body.is_empty() {
        card = card.child(
            div()
                .id("dialog-scroll")
                .flex()
                .flex_col()
                .flex_1()
                .w_full()
                .min_w_0()
                .min_h(px(0.))
                .overflow_y_scroll()
                .gap(px(DESKTOP_SPACE))
                .children(body),
        );
    }
    card = card.child(
        div()
            .flex()
            .flex_none()
            .flex_wrap()
            .w_full()
            .min_w_0()
            .justify_end()
            .gap(px(DESKTOP_SPACE))
            .children(actions),
    );
    div()
        .flex()
        .flex_1()
        .size_full()
        .items_center()
        .justify_center()
        .bg(rgb(ink.surface))
        .p(px(DESKTOP_INSET))
        .child(card)
        .into_any_element()
}

fn text_line(text: impl Into<SharedString>, ink: Ink) -> AnyElement {
    div()
        .flex()
        .items_center()
        .h(px(DESKTOP_MENU_ROW_H))
        .px(px(12.))
        .overflow_hidden()
        .whitespace_nowrap()
        .text_size(px(DESKTOP_BODY))
        .text_color(rgb(ink.on_surface))
        .child(text.into())
        .into_any_element()
}

/// 12px tracked label on surface-container, with an outline-variant divider.
fn section_head(label: &str, ink: Ink) -> AnyElement {
    div()
        .flex()
        .items_center()
        .w_full()
        .h(px(DESKTOP_MENU_ROW_H))
        .px(px(12.))
        .bg(rgb(ink.container))
        .border_b_1()
        .border_color(rgb(ink.outline))
        .child(tracked_label(label, ink))
        .into_any_element()
}

/// Letter-spacing for section labels. GPUI text has no tracking field, so each
/// glyph is its own run with a 1px gap.
fn tracked_label(label: &str, ink: Ink) -> AnyElement {
    let glyphs = label.chars().map(|ch| {
        div()
            .text_size(px(DESKTOP_LABEL))
            .font_weight(FontWeight::MEDIUM)
            .text_color(rgb(ink.variant))
            .child(ch.to_string())
            .into_any_element()
    });
    div()
        .flex()
        .items_center()
        .gap(px(1.))
        .children(glyphs)
        .into_any_element()
}

fn support(text: impl Into<SharedString>, ink: Ink) -> AnyElement {
    div()
        .flex()
        .items_center()
        .h(px(DESKTOP_MENU_ROW_H))
        .px(px(12.))
        .overflow_hidden()
        .whitespace_nowrap()
        .text_size(px(DESKTOP_BODY))
        .text_color(rgb(ink.variant))
        .child(text.into())
        .into_any_element()
}

fn mono_line(
    id: impl Into<gpui::ElementId>,
    text: impl Into<SharedString>,
    ink: Ink,
    hot: bool,
) -> AnyElement {
    let fg = if hot { ink.on_selected } else { ink.on_surface };
    let mut row = div()
        .id(id)
        .flex()
        .items_center()
        .h(px(22.))
        .px(px(12.))
        .font_family("Consolas")
        .whitespace_nowrap()
        .text_size(px(crate::gpui_layout::DESKTOP_CODE))
        .text_color(rgb(fg))
        .child(text.into());
    if hot {
        row = row.bg(rgb(ink.selected));
    }
    row.into_any_element()
}

fn scroll(id: &'static str, rows: Vec<AnyElement>) -> AnyElement {
    div()
        .id(id)
        .flex()
        .flex_col()
        .flex_1()
        .h_full()
        .w_full()
        .overflow_y_scroll()
        .children(rows)
        .into_any_element()
}

fn push_lines(rows: &mut Vec<AnyElement>, ink: Ink, lines: &[String], empty: &str) {
    if lines.is_empty() {
        rows.push(text_line(empty.to_string(), ink));
        return;
    }
    for line in lines {
        rows.push(text_line(line.clone(), ink));
    }
}

fn terminal_screen(session: &GrokTermSession) -> Vec<(String, bool)> {
    let grid = session.grid();
    let Ok(grid) = grid.lock() else {
        return vec![("terminal lock poisoned".into(), false)];
    };
    let cols = grid.cols().saturating_sub(1);
    let cursor = grid.cursor_row;
    (0..grid.rows())
        .map(|row| {
            let mut text = grid.text_in_range((0, row), (cols, row));
            if text.is_empty() {
                text.push(' ');
            }
            (text, grid.cursor_visible && row == cursor)
        })
        .collect()
}

fn pty_bytes(key: &gpui::Keystroke) -> Option<Vec<u8>> {
    let mods = key.modifiers;
    crate::grok_term::encode_gpui_key(
        key.key.as_str(),
        key.key_char.as_deref(),
        mods.control,
        mods.alt,
        mods.shift,
        mods.platform,
    )
}

fn dialog_name(dialog: Dialog) -> &'static str {
    match dialog {
        Dialog::Goto => "Goto",
        Dialog::Analyze => "Analyze",
        Dialog::Launch => "Launch",
        Dialog::Bookmark => "Bookmark",
        Dialog::Equate => "Equate",
        Dialog::Processor => "Processor",
        Dialog::Decode => "Decode",
        Dialog::Gpu => "Gpu",
        Dialog::ApplyType => "ApplyType",
    }
}

fn dialog_title(dialog: Dialog) -> &'static str {
    match dialog {
        Dialog::Gpu => "GPU Decompile",
        Dialog::ApplyType => "Apply Data Type",
        other => dialog_name(other),
    }
}

fn dialog_from(name: &str) -> Option<Dialog> {
    Some(match name {
        "Goto" => Dialog::Goto,
        "Analyze" => Dialog::Analyze,
        "Launch" => Dialog::Launch,
        "Bookmark" => Dialog::Bookmark,
        "Equate" => Dialog::Equate,
        "Processor" => Dialog::Processor,
        "Decode" => Dialog::Decode,
        "Gpu" => Dialog::Gpu,
        "ApplyType" => Dialog::ApplyType,
        _ => return None,
    })
}

fn workspace_from(name: &str) -> Workspace {
    match name {
        "Reverse" => Workspace::Reverse,
        "Defend" => Workspace::Defend,
        "Debug" => Workspace::Debug,
        "Agent" => Workspace::Agent,
        "Search" => Workspace::Search,
        "Settings" => Workspace::Settings,
        "Specialty" => Workspace::Specialty,
        _ => Workspace::Project,
    }
}

fn last_search_name(kind: LastSearch) -> &'static str {
    match kind {
        LastSearch::Memory => "memory",
        LastSearch::Text => "text",
        LastSearch::Scalars => "scalars",
        LastSearch::Insn => "insn",
    }
}

fn last_search_from(name: &str) -> Option<LastSearch> {
    Some(match name {
        "memory" => LastSearch::Memory,
        "text" => LastSearch::Text,
        "scalars" => LastSearch::Scalars,
        "insn" => LastSearch::Insn,
        _ => return None,
    })
}

fn pack_rgb(c: [u8; 3]) -> u32 {
    ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | (c[2] as u32)
}

fn mix_rgb(base: [u8; 3], tint: [u8; 3], t: f32) -> [u8; 3] {
    let ch = |i: usize| (base[i] as f32 + (tint[i] as f32 - base[i] as f32) * t).round() as u8;
    [ch(0), ch(1), ch(2)]
}

fn display_hex(text: &str) -> String {
    if text.is_empty() {
        "____".into()
    } else {
        format!("0x{text}")
    }
}

#[cfg(test)]
mod tests {
    use super::menu::COMMANDS;
    use crate::gpui_click::{perform, ClickState};

    #[test]
    fn every_palette_command_and_shell_button_has_real_handler() {
        let fixture = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/tiny_x64.pe");
        assert!(COMMANDS.len() >= 100);
        for (id, _label, _group) in COMMANDS {
            let mut empty = ClickState::default();
            perform(id, &mut empty);
            assert!(
                !empty.status.is_empty() && empty.status != *id,
                "Palette command {id} echoed raw ID on empty state: {:?}",
                empty.status
            );
            let mut loaded = ClickState::default();
            loaded.picked = Some(fixture.clone());
            perform("file.load", &mut loaded);
            loaded.picked = None;
            perform(id, &mut loaded);
            assert!(
                !loaded.status.is_empty() && loaded.status != *id,
                "Palette command {id} echoed raw ID on loaded program: {:?}",
                loaded.status
            );
        }

        // Settings gear items, rail buttons, Start buttons, Defend/Debug/Agent/Pane controls
        let shell_ids = [
            "start-open",
            "start-create",
            "start-appearance",
            "chrome.palette",
            "chrome.gear",
            "gear-appearance",
            "gear-plugins",
            "gear-layouts",
            "gear-preferences",
            "gear-help",
            "gear-about",
            "gear-exit",
            "rail-Reverse",
            "rail-Defend",
            "rail-Debug",
            "rail-Project",
            "rail-Agent",
            "decompile",
            "grok-start",
            "grok-stop",
            "grok-restart",
            "grok-install",
            "grok-rescan",
            "grok-probe",
            "console.clear",
            "ips-on",
            "ips-off",
            "aq-toggle",
            "aq-confirm",
            "aq-cancel",
            "quarantine-none",
            "tray-allow",
            "tray-always",
            "tray-quarantine",
            "refresh-conns",
            "refresh-ifaces",
            "cap-start",
            "cap-stop",
            "cap-flows",
            "net.capture.detect",
            "net.capture.pivots",
            "refresh-alerts",
            "net.rules.install_mini",
            "check-rules",
            "dig-use-program",
            "dig-host",
            "dig-pid",
            "dig-compile",
            "dig-exec",
            "net.dig.open_listing",
            "net.decompile_target",
            "net.inspect_target",
            "net.conn.decompile",
            "net.conn.decompile_peer",
            "net.conn.dig",
            "net.conn.attach",
            "conn-query",
            "conn-iface",
            "conn-listen",
            "conn-clear-filters",
            "dbg-mode",
            "dbg-refresh",
            "dbg-continue",
            "dbg-pause",
            "dbg-detach",
            "dbg-into",
            "dbg-over",
            "dbg-out",
            "dbg-read",
            "dbg-bp",
            "dbg-watch",
            "dbg-reg",
            "dbg-console",
            "dbg.modules.refresh",
            "dbg.regions.refresh",
            "dbg.threads.refresh",
            "dbg.registers.refresh",
            "dbg.stack.refresh",
            "dbg.bp.refresh",
            "dbg.watch.refresh_all",
            "dbg.console.clear",
            "window.providers",
            "window.dock.project",
            "window.dock.program",
            "window.dock.symbol",
            "window.dock.console",
            "window.center.overview",
            "window.center.listing",
            "window.center.decompiler",
            "window.center.datatypes",
            "window.debugger",
            "window.network",
            "window.plugins",
            "window.layouts",
            "bookmarks.add",
            "bookmarks.delete",
            "reverse.auto_analyze",
            "reverse.reanalyze",
            "reverse.cancel_analysis",
            "analysis.cancel",
            "search.cancel",
            "reverse.open_and_analyze",
            "reverse.open_and_configure",
            "reverse.open_and_gpu_decompile",
            "reverse.open_file",
            "gpu.load_and_batch",
            "analysis.dlg.gpu",
            "analysis.dlg.gpu_batch_after",
            "analysis.dlg.load_file",
            "gpu.dlg.analyze_first",
            "gpu.dlg.scope.all",
            "gpu.dlg.scope.current",
            "gpu.dlg.cap.all",
            "gpu.dlg.cap.100",
            "gpu.dlg.cap.500",
            "gpu.dlg.run",
            "reverse.tab.functions",
            "reverse.tab.strings",
            "reverse.tab.imports",
            "reverse.tab.sections",
            "reverse.nav_filter",
            "reverse.nav_filter_clear",
            "reverse.extract_strings",
            "decompile.full",
            "decompile.quick",
            "decompile.gpu",
            "decompile.refresh",
            "reverse.ctx.decompile",
            "reverse.ctx.decompile_full",
            "reverse.ctx.graph",
            "reverse.ctx.xrefs",
            "reverse.ctx.rename",
            "reverse.ctx.bookmark",
            "reverse.ctx.copy_va",
            "reverse.ctx.copy_insn",
        ];
        for id in shell_ids {
            let mut st = ClickState::default();
            perform(id, &mut st);
            assert!(
                !st.status.is_empty() && st.status != id,
                "Shell button {id} echoed raw ID: {:?}",
                st.status
            );
        }
    }

    #[test]
    fn pty_bytes_forwards_gpui_keystroke_space_and_terminal_chords() {
        let ks = |key: &str, key_char: Option<&str>, mods: gpui::Modifiers| gpui::Keystroke {
            modifiers: mods,
            key: key.to_string(),
            key_char: key_char.map(str::to_string),
        };
        assert_eq!(
            super::pty_bytes(&ks("space", None, gpui::Modifiers::default())),
            Some(vec![b' '])
        );
        assert_eq!(
            super::pty_bytes(&ks("space", None, gpui::Modifiers::control())),
            Some(vec![0x00])
        );
        assert_eq!(
            super::pty_bytes(&ks("space", None, gpui::Modifiers::alt())),
            Some(vec![0x1b, b' '])
        );
        assert_eq!(
            super::pty_bytes(&ks("enter", None, gpui::Modifiers::shift())),
            Some(b"\x1b\r".to_vec())
        );
        assert_eq!(
            super::pty_bytes(&ks("left", None, gpui::Modifiers::control())),
            Some(b"\x1b[1;5D".to_vec())
        );
        assert_eq!(
            super::pty_bytes(&ks("v", None, gpui::Modifiers::alt())),
            Some(b"\x1bv".to_vec())
        );
    }

    #[test]
    fn no_em_dashes_in_crates_rust_sources() {
        let crates_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
        fn visit(dir: &std::path::Path, offenders: &mut Vec<String>) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    visit(&path, offenders);
                } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                    if let Ok(content) = std::fs::read_to_string(&path) {
                        for (idx, line) in content.lines().enumerate() {
                            if line.contains('\u{2014}') {
                                offenders.push(format!("{}:{}", path.display(), idx + 1));
                            }
                        }
                    }
                }
            }
        }
        let mut offenders = Vec::new();
        visit(&crates_root, &mut offenders);
        assert!(
            offenders.is_empty(),
            "Found em dash (U+2014) in crates/**/*.rs: {:?}",
            offenders
        );
    }
}
