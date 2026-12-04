//! GPUI button actions without a window.
//! The shell calls [`perform`]. Tests call the same function.

use crate::agent_pane::install_grok_status;
use crate::checksum::report_for;
use crate::debugger::DebuggerState;
use crate::decrypt_ui::{bytes_at, DecryptPaneState};
use crate::gpui_actions::{
    create_project_dir, enable_ips, grok_blockers, open_project_dir, quarantine_click,
    remember_recent, save_blockers, search_memory_lines, search_text_lines, select_blockers,
};
use crate::graphs::{
    build_incoming_tree, build_outgoing_tree, callees_of, callers_of, data_xrefs_to,
    layout_function_graph, FunctionGraphLayout,
};
use crate::layouts::{self, SavedLayout};
use crate::listing::{
    detail_rows, save_decode_prefs, syntax_label, syntax_storage, DecodeUiOpts, WalkMode,
    SYNTAX_VARIANTS,
};
use crate::gpui_jobs::{PendingJobRequest, PostLoadAction, SearchJobKind};
use crate::gpui_panes::{
    decompile_with_engine, program_reverse_stats, DecompEngine, DecompRecord,
};
use crate::menu_actions::{
    address_table_hits, decompile_entry_for_va, listing_index_at_or_before, parse_address,
    processor_info, search_instruction_patterns, search_scalars, ListingSelection,
};
use crate::network::NetworkState;
use crate::scripts::run_catalog_tool;
use crate::nav::{NavHistory, NavLocation};
use crate::tray::{self, flyout_actions};
use ghidrust_core::process::{process_read, SessionMode};
use ghidrust_core::{
    bake, create_function, default_arch_mode, diff_programs, disassemble_range_ex_opts,
    list_artifacts, list_tree, load_path, magic, parse_c_source, recover_obfuscated_strings,
    scan_ascii_strings, scan_crypt_constants, scan_crypto_capabilities, xrefs_from, xrefs_to,
    AppearanceTheme, BakeOp, CommentKind, Instruction, MemoryBlock, Program, Project,
    RecoverStringsOpts, Syntax, TreeListOpts, BUILTIN_TYPES,
};
use ghidrust_net_schema::Confidence;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

/// State a GPUI click reads and writes. No window, no focus handle.
pub struct ClickState {
    pub status: String,
    pub workspace: String,
    pub dialog: Option<String>,
    pub line: String,
    pub hits: Vec<String>,
    pub listing_va: Option<u64>,
    pub program: Option<Arc<Program>>,
    pub project: Option<Project>,
    pub network: NetworkState,
    pub debugger: DebuggerState,
    pub grok_alive: bool,
    pub grok_note: String,
    pub grok_proceed: bool,
    pub dark: bool,
    pub appearance: String,
    pub last_search: Option<String>,
    pub search_case: bool,
    pub goto_buf: String,
    pub analyze_on: Vec<(String, bool)>,
    pub recipe: Vec<String>,
    pub decrypt: DecryptPaneState,
    pub picked: Option<PathBuf>,
    pub binary_path: Option<PathBuf>,
    pub workspace_ready: bool,
    pub recent: Vec<String>,
    pub selection: ListingSelection,
    pub undo_stack: Vec<ListingSelection>,
    pub redo_stack: Vec<ListingSelection>,
    pub decode: DecodeUiOpts,
    pub graph_boxes: Vec<(f32, f32, f32, f32, String)>,
    pub graph_edges: Vec<(usize, usize, String)>,
    pub decomp: Option<String>,
    pub pdb_path: Option<PathBuf>,
    pub analysis_active: bool,
    pub analysis_names: Vec<String>,
    pub analysis_index: usize,
    pub analysis_finished: usize,
    pub analysis_file: String,
    pub analysis_gpu: bool,
    pub analysis_gpu_batch_after: bool,
    #[cfg_attr(not(test), allow(dead_code))]
    pub analysis_elapsed_secs: f32,
    #[cfg_attr(not(test), allow(dead_code))]
    pub analysis_live_functions: usize,
    #[cfg_attr(not(test), allow(dead_code))]
    pub analysis_live_strings: usize,
    #[cfg_attr(not(test), allow(dead_code))]
    pub analysis_live_xrefs: usize,
    pub analysis_cancelling: bool,
    pub banner: Option<String>,
    pub defend_synced: bool,
    pub palette_open: bool,
    pub gear_open: bool,
    pub capture_line: bool,
    pub quit: bool,
    pub index: usize,
    /// Window clicks set this so live capture, installers, background jobs, and print can run.
    /// Tests leave it false.
    pub arm_os: bool,
    pub nav: NavHistory,
    /// Data Type Manager selection. Apply uses this name, not a typed-in type.
    pub selected_type: String,
    /// Bytes pane follows the listing cursor when set.
    pub bytes_follow: bool,
    /// Bytes pane address when Follow cursor is off.
    pub bytes_anchor: Option<u64>,
    /// Method lines stored by `il2cpp-meta`. The methods pane only reads this.
    pub il2cpp_methods: Vec<String>,
    pub editor: crate::scripts::TextEditorState,
    pub repl: crate::scripts::MacropadReplState,
    /// Search center showing one tool. Empty means the search list.
    pub tool: String,
    /// Active bottom dock tab ("grok" or "console").
    pub bottom_tab: String,
    /// Set when `console.clear` is clicked so the shell clears its console log.
    pub console_clear: bool,
    /// True after Auto Analysis completed (or saved analysis loaded) for the current program.
    pub analyzed: bool,
    /// Preferred decompiler engine (`Stage1` structured C by default, `Stage0` preview, or `Gpu`).
    pub decomp_engine: DecompEngine,
    /// Structured decompile metadata for the currently displayed function.
    pub decomp_record: Option<DecompRecord>,
    /// Per-function entry VA decompilation cache for instant function switching & badges.
    pub decompiled_cache: HashMap<u64, DecompRecord>,
    /// Active left navigator tab in Reverse ("functions", "strings", "imports", "sections").
    pub left_tab: String,
    /// Live filter text for the active Reverse left navigator tab.
    pub nav_filter: String,
    /// Cached GPU adapter probe info (`None` until probed so default init stays instant).
    pub gpu_backend: Option<ghidrust_decomp::GpuBackendInfo>,
    /// True while a background GPU batch decompile job is running.
    pub gpu_batch_active: bool,
    /// Completed function count for an active GPU batch job.
    #[cfg_attr(not(test), allow(dead_code))]
    pub gpu_batch_done: usize,
    /// Total discovered functions for an active GPU batch job.
    #[cfg_attr(not(test), allow(dead_code))]
    pub gpu_batch_total: usize,
    /// True while cooperative cancellation of GPU batch decompile is in flight.
    pub gpu_batch_cancelling: bool,
    /// Most recent completed GPU batch decompile report for the active program.
    pub gpu_batch_report: Option<ghidrust_decomp::GpuDecompileBatchReport>,
    /// Last `.gdecomp` export path written by `gpu.export`.
    pub gpu_export_path: Option<PathBuf>,
    /// Dialog::Gpu option: run Auto Analysis first when binary is not yet analyzed.
    pub gpu_analyze_first: bool,
    /// Dialog::Gpu scope: true = all discovered functions, false = current function only.
    pub gpu_scope_all: bool,
    /// Dialog::Gpu optional function limit (`None` = all discovered functions).
    pub gpu_batch_cap: Option<usize>,
    /// Background worker requests drained by `gpui_shell::Shell::put_click`.
    pub(crate) pending_jobs: Vec<PendingJobRequest>,
}

impl ClickState {
    pub(crate) fn program_mut(&mut self) -> Option<&mut Program> {
        self.program.as_mut().map(Arc::make_mut)
    }
}

impl Default for ClickState {
    fn default() -> Self {
        Self {
            status: String::new(),
            workspace: "Project".into(),
            dialog: None,
            line: String::new(),
            hits: Vec::new(),
            listing_va: None,
            program: None,
            project: None,
            network: NetworkState::default(),
            debugger: DebuggerState::default(),
            grok_alive: false,
            grok_note: String::new(),
            grok_proceed: false,
            dark: false,
            appearance: AppearanceTheme::Quiet.id().into(),
            last_search: None,
            search_case: true,
            goto_buf: String::new(),
            analyze_on: Vec::new(),
            recipe: Vec::new(),
            decrypt: DecryptPaneState::default(),
            picked: None,
            binary_path: None,
            workspace_ready: false,
            recent: Vec::new(),
            selection: ListingSelection::clear(),
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            decode: DecodeUiOpts::default(),
            graph_boxes: Vec::new(),
            graph_edges: Vec::new(),
            decomp: None,
            pdb_path: None,
            analysis_active: false,
            analysis_names: Vec::new(),
            analysis_index: 0,
            analysis_finished: 0,
            analysis_file: String::new(),
            analysis_gpu: false,
            analysis_gpu_batch_after: false,
            analysis_elapsed_secs: 0.0,
            analysis_live_functions: 0,
            analysis_live_strings: 0,
            analysis_live_xrefs: 0,
            analysis_cancelling: false,
            banner: None,
            defend_synced: false,
            palette_open: false,
            gear_open: false,
            capture_line: false,
            quit: false,
            index: 0,
            arm_os: false,
            nav: NavHistory::default(),
            selected_type: String::new(),
            bytes_follow: true,
            bytes_anchor: None,
            il2cpp_methods: Vec::new(),
            editor: crate::scripts::TextEditorState::default(),
            repl: crate::scripts::MacropadReplState::default(),
            tool: String::new(),
            bottom_tab: "grok".into(),
            console_clear: false,
            analyzed: false,
            decomp_engine: DecompEngine::Stage1,
            decomp_record: None,
            decompiled_cache: HashMap::new(),
            left_tab: "functions".into(),
            nav_filter: String::new(),
            gpu_backend: None,
            gpu_batch_active: false,
            gpu_batch_done: 0,
            gpu_batch_total: 0,
            gpu_batch_cancelling: false,
            gpu_batch_report: None,
            gpu_export_path: None,
            gpu_analyze_first: true,
            gpu_scope_all: true,
            gpu_batch_cap: None,
            pending_jobs: Vec::new(),
        }
    }
}

/// Open one Search tool. The Reverse center stays the listing and decompiler.
pub(crate) fn show_tool(st: &mut ClickState, tool: &str) {
    st.tool = tool.to_string();
    st.workspace = "Search".into();
    st.palette_open = false;
}

/// Every GPUI button id the shell dispatches. Ledger ids that are not in this
/// list still go through [`perform`] and set a status line.
#[allow(dead_code)]
pub const GPUI_ACTIONS: &[&str] = &[
    "start.open",
    "start.create",
    "start.recent",
    "start-appearance",
    "file.open_project",
    "file.new_project",
    "file.import",
    "file.load",
    "file.open",
    "file.save",
    "file.save_as",
    "file.export",
    "file.print",
    "file.load_pdb",
    "file.parse_c",
    "file.close",
    "file.exit",
    "project.file",
    "chrome.palette",
    "chrome.gear",
    "chrome.theme_toggle",
    "rail-Project",
    "rail-Reverse",
    "rail-Defend",
    "rail-Debug",
    "rail-Agent",
    "chrome.rail.project",
    "chrome.rail.reverse",
    "chrome.rail.defend",
    "chrome.rail.debug",
    "chrome.rail.agent",
    "search-memory",
    "search-text",
    "search-strings",
    "search-crypt",
    "search-recovered",
    "search-caps",
    "search-decrypt",
    "search-scalars",
    "search-tables",
    "search-insn",
    "search-match",
    "search-xrefs",
    "search-repeat",
    "search-results",
    "search-case",
    "search-hit",
    "search.memory",
    "search.text",
    "search.strings",
    "search.crypto_constants",
    "search.recovered_strings",
    "search.crypto_caps",
    "search.decrypt",
    "search.scalars",
    "search.addr_tables",
    "search.insn_patterns",
    "search.direct_refs",
    "search.match_insn",
    "search.repeat",
    "search.results",
    "edit.undo",
    "edit.redo",
    "edit.clear_selection",
    "select.clear",
    "select.all",
    "select.all_in_view",
    "select.complement",
    "select.bytes",
    "select.instructions",
    "select.data",
    "select.undefined",
    "select.function",
    "select.subroutine",
    "select.fwd_refs",
    "select.back_refs",
    "select.table",
    "tools.create_fn",
    "tools.vtable",
    "tools.diff",
    "tools.checksum",
    "graph.fn",
    "graph.call",
    "graph.trees",
    "graph.data",
    "graph-fn",
    "graph-call",
    "graph-in",
    "graph-out",
    "graph-data",
    "nav.address",
    "analysis.auto",
    "dbg.launch",
    "dbg.attach",
    "dbg.disconnect",
    "dbg.continue",
    "dbg.interrupt",
    "dbg.step_into",
    "dbg.step_over",
    "dbg.step_out",
    "dbg.breakpoint",
    "help.about",
    "help.contents",
    "chrome.gear.preferences",
    "window.layouts",
    "window.plugins",
    "gear-appearance",
    "gear-plugins",
    "gear-layouts",
    "gear-preferences",
    "gear-help",
    "gear-about",
    "gear-exit",
    "quiet",
    "classic_ghidrust",
    "modern",
    "future_console",
    "set-dark",
    "set-light",
    "set-neon",
    "set-amber",
    "layout-save",
    "layout-delete",
    "layout-restore",
    "help-log",
    "help-roadmap",
    "help-about",
    "settings-exit",
    "open-bookmark",
    "open-equate",
    "open-processor",
    "open-decode",
    "open-gpu",
    "open-apply-type",
    "dlg-goto",
    "dlg-analyze",
    "dlg-launch",
    "dlg-close",
    "hex-0",
    "hex-a",
    "hex-bs",
    "hex-go",
    "hex-entry",
    "analyze-run",
    "analysis.dlg.run",
    "analysis.dlg.cancel",
    "analysis.dlg.defaults",
    "analysis.dlg.all",
    "analysis.dlg.clear",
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
    "az-missing",
    "launch-pick",
    "launch-go",
    "bm-note",
    "bm-info",
    "bm-analysis",
    "bm-error",
    "bm-warning",
    "equate-apply",
    "type-apply",
    "dec-skip",
    "dec-detail",
    "dec-unsigned",
    "dec-branch",
    "dec-lit-clear",
    "Bounded",
    "Flow",
    "Linear",
    "dec-apply",
    "listing-syntax",
    "listing-detail",
    "listing-skipdata",
    "listing-apply",
    "listing-mnem",
    "decompile",
    "gpu-run",
    "stage0",
    "stage1",
    "ips-on",
    "ips-off",
    "aq-off",
    "aq-toggle",
    "aq-confirm",
    "aq-cancel",
    "quarantine-none",
    "quarantine",
    "restore",
    "Connections",
    "Capture",
    "Alerts",
    "Rules",
    "Dig",
    "conn-pid",
    "conn-path",
    "conn-proto",
    "conn-listen",
    "cap-filter",
    "dig-host",
    "dig-pid",
    "block-peer",
    "block-program",
    "tray-allow",
    "tray-always",
    "tray-quarantine",
    "refresh-conns",
    "conn-select",
    "refresh-ifaces",
    "iface-select",
    "cap-start",
    "cap-stop",
    "cap-flows",
    "refresh-alerts",
    "check-rules",
    "dig-use-program",
    "dig-compile",
    "dig-exec",
    "dbg-mode",
    "dbg-refresh",
    "dbg-detach",
    "dbg-continue",
    "dbg-pause",
    "dbg-into",
    "dbg-over",
    "dbg-out",
    "Targets",
    "Modules",
    "Memory Bytes",
    "Regions",
    "Breakpoints",
    "Watches",
    "Threads",
    "Registers",
    "Stack",
    "Console",
    "dbg-read",
    "dbg-watch",
    "dbg-console",
    "dbg-bp",
    "dbg-reg",
    "dbg-launch-args",
    "dbg-launch-cwd",
    "dbg-attach",
    "grok-start",
    "grok-stop",
    "grok-restart",
    "grok-install",
    "grok-rescan",
    "grok-probe",
    "grok-copy",
    "term-row",
    "il2cpp-stubs",
    "il2cpp-icalls",
    "il2cpp-touch",
    "unity-inv",
    "install-scan",
    "fs-list",
    "artifacts",
    "checksum",
    "il2cpp-meta",
    "unity-grid",
    "script-run",
    "dec-key",
    "dec-iv",
    "dec-nonce",
    "dec-mode",
    "preset-xor_key",
    "preset-rc4",
    "preset-aes_cbc",
    "preset-des",
    "preset-chacha",
    "op-reverse",
    "op-gunzip",
    "op-inflate",
    "op-utf16le",
    "recipe-line",
    "recipe-clear",
    "recipe-bake",
    "banner-dismiss",
    "banner-overview",
    "chrome.banner.dismiss",
    "chrome.banner.overview",
    "fn-focus",
    "chrome.nav.memory_map",
    "chrome.nav.symbol_table",
    "memmap.add",
    "memmap.delete",
    "memmap.r",
    "memmap.w",
    "memmap.x",
    "memmap.goto",
    "sym-filter",
    "overview.show",
    "dtm.show",
    "dtm.apply",
    "bookmarks.add",
    "pane.pane_program_tree_win",
    "pane.pane_symbol_tree_win",
    "pane.pane_entropy",
    "pane.pane_relocations",
    "pane.pane_fn_tags",
    "pane.pane_defined_strings",
    "pane.pane_defined_data",
    "pane.pane_bytes",
    "pane.pane_equates",
    "pane.pane_external_programs",
    "pane.pane_dtpreview",
    "pane.pane_comments",
    "pane.pane_register_manager",
    "pane.pane_text_editor",
    "pane.pane_python",
    "pane.pane_script_manager",
    "pane.pane_il2cpp_methods",
    "bytes.follow",
    "tags.add",
    "tags.remove",
    "tags.delete",
    "reg.set_value",
    "text.new",
    "repl.run",
    "script.run",
    "listing.ctx.rename",
    "listing.ctx.signature",
    "reverse.auto_analyze",
    "reverse.reanalyze",
    "reverse.cancel_analysis",
    "analysis.cancel",
    "search.cancel",
    "reverse.open_and_analyze",
    "reverse.open_and_configure",
    "reverse.open_and_gpu_decompile",
    "reverse.open_file",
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
    "reverse.decomp.stage1",
    "reverse.decomp.stage0",
    "reverse.decomp.gpu",
    "reverse.decomp.gpu_panel",
    "reverse.decomp.gpu_batch",
    "gpu.panel",
    "gpu.batch",
    "gpu.load_and_batch",
    "gpu.batch.cancel",
    "gpu.probe",
    "gpu.export",
    "reverse.ctx.decompile",
    "reverse.ctx.decompile_full",
    "reverse.ctx.graph",
    "reverse.ctx.xrefs",
    "reverse.ctx.rename",
    "reverse.ctx.bookmark",
    "reverse.ctx.copy_va",
    "reverse.ctx.copy_insn",
];

pub fn perform(id: &str, st: &mut ClickState) {
    let id = canonical(id);
    if crate::gpui_panes::handle(id, st) {
        return;
    }
    if let Some(label) = id.strip_prefix("rail-") {
        focus_workspace(st, label);
        return;
    }
    if let Some(menu) = id.strip_prefix("chrome.menu.") {
        let (prefix, label) = match menu {
            "file" => ("file.", "File"),
            "edit" => ("edit.", "Edit"),
            "analysis" => ("analysis.", "Analysis"),
            "navigation" => ("nav.", "Navigation"),
            "search" => ("search.", "Search"),
            "select" => ("select.", "Select"),
            "tools" => ("tools.", "Tools"),
            "graph" => ("graph.", "Graph"),
            "window" => ("window.", "Window"),
            "debugger" => ("dbg.", "Debug"),
            "network" => ("net.", "Defend"),
            "help" => {
                gear_page(st, "Help");
                return;
            }
            _ => ("", menu),
        };
        st.line = prefix.into();
        st.palette_open = true;
        st.dialog = None;
        st.capture_line = true;
        say(st, label);
        return;
    }
    if let Some(rest) = id.strip_prefix("hex-") {
        hex_key(st, rest);
        return;
    }
    if let Some(name) = id.strip_prefix("az-") {
        toggle_analyzer(st, name);
        return;
    }
    if let Some(preset) = id.strip_prefix("preset-") {
        bake_cipher(st, preset);
        return;
    }
    if let Some(op) = id.strip_prefix("op-") {
        st.recipe.push(op.to_string());
        say(st, format!("Added {op}"));
        return;
    }
    if let Some(name) = id.strip_prefix("script-") {
        run_script(st, name);
        return;
    }
    if let Some(rest) = id.strip_prefix("memmap-") {
        memory_map_indexed(st, rest);
        return;
    }
    if let Some(rest) = id.strip_prefix("sym-go-") {
        let va_token = rest.split('-').next().unwrap_or(rest);
        symbol_jump_hex(st, va_token);
        return;
    }
    if let Some(rest) = id.strip_prefix("bm-go-") {
        symbol_jump_hex(st, rest);
        return;
    }
    if let Some(rest) = id.strip_prefix("bm-del-") {
        delete_bookmark_id(st, rest);
        return;
    }
    if let Some(rest) = id.strip_prefix("dtm-sel-") {
        match rest.parse::<usize>() {
            Ok(idx) => dtm_select_index(st, idx),
            Err(_) => say(st, "type name is empty"),
        }
        return;
    }
    if let Some(rest) = id.strip_prefix("gpu-jump-") {
        gpu_jump_hex(st, rest);
        return;
    }
    match id {
        "start.open" | "file.open_project" | "start.recent" | "startup.open" => open_project(st),
        "start.create" | "file.new_project" | "startup.create" => create_project(st),
        "start-appearance" | "chrome.theme_toggle" => {
            st.dark = !st.dark;
            say(st, if st.dark { "Theme Dark" } else { "Theme Light" });
        }
        "file.import" => import_file(st),
        "file.add_to_program" | "file.batch_import" => import_paths(st),
        "file.load" | "file.open" => open_binary(st),
        "file.save" => save_analysis(st),
        "file.save_as" => save_analysis_as(st),
        "file.export" => export_listing(st),
        "file.print" => print_listing(st),
        "file.load_pdb" => load_pdb(st),
        "file.parse_c" => parse_c(st),
        "file.close" => close_program(st),
        "file.exit" | "settings-exit" | "gear-exit" => {
            st.quit = true;
            say(st, "Exit");
        }
        "project.file" | "project.open" => load_tree_file(st),
        "project.analyze" => open_dialog(st, "Analyze"),
        "chrome.palette" => {
            st.palette_open = true;
            st.dialog = None;
            st.capture_line = true;
            say(st, "Search");
        }
        "chrome.gear" => {
            st.gear_open = !st.gear_open;
            st.palette_open = false;
            say(st, if st.gear_open { "Settings" } else { "Settings closed" });
        }
        "chrome.rail.project" | "window.dock.project" | "pane.pane_project_tree_win" => {
            focus_workspace(st, "Project")
        }
        "chrome.rail.reverse" => focus_workspace(st, "Reverse"),
        "chrome.rail.defend" => focus_workspace(st, "Defend"),
        "chrome.rail.debug" => focus_workspace(st, "Debug"),
        "chrome.rail.agent" | "pane.pane_agent_console" | "chrome.bottom.grok" => {
            st.bottom_tab = "grok".into();
            focus_workspace(st, "Agent");
        }
        "window.dock.console" | "pane.pane_console_win" | "chrome.bottom.console" => {
            st.bottom_tab = "console".into();
            st.tool.clear();
            st.palette_open = false;
            st.dialog = None;
            if st.program.is_some() {
                st.workspace = "Reverse".into();
            } else {
                st.workspace = "Agent".into();
            }
            say(st, "Console");
        }
        "console.clear" => {
            st.console_clear = true;
            say(st, "Console cleared");
        }
        "window.center.listing" | "pane.pane_listing_win" | "pane.pane_disasm_view" => {
            if no_program(st) {
                return;
            }
            st.tool.clear();
            st.palette_open = false;
            st.dialog = None;
            st.workspace = "Reverse".into();
            say(st, "Listing");
        }
        "window.center.decompiler" | "pane.pane_decompile_win" => {
            if no_program(st) {
                return;
            }
            st.tool.clear();
            st.palette_open = false;
            st.dialog = None;
            st.workspace = "Reverse".into();
            decompile_forced(st, st.decomp_engine);
        }
        "window.providers" => {
            show_tool(st, "providers");
            say(st, "Providers");
        }
        "pane.pane_checksum" => checksum(st),
        "pane.pane_crypto_constants" | "listing.ctx.constants" => search_crypt(st),
        "pane.pane_crypto_capabilities" => search_caps(st),
        "pane.pane_recovered_strings" | "listing.ctx.strings" => search_recovered(st),
        "pane.pane_decrypt" | "listing.ctx.decrypt" | "listing.ctx.recipe" => search_decrypt(st),
        "pane.pane_fn_graph" => function_graph(st),
        "pane.pane_fn_call_graph" => call_graph(st),
        "pane.pane_fn_call_trees" => call_tree(st, true),
        "pane.pane_functions" => symbol_table_list(st),
        "pane.pane_memory_map" => memory_map_list(st),
        "pane.pane_symbol_table" => symbol_table_list(st),
        "pane.pane_symbol_refs" | "listing.ctx.refs" => search_xrefs(st),
        "pane.pane_il2cpp_metadata" => {
            if st.picked.is_some() {
                il2cpp_meta(st);
            } else {
                show_tool(st, "specialty");
                say(st, "IL2CPP Metadata - pick global-metadata.dat");
            }
        }
        "pane.pane_il2cpp_icalls" => il2cpp_icalls(st),
        "pane.pane_il2cpp_stubs" => il2cpp_stubs(st),
        "pane.pane_il2cpp_touch_map" => il2cpp_touch(st),
        "pane.pane_unity_inventory" => unity_inventory(st),
        "pane.pane_install_inventory" => install_scan(st, false),
        "pane.pane_fs_browser" => install_scan(st, true),
        "pane.pane_analysis_artifacts" => run_artifacts_action(st),
        "listing.ctx.comment" => open_dialog(st, "Bookmark"),
        "listing.ctx.retype" | "listing.ctx.chooser" => open_dialog(st, "ApplyType"),
        "listing.ctx.equate" => open_dialog(st, "Equate"),
        "search-memory" | "search.memory" => search_memory(st),
        "search-text" | "search.text" => search_text(st),
        "search-strings" | "search.strings" => search_strings(st),
        "search-crypt" | "search.crypto_constants" => search_crypt(st),
        "search-recovered" | "search.recovered_strings" => search_recovered(st),
        "search-caps" | "search.crypto_caps" => search_caps(st),
        "search-decrypt" | "search.decrypt" => search_decrypt(st),
        "search-scalars" | "search.scalars" => search_scalars_action(st),
        "search-tables" | "search.addr_tables" => search_tables(st),
        "search-insn" | "search-match" | "search.insn_patterns" | "search.match_insn"
        | "tools.bit_patterns" => search_insn(st),
        "search-xrefs" | "search.direct_refs" => search_xrefs(st),
        "search-repeat" | "search.repeat" => repeat_search(st),
        "search-results" | "search.results" => {
            if st.program.is_some() || !st.hits.is_empty() {
                show_tool(st, "search");
            }
            say(st, format!("Search results: {} hit(s)", st.hits.len()));
        }
        "search-case" => {
            st.search_case = !st.search_case;
            say(
                st,
                if st.search_case {
                    "Case insensitive"
                } else {
                    "Case sensitive"
                },
            );
        }
        "search-hit" | "fn-focus" => focus_hit(st),
        "edit.undo" => undo(st),
        "edit.redo" => redo(st),
        "edit.clear_selection" | "select.clear" => {
            push_sel(st);
            st.selection = ListingSelection::clear();
            say(st, "Selection cleared");
        }
        "select.all" | "select.all_in_view" => select_all(st),
        "select.complement" => {
            if st.selection.is_empty() {
                select_all(st);
            } else {
                push_sel(st);
                st.selection = ListingSelection::clear();
                say(st, "Selection cleared");
            }
        }
        "select.bytes" => select_focus(st, "bytes"),
        "select.instructions" => select_focus(st, "instruction"),
        "select.data" => select_focus(st, "data"),
        "select.undefined" => select_focus(st, "undefined data"),
        "select.function" => select_focus(st, "function"),
        "select.subroutine" => select_focus(st, "subroutine"),
        "select.fwd_refs" => select_xrefs(st, true),
        "select.back_refs" => select_xrefs(st, false),
        "select.table" => table_from_selection(st),
        "tools.create_fn" => create_fn(st),
        "tools.vtable" => vtable_probe(st),
        "tools.diff" | "tools.compare" => diff_program(st),
        "tools.processor" | "tools.manual" | "open-processor" => open_dialog(st, "Processor"),
        "tools.decode" | "edit.program_options" | "open-decode" => open_dialog(st, "Decode"),
        "tools.insn_table" => instruction_table(st),
        "tools.benchmarks" => benchmarks(st),
        "tools.checksum" | "checksum" => checksum(st),
        "graph.fn" | "graph-fn" | "graph.block" | "graph.code" => function_graph(st),
        "graph.call" | "graph-call" | "graph.calls" => call_graph(st),
        "graph.trees" | "graph-in" => call_tree(st, true),
        "graph-out" => call_tree(st, false),
        "graph.data" | "graph-data" => data_refs(st),
        "nav.address" | "dlg-goto" | "chrome.nav.goto" => open_dialog(st, "Goto"),
        "nav.entry" | "hex-entry" => goto_entry(st),
        "nav.back" | "chrome.nav.back" => nav_step(st, true),
        "nav.forward" | "chrome.nav.forward" => nav_step(st, false),
        "nav.next_fn" => nav_function(st, true),
        "nav.prev_fn" => nav_function(st, false),
        "nav.next_data" => nav_listing(st, false),
        "nav.next_undef" => nav_listing(st, true),
        "nav.next_bookmark" => nav_bookmark(st, true),
        "nav.prev_bookmark" => nav_bookmark(st, false),
        "chrome.nav.functions" => focus_workspace(st, "Reverse"),
        "chrome.nav.bookmarks" | "pane.pane_bookmarks" => show_bookmarks(st),
        "bookmarks.add" | "bookmarks.add_cursor" => bookmarks_add(st),
        "bookmarks.delete" => bookmarks_delete_cursor(st),
        "overview.show" | "window.center.overview" | "pane.pane_overview_win" => show_overview(st),
        "dtm.show" | "window.center.datatypes" | "pane.pane_dtm_win" => show_types(st),
        "dtm.apply" | "dtm.apply_cursor" => dtm_apply(st),
        "chrome.nav.memory_map" => memory_map_list(st),
        "chrome.nav.symbol_table" | "sym-filter" => symbol_table_list(st),
        "memmap.add" => memory_map_add(st),
        "memmap.delete" => memory_map_delete(st, st.index),
        "memmap.r" => memory_map_toggle(st, st.index, 'R'),
        "memmap.w" => memory_map_toggle(st, st.index, 'W'),
        "memmap.x" => memory_map_toggle(st, st.index, 'X'),
        "memmap.goto" => memory_map_goto(st, st.index),
        "analysis.auto" | "dlg-analyze" | "analysis.run_selected" | "analysis.analyze_all"
        | "analysis.one_shot" => open_dialog(st, "Analyze"),
        "dbg.launch" | "dlg-launch" => open_dialog(st, "Launch"),
        "dlg-close" | "analysis.dlg.cancel" => {
            st.dialog = None;
            say(st, "Closed");
        }
        "hex-go" => go_to_buf(st),
        "chrome.nav.bookmark" | "open-bookmark" => open_dialog(st, "Bookmark"),
        "analyze-run" | "analysis.dlg.run" => run_analyze(st),
        "analysis.dlg.defaults" => {
            select_default_analyzers(st);
            say(st, "Default analyzers selected");
        }
        "analysis.dlg.all" => {
            fill_analyzers(st, true);
            say(st, "All analyzers selected");
        }
        "analysis.dlg.clear" => {
            fill_analyzers(st, false);
            say(st, "Analyzers cleared");
        }
        "analysis.dlg.gpu" => {
            st.analysis_gpu = !st.analysis_gpu;
            say(
                st,
                if st.analysis_gpu {
                    "GPU acceleration for analyzers: on"
                } else {
                    "GPU acceleration for analyzers: off"
                },
            );
        }
        "analysis.dlg.gpu_batch_after" => {
            st.analysis_gpu_batch_after = !st.analysis_gpu_batch_after;
            say(
                st,
                if st.analysis_gpu_batch_after {
                    "Run GPU Batch Decompile after analysis: on"
                } else {
                    "Run GPU Batch Decompile after analysis: off"
                },
            );
        }
        "analysis.dlg.load_file" => {
            open_project_file_reverse(st, PostLoadAction::OpenAnalyzeDialog)
        }
        "launch-pick" => {
            match st.picked.clone() {
                Some(path) => {
                    st.debugger.launch_image = path.display().to_string();
                    say(st, format!("Launch image {}", st.debugger.launch_image));
                }
                None => say(st, "Launch image cancelled"),
            }
        }
        "launch-go" => launch_go(st),
        "bm-note" => add_bookmark(st, CommentKind::Plate, "Note"),
        "bm-info" => add_bookmark(st, CommentKind::Pre, "Info"),
        "bm-analysis" => add_bookmark(st, CommentKind::Post, "Analysis"),
        "bm-error" => add_bookmark(st, CommentKind::Eol, "Error"),
        "bm-warning" => add_bookmark(st, CommentKind::Repeatable, "Warning"),
        "equate-apply" => apply_equate(st),
        "type-apply" => apply_type(st),
        "open-equate" => open_dialog(st, "Equate"),
        "open-gpu" | "analysis.gpu_decompile" | "reverse.decomp.gpu_panel" | "gpu.panel" => {
            open_gpu_panel(st)
        }
        "open-apply-type" => open_dialog(st, "ApplyType"),
        "quiet" | "classic_ghidrust" | "modern" | "future_console" => {
            st.appearance = id.to_string();
            let theme = AppearanceTheme::from_id(id);
            say(st, format!("Appearance {}", theme.display_name()));
        }
        "set-dark" => {
            st.dark = true;
            say(st, "Theme Dark");
        }
        "set-light" => {
            st.dark = false;
            say(st, "Theme Light");
        }
        "set-neon" => {
            st.appearance = AppearanceTheme::FutureConsole.id().into();
            st.dark = true;
            say(st, "Theme Neon");
        }
        "set-amber" => {
            st.appearance = AppearanceTheme::FutureConsole.id().into();
            st.dark = false;
            say(st, "Theme Amber");
        }
        "gear-appearance" | "file.configure" => gear_page(st, "Appearance"),
        "gear-plugins" | "window.plugins" | "edit.plugin_path" => gear_page(st, "Plugins"),
        "gear-layouts" | "window.layouts" | "chrome.gear.layouts" => gear_page(st, "Layouts"),
        "gear-preferences" | "chrome.gear.preferences" | "help.prefs" | "edit.tool_options"
        | "edit.key_bindings" => gear_page(st, "Preferences"),
        "gear-help" | "help.contents" | "help.on" | "help.api" => gear_page(st, "Help"),
        "gear-about" | "help.about" | "help-about" | "chrome.gear.about" => {
            show_about(st);
            st.tool.clear();
            st.workspace = "Settings".into();
        }
        "layout-save" => save_layout(st),
        "layout-delete" => {
            let name = st.line.trim().to_string();
            match layouts::delete_layout(&name) {
                Ok(()) => say(st, format!("Deleted layout {name}")),
                Err(e) => say(st, format!("error: {e}")),
            }
        }
        "layout-restore" => restore_layout(st),
        "help-log" | "help.log" => {
            st.hits = vec![st.status.clone(), st.grok_note.clone()];
            gear_page(st, "Help");
            say(st, "Show log");
        }
        "help-roadmap" | "help.roadmap" => say(st, "See local development notes under dev/"),
        "listing-syntax" => cycle_syntax(st),
        "listing-detail" => {
            st.decode.detail = !st.decode.detail;
            if st.decode.detail {
                detail_status(st);
            } else {
                say(st, "Detail off");
            }
        }
        "listing-skipdata" => {
            st.decode.skipdata = !st.decode.skipdata;
            say(
                st,
                if st.decode.skipdata {
                    "Skipdata on"
                } else {
                    "Skipdata off"
                },
            );
        }
        "listing-apply" | "dec-apply" => apply_decode(st),
        "listing-mnem" => add_mnemonic(st),
        "dec-skip" => {
            st.decode.skip_bad = !st.decode.skip_bad;
            say(st, format!("skip_bad {}", st.decode.skip_bad));
        }
        "dec-detail" => {
            st.decode.detail_real = !st.decode.detail_real;
            say(st, format!("detail_real {}", st.decode.detail_real));
        }
        "dec-unsigned" => {
            st.decode.unsigned_imm = !st.decode.unsigned_imm;
            say(st, format!("unsigned {}", st.decode.unsigned_imm));
        }
        "dec-branch" => {
            st.decode.only_offset_branch = !st.decode.only_offset_branch;
            say(st, format!("offset branch {}", st.decode.only_offset_branch));
        }
        "dec-lit-clear" => {
            st.decode.litbase = None;
            say(st, "litbase cleared");
        }
        "Bounded" | "Flow" | "Linear" => {
            st.decode.walk_mode = match id {
                "Flow" => WalkMode::Flow,
                "Linear" => WalkMode::Linear,
                _ => WalkMode::Bounded,
            };
            say(st, format!("Walk {}", st.decode.walk_mode.label()));
        }
        "decompile" | "decompile.full" | "reverse.decomp.stage1" => {
            decompile_forced(st, DecompEngine::Stage1)
        }
        "decompile.quick" | "stage0" | "reverse.decomp.stage0" => {
            decompile_forced(st, DecompEngine::Stage0)
        }
        "decompile.gpu" | "reverse.decomp.gpu" | "gpu-run" => gpu_decompile(st),
        "gpu.batch" | "gpu-batch" | "analysis.gpu_batch" | "reverse.decomp.gpu_batch" => {
            gpu_batch_decompile_capped(st, st.gpu_batch_cap)
        }
        "gpu.dlg.analyze_first" => {
            st.gpu_analyze_first = !st.gpu_analyze_first;
            say(
                st,
                if st.gpu_analyze_first {
                    "Run Auto Analysis first before GPU Decompile: on"
                } else {
                    "Run Auto Analysis first before GPU Decompile: off"
                },
            );
        }
        "gpu.dlg.scope.all" => {
            st.gpu_scope_all = true;
            say(st, "GPU Decompile scope: all discovered functions");
        }
        "gpu.dlg.scope.current" => {
            st.gpu_scope_all = false;
            say(st, "GPU Decompile scope: current function only");
        }
        "gpu.dlg.cap.all" => {
            st.gpu_batch_cap = None;
            say(st, "GPU batch limit: all discovered functions");
        }
        "gpu.dlg.cap.100" => {
            st.gpu_batch_cap = Some(100);
            say(st, "GPU batch limit: first 100 functions");
        }
        "gpu.dlg.cap.500" => {
            st.gpu_batch_cap = Some(500);
            say(st, "GPU batch limit: first 500 functions");
        }
        "gpu.dlg.run" => gpu_dialog_run(st),
        "gpu.load_and_batch" | "reverse.open_and_gpu_decompile" => {
            open_project_file_reverse(st, PostLoadAction::GpuBatchDecompile)
        }
        "gpu.batch.cancel" | "gpu-batch-cancel" => gpu_batch_cancel(st),
        "gpu.probe" | "gpu-probe" => gpu_probe_now(st),
        "gpu.export" | "gpu-export" => gpu_export_gdecomp(st),
        "decompile.refresh" => {
            let eng = st.decomp_engine;
            decompile_forced(st, eng);
        }
        "stage1" => decompile_forced(st, DecompEngine::Stage1),
        "reverse.auto_analyze" | "reverse.reanalyze" => auto_analyze_now(st),
        "reverse.cancel_analysis" | "analysis.cancel" => cancel_analysis(st),
        "search.cancel" => {
            st.pending_jobs.push(PendingJobRequest::CancelSearch);
            say(st, "Search cancelled");
        }
        "reverse.open_and_analyze" => {
            open_project_file_reverse(st, PostLoadAction::AutoAnalyze)
        }
        "reverse.open_and_configure" => {
            open_project_file_reverse(st, PostLoadAction::OpenAnalyzeDialog)
        }
        "reverse.open_file" => open_project_file_reverse(st, PostLoadAction::None),
        "reverse.tab.functions" => switch_left_tab(st, "functions", "Functions"),
        "reverse.tab.strings" => switch_left_tab(st, "strings", "Strings"),
        "reverse.tab.imports" => switch_left_tab(st, "imports", "Imports"),
        "reverse.tab.sections" => switch_left_tab(st, "sections", "Sections"),
        "reverse.nav_filter" => {
            st.nav_filter = st.line.trim().to_string();
            say(
                st,
                if st.nav_filter.is_empty() {
                    "Navigator filter cleared".into()
                } else {
                    format!("Filtered navigator: {}", st.nav_filter)
                },
            );
        }
        "reverse.nav_filter_clear" => {
            st.nav_filter.clear();
            st.line.clear();
            say(st, "Navigator filter cleared");
        }
        "reverse.extract_strings" => extract_strings_now(st),
        "reverse.ctx.decompile" => reverse_ctx_action(st, "decompile"),
        "reverse.ctx.decompile_full" => reverse_ctx_action(st, "decompile_full"),
        "reverse.ctx.graph" => reverse_ctx_action(st, "graph"),
        "reverse.ctx.xrefs" => reverse_ctx_action(st, "xrefs"),
        "reverse.ctx.rename" => reverse_ctx_action(st, "rename"),
        "reverse.ctx.bookmark" => reverse_ctx_action(st, "bookmark"),
        "reverse.ctx.copy_va" => reverse_ctx_action(st, "copy_va"),
        "reverse.ctx.copy_insn" => reverse_ctx_action(st, "copy_insn"),
        "ips-on" => {
            let status = enable_ips(&mut st.network);
            st.network.last_error = status.contains("privilege").then(|| status.clone());
            st.network.status = status.clone();
            say(st, status);
        }
        "ips-off" => match st.network.set_ips_policy(false) {
            Ok(()) => {
                let status = crate::network::ips_toggle_reason(st.network.ips_elevated).to_string();
                st.network.status = status.clone();
                say(st, status);
            }
            Err(e) => {
                st.network.last_error = Some(e.clone());
                say(st, e);
            }
        },
        "aq-off" => match st.network.set_auto_quarantine(false) {
            Ok(()) => say(st, "Auto-quarantine off"),
            Err(e) => say(st, e),
        },
        "aq-toggle" => {
            if st.network.auto_quarantine {
                match st.network.set_auto_quarantine(false) {
                    Ok(()) => say(st, "Auto-quarantine off"),
                    Err(e) => say(st, e),
                }
            } else if !st.network.ips_elevated {
                say(st, "privilege_required - run as Administrator");
            } else if !st.network.ips_enabled {
                say(st, "Auto-quarantine requires IPS enabled");
            } else if st.network.auto_quarantine_confirmed {
                match st.network.set_auto_quarantine(true) {
                    Ok(()) => say(st, "Auto-quarantine on"),
                    Err(e) => say(st, e),
                }
            } else {
                st.network.aq_confirm_open = true;
                say(st, "Confirm auto-quarantine");
            }
        }
        "aq-confirm" => match st.network.set_auto_quarantine(true) {
            Ok(()) => say(st, "Auto-quarantine on"),
            Err(e) => {
                st.network.aq_confirm_open = false;
                say(st, e);
            }
        },
        "aq-cancel" => {
            st.network.aq_confirm_open = false;
            say(st, "Auto-quarantine cancelled");
        }
        "quarantine-none" | "quarantine" | "tray-quarantine" => {
            let id = alert_id(st);
            let status = quarantine_click(&mut st.network, &id);
            say(st, status);
        }
        "restore" => {
            let id = st.line.trim().to_string();
            if id.is_empty() {
                say(st, "no vault item - nothing was restored");
            } else {
                match st.network.click_restore(&id) {
                    Ok(report) => say(st, format!("restore {}", report.restored_to)),
                    Err(e) => say(st, e),
                }
            }
        }
        "Connections" | "net.show_connections" | "net.tab.connections" => focus_net(st, "Connections"),
        "Capture" | "net.show_capture" | "net.tab.capture" => focus_net(st, "Capture"),
        "Alerts" | "net.show_alerts" | "net.tab.alerts" => focus_net(st, "Alerts"),
        "Rules" | "net.show_rules" | "net.tab.rules" => focus_net(st, "Rules"),
        "Dig" | "net.show_dig" | "net.tab.dig" => focus_net(st, "Dig"),
        "window.network" => focus_workspace(st, "Defend"),
        "net.tool_mode" => toggle_network_tool(st),
        "net.refresh_connections" | "refresh-conns" | "net.conn.refresh" => {
            refresh_connections(st);
            let status = if st.arm_os {
                st.network
                    .last_error
                    .clone()
                    .filter(|err| !err.is_empty())
                    .or_else(|| {
                        let text = st.network.status.clone();
                        if text.is_empty() { None } else { Some(text) }
                    })
                    .unwrap_or_else(|| "Refresh connections".into())
            } else {
                "Refresh connections".into()
            };
            say(st, status);
        }
        "net.decompile_target" => decompile_target_path(st, true),
        "net.inspect_target" => decompile_target_path(st, false),
        "net.conn.decompile" => decompile_selected_conn(st, false),
        "net.conn.decompile_peer" => decompile_selected_conn(st, true),
        "net.conn.dig" => {
            if let Some(i) = st.network.selected_conn {
                st.network.dig_from_connection(i);
                st.workspace = "Defend".into();
                st.tool.clear();
                say(st, st.network.status.clone());
            } else {
                say(st, "Select a connection first");
            }
        }
        "net.conn.attach" => {
            let pid = st
                .network
                .selected_conn
                .and_then(|i| st.network.connections.get(i))
                .map(|c| c.pid)
                .or_else(|| st.line.trim().parse::<u32>().ok())
                .unwrap_or(0);
            if pid == 0 {
                say(st, "No attachable PID selected");
            } else {
                st.workspace = "Debug".into();
                st.tool.clear();
                st.debugger.focus_tab(crate::debugger::DebuggerPane::Targets);
                if st.arm_os {
                    st.debugger.attach_and_populate(pid);
                    say(
                        st,
                        st.debugger
                            .live_error
                            .clone()
                            .unwrap_or_else(|| format!("Attached debugger to PID {pid}")),
                    );
                } else {
                    say(st, format!("Attach PID {pid} ready"));
                }
            }
        }
        "net.alerts.decompile" | "net.alerts.open_reverse" => {
            let path = st
                .network
                .selected_alert
                .and_then(|i| st.network.alerts.get(i))
                .and_then(|a| a.owner.as_ref().and_then(|o| o.image_path.clone()));
            match path {
                Some(p) => {
                    st.line = p;
                    decompile_target_path(st, id == "net.alerts.decompile");
                }
                None => say(st, "Selected alert has no owner binary path"),
            }
        }
        "net.alerts.dig" => {
            if let Some(i) = st.network.selected_alert {
                st.network.dig_from_alert(i);
                say(
                    st,
                    st.network
                        .last_error
                        .clone()
                        .unwrap_or_else(|| st.network.status.clone()),
                );
            } else {
                say(st, "Select an alert first");
            }
        }
        "conn-query" => {
            st.network.conn_filter_query = st.line.trim().to_string();
            say(
                st,
                if st.network.conn_filter_query.is_empty() {
                    "Connection filter cleared".into()
                } else {
                    format!("Filtered connections: {}", st.network.conn_filter_query)
                },
            );
        }
        "conn-iface" => {
            st.network.conn_filter_iface = st.line.trim().to_string();
            say(
                st,
                if st.network.conn_filter_iface.is_empty() {
                    "Showing all interfaces".into()
                } else {
                    format!("Interface filter: {}", st.network.conn_filter_iface)
                },
            );
        }
        "conn-clear-filters" => {
            st.network.conn_filter_query.clear();
            st.network.conn_filter_iface.clear();
            st.network.conn_filter_pid.clear();
            st.network.conn_filter_path.clear();
            st.network.conn_filter_proto.clear();
            st.network.conn_listening_only = false;
            say(st, "Cleared connection filters");
        }
        "conn-pid" => {
            st.network.conn_filter_pid = st.line.trim().to_string();
            refresh_connections(st);
            say(st, format!("PID filter {}", st.network.conn_filter_pid));
        }
        "conn-path" => {
            st.network.conn_filter_path = st.line.trim().to_string();
            refresh_connections(st);
            say(st, format!("Path filter {}", st.network.conn_filter_path));
        }
        "conn-proto" => {
            st.network.conn_filter_proto = st.line.trim().to_string();
            refresh_connections(st);
            say(st, format!("Proto filter {}", st.network.conn_filter_proto));
        }
        "conn-listen" | "net.conn.listening" => {
            st.network.conn_listening_only = !st.network.conn_listening_only;
            refresh_connections(st);
            say(
                st,
                format!("Listening only {}", st.network.conn_listening_only),
            );
        }
        "cap-filter" => {
            st.network.capture_filter = st.line.trim().to_string();
            say(st, format!("capture filter {}", st.network.capture_filter));
        }
        "dig-host" => {
            st.network.dig_host = st.line.trim().to_string();
            say(st, format!("dig host {}", st.network.dig_host));
        }
        "dig-pid" => {
            st.network.dig_pid = st.line.trim().to_string();
            say(st, format!("dig pid {}", st.network.dig_pid));
        }
        "block-peer" | "net.block" => block_peer(st),
        "block-program" | "net.block_program" => block_program(st),
        "tray-allow" | "tray.allow_once" => tray_click(st, tray::ALLOW_ONCE),
        "tray-always" | "tray.always_allow" => tray_click(st, tray::ALWAYS_ALLOW),
        "tray.quarantine" => {
            let id = alert_id(st);
            let status = quarantine_click(&mut st.network, &id);
            say(st, status);
        }
        "conn-select" => {
            if st.network.connections.is_empty() {
                say(st, "No connections loaded");
            } else {
                st.network.select_connection(st.index);
                say(st, format!("Selected connection {}", st.index));
            }
        }
        "refresh-ifaces" | "net.capture.refresh_ifaces" => {
            if st.arm_os {
                st.pending_jobs.push(PendingJobRequest::RefreshDefend {
                    include_ifaces: true,
                });
                say(st, "Refreshing interfaces & connections…");
            } else {
                st.network.refresh_ifaces();
                say(st, format!("Interfaces {}", st.network.ifaces.len()));
            }
        }
        "iface-select" | "net.capture.iface" => {
            let name = st.line.trim();
            if name.is_empty() {
                say(st, "No interface selected");
            } else {
                st.network.iface = name.to_string();
                say(st, format!("iface {}", st.network.iface));
            }
        }
        "cap-start" | "net.capture.start" => {
            if !st.arm_os {
                say(st, "Capture was not started");
            } else {
                st.network.start_capture();
                say(
                    st,
                    st.network
                        .last_error
                        .clone()
                        .unwrap_or_else(|| st.network.status.clone()),
                );
            }
        }
        "cap-stop" | "net.capture.stop" => {
            st.network.stop_capture();
            say(
                st,
                st.network
                    .last_error
                    .clone()
                    .unwrap_or_else(|| st.network.status.clone()),
            );
        }
        "cap-flows" | "net.capture.flows" => {
            st.network.refresh_flows();
            say(st, format!("Flows {}", st.network.flows_cache.len()));
        }
        "net.capture.detect" | "net.alerts.detect_capture" => {
            st.network.run_detect_on_session();
            say(
                st,
                st.network
                    .last_error
                    .clone()
                    .unwrap_or_else(|| st.network.status.clone()),
            );
        }
        "net.capture.pivots" => {
            st.network.extract_pivots_from_capture();
            say(
                st,
                st.network
                    .last_error
                    .clone()
                    .unwrap_or_else(|| st.network.status.clone()),
            );
        }
        "refresh-alerts" | "net.alerts.refresh" => {
            st.network.refresh_alerts_from_buffer();
            say(st, st.network.status.clone());
        }
        "net.rules.install_mini" => match st.network.install_et_open_mini() {
            Ok(_) => say(st, st.network.status.clone()),
            Err(e) => say(st, e),
        },
        "net.rules.browse" => match st.picked.clone() {
            Some(p) => {
                st.network.rules_path = p.display().to_string();
                st.network.check_rules();
                say(
                    st,
                    st.network
                        .last_error
                        .clone()
                        .unwrap_or_else(|| st.network.status.clone()),
                );
            }
            None => say(st, "Rules browse cancelled"),
        },
        "net.dig.browse" => match st.picked.clone() {
            Some(p) => {
                st.network.dig_path = p.display().to_string();
                say(st, format!("Dig target {}", st.network.dig_path));
            }
            None => say(st, "Dig browse cancelled"),
        },
        "net.capture.browse" => match st.picked.clone() {
            Some(p) => {
                st.network.capture_replay = p.display().to_string();
                st.network.iface = "replay".into();
                say(st, format!("Replay capture {}", st.network.capture_replay));
            }
            None => say(st, "Capture browse cancelled"),
        },
        "net.alerts.detect_file" => match st.picked.clone() {
            Some(p) => {
                st.network.run_detect_on_path(&p);
                say(
                    st,
                    st.network
                        .last_error
                        .clone()
                        .unwrap_or_else(|| st.network.status.clone()),
                );
            }
            None => say(st, "Detect file cancelled"),
        },
        "check-rules" | "net.rules.check" => {
            st.network.check_rules();
            say(
                st,
                st.network
                    .last_error
                    .clone()
                    .unwrap_or_else(|| st.network.status.clone()),
            );
        }
        "dig-use-program" => {
            if let Some(path) = st.binary_path.clone() {
                st.network.dig_path = path.display().to_string();
                st.network.dig_attach_live = false;
                say(st, st.network.dig_path.clone());
            } else {
                say(st, "No program open");
            }
        }
        "dig-compile" | "net.dig.compile" => {
            st.network.compile_dig();
            say(
                st,
                st.network
                    .last_error
                    .clone()
                    .unwrap_or_else(|| st.network.status.clone()),
            );
        }
        "dig-exec" | "net.dig.execute" => {
            st.network.dig_attach_live = false;
            st.network.execute_dig();
            say(
                st,
                st.network
                    .last_error
                    .clone()
                    .unwrap_or_else(|| st.network.status.clone()),
            );
        }
        "net.dig.open_listing" => {
            let p = st.network.dig_path.trim().to_string();
            if p.is_empty() {
                say(st, "Dig path empty - cannot open Listing");
            } else {
                st.line = p;
                decompile_target_path(st, true);
            }
        }
        "dbg-mode" => {
            st.debugger.attach_mode = if st.debugger.attach_mode == SessionMode::Debug {
                SessionMode::Observe
            } else {
                SessionMode::Debug
            };
            say(st, format!("debug mode {}", st.debugger.attach_mode.as_str()));
        }
        "dbg-refresh" | "dbg.attach" => {
            st.workspace = "Debug".into();
            st.tool.clear();
            st.debugger.focus_tab(crate::debugger::DebuggerPane::Targets);
            if st.arm_os {
                st.debugger.enabled = true;
                st.debugger.host_open = true;
                st.pending_jobs.push(PendingJobRequest::RefreshDebugTargets);
                say(st, "Refreshing targets…");
            } else {
                st.debugger.open_attach_ui();
                if let Some(err) = st.debugger.live_error.clone() {
                    say(st, err);
                } else {
                    say(st, "Refresh targets");
                }
            }
        }
        "dbg-detach" | "dbg.disconnect" | "dbg.detach" => {
            st.debugger.detach_session();
            say(st, "detached");
        }
        "dbg-continue" | "dbg.continue" => debug_without_session(st, "continue", |d| d.debug_continue()),
        "dbg-pause" | "dbg.interrupt" => debug_without_session(st, "pause", |d| d.debug_pause()),
        "dbg-into" | "dbg.step_into" => debug_without_session(st, "step into", |d| d.debug_step(false)),
        "dbg-over" | "dbg.step_over" => debug_without_session(st, "step over", |d| d.debug_step(true)),
        "dbg-out" | "dbg.step_out" => debug_without_session(st, "step out", |d| d.debug_step_out()),
        "dbg.resume" => debug_without_session(st, "resume", |d| d.resume_session()),
        "dbg.wait_stop" => wait_stop(st),
        "dbg.refresh_debug" => refresh_debug(st),
        "dbg.modules.refresh" => debug_without_session(st, "refresh modules", |d| d.refresh_after_attach()),
        "dbg.regions.refresh" => debug_without_session(st, "refresh regions", |d| d.refresh_after_attach()),
        "dbg.threads.refresh" => debug_without_session(st, "refresh threads", |d| d.refresh_debug_views()),
        "dbg.registers.refresh" => debug_without_session(st, "refresh registers", |d| d.refresh_debug_views()),
        "dbg.stack.refresh" => debug_without_session(st, "refresh stack", |d| d.refresh_debug_views()),
        "dbg.bp.refresh" => debug_without_session(st, "refresh breakpoints", |d| d.refresh_debug_views()),
        "dbg.watch.refresh_all" => debug_without_session(st, "refresh watches", |d| d.refresh_watches()),
        "dbg.console.clear" => {
            st.debugger.console_log.clear();
            say(st, "Debugger console cleared");
        }
        "dbg.follow_pc" => {
            st.debugger.follow_pc = !st.debugger.follow_pc;
            say(
                st,
                if st.debugger.follow_pc {
                    "Follow PC on"
                } else {
                    "Follow PC off"
                },
            );
        }
        "dbg.targets.refresh" => refresh_targets(st),
        "dbg.tool_mode" | "window.debugger" => toggle_debug_tool(st),
        "dbg.watches" | "dbg.tab.watches" => focus_debug(st, "Watches"),
        "dbg.tab.targets" => focus_debug(st, "Targets"),
        "dbg.tab.modules" => focus_debug(st, "Modules"),
        "dbg.tab.membytes" => focus_debug(st, "Memory Bytes"),
        "dbg.tab.regions" => focus_debug(st, "Regions"),
        "dbg.tab.breakpoints" => focus_debug(st, "Breakpoints"),
        "dbg.tab.threads" => focus_debug(st, "Threads"),
        "dbg.tab.registers" => focus_debug(st, "Registers"),
        "dbg.tab.stack" => focus_debug(st, "Stack"),
        "dbg.tab.console" => focus_debug(st, "Console"),
        "Targets" | "Modules" | "Memory Bytes" | "Regions" | "Breakpoints" | "Watches"
        | "Threads" | "Registers" | "Stack" | "Console" => focus_debug(st, id),
        "dbg-read" | "dbg.mem.read" => read_debug_memory(st),
        "dbg-watch" | "dbg.watch.add" => {
            let expr = st.line.trim().to_string();
            if expr.is_empty() {
                say(st, "watch expression is empty");
            } else {
                st.debugger.add_watch(expr);
                st.debugger.refresh_watches();
                say(
                    st,
                    st.debugger
                        .live_error
                        .clone()
                        .unwrap_or_else(|| "watch added".into()),
                );
            }
        }
        "dbg-console" | "dbg.console.run" => {
            let line = st.line.clone();
            if line.trim().is_empty() {
                say(st, "console command is empty");
            } else {
                st.debugger.run_console_command(&line);
                say(
                    st,
                    st.debugger
                        .console_log
                        .last()
                        .cloned()
                        .unwrap_or_else(|| "console".into()),
                );
            }
        }
        "dbg-bp" | "dbg.breakpoint" | "dbg.bp.add" => toggle_bp(st),
        "dbg-reg" | "dbg.registers.set" => apply_reg(st),
        "dbg-launch-args" => {
            st.debugger.launch_args = st.line.trim().to_string();
            say(st, format!("launch args {}", st.debugger.launch_args));
        }
        "dbg-launch-cwd" => {
            st.debugger.launch_cwd = st.line.trim().to_string();
            say(st, format!("launch cwd {}", st.debugger.launch_cwd));
        }
        "dbg-attach" | "dbg.targets.attach_pid" | "dbg.targets.attach" => {
            let pid = st.line.trim().parse::<u32>().unwrap_or(0);
            if pid == 0 {
                say(st, "no debug target");
            } else {
                st.debugger.attach_and_populate(pid);
                say(
                    st,
                    st.debugger
                        .live_error
                        .clone()
                        .unwrap_or_else(|| format!("attach {pid}")),
                );
            }
        }
        "grok-start" | "grok-restart" | "grok.start" | "grok.restart" => grok_start(st),
        "grok-stop" | "grok.stop" => grok_stop(st),
        "grok-install" | "grok.install" => {
            let status = install_grok_status(st.arm_os);
            st.grok_note = status.clone();
            say(st, status);
        }
        "grok-rescan" | "grok.rescan" => {
            let msg = match ghidrust_agent::grok_binary_path() {
                Some(path) => format!("Found grok at {}", path.display()),
                None => "grok not found on PATH - install first".into(),
            };
            st.grok_note = msg.clone();
            say(st, msg);
        }
        "grok-probe" | "grok.probe" => probe_grok(st),
        "grok-copy" => say(st, terminal_copy_text(None)),
        "term-row" => say(st, select_terminal_row(None, st.index)),
        "il2cpp-stubs" => il2cpp_stubs(st),
        "il2cpp-icalls" => il2cpp_icalls(st),
        "il2cpp-touch" => il2cpp_touch(st),
        "unity-inv" | "unity-grid" => unity_inventory(st),
        "install-scan" => install_scan(st, false),
        "fs-list" => install_scan(st, true),
        "artifacts" => run_artifacts_action(st),
        "il2cpp-meta" => il2cpp_meta(st),
        "dec-key" => {
            st.decrypt.key_hex = st.line.trim().to_string();
            say(st, format!("key {}", st.decrypt.key_hex));
        }
        "dec-iv" => {
            st.decrypt.iv_hex = st.line.trim().to_string();
            say(st, format!("iv {}", st.decrypt.iv_hex));
        }
        "dec-nonce" => {
            st.decrypt.nonce_hex = st.line.trim().to_string();
            say(st, format!("nonce {}", st.decrypt.nonce_hex));
        }
        "dec-mode" => {
            const MODES: [&str; 6] = ["cbc", "ecb", "ctr", "cfb", "ofb", "gcm"];
            let idx = MODES
                .iter()
                .position(|m| *m == st.decrypt.mode.as_str())
                .unwrap_or(0);
            st.decrypt.mode = MODES[(idx + 1) % MODES.len()].into();
            say(st, format!("mode {}", st.decrypt.mode));
        }
        "recipe-line" => {
            let op = st.line.trim().to_string();
            if op.is_empty() {
                say(st, "recipe op is empty");
            } else {
                st.recipe.push(op.clone());
                say(st, format!("Added {op}"));
            }
        }
        "recipe-clear" => {
            st.recipe.clear();
            say(st, "Recipe cleared");
        }
        "recipe-bake" => bake_recipe(st),
        "banner-dismiss" | "chrome.banner.dismiss" => {
            st.banner = None;
            say(st, "Dismissed");
        }
        "banner-overview" | "chrome.banner.overview" => {
            st.banner = None;
            st.tool.clear();
            st.workspace = "Reverse".into();
            st.palette_open = false;
            say(st, "Overview");
        }
        other => {
            if flyout_actions().contains(&other) {
                tray_click(st, other);
            } else {
                say(st, other.to_string());
            }
        }
    }
}

pub fn select_terminal_row(
    session: Option<&mut crate::grok_term::GrokTermSession>,
    row: usize,
) -> String {
    let Some(session) = session else {
        return "No Grok session".into();
    };
    let cols = session.grid().lock().map(|g| g.cols()).unwrap_or(80);
    session.begin_selection(0, row);
    session.update_selection(cols.saturating_sub(1), row);
    session.end_selection();
    format!("Selected terminal row {row}")
}

pub fn terminal_copy_text(text: Option<&str>) -> String {
    match text {
        Some(text) => format!("Copied {} chars", text.len()),
        None => "No terminal selection".into(),
    }
}

fn canonical(id: &str) -> &str {
    match id {
        "start-open" => "start.open",
        "start-create" => "start.create",
        _ => id,
    }
}

pub(crate) fn say(st: &mut ClickState, text: impl Into<String>) {
    st.status = text.into();
    if st.status.is_empty() {
        st.status = "ok".into();
    }
}

pub(crate) fn no_program(st: &mut ClickState) -> bool {
    if st.program.is_none() {
        say(st, "No program open");
        true
    } else {
        false
    }
}

fn focus_workspace(st: &mut ClickState, label: &str) {
    st.dialog = None;
    st.workspace = label.to_string();
    st.capture_line = matches!(label, "Search" | "Settings" | "Specialty");
    if label == "Defend" {
        ensure_defend(st);
    }
    if label != "Search" {
        st.tool.clear();
    }
    say(st, label.to_string());
}

fn ensure_defend(st: &mut ClickState) {
    if st.defend_synced {
        return;
    }
    st.defend_synced = true;
    st.network.sync_ips_from_os();
    st.network.refresh_vault();
    st.network.status = crate::network::ips_toggle_reason(st.network.ips_elevated).into();
}

fn open_project(st: &mut ClickState) {
    let Some(path) = st.picked.clone() else {
        say(st, "Open project cancelled");
        return;
    };
    match open_project_dir(&path) {
        Ok(project) => {
            let shown = project.root.display().to_string();
            say(st, format!("Project {}", project.meta.name));
            remember_recent(&mut st.recent, &shown);
            st.project = Some(project);
            st.workspace_ready = true;
            st.workspace = "Project".into();
        }
        Err(e) => say(st, e),
    }
}

fn create_project(st: &mut ClickState) {
    let Some(path) = st.picked.clone() else {
        say(st, "Create project cancelled");
        return;
    };
    match create_project_dir(&path) {
        Ok(project) => {
            let shown = project.root.display().to_string();
            say(st, format!("Project {}", project.meta.name));
            remember_recent(&mut st.recent, &shown);
            st.project = Some(project);
            st.workspace_ready = true;
            st.workspace = "Project".into();
        }
        Err(e) => say(st, e),
    }
}

fn import_file(st: &mut ClickState) {
    if st.project.is_none() {
        say(st, "Open a project first");
        return;
    }
    let Some(path) = st.picked.clone() else {
        say(st, "Import cancelled");
        return;
    };
    if st.arm_os {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("binary")
            .to_string();
        st.workspace = "Reverse".into();
        st.tool.clear();
        st.dialog = None;
        st.pending_jobs.push(PendingJobRequest::ImportProjectFiles {
            paths: vec![path],
        });
        say(st, format!("Importing & loading {name}…"));
        return;
    }
    let entry = {
        let Some(project) = st.project.as_mut() else {
            say(st, "Open a project first");
            return;
        };
        match project.import_file(&path) {
            Ok(entry) => entry,
            Err(e) => {
                say(st, format!("error: {e}"));
                return;
            }
        }
    };
    let Some(project) = st.project.as_ref() else {
        say(st, "Open a project first");
        return;
    };
    let loaded = project.load_program_with_results(&entry);
    let bin = project.binary_path(&entry);
    match loaded {
        Ok((prog, saved)) => {
            let name = prog.name.clone();
            let has_saved = saved.is_some();
            take_program(st, prog, Some(bin), has_saved);
            say(
                st,
                if has_saved {
                    format!("Imported & loaded {name} with saved analysis")
                } else {
                    format!("Imported & loaded {name} - click Auto Analyze to discover functions")
                },
            );
        }
        Err(e) => say(st, format!("error: {e}")),
    }
}

fn import_paths(st: &mut ClickState) {
    let mut paths: Vec<PathBuf> = st
        .line
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(PathBuf::from)
        .collect();
    if paths.is_empty() {
        if let Some(path) = st.picked.clone() {
            paths.push(path);
        }
    }
    if paths.is_empty() {
        say(st, "Import cancelled");
        return;
    }
    if st.arm_os {
        st.workspace = "Reverse".into();
        st.tool.clear();
        st.dialog = None;
        if st.project.is_some() {
            let n = paths.len();
            st.pending_jobs
                .push(PendingJobRequest::ImportProjectFiles { paths });
            say(st, format!("Importing {n} file(s)…"));
        } else if let Some(path) = paths.into_iter().last() {
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("binary")
                .to_string();
            st.pending_jobs.push(PendingJobRequest::LoadPath {
                path,
                label: String::new(),
                run_decomp: true,
                auto_analyze: false,
            });
            say(st, format!("Loading {name}…"));
        }
        return;
    }
    for path in paths {
        if st.project.is_some() {
            st.picked = Some(path);
            import_file(st);
            if st.status.starts_with("error") {
                return;
            }
        } else {
            match load_path(&path) {
                Ok(prog) => take_program(st, prog, Some(path), false),
                Err(e) => {
                    say(st, format!("error: {e}"));
                    return;
                }
            }
        }
    }
}

fn load_tree_file(st: &mut ClickState) {
    load_tree_file_impl(st, false);
}

fn load_tree_file_impl(st: &mut ClickState, run_decomp: bool) {
    let id = st.line.trim().to_string();
    if st.project.is_none() {
        say(st, "Open a project first");
        return;
    }
    if id.is_empty() {
        say(st, "unknown file");
        return;
    }
    if st.arm_os {
        let Some(entry) = st
            .project
            .as_ref()
            .and_then(|p| p.meta.files.iter().find(|f| f.id == id).cloned())
        else {
            say(st, "unknown file");
            return;
        };
        st.workspace = "Reverse".into();
        st.tool.clear();
        st.dialog = None;
        st.pending_jobs.push(PendingJobRequest::LoadProjectFile {
            file_id: id,
            post_action: PostLoadAction::None,
        });
        say(st, format!("Loading {}…", entry.display_name));
        return;
    }
    {
        let Some(project) = st.project.as_mut() else {
            say(st, "Open a project first");
            return;
        };
        if let Err(e) = project.set_active(&id) {
            say(st, format!("error: {e}"));
            return;
        }
    }
    let Some(project) = st.project.as_ref() else {
        say(st, "Open a project first");
        return;
    };
    let Some(entry) = project.meta.files.iter().find(|f| f.id == id).cloned() else {
        say(st, "unknown file");
        return;
    };
    let loaded = project.load_program_with_results(&entry);
    let bin = project.binary_path(&entry);
    match loaded {
        Ok((prog, saved)) => take_program_opts(st, prog, Some(bin), saved.is_some(), run_decomp),
        Err(e) => say(st, format!("error: {e}")),
    }
}

fn open_binary(st: &mut ClickState) {
    let Some(path) = st.picked.clone() else {
        say(st, "Open binary cancelled");
        return;
    };
    if st.arm_os {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("binary")
            .to_string();
        st.workspace = "Reverse".into();
        st.tool.clear();
        st.dialog = None;
        st.pending_jobs.push(PendingJobRequest::LoadPath {
            path,
            label: String::new(),
            run_decomp: true,
            auto_analyze: false,
        });
        say(st, format!("Loading {name}…"));
        return;
    }
    match load_path(&path) {
        Ok(prog) => take_program(st, prog, Some(path), false),
        Err(e) => say(st, format!("error: {e}")),
    }
}

fn auto_decompile(st: &mut ClickState) {
    let Some(prog) = st.program.as_deref() else {
        return;
    };
    let va = st.listing_va.or(prog.entry).unwrap_or(prog.image_base);
    let entry = decompile_entry_for_va(prog, va);
    if let Some(cached) = st.decompiled_cache.get(&entry).cloned() {
        st.decomp = Some(cached.pseudo_c.clone());
        st.decomp_record = Some(cached);
        return;
    }
    if st.arm_os {
        st.pending_jobs.push(PendingJobRequest::Decompile {
            va: entry,
            engine: st.decomp_engine,
            force: false,
        });
        return;
    }
    match decompile_with_engine(prog, entry, st.decomp_engine) {
        Ok(rec) => {
            st.decomp = Some(rec.pseudo_c.clone());
            st.decompiled_cache.insert(rec.entry_va, rec.clone());
            st.decomp_record = Some(rec);
        }
        Err(e) => {
            st.decomp = Some(format!("// decompile unavailable at {va:#x}: {e}"));
            st.decomp_record = None;
        }
    }
}

fn take_program(st: &mut ClickState, prog: Program, path: Option<PathBuf>, saved: bool) {
    take_program_opts(st, prog, path, saved, true);
}

fn take_program_opts(
    st: &mut ClickState,
    prog: Program,
    path: Option<PathBuf>,
    saved: bool,
    run_decomp: bool,
) {
    let name = prog.name.clone();
    let entry = prog.entry.or_else(|| prog.sections.first().map(|s| s.va));
    st.nav = NavHistory::default();
    st.listing_va = entry;
    st.decomp = None;
    st.decomp_record = None;
    st.decompiled_cache.clear();
    st.analyzed = saved;
    st.analysis_active = false;
    st.banner = None;
    st.left_tab = "functions".into();
    st.nav_filter.clear();
    st.binary_path = path;
    st.program = Some(Arc::new(prog));
    st.tool.clear();
    st.dialog = None;
    st.workspace = "Reverse".into();
    st.palette_open = false;
    st.capture_line = false;
    if let Some(va) = entry {
        st.nav.push(NavLocation::new(va));
    }
    if run_decomp {
        auto_decompile(st);
    }
    say(
        st,
        if saved {
            format!("Loaded {name} with saved analysis")
        } else {
            format!("Loaded {name} - not analyzed yet (click Choose Analyzers or Quick Auto Analyze)")
        },
    );
}

fn save_analysis(st: &mut ClickState) {
    let active = st
        .project
        .as_ref()
        .and_then(|p| p.meta.active_id.clone());
    if let Some(msg) = save_blockers(st.project.is_some(), st.program.is_some(), active.as_deref())
    {
        say(st, msg);
        return;
    }
    let Some(id) = active else {
        say(st, "no active project file - import a binary into a project");
        return;
    };
    let listing = current_listing(st);
    let Some(project) = st.project.as_ref() else {
        say(st, "no active project file - import a binary into a project");
        return;
    };
    let Some(prog) = st.program.as_ref() else {
        say(st, "no program loaded");
        return;
    };
    match project.save_program_results(&id, prog, &listing, &[]) {
        Ok(saved) => say(
            st,
            format!(
                "Saved {} ({} functions, {} insns)",
                id,
                saved.analysis.functions.len(),
                saved.listing.len()
            ),
        ),
        Err(e) => say(st, format!("error: {e}")),
    }
}

fn save_analysis_as(st: &mut ClickState) {
    let Some(folder) = st.picked.clone() else {
        say(st, "Save as cancelled");
        return;
    };
    save_analysis(st);
    if st.status.starts_with("error") || st.status.contains("no ") {
        return;
    }
    let Some(id) = st
        .project
        .as_ref()
        .and_then(|p| p.meta.active_id.clone())
    else {
        return;
    };
    let Some(project) = st.project.as_ref() else {
        return;
    };
    if let Err(e) = std::fs::create_dir_all(&folder) {
        say(st, format!("error: {e}"));
        return;
    }
    for source in [project.analysis_path(&id), project.listing_export_path(&id)] {
        if let Some(name) = source.file_name() {
            if let Err(e) = std::fs::copy(&source, folder.join(name)) {
                say(st, format!("error: {e}"));
                return;
            }
        }
    }
    say(st, format!("Copied saved analysis to {}", folder.display()));
}

fn export_listing(st: &mut ClickState) {
    let Some(path) = st.picked.clone() else {
        say(st, "Export cancelled");
        return;
    };
    let mut out = String::new();
    for insn in current_listing(st) {
        out.push_str(&format!("{:#010x} {}\n", insn.address, insn.text()));
    }
    match std::fs::write(&path, out) {
        Ok(()) => say(st, format!("Exported listing to {}", path.display())),
        Err(e) => say(st, format!("error: {e}")),
    }
}

fn print_listing(st: &mut ClickState) {
    if st.program.is_none() {
        say(st, "No program open");
        return;
    }
    if !st.arm_os {
        say(st, "Print ready");
        return;
    }
    let path = std::env::temp_dir().join("ghidrust-listing.html");
    let body = current_listing(st)
        .iter()
        .map(|i| format!("{:#010x} {}", i.address, i.text()))
        .collect::<Vec<_>>()
        .join("\n");
    if let Err(e) = std::fs::write(&path, format!("<html><body><pre>{body}</pre></body></html>")) {
        say(st, format!("error: {e}"));
        return;
    }
    match std::process::Command::new("cmd")
        .args(["/C", "start", "", &path.display().to_string()])
        .spawn()
    {
        Ok(_) => say(st, format!("Opened printable listing {}", path.display())),
        Err(e) => say(st, format!("error: {e}")),
    }
}

fn load_pdb(st: &mut ClickState) {
    st.pdb_path = st.picked.clone();
    say(
        st,
        st.pdb_path
            .as_ref()
            .map(|p| format!("PDB selected: {} (run analysis to consume symbols)", p.display()))
            .unwrap_or_else(|| "PDB selection cancelled".into()),
    );
}

fn parse_c(st: &mut ClickState) {
    let Some(path) = st.picked.clone() else {
        say(st, "Parse C cancelled");
        return;
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) => {
            say(st, format!("error: {e}"));
            return;
        }
    };
    let types = match parse_c_source(&text) {
        Ok(types) => types,
        Err(e) => {
            say(st, format!("error: {e}"));
            return;
        }
    };
    let n = types.len();
    let Some(prog) = st.program_mut() else {
        say(st, "no program loaded");
        return;
    };
    prog.edits.apply_parsed_c(types);
    say(st, format!("Parse C Source: {n} type(s) into Program"));
}

fn close_program(st: &mut ClickState) {
    st.program = None;
    st.decomp = None;
    st.decomp_record = None;
    st.decompiled_cache.clear();
    st.analyzed = false;
    st.analysis_active = false;
    st.analysis_cancelling = false;
    st.gpu_batch_active = false;
    st.gpu_batch_done = 0;
    st.gpu_batch_total = 0;
    st.gpu_batch_cancelling = false;
    st.gpu_batch_report = None;
    st.gpu_export_path = None;
    st.gpu_batch_cap = None;
    st.banner = None;
    st.nav_filter.clear();
    st.listing_va = None;
    st.nav = NavHistory::default();
    st.selection = ListingSelection::clear();
    st.hits.clear();
    st.graph_boxes.clear();
    st.workspace = "Project".into();
    say(st, "Program closed");
}

fn current_listing(st: &ClickState) -> Vec<Instruction> {
    let Some(prog) = st.program.as_deref() else {
        return Vec::new();
    };
    let va = st.listing_va.or(prog.entry).unwrap_or(prog.image_base);
    listing_of(&st.decode, prog, va)
}

fn listing_of(decode: &DecodeUiOpts, prog: &Program, va: u64) -> Vec<Instruction> {
    let opts = decode.to_engine_opts();
    let n = decode.max_insns.clamp(8, 512);
    disassemble_range_ex_opts(
        prog,
        va,
        n,
        decode.skip_bad,
        decode.walk_mode.to_disasm_mode(),
        None,
        Some(&opts),
    )
    .map(|res| res.insns)
    .unwrap_or_default()
}

fn search_memory(st: &mut ClickState) {
    if st.program.is_none() {
        say(st, "No program open");
        return;
    }
    show_tool(st, "search");
    st.capture_line = true;
    if st.arm_os && !st.line.trim().is_empty() {
        let query = st.line.clone();
        st.last_search = Some("memory".into());
        st.pending_jobs.push(PendingJobRequest::RunSearch {
            kind: SearchJobKind::Memory { query },
        });
        say(st, "Scanning memory…");
        return;
    }
    match search_memory_lines(st.program.as_deref(), &st.line) {
        Ok((hits, status)) => {
            st.hits = hits;
            st.last_search = Some("memory".into());
            say(st, status);
        }
        Err(e) => say(st, e),
    }
}

fn search_text(st: &mut ClickState) {
    let query = st.line.trim().to_string();
    if query.is_empty() {
        if st.program.is_some() {
            show_tool(st, "search");
            st.capture_line = true;
        }
        say(st, "Search: empty query");
        return;
    }
    let Some(prog) = st.program.as_deref() else {
        say(st, "No program open");
        return;
    };
    let va = st.listing_va.or(prog.entry).unwrap_or(prog.image_base);
    if st.arm_os {
        st.last_search = Some("text".into());
        show_tool(st, "search");
        st.capture_line = true;
        st.pending_jobs.push(PendingJobRequest::RunSearch {
            kind: SearchJobKind::Text {
                query,
                case_insensitive: st.search_case,
                listing_va: va,
                decode: st.decode.clone(),
            },
        });
        say(st, "Searching program text…");
        return;
    }
    let listing = listing_of(&st.decode, prog, va);
    match search_text_lines(Some(prog), &listing, &query, st.search_case) {
        Ok((hits, status)) => {
            st.hits = hits;
            st.last_search = Some("text".into());
            show_tool(st, "search");
            st.capture_line = true;
            say(st, status);
        }
        Err(e) => say(st, e),
    }
}

fn search_strings(st: &mut ClickState) {
    if no_program(st) {
        return;
    }
    if st.arm_os {
        show_tool(st, "strings");
        st.pending_jobs.push(PendingJobRequest::RunSearch {
            kind: SearchJobKind::Strings,
        });
        say(st, "Scanning strings…");
        return;
    }
    let found = scan_ascii_strings(st.program.as_deref().unwrap(), 4);
    let n = found.len();
    st.hits = found
        .iter()
        .take(80)
        .map(|s| format!("{:#x} {} {}", s.va, s.encoding, s.value))
        .collect();
    show_tool(st, "strings");
    say(st, format!("Strings: {n}"));
}

fn search_crypt(st: &mut ClickState) {
    if no_program(st) {
        return;
    }
    if st.arm_os {
        show_tool(st, "search");
        st.pending_jobs.push(PendingJobRequest::RunSearch {
            kind: SearchJobKind::CryptConstants,
        });
        say(st, "Scanning crypto constants…");
        return;
    }
    let found = scan_crypt_constants(st.program.as_deref().unwrap());
    let n = found.len();
    st.hits = found
        .iter()
        .take(80)
        .map(|hit| format!("{:#x} {} {}", hit.va, hit.algorithm, hit.constant))
        .collect();
    show_tool(st, "search");
    say(st, format!("Crypto constants: {n}"));
}

fn search_recovered(st: &mut ClickState) {
    if no_program(st) {
        return;
    }
    if st.arm_os {
        show_tool(st, "search");
        st.pending_jobs.push(PendingJobRequest::RunSearch {
            kind: SearchJobKind::RecoveredStrings,
        });
        say(st, "Recovering obfuscated strings…");
        return;
    }
    let found = recover_obfuscated_strings(
        st.program.as_deref().unwrap(),
        &RecoverStringsOpts::default(),
    );
    let n = found.len();
    st.hits = found
        .iter()
        .take(80)
        .map(|hit| format!("{:#x} {}", hit.va, hit.value))
        .collect();
    show_tool(st, "search");
    say(st, format!("Recovered strings: {n}"));
}

fn search_caps(st: &mut ClickState) {
    if no_program(st) {
        return;
    }
    if st.arm_os {
        show_tool(st, "search");
        st.pending_jobs.push(PendingJobRequest::RunSearch {
            kind: SearchJobKind::CryptoCapabilities,
        });
        say(st, "Scanning crypto capabilities…");
        return;
    }
    let found = scan_crypto_capabilities(st.program.as_deref().unwrap(), None);
    let n = found.len();
    st.hits = found
        .iter()
        .take(80)
        .map(|hit| format!("{} {} {}", hit.tag, hit.capability, hit.evidence))
        .collect();
    show_tool(st, "search");
    say(st, format!("Crypto capabilities: {n}"));
}

fn search_decrypt(st: &mut ClickState) {
    if no_program(st) {
        return;
    }
    let prog = st.program.as_ref().unwrap();
    let va = st.listing_va.or(prog.entry).unwrap_or(prog.image_base);
    let Some(bytes) = bytes_at(prog, va, 256) else {
        say(st, format!("Decrypt: no bytes at {va:#x}"));
        return;
    };
    st.decrypt.load_bytes(Some(va), &bytes, None);
    let result = magic(&bytes, 3);
    st.hits = vec![
        format!("{:#x} {}", va, result.message),
        result
            .output_utf8
            .clone()
            .unwrap_or_else(|| result.output_hex.chars().take(120).collect()),
    ];
    show_tool(st, "decrypt");
    st.capture_line = true;
    say(st, format!("Decrypt {} at {va:#x}", result.message));
}

fn search_scalars_action(st: &mut ClickState) {
    if st.program.is_some() {
        show_tool(st, "search");
        st.capture_line = true;
    }
    let mut parts = st.line.split_whitespace();
    let min = match parse_scalar(parts.next().unwrap_or("")) {
        Ok(v) => v,
        Err(e) => {
            say(st, format!("min: {e}"));
            return;
        }
    };
    let max = match parse_scalar(parts.next().unwrap_or("")) {
        Ok(v) => v,
        Err(e) => {
            say(st, format!("max: {e}"));
            return;
        }
    };
    if min > max {
        say(st, "min > max");
        return;
    }
    if no_program(st) {
        return;
    }
    let listing = current_listing(st);
    let found = search_scalars(&listing, min, max, 1000);
    let n = found.len();
    st.hits = found
        .iter()
        .take(80)
        .map(|hit| {
            let va = hit.va.map(|v| format!("{v:#x} ")).unwrap_or_default();
            format!("{va}{}", hit.text)
        })
        .collect();
    st.last_search = Some("scalars".into());
    show_tool(st, "search");
    say(st, format!("Scalar search [{min}, {max}]: {n} hit(s)"));
}

fn search_tables(st: &mut ClickState) {
    if no_program(st) {
        return;
    }
    if st.arm_os {
        show_tool(st, "search");
        st.pending_jobs.push(PendingJobRequest::RunSearch {
            kind: SearchJobKind::AddressTables,
        });
        say(st, "Scanning address tables…");
        return;
    }
    let found = address_table_hits(st.program.as_deref().unwrap());
    let n = found.len();
    st.hits = found
        .iter()
        .take(80)
        .map(|hit| {
            let va = hit.va.map(|v| format!("{v:#x} ")).unwrap_or_default();
            format!("{va}{}", hit.text)
        })
        .collect();
    show_tool(st, "search");
    say(st, format!("Address tables: {n}"));
}

fn search_insn(st: &mut ClickState) {
    if no_program(st) {
        return;
    }
    show_tool(st, "search");
    st.capture_line = true;
    let mut parts = st.line.splitn(2, char::is_whitespace);
    let mnemonic = parts.next().unwrap_or("").to_string();
    let operands = parts.next().unwrap_or("").to_string();
    let listing = current_listing(st);
    if listing.is_empty() {
        say(st, "no listing loaded");
        return;
    }
    let found = search_instruction_patterns(&listing, &mnemonic, &operands, 1000);
    let n = found.len();
    st.hits = found
        .iter()
        .take(80)
        .map(|hit| {
            let va = hit.va.map(|v| format!("{v:#x} ")).unwrap_or_default();
            format!("{va}{}", hit.text)
        })
        .collect();
    st.last_search = Some("insn".into());
    say(st, format!("Instruction search: {n} hit(s)"));
}

fn search_xrefs(st: &mut ClickState) {
    let Some(va) = st.listing_va else {
        say(st, "Select a listing address first");
        return;
    };
    if no_program(st) {
        return;
    }
    if st.arm_os {
        show_tool(st, "hits");
        st.pending_jobs.push(PendingJobRequest::RunSearch {
            kind: SearchJobKind::DirectXrefs {
                va,
                decode: st.decode.clone(),
            },
        });
        say(st, format!("Scanning references to {va:#x}…"));
        return;
    }
    let listing = {
        let prog = st.program.as_deref().unwrap();
        listing_of(&st.decode, prog, va)
    };
    let found = xrefs_to(st.program.as_deref().unwrap(), va, Some(&listing));
    let n = found.len();
    st.hits = found
        .iter()
        .take(80)
        .map(|x| format!("{:#x} {} → {:#x} {}", x.from, x.kind, x.to, x.preview))
        .collect();
    show_tool(st, "hits");
    say(st, format!("{n} direct reference(s) to {va:#x}"));
}

fn repeat_search(st: &mut ClickState) {
    match st.last_search.as_deref() {
        Some("memory") => search_memory(st),
        Some("text") => search_text(st),
        Some("scalars") => search_scalars_action(st),
        Some("insn") => search_insn(st),
        _ => say(st, "No completed search to repeat"),
    }
}

fn focus_hit(st: &mut ClickState) {
    let Some(va) = parse_leading_va(&st.line).or(st.listing_va) else {
        say(st, "No address in that hit");
        return;
    };
    move_va(st, va, format!("Go to {va:#x}"));
}

fn push_sel(st: &mut ClickState) {
    st.undo_stack.push(st.selection);
    st.redo_stack.clear();
}

fn undo(st: &mut ClickState) {
    if let Some(prev) = st.undo_stack.pop() {
        st.redo_stack.push(st.selection);
        st.selection = prev;
        say(st, "Undo: restored selection");
    } else {
        say(st, "Nothing to undo");
    }
}

fn redo(st: &mut ClickState) {
    if let Some(next) = st.redo_stack.pop() {
        st.undo_stack.push(st.selection);
        st.selection = next;
        say(st, "Redo: restored selection");
    } else {
        say(st, "Nothing to redo");
    }
}

fn select_all(st: &mut ClickState) {
    let n = current_listing(st).len();
    push_sel(st);
    st.selection = ListingSelection::all(n);
    st.tool.clear();
    st.workspace = "Reverse".into();
    say(st, format!("Selected all {n} listing instruction(s)"));
}

fn select_focus(st: &mut ClickState, label: &str) {
    if let Some(msg) = select_blockers(st.listing_va.is_some()) {
        say(st, msg);
        return;
    }
    let Some(va) = st.listing_va else {
        say(st, "Select a listing address first");
        return;
    };
    let listing = current_listing(st);
    let index = listing_index_at_or_before(&listing, va).unwrap_or(0);
    push_sel(st);
    st.selection = ListingSelection {
        start: Some(index),
        end: Some(index),
    };
    st.tool.clear();
    st.workspace = "Reverse".into();
    say(st, format!("Selected {label} at {va:#x}"));
}

fn select_xrefs(st: &mut ClickState, forward: bool) {
    let Some(va) = st.listing_va else {
        say(st, "Select a listing address first");
        return;
    };
    if no_program(st) {
        return;
    }
    let listing = current_listing(st);
    let refs = if forward {
        xrefs_from(st.program.as_ref().unwrap(), va, 128)
    } else {
        xrefs_to(st.program.as_ref().unwrap(), va, Some(&listing))
    };
    st.hits = refs
        .iter()
        .take(80)
        .map(|r| format!("{:#x} {} {:#x}", r.from, r.kind, r.to))
        .collect();
    show_tool(st, "hits");
    say(
        st,
        format!(
            "{} {} reference(s)",
            refs.len(),
            if forward { "forward" } else { "backward" }
        ),
    );
}

fn table_from_selection(st: &mut ClickState) {
    let listing = current_listing(st);
    st.hits = listing
        .iter()
        .enumerate()
        .filter(|(i, _)| st.selection.contains(*i))
        .map(|(_, insn)| format!("{:#x} {}", insn.address, insn.text()))
        .collect();
    show_tool(st, "hits");
    say(st, format!("Selection table: {} row(s)", st.hits.len()));
}

fn create_fn(st: &mut ClickState) {
    let Some(va) = st.listing_va else {
        say(st, "Select a listing address first");
        return;
    };
    let Some(prog) = st.program_mut() else {
        say(st, "no program loaded");
        return;
    };
    let f = create_function(prog, va, None);
    if f.end <= f.entry {
        say(
            st,
            format!(
                "create_function produced empty range [{:#x}, {:#x})",
                f.entry, f.end
            ),
        );
        return;
    }
    say(
        st,
        format!(
            "Created {} [{:#x}, {:#x}) seed_kind={:?}",
            f.name, f.entry, f.end, f.seed_kind
        ),
    );
}

fn vtable_probe(st: &mut ClickState) {
    let Some(sid) = st.debugger.session.as_ref().map(|s| s.session_id.clone()) else {
        say(st, "VTable Probe: no debug session (attach or launch a process first)");
        return;
    };
    let Some(va) = st.listing_va.or_else(|| st.program.as_ref().and_then(|p| p.entry)) else {
        say(st, "VTable Probe: select a listing address first");
        return;
    };
    match ghidrust_core::process_vtable_probe(&sid, va, 32) {
        Ok(report) => {
            let body = serde_json::to_string_pretty(&report).unwrap_or_else(|_| format!("{report:?}"));
            st.hits = body.lines().take(40).map(|l| l.to_string()).collect();
            show_tool(st, "hits");
            say(st, format!("VTable probe at {va:#x}"));
        }
        Err(e) => say(st, format!("VTable Probe: {e}")),
    }
}

fn diff_program(st: &mut ClickState) {
    let Some(path) = st.picked.clone() else {
        say(st, "Program Differences: pick a second program to diff");
        return;
    };
    let other = match load_path(&path) {
        Ok(prog) => prog,
        Err(e) => {
            say(st, format!("error: {e}"));
            return;
        }
    };
    let Some(prog) = st.program.as_ref() else {
        say(st, "no program loaded");
        return;
    };
    let diff = diff_programs(prog, &other);
    let text = diff.render();
    st.hits = text.lines().take(60).map(|l| l.to_string()).collect();
    show_tool(st, "hits");
    say(
        st,
        format!(
            "Program diff: {} byte / {} fn / {} section deltas",
            diff.byte_diffs.len(),
            diff.unmatched_functions_left.len() + diff.unmatched_functions_right.len(),
            diff.unmatched_sections_left.len() + diff.unmatched_sections_right.len()
        ),
    );
}

fn checksum(st: &mut ClickState) {
    if no_program(st) {
        return;
    }
    if st.arm_os {
        show_tool(st, "hits");
        st.pending_jobs.push(PendingJobRequest::RunSearch {
            kind: SearchJobKind::Checksum,
        });
        say(st, "Computing checksum…");
        return;
    }
    let prog = st.program.as_deref().unwrap();
    let bytes: Vec<u8> = prog.blocks.iter().flat_map(|b| b.bytes.iter().copied()).collect();
    let report = report_for(prog.name.clone(), &bytes);
    st.hits = vec![format!(
        "{} len {} crc32 {:08x} adler32 {:08x}",
        report.target, report.len, report.crc32, report.adler32
    )];
    show_tool(st, "hits");
    say(st, st.hits[0].clone());
}

fn graph_va(st: &ClickState) -> Option<u64> {
    st.listing_va
        .or_else(|| st.program.as_ref().and_then(|p| p.entry))
}

fn function_graph(st: &mut ClickState) {
    let Some(va) = graph_va(st) else {
        say(st, "No program open");
        return;
    };
    if no_program(st) {
        return;
    }
    let view = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1000.0, 600.0));
    let (blocks, edges) = layout_function_graph(
        st.program.as_ref().unwrap(),
        va,
        128,
        FunctionGraphLayout::Hierarchical,
        view,
    );
    st.graph_boxes = blocks
        .iter()
        .take(24)
        .map(|block| {
            (
                block.rect.min.x,
                block.rect.min.y,
                block.rect.width().max(80.0),
                block.rect.height().max(28.0),
                format!("{:#x} {}", block.start_va, block.label.replace('\n', " ")),
            )
        })
        .collect();
    st.graph_edges = edges
        .iter()
        .take(40)
        .map(|edge| (edge.from, edge.to, edge.kind.clone()))
        .collect();
    st.hits = blocks
        .iter()
        .take(40)
        .map(|block| {
            format!(
                "{:#x}–{:#x} {} insns {}",
                block.start_va,
                block.end_va,
                block.insn_count,
                block.label.replace('\n', " | ")
            )
        })
        .collect();
    show_tool(st, "graph");
    say(st, format!("Function graph {} blocks at {va:#x}", blocks.len()));
}

fn call_graph(st: &mut ClickState) {
    let Some(va) = graph_va(st) else {
        say(st, "No program open");
        return;
    };
    if no_program(st) {
        return;
    }
    let prog = st.program.as_ref().unwrap();
    let callers = callers_of(prog, va);
    let callees = callees_of(prog, va);
    let mut lines = vec![format!("entry {va:#x}")];
    lines.extend(callers.iter().take(30).map(|c| format!("caller {c:#x}")));
    lines.extend(callees.iter().take(30).map(|c| format!("callee {c:#x}")));
    st.hits = lines;
    show_tool(st, "graph");
    say(
        st,
        format!("Call graph {} callers · {} callees", callers.len(), callees.len()),
    );
}

fn call_tree(st: &mut ClickState, incoming: bool) {
    let Some(va) = graph_va(st) else {
        say(st, "No program open");
        return;
    };
    if no_program(st) {
        return;
    }
    let prog = st.program.as_ref().unwrap();
    let nodes = if incoming {
        build_incoming_tree(prog, va)
    } else {
        build_outgoing_tree(prog, va)
    };
    st.hits = nodes
        .iter()
        .take(40)
        .map(|node| format!("{:#x} {}", node.va, node.name))
        .collect();
    show_tool(st, "graph");
    say(
        st,
        format!(
            "{} tree {} nodes",
            if incoming { "Incoming" } else { "Outgoing" },
            nodes.len()
        ),
    );
}

fn data_refs(st: &mut ClickState) {
    let Some(va) = graph_va(st) else {
        say(st, "No program open");
        return;
    };
    if no_program(st) {
        return;
    }
    let found = data_xrefs_to(st.program.as_ref().unwrap(), va);
    let n = found.len();
    st.hits = found
        .iter()
        .take(40)
        .map(|x| format!("{:#x} {} → {:#x}", x.from, x.kind, x.to))
        .collect();
    show_tool(st, "graph");
    say(st, format!("{n} data reference(s)"));
}

fn open_dialog(st: &mut ClickState, name: &str) {
    if name == "Analyze" && st.analyze_on.is_empty() {
        select_default_analyzers(st);
    }
    if name == "Launch" && st.debugger.launch_image.is_empty() {
        if let Some(path) = &st.binary_path {
            st.debugger.launch_image = path.display().to_string();
        }
    }
    if name == "Processor" {
        if st.program.is_none() {
            say(st, "No program open");
            st.dialog = Some(name.into());
            return;
        }
        let info = processor_info(st.program.as_ref().unwrap());
        st.hits = vec![info.language, info.compiler, info.notes];
    }
    st.dialog = Some(name.into());
    say(st, format!("Opened {name}"));
}

fn select_default_analyzers(st: &mut ClickState) {
    st.analyze_on = ghidrust_core::analyzer_catalog()
        .into_iter()
        .map(|info| (info.name, info.default_enabled))
        .collect();
}

fn fill_analyzers(st: &mut ClickState, on: bool) {
    if st.analyze_on.is_empty() {
        st.analyze_on = ghidrust_core::analyzer_catalog()
            .into_iter()
            .map(|info| (info.name, on))
            .collect();
    } else {
        for slot in &mut st.analyze_on {
            slot.1 = on;
        }
    }
}

fn toggle_analyzer(st: &mut ClickState, name: &str) {
    let flipped = st
        .analyze_on
        .iter_mut()
        .find(|(n, _)| n == name)
        .map(|slot| {
            slot.1 = !slot.1;
            slot.1
        });
    if let Some(on) = flipped {
        say(st, format!("analyzer {name} {}", if on { "on" } else { "off" }));
    } else {
        say(st, format!("analyzer {name} not listed"));
    }
}

fn hex_key(st: &mut ClickState, rest: &str) {
    match rest {
        "bs" => {
            st.goto_buf.pop();
            say(st, format!("Go to {}", display_hex(&st.goto_buf)));
        }
        "go" => go_to_buf(st),
        "entry" => goto_entry(st),
        ch if ch.chars().count() == 1 && ch.chars().all(|c| c.is_ascii_hexdigit()) => {
            st.goto_buf.push_str(ch);
            say(st, format!("Go to {}", display_hex(&st.goto_buf)));
        }
        _ => say(st, "Go to needs a hex address"),
    }
}

fn go_to_buf(st: &mut ClickState) {
    let Some(va) = parse_va(&st.goto_buf).or_else(|| parse_va(&st.line)) else {
        say(st, "Go to needs a hex address");
        return;
    };
    if st.program.is_none() {
        say(st, "No program open");
        return;
    }
    move_va(st, va, format!("Go to {va:#x}"));
}

pub(crate) fn move_va(st: &mut ClickState, va: u64, status: impl Into<String>) {
    st.nav.push(NavLocation::new(va));
    st.listing_va = Some(va);
    st.decomp = None;
    st.dialog = None;
    st.tool.clear();
    st.palette_open = false;
    st.workspace = "Reverse".into();
    st.capture_line = false;
    auto_decompile(st);
    say(st, status);
}

fn nav_step(st: &mut ClickState, back: bool) {
    if no_program(st) {
        return;
    }
    let loc = if back { st.nav.back() } else { st.nav.forward() };
    let Some(loc) = loc else {
        say(
            st,
            if back {
                "Navigation → nothing to go back to"
            } else {
                "Navigation → nothing to go forward to"
            },
        );
        return;
    };
    st.listing_va = Some(loc.va);
    st.decomp = None;
    st.tool.clear();
    st.palette_open = false;
    st.workspace = "Reverse".into();
    auto_decompile(st);
    say(
        st,
        format!(
            "{} → {:#x}",
            if back { "Back" } else { "Forward" },
            loc.va
        ),
    );
}

fn nav_function(st: &mut ClickState, next: bool) {
    if no_program(st) {
        return;
    }
    let mut entries: Vec<u64> = st
        .program
        .as_ref()
        .unwrap()
        .analysis
        .functions
        .iter()
        .map(|func| func.entry)
        .collect();
    if entries.is_empty() {
        say(st, "No functions - run Function Start Search");
        return;
    }
    entries.sort();
    entries.dedup();
    let cur = st.listing_va.unwrap_or(if next { 0 } else { u64::MAX });
    let va = if next {
        entries
            .iter()
            .copied()
            .find(|entry| *entry > cur)
            .unwrap_or(entries[0])
    } else {
        entries
            .iter()
            .rev()
            .copied()
            .find(|entry| *entry < cur)
            .unwrap_or(*entries.last().unwrap())
    };
    let name = st
        .program
        .as_ref()
        .and_then(|prog| {
            prog.analysis
                .functions
                .iter()
                .find(|func| func.entry == va)
                .map(|func| func.name.clone())
        })
        .unwrap_or_else(|| format!("{va:#x}"));
    move_va(st, va, format!("Function {name}"));
}

fn nav_listing(st: &mut ClickState, undefined_only: bool) {
    if no_program(st) {
        return;
    }
    let current = st.listing_va.unwrap_or(0);
    let listing = current_listing(st);
    let next = listing
        .iter()
        .find(|insn| {
            insn.address > current && (!undefined_only || insn.mnemonic.eq_ignore_ascii_case("db"))
        })
        .map(|insn| insn.address);
    if let Some(va) = next {
        move_va(st, va, format!("Go to {va:#x}"));
    } else {
        say(
            st,
            if undefined_only {
                "No next undefined byte in listing"
            } else {
                "No next data item in listing"
            },
        );
    }
}

fn bookmark_vas(st: &ClickState) -> Vec<u64> {
    let Some(prog) = st.program.as_ref() else {
        return Vec::new();
    };
    let mut vas: Vec<u64> = prog.edits.comments.keys().map(|(va, _)| *va).collect();
    vas.sort();
    vas.dedup();
    vas
}

fn nav_bookmark(st: &mut ClickState, next: bool) {
    if no_program(st) {
        return;
    }
    let vas = bookmark_vas(st);
    if vas.is_empty() {
        say(st, "No bookmarks - Bookmarks → Add");
        return;
    }
    let cur = st.listing_va.unwrap_or(if next { 0 } else { u64::MAX });
    let va = if next {
        vas.iter()
            .copied()
            .find(|va| *va > cur)
            .unwrap_or(vas[0])
    } else {
        vas.iter()
            .rev()
            .copied()
            .find(|va| *va < cur)
            .unwrap_or(*vas.last().unwrap())
    };
    move_va(st, va, format!("Bookmark {va:#x}"));
}

fn show_bookmarks(st: &mut ClickState) {
    if no_program(st) {
        return;
    }
    let rows = bookmark_rows(st.program.as_ref().unwrap());
    show_tool(st, "bookmarks");
    if rows.is_empty() {
        st.hits.clear();
        say(st, "No bookmarks - Bookmarks → Add");
        return;
    }
    st.hits = rows
        .iter()
        .map(|(va, kind, text)| format!("{va:#x} {kind} {text}"))
        .collect();
    say(st, format!("Bookmarks: {}", rows.len()));
}

fn bookmarks_add(st: &mut ClickState) {
    if no_program(st) {
        return;
    }
    add_bookmark(st, CommentKind::Plate, "Note");
}

fn bookmarks_delete_cursor(st: &mut ClickState) {
    if no_program(st) {
        return;
    }
    let Some(va) = st.listing_va else {
        say(st, "No cursor VA - click a Listing line first");
        return;
    };
    let prog = st.program_mut().unwrap();
    let mut removed = 0usize;
    for kind in CommentKind::ALL {
        if prog.edits.comments.remove(&(va, *kind)).is_some() {
            removed += 1;
        }
    }
    if removed > 0 {
        say(st, format!("Deleted {removed} bookmark(s) at {va:#x}"));
    } else {
        say(st, format!("No bookmark at {va:#x}"));
    }
}

fn delete_bookmark_id(st: &mut ClickState, rest: &str) {
    if no_program(st) {
        return;
    }
    let mut parts = rest.split('-');
    let Some(va) = parts.next().and_then(parse_va_any) else {
        say(st, "Bookmark address missing");
        return;
    };
    let kind_idx = parts.next().and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);
    let kind = CommentKind::ALL
        .get(kind_idx)
        .copied()
        .unwrap_or(CommentKind::Plate);
    st.program_mut().unwrap().edits.comments.remove(&(va, kind));
    say(st, format!("Deleted {} bookmark at {va:#x}", kind.label()));
}

/// One line per overview field. String count uses the same scan as Search → Strings.
pub(crate) fn overview_lines(prog: &Program) -> Vec<String> {
    let strings = scan_ascii_strings(prog, 4).len();
    overview_lines_with_strings(prog, strings)
}

pub(crate) fn overview_lines_with_strings(prog: &Program, strings: usize) -> Vec<String> {
    let entry = match prog.entry {
        Some(va) => format!("{va:#x}"),
        None => "none".into(),
    };
    vec![
        format!("name {}", prog.name),
        format!("format {}", prog.format),
        format!("image base {:#x}", prog.image_base),
        format!("entry {entry}"),
        format!("functions {}", prog.analysis.functions.len()),
        format!("strings {strings}"),
        format!("sections {}", prog.sections.len()),
    ]
}

fn show_overview(st: &mut ClickState) {
    if no_program(st) {
        return;
    }
    if st.arm_os {
        let name = st.program.as_deref().unwrap().name.clone();
        show_tool(st, "overview");
        say(st, format!("Overview · {name}"));
        return;
    }
    let lines = overview_lines(st.program.as_deref().unwrap());
    let name = st.program.as_deref().unwrap().name.clone();
    st.hits = lines;
    show_tool(st, "overview");
    say(st, format!("Overview · {name}"));
}

/// Built-in names, then program user types. Nothing else.
pub(crate) fn data_type_names(prog: &Program) -> Vec<String> {
    let mut names: Vec<String> = BUILTIN_TYPES.iter().map(|name| (*name).to_string()).collect();
    let mut user: Vec<String> = prog.edits.user_types.keys().cloned().collect();
    user.sort();
    names.extend(user);
    names
}

fn type_is_known(prog: &Program, name: &str) -> bool {
    BUILTIN_TYPES.contains(&name) || prog.edits.user_types.contains_key(name)
}

fn show_types(st: &mut ClickState) {
    if no_program(st) {
        return;
    }
    let names = data_type_names(st.program.as_ref().unwrap());
    let n = names.len();
    st.hits = names;
    show_tool(st, "types");
    say(st, format!("Data Type Manager: {n}"));
}

fn dtm_select_index(st: &mut ClickState, idx: usize) {
    if no_program(st) {
        return;
    }
    let Some(name) = data_type_names(st.program.as_ref().unwrap())
        .get(idx)
        .cloned()
    else {
        say(st, "type name is empty");
        return;
    };
    st.selected_type = name.clone();
    show_tool(st, "types");
    say(st, format!("Type {name}"));
}

fn dtm_apply(st: &mut ClickState) {
    if no_program(st) {
        return;
    }
    let ty = st.selected_type.trim().to_string();
    if ty.is_empty() || !type_is_known(st.program.as_ref().unwrap(), &ty) {
        say(st, "type name is empty");
        return;
    }
    let Some(va) = st.listing_va else {
        say(st, "Select a listing address first");
        return;
    };
    st.program_mut().unwrap().edits.set_retype(va, ty.clone());
    say(st, format!("Type {ty} at {va:#x}"));
}

/// Comments stored by [`add_bookmark`]: address, kind label, text.
pub(crate) fn bookmark_rows(prog: &Program) -> Vec<(u64, &'static str, String)> {
    let mut rows: Vec<(u64, &'static str, String)> = prog
        .edits
        .comments
        .iter()
        .map(|((va, kind), text)| (*va, kind.label(), text.clone()))
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(b.1)));
    rows
}

fn instruction_table(st: &mut ClickState) {
    if no_program(st) {
        return;
    }
    let mut names: Vec<String> = current_listing(st)
        .iter()
        .map(|insn| insn.mnemonic.clone())
        .collect();
    names.sort();
    names.dedup();
    let n = names.len();
    st.hits = names;
    show_tool(st, "hits");
    say(st, format!("Instruction table: {n}"));
}

fn benchmarks(st: &mut ClickState) {
    if no_program(st) {
        return;
    }
    let insns = current_listing(st).len();
    let functions = st
        .program
        .as_ref()
        .map(|prog| prog.analysis.functions.len())
        .unwrap_or(0);
    st.hits = vec![
        format!("Listing instructions: {insns}"),
        format!("Functions: {functions}"),
    ];
    show_tool(st, "hits");
    say(
        st,
        format!("Benchmarks · {insns} instructions · {functions} functions"),
    );
}

fn toggle_network_tool(st: &mut ClickState) {
    st.tool.clear();
    if st.network.enabled && st.workspace == "Defend" {
        st.network.enabled = false;
        st.network.host_open = false;
        say(st, "Network tool off");
        return;
    }
    st.workspace = "Defend".into();
    ensure_defend(st);
    if st.arm_os {
        st.network.enable_tool();
        if st.network.status.is_empty() {
            say(st, "Network tool on");
        } else {
            say(st, st.network.status.clone());
        }
    } else {
        st.network.enabled = true;
        st.network.host_open = true;
        say(st, "Network tool on");
    }
}

fn wait_stop(st: &mut ClickState) {
    let Some(sid) = st.debugger.session.as_ref().map(|s| s.session_id.clone()) else {
        say(st, "no debug session - wait stop");
        return;
    };
    if !st.debugger.is_debug_mode() {
        say(st, "Requires mode=debug");
        return;
    }
    if !st.arm_os {
        say(st, "wait stop");
        return;
    }
    st.pending_jobs.push(PendingJobRequest::DebugWaitStop {
        session_id: sid,
        timeout_ms: 5000,
    });
    say(st, "Waiting for stop event…");
}

fn refresh_debug(st: &mut ClickState) {
    if st.debugger.session.is_none() {
        say(st, "no debug session - refresh debug");
        return;
    }
    if !st.debugger.is_debug_mode() {
        say(st, "Requires mode=debug");
        return;
    }
    if st.arm_os {
        st.debugger.refresh_debug_views();
    }
    say(
        st,
        st.debugger
            .live_error
            .clone()
            .unwrap_or_else(|| "Refresh debug".into()),
    );
}

fn refresh_targets(st: &mut ClickState) {
    st.workspace = "Debug".into();
    if st.arm_os {
        st.pending_jobs.push(PendingJobRequest::RefreshDebugTargets);
        say(st, "Refreshing targets…");
        return;
    }
    let n = st.debugger.process_list_cache.len();
    say(
        st,
        st.debugger
            .live_error
            .clone()
            .unwrap_or_else(|| format!("Targets {n}")),
    );
}

fn toggle_debug_tool(st: &mut ClickState) {
    st.tool.clear();
    if st.debugger.enabled && st.workspace == "Debug" {
        st.debugger.enabled = false;
        st.debugger.host_open = false;
        say(st, "Debugger tool off");
        return;
    }
    st.workspace = "Debug".into();
    if st.arm_os {
        st.debugger.enable_tool();
    } else {
        st.debugger.enabled = true;
        st.debugger.host_open = true;
    }
    say(
        st,
        st.debugger
            .live_error
            .clone()
            .unwrap_or_else(|| "Debugger tool on".into()),
    );
}

fn goto_entry(st: &mut ClickState) {
    let Some(va) = st.program.as_ref().and_then(|p| p.entry) else {
        say(st, "No program open");
        return;
    };
    st.goto_buf = format!("{va:x}");
    go_to_buf(st);
}

fn run_analyze(st: &mut ClickState) {
    let names: Vec<String> = st
        .analyze_on
        .iter()
        .filter(|(_, on)| *on)
        .map(|(name, _)| name.clone())
        .collect();
    if names.is_empty() {
        say(st, "No analyzers selected");
        return;
    }
    if st.program.is_none() {
        say(st, "No program open");
        return;
    }
    if st.analysis_active {
        st.dialog = None;
        say(st, "Analysis already running - click Cancel to stop");
        return;
    }
    st.analysis_file = st
        .program
        .as_ref()
        .map(|p| p.name.clone())
        .unwrap_or_else(|| "program".into());
    st.analysis_names = names.clone();
    st.analysis_index = 0;
    st.analysis_finished = 0;
    st.analysis_active = true;
    st.analysis_cancelling = false;
    st.banner = None;
    st.dialog = None;
    st.tool.clear();
    st.workspace = "Reverse".into();
    if st.arm_os {
        st.pending_jobs.push(PendingJobRequest::StartAnalysis {
            names,
            use_gpu: st.analysis_gpu,
            mark_analyzed: true,
            focus_left_tab: None,
            gpu_batch_after: st.analysis_gpu_batch_after,
        });
    }
    say(
        st,
        match (st.analysis_gpu, st.analysis_gpu_batch_after) {
            (true, true) => "Analysis started · GPU acceleration · GPU Batch after",
            (true, false) => "Analysis started · GPU acceleration",
            (false, true) => "Analysis started · GPU Batch after",
            (false, false) => "Analysis started",
        },
    );
}

fn cancel_analysis(st: &mut ClickState) {
    if !st.analysis_active {
        say(st, "No analysis running");
        return;
    }
    st.analysis_cancelling = true;
    st.pending_jobs.push(PendingJobRequest::CancelAnalysis);
    say(st, "Cancelling analysis…");
}

fn add_bookmark(st: &mut ClickState, kind: CommentKind, label: &str) {
    let Some(va) = st.listing_va else {
        say(st, "No cursor VA - click a Listing line first");
        return;
    };
    let text = if st.line.trim().is_empty() {
        format!("{label} @ {va:#x}")
    } else {
        format!("{label}: {}", st.line.trim())
    };
    let Some(prog) = st.program_mut() else {
        say(st, "No program open");
        return;
    };
    prog.edits.set_comment(va, kind, text.clone());
    st.dialog = None;
    st.tool.clear();
    st.workspace = "Reverse".into();
    say(st, format!("Bookmark {text}"));
}

fn apply_equate(st: &mut ClickState) {
    let Some(va) = st.listing_va else {
        say(st, "Select a listing address first");
        return;
    };
    let mut parts = st.line.split_whitespace();
    let Some(name) = parts.next() else {
        say(st, "equate name missing");
        return;
    };
    let value = match parse_scalar(parts.next().unwrap_or("0")) {
        Ok(v) => v,
        Err(e) => {
            say(st, e);
            return;
        }
    };
    let name = name.to_string();
    let Some(prog) = st.program_mut() else {
        say(st, "No program open");
        return;
    };
    prog.edits.set_equate(va, 0, name.clone(), value);
    st.dialog = None;
    say(st, format!("Equate {name} = {value} at {va:#x}"));
}

fn apply_type(st: &mut ClickState) {
    let Some(va) = st.listing_va else {
        say(st, "Select a listing address first");
        return;
    };
    let ty = st.line.trim().to_string();
    if ty.is_empty() {
        say(st, "type name is empty");
        return;
    }
    let Some(prog) = st.program_mut() else {
        say(st, "No program open");
        return;
    };
    prog.edits.set_retype(va, ty.clone());
    st.dialog = None;
    say(st, format!("Type {ty} at {va:#x}"));
}

fn gear_page(st: &mut ClickState, label: &str) {
    st.gear_open = false;
    st.tool.clear();
    st.palette_open = false;
    st.dialog = None;
    st.workspace = "Settings".into();
    st.capture_line = label == "Layouts";
    say(st, label.to_string());
}

fn show_about(st: &mut ClickState) {
    let net = crate::network::network_info();
    say(
        st,
        format!(
            "Ghidrust {} - CodeBrowser shell; Ghidnet wave={} native={} capture={} caps=[{}] · {}",
            env!("CARGO_PKG_VERSION"),
            net.wave,
            net.native,
            net.capture,
            net.caps.join(","),
            crate::network::inline_block_reason()
        ),
    );
}

fn save_layout(st: &mut ClickState) {
    let name = st.line.trim();
    if name.is_empty() {
        say(st, "Layout name is empty");
        return;
    }
    let layout = SavedLayout {
        name: name.to_string(),
        theme: if st.dark { "dark" } else { "light" }.into(),
        appearance: st.appearance.clone(),
        center: "listing".into(),
        comment: "gpui".into(),
        ..SavedLayout::default()
    };
    match layouts::save_layout(&layout) {
        Ok(path) => say(st, format!("Saved layout {}", path.display())),
        Err(e) => say(st, format!("error: {e}")),
    }
}

fn restore_layout(st: &mut ClickState) {
    let name = st.line.trim();
    if name.is_empty() {
        say(st, "Layout name is empty");
        return;
    }
    match layouts::load_layout(name) {
        Ok(layout) => {
            st.dark = layout.theme != "light";
            st.appearance = layout.appearance;
            say(
                st,
                format!(
                    "Restored {} · {} · {}",
                    layout.name,
                    AppearanceTheme::from_id(&st.appearance).display_name(),
                    if st.dark { "Dark" } else { "Light" }
                ),
            );
        }
        Err(e) => say(st, format!("error: {e}")),
    }
}

fn cycle_syntax(st: &mut ClickState) {
    let cur = st.decode.resolved_syntax().unwrap_or(Syntax::Default);
    let idx = SYNTAX_VARIANTS.iter().position(|s| *s == cur).unwrap_or(0);
    let next = SYNTAX_VARIANTS[(idx + 1) % SYNTAX_VARIANTS.len()];
    st.decode.syntax = Some(syntax_storage(next));
    say(st, format!("Syntax {}", syntax_label(next)));
}

fn add_mnemonic(st: &mut ClickState) {
    let line = st.line.trim().to_string();
    let Some((id, name)) = line.split_once(':') else {
        say(st, "override is id:mnemonic");
        return;
    };
    let Ok(id) = id.trim().parse::<u32>() else {
        say(st, "override id is not a number");
        return;
    };
    let name = name.trim().to_string();
    if name.is_empty() {
        say(st, "mnemonic is empty");
        return;
    }
    st.decode.mnem_overrides.push((id, name.clone()));
    say(st, format!("Mnemonic override {id}:{name}"));
}

fn apply_decode(st: &mut ClickState) {
    if let Some(project) = &st.project {
        if let Err(e) = save_decode_prefs(&project.root, &st.decode) {
            say(st, format!("error: {e}"));
            return;
        }
    }
    if let Some(prog) = &st.program {
        st.decode.sync_machine_from_program(prog);
    }
    st.dialog = None;
    st.tool.clear();
    st.workspace = "Reverse".into();
    st.capture_line = false;
    say(
        st,
        format!(
            "Decode options applied · skip_bad {} · {}",
            st.decode.skip_bad,
            st.decode.walk_mode.label()
        ),
    );
}

fn detail_status(st: &mut ClickState) {
    let Some(va) = st.listing_va else {
        say(st, "No structured detail");
        return;
    };
    let listing = current_listing(st);
    let Some(insn) = listing.iter().find(|i| i.address == va).or_else(|| listing.first()) else {
        say(st, "No structured detail");
        return;
    };
    let arch = st
        .decode
        .resolved_arch()
        .unwrap_or_else(|| default_arch_mode().0);
    let rows = detail_rows(insn, arch);
    st.hits = rows.iter().map(|(k, v)| format!("{k}: {v}")).collect();
    say(st, format!("{} detail rows", rows.len()));
}

fn decompile_forced(st: &mut ClickState, engine: DecompEngine) {
    let Some(prog) = st.program.as_deref() else {
        say(st, "No program open");
        return;
    };
    let va = st.listing_va.or(prog.entry).unwrap_or(prog.image_base);
    let entry = decompile_entry_for_va(prog, va);
    let (_, fn_name, _) = crate::gpui_panes::active_function_info(prog, entry);
    st.decomp_engine = engine;
    st.dialog = None;
    st.tool.clear();
    st.workspace = "Reverse".into();
    if st.arm_os {
        st.pending_jobs.push(PendingJobRequest::Decompile {
            va: entry,
            engine,
            force: true,
        });
        say(st, format!("Decompiling {fn_name} ({})…", engine.badge_label()));
        return;
    }
    match decompile_with_engine(prog, va, engine) {
        Ok(rec) => {
            let entry = rec.entry_va;
            let name = rec.fn_name.clone();
            let badge = rec.badge_label();
            st.decomp = Some(rec.pseudo_c.clone());
            st.decompiled_cache.insert(entry, rec.clone());
            st.decomp_record = Some(rec);
            say(st, format!("{badge}: {name} at {entry:#x}"));
        }
        Err(e) => {
            st.decomp = Some(format!("// decompile error: {e}"));
            st.decomp_record = None;
            say(st, format!("error: {e}"));
        }
    }
}

fn ensure_gpu_backend(st: &mut ClickState) -> ghidrust_decomp::GpuBackendInfo {
    if let Some(info) = &st.gpu_backend {
        return info.clone();
    }
    let info = ghidrust_decomp::probe_gpu_backend();
    st.gpu_backend = Some(info.clone());
    info
}

fn open_gpu_panel(st: &mut ClickState) {
    let info = ensure_gpu_backend(st);
    open_dialog(st, "Gpu");
    if let Some(prog) = st.program.as_deref() {
        let count = ghidrust_decomp::discover_gpu_batch_targets(prog, None).len();
        say(
            st,
            format!(
                "GPU Decompile · {} · {} ({count} function(s))",
                info.summary, prog.name
            ),
        );
    } else if let Some(proj) = st.project.as_ref() {
        let n = proj.tree_rows().files.len();
        if n > 0 {
            say(
                st,
                format!(
                    "GPU Decompile · {} · {n} project binar{} ready to load",
                    info.summary,
                    if n == 1 { "y" } else { "ies" }
                ),
            );
        } else {
            say(st, format!("GPU Decompile · {}", info.summary));
        }
    } else {
        say(st, format!("GPU Decompile · {}", info.summary));
    }
}

fn gpu_probe_now(st: &mut ClickState) {
    let info = ghidrust_decomp::probe_gpu_backend();
    st.gpu_backend = Some(info.clone());
    if info.hardware_gpu {
        say(st, format!("GPU: {} ({})", info.adapter, info.api));
    } else {
        say(
            st,
            "CPU fallback: no hardware GPU adapter detected; runs identical parallel batch pipeline on CPU",
        );
    }
}

fn gpu_decompile(st: &mut ClickState) {
    if no_program(st) {
        return;
    }
    st.dialog = None;
    st.tool.clear();
    st.palette_open = false;
    st.capture_line = false;
    st.workspace = "Reverse".into();
    st.decomp_engine = DecompEngine::Gpu;
    if st.arm_os {
        decompile_forced(st, DecompEngine::Gpu);
        return;
    }
    let prog = st.program.as_deref().unwrap();
    let va = st.listing_va.or(prog.entry).unwrap_or(prog.image_base);
    match decompile_with_engine(prog, va, DecompEngine::Gpu) {
        Ok(rec) => {
            if let Some(info) = &rec.gpu_backend {
                st.gpu_backend = Some(info.clone());
            }
            let entry = rec.entry_va;
            let name = rec.fn_name.clone();
            let badge = rec.badge_label();
            let metrics = rec.metrics_summary();
            st.decomp_engine = DecompEngine::Gpu;
            st.decomp = Some(rec.pseudo_c.clone());
            st.decompiled_cache.insert(entry, rec.clone());
            st.decomp_record = Some(rec);
            say(st, format!("{badge}: {name} at {entry:#x} · {metrics}"));
        }
        Err(e) => {
            st.decomp = Some(format!("// GPU decompile error: {e}"));
            st.decomp_record = None;
            say(st, format!("error: {e}"));
        }
    }
}

/// Format GPU decompile duration and throughput honestly (never shows `0.0 fn/s` for completed work).
pub(crate) fn format_gpu_timing(done: usize, elapsed_ms: f64, fps: f64) -> String {
    let time_str = if elapsed_ms >= 1000.0 {
        format!("{:.2} s", elapsed_ms / 1000.0)
    } else {
        format!("{elapsed_ms:.1} ms")
    };
    if done == 0 {
        return time_str;
    }
    let rate_str = if fps >= 0.1 {
        format!("{fps:.1} fn/s")
    } else {
        format!("< 0.1 fn/s ({:.1} s/fn)", (elapsed_ms / 1000.0) / done as f64)
    };
    format!("{time_str} ({rate_str})")
}

fn gpu_dialog_run(st: &mut ClickState) {
    if no_program(st) {
        return;
    }
    if !st.gpu_scope_all {
        gpu_decompile(st);
        return;
    }
    if !st.analyzed && st.gpu_analyze_first {
        if st.analysis_active {
            say(st, "Analysis already running: click Cancel to stop");
            return;
        }
        if st.gpu_batch_active {
            say(st, "GPU batch decompile already running: click Cancel to stop");
            return;
        }
        let selected: Vec<String> = if st.analyze_on.is_empty() {
            ghidrust_core::analyzer_catalog()
                .into_iter()
                .filter(|a| a.default_enabled)
                .map(|a| a.name)
                .collect()
        } else {
            let enabled: Vec<String> = st
                .analyze_on
                .iter()
                .filter(|(_, on)| *on)
                .map(|(n, _)| n.clone())
                .collect();
            if enabled.is_empty() {
                ghidrust_core::analyzer_catalog()
                    .into_iter()
                    .filter(|a| a.default_enabled)
                    .map(|a| a.name)
                    .collect()
            } else {
                enabled
            }
        };
        if selected.is_empty() {
            gpu_batch_decompile_capped(st, st.gpu_batch_cap);
            return;
        }
        if st.arm_os {
            st.analysis_file = st
                .program
                .as_ref()
                .map(|p| p.name.clone())
                .unwrap_or_else(|| "program".into());
            st.analysis_names = selected.clone();
            st.analysis_index = 0;
            st.analysis_finished = 0;
            st.analysis_active = true;
            st.analysis_cancelling = false;
            st.banner = None;
            st.dialog = Some("Gpu".into());
            st.palette_open = false;
            st.pending_jobs.push(PendingJobRequest::StartAnalysis {
                names: selected,
                use_gpu: st.analysis_gpu,
                mark_analyzed: true,
                focus_left_tab: None,
                gpu_batch_after: true,
            });
            say(
                st,
                "Running Auto Analysis first, then GPU Batch Decompile...",
            );
            return;
        }
        let refs: Vec<&str> = selected.iter().map(String::as_str).collect();
        match st
            .program_mut()
            .map(|prog| ghidrust_core::run_analyzers(prog, &refs))
        {
            Some(Ok(_)) => {
                st.analyzed = true;
                st.analysis_active = false;
                st.decompiled_cache.clear();
                st.gpu_batch_report = None;
                gpu_batch_decompile_capped(st, st.gpu_batch_cap);
            }
            Some(Err(e)) => say(st, format!("error: {e}")),
            None => say(st, "No program open"),
        }
        return;
    }
    gpu_batch_decompile_capped(st, st.gpu_batch_cap);
}

fn gpu_batch_decompile(st: &mut ClickState) {
    gpu_batch_decompile_capped(st, None);
}

fn gpu_batch_decompile_capped(st: &mut ClickState, max_functions: Option<usize>) {
    if no_program(st) {
        return;
    }
    if st.gpu_batch_active {
        say(
            st,
            "GPU batch decompile already running: click Cancel to stop",
        );
        return;
    }
    let _info = ensure_gpu_backend(st);
    let prog = st.program.as_deref().unwrap();
    let total = ghidrust_decomp::discover_gpu_batch_targets(prog, max_functions).len();
    if total == 0 {
        say(st, "No executable functions discovered in binary");
        return;
    }
    st.dialog = Some("Gpu".into());
    st.palette_open = false;
    if st.arm_os {
        st.gpu_batch_active = true;
        st.gpu_batch_cancelling = false;
        st.gpu_batch_done = 0;
        st.gpu_batch_total = total;
        st.pending_jobs.push(PendingJobRequest::StartGpuBatch {
            max_bytes: 256,
            max_functions,
        });
        say(
            st,
            format!("GPU batch decompile started ({total} function(s))"),
        );
        return;
    }
    match ghidrust_decomp::gpu_decompile_program_batch(prog, 256, max_functions) {
        Ok(report) => {
            let backend = ghidrust_decomp::GpuBackendInfo {
                mode: report.backend_mode,
                backend: report.backend.clone(),
                adapter: report.adapter.clone(),
                api: report.api.clone(),
                hardware_gpu: report.hardware_gpu,
                summary: if report.hardware_gpu {
                    format!("Detected device: {} ({})", report.adapter, report.api)
                } else {
                    "CPU fallback: no hardware GPU adapter detected (runs identical parallel batch pipeline on CPU)".into()
                },
                fallback_reason: report.fallback_reason.clone(),
            };
            st.gpu_backend = Some(backend.clone());
            let active_va = st
                .listing_va
                .or(prog.entry)
                .map(|va| decompile_entry_for_va(prog, va));
            let mut active_rec: Option<DecompRecord> = None;
            for func in &report.functions {
                let rec = DecompRecord::from_gpu_function(func, backend.clone(), None);
                if active_va == Some(rec.entry_va) || active_rec.is_none() {
                    active_rec = Some(rec.clone());
                }
                st.decompiled_cache.insert(rec.entry_va, rec);
            }
            if let Some(rec) = active_rec {
                st.decomp_engine = DecompEngine::Gpu;
                st.decomp = Some(rec.pseudo_c.clone());
                st.decomp_record = Some(rec);
            }
            let done = report.functions_decompiled;
            let tot = report.total_functions;
            let timing = format_gpu_timing(done, report.elapsed_ms, report.functions_per_sec);
            st.gpu_batch_active = false;
            st.gpu_batch_cancelling = false;
            st.gpu_batch_done = done;
            st.gpu_batch_total = tot;
            st.gpu_batch_report = Some(report);
            say(
                st,
                format!("GPU batch decompiled {done}/{tot} function(s) in {timing}"),
            );
        }
        Err(e) => say(st, format!("error: {e}")),
    }
}

fn gpu_batch_cancel(st: &mut ClickState) {
    if st.arm_os {
        st.gpu_batch_cancelling = true;
        st.pending_jobs.push(PendingJobRequest::CancelGpuBatch);
        say(st, "Cancelling GPU batch decompile…");
    } else {
        st.gpu_batch_active = false;
        st.gpu_batch_cancelling = false;
        say(st, "GPU batch decompile cancelled");
    }
}

fn gpu_export_gdecomp(st: &mut ClickState) {
    if no_program(st) {
        return;
    }
    let Some(path) = st.picked.clone() else {
        say(st, "Export .gdecomp cancelled");
        return;
    };
    let report = if let Some(existing) = st.gpu_batch_report.clone() {
        existing
    } else {
        let prog = st.program.as_deref().unwrap();
        let va = st.listing_va.or(prog.entry).unwrap_or(prog.image_base);
        match ghidrust_decomp::gpu_decompile_function(prog, Some(va), 256) {
            Ok(rep) => rep,
            Err(e) => {
                say(st, format!("error: {e}"));
                return;
            }
        }
    };
    match ghidrust_decomp::write_gdecomp_report(&path, &report) {
        Ok(bytes) => {
            let mut updated = report;
            updated.out_path = Some(path.display().to_string());
            updated.dump_bytes = Some(bytes);
            st.gpu_batch_report = Some(updated);
            st.gpu_export_path = Some(path.clone());
            say(
                st,
                format!("Exported .gdecomp ({bytes} bytes) to {}", path.display()),
            );
        }
        Err(e) => say(st, format!("error: {e}")),
    }
}

fn gpu_jump_hex(st: &mut ClickState, hex_va: &str) {
    if no_program(st) {
        return;
    }
    let trimmed = hex_va.trim().trim_start_matches("0x").trim_start_matches("0X");
    let Ok(va) = u64::from_str_radix(trimmed, 16) else {
        say(st, format!("Invalid function address {hex_va}"));
        return;
    };
    st.nav.push(NavLocation::new(va));
    st.listing_va = Some(va);
    st.dialog = None;
    st.tool.clear();
    st.workspace = "Reverse".into();
    if let Some(rec) = st.decompiled_cache.get(&va).cloned() {
        let name = rec.fn_name.clone();
        let badge = rec.badge_label();
        st.decomp_engine = rec.engine;
        st.decomp = Some(rec.pseudo_c.clone());
        st.decomp_record = Some(rec);
        say(st, format!("{badge}: {name} at {va:#x}"));
    } else {
        decompile_forced(st, DecompEngine::Gpu);
    }
}

fn auto_analyze_now(st: &mut ClickState) {
    if no_program(st) {
        return;
    }
    if st.analysis_active {
        say(st, "Analysis already running - click Cancel to stop");
        return;
    }
    let defaults: Vec<String> = ghidrust_core::analyzer_catalog()
        .into_iter()
        .filter(|a| a.default_enabled)
        .map(|a| a.name)
        .collect();
    if defaults.is_empty() {
        say(st, "No default analyzers available");
        return;
    }
    st.analyze_on = ghidrust_core::analyzer_catalog()
        .into_iter()
        .map(|a| (a.name, a.default_enabled))
        .collect();
    st.dialog = None;
    st.tool.clear();
    st.workspace = "Reverse".into();
    if st.arm_os {
        st.analysis_file = st
            .program
            .as_ref()
            .map(|p| p.name.clone())
            .unwrap_or_else(|| "program".into());
        st.analysis_names = defaults.clone();
        st.analysis_index = 0;
        st.analysis_finished = 0;
        st.analysis_active = true;
        st.analysis_cancelling = false;
        st.banner = None;
        st.pending_jobs.push(PendingJobRequest::StartAnalysis {
            names: defaults,
            use_gpu: st.analysis_gpu,
            mark_analyzed: true,
            focus_left_tab: None,
            gpu_batch_after: false,
        });
        say(st, "Auto Analysis started");
        return;
    }
    let refs: Vec<&str> = defaults.iter().map(String::as_str).collect();
    let res = st
        .program_mut()
        .map(|prog| ghidrust_core::run_analyzers(prog, &refs));
    match res {
        Some(Ok(_report)) => {
            st.analyzed = true;
            st.analysis_active = false;
            st.decompiled_cache.clear();
            st.gpu_batch_report = None;
            st.decomp = None;
            st.decomp_record = None;
            if let Some(entry) = st.program.as_ref().and_then(|p| p.entry) {
                if st.listing_va.is_none() {
                    st.listing_va = Some(entry);
                }
            }
            auto_decompile(st);
            let prog = st.program.as_deref().unwrap();
            let stats = program_reverse_stats(prog);
            let msg = format!("Analyzed {}: {}", prog.name, stats.counts_summary());
            st.banner = Some(msg.clone());
            say(st, msg);
        }
        Some(Err(e)) => say(st, format!("error: {e}")),
        None => say(st, "No program open"),
    }
}

fn open_project_file_reverse(st: &mut ClickState, post_action: PostLoadAction) {
    let id = st.line.trim().to_string();
    if st.project.is_none() {
        say(st, "Open a project first");
        return;
    }
    if id.is_empty() {
        say(st, "Select a project binary first");
        return;
    }
    if st.arm_os {
        let Some(entry) = st
            .project
            .as_ref()
            .and_then(|p| p.meta.files.iter().find(|f| f.id == id).cloned())
        else {
            say(st, "unknown file");
            return;
        };
        st.workspace = "Reverse".into();
        st.tool.clear();
        st.palette_open = false;
        st.capture_line = false;
        match post_action {
            PostLoadAction::GpuBatchDecompile => {
                st.dialog = Some("Gpu".into());
            }
            PostLoadAction::OpenAnalyzeDialog => {
                if st.analyze_on.is_empty() {
                    select_default_analyzers(st);
                }
                st.dialog = Some("Analyze".into());
            }
            PostLoadAction::AutoAnalyze | PostLoadAction::None => {
                st.dialog = None;
            }
        }
        st.pending_jobs.push(PendingJobRequest::LoadProjectFile {
            file_id: id,
            post_action,
        });
        say(
            st,
            match post_action {
                PostLoadAction::None => format!("Loading {}…", entry.display_name),
                PostLoadAction::AutoAnalyze => {
                    format!("Loading & analyzing {}…", entry.display_name)
                }
                PostLoadAction::OpenAnalyzeDialog => {
                    format!("Loading {} to configure analyzers…", entry.display_name)
                }
                PostLoadAction::GpuBatchDecompile => {
                    format!("Loading {} for GPU Batch Decompile…", entry.display_name)
                }
            },
        );
        return;
    }
    load_tree_file_impl(st, false);
    if st.program.is_none() {
        return;
    }
    st.workspace = "Reverse".into();
    st.tool.clear();
    match post_action {
        PostLoadAction::None => {}
        PostLoadAction::AutoAnalyze => {
            if !st.analyzed {
                auto_analyze_now(st);
            }
        }
        PostLoadAction::OpenAnalyzeDialog => {
            open_dialog(st, "Analyze");
        }
        PostLoadAction::GpuBatchDecompile => {
            gpu_batch_decompile(st);
        }
    }
}

fn switch_left_tab(st: &mut ClickState, tab: &str, label: &str) {
    st.left_tab = tab.to_string();
    st.nav_filter.clear();
    if st.program.is_some() {
        st.workspace = "Reverse".into();
        st.tool.clear();
    }
    say(st, format!("Navigator: {label}"));
}

fn extract_strings_now(st: &mut ClickState) {
    if no_program(st) {
        return;
    }
    if st.arm_os {
        if st.analysis_active {
            say(st, "Analysis already running - click Cancel to stop");
            return;
        }
        st.left_tab = "strings".into();
        st.workspace = "Reverse".into();
        st.tool.clear();
        st.pending_jobs.push(PendingJobRequest::StartAnalysis {
            names: vec!["ASCII Strings".into(), "Unicode Strings".into()],
            use_gpu: false,
            mark_analyzed: st.analyzed,
            focus_left_tab: Some("strings".into()),
            gpu_batch_after: false,
        });
        say(st, "Extracting strings in background…");
        return;
    }
    let res = st
        .program_mut()
        .map(|prog| ghidrust_core::run_analyzers(prog, &["ASCII Strings", "Unicode Strings"]));
    match res {
        Some(Ok(_)) => {
            let count = crate::gpui_panes::string_nav_rows(st.program.as_deref().unwrap(), "").len();
            st.left_tab = "strings".into();
            st.workspace = "Reverse".into();
            st.tool.clear();
            say(st, format!("Extracted {count} string(s)"));
        }
        Some(Err(e)) => say(st, format!("error: {e}")),
        None => say(st, "No program open"),
    }
}

fn reverse_ctx_action(st: &mut ClickState, kind: &str) {
    if no_program(st) {
        return;
    }
    let line_va = parse_leading_va(&st.line);
    if let Some(va) = line_va {
        if st.listing_va != Some(va) {
            st.nav.push(NavLocation::new(va));
            st.listing_va = Some(va);
        }
    }
    match kind {
        "decompile" => {
            let eng = st.decomp_engine;
            decompile_forced(st, eng);
        }
        "decompile_full" => decompile_forced(st, DecompEngine::Stage1),
        "graph" => function_graph(st),
        "xrefs" => search_xrefs(st),
        "rename" => {
            st.tool = "rename".into();
            st.workspace = "Search".into();
            st.capture_line = true;
            st.line.clear();
            say(st, "Rename symbol - enter new name");
        }
        "bookmark" => open_dialog(st, "Bookmark"),
        "copy_va" => {
            if let Some(va) = st.listing_va {
                say(st, format!("Copied {va:#x}"));
            } else {
                say(st, "No cursor address to copy");
            }
        }
        "copy_insn" => {
            let insn_text = st.line.trim().to_string();
            if !insn_text.is_empty() {
                say(st, format!("Copied {insn_text}"));
            } else if let Some(va) = st.listing_va {
                say(st, format!("Copied instruction at {va:#x}"));
            } else {
                say(st, "No instruction selected to copy");
            }
        }
        _ => say(st, format!("Reverse context: {kind}")),
    }
}

fn alert_id(st: &ClickState) -> String {
    st.network
        .pending_decisions
        .iter()
        .find(|p| p.is_unresolved())
        .map(|p| p.id.clone())
        .filter(|id| !id.is_empty())
        .unwrap_or_else(|| st.line.trim().to_string())
}

fn tray_click(st: &mut ClickState, label: &str) {
    let id = alert_id(st);
    if id.is_empty() {
        say(st, format!("no alert - {label}"));
        return;
    }
    if label == tray::QUARANTINE {
        let status = quarantine_click(&mut st.network, &id);
        say(st, status);
    } else if label == tray::ALLOW_ONCE {
        st.network.click_allow_once(&id);
        say(st, format!("{} {id}", tray::ALLOW_ONCE));
    } else if label == tray::ALWAYS_ALLOW {
        st.network.click_always_allow(&id);
        say(st, format!("{} {id}", tray::ALWAYS_ALLOW));
    } else {
        say(st, format!("{label} {id}"));
    }
}

fn block_peer(st: &mut ClickState) {
    let row = st
        .network
        .selected_conn
        .and_then(|i| st.network.connections.get(i));
    let (proto, ip, port) = if let Some(row) = row {
        let (ip, port) = split_host_port(&row.remote).unwrap_or(("", 0));
        (row.proto.clone(), ip.to_string(), port)
    } else {
        (String::new(), String::new(), 0)
    };
    match st.network.click_block_peer(&proto, &ip, port, 0) {
        Ok(()) => say(st, format!("blocked {ip}:{port}")),
        Err(e) => say(st, e),
    }
}

fn block_program(st: &mut ClickState) {
    let row = st
        .network
        .selected_conn
        .and_then(|i| st.network.connections.get(i));
    let (path, conf) = if let Some(row) = row {
        (
            row.image_path.clone().unwrap_or_default(),
            row.image_confidence,
        )
    } else {
        (String::new(), Confidence::Unknown)
    };
    match st.network.click_block_program(&path, conf, 0) {
        Ok(()) => say(st, format!("blocked program {path}")),
        Err(e) => say(st, e),
    }
}

fn refresh_connections(st: &mut ClickState) {
    if st.arm_os {
        st.pending_jobs.push(PendingJobRequest::RefreshDefend {
            include_ifaces: true,
        });
    }
}

fn decompile_target_path(st: &mut ClickState, run_decomp: bool) {
    let raw = st
        .picked
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| st.line.trim().to_string());
    let (path_str, label) = if let Some((p, l)) = raw.split_once('\n') {
        (p.trim().to_string(), l.trim().to_string())
    } else {
        (raw.trim().to_string(), String::new())
    };
    if path_str.is_empty() {
        say(
            st,
            "Cannot decompile: no binary path available (kernel or protected process)",
        );
        return;
    }
    let path = PathBuf::from(&path_str);
    if !path.is_file() {
        let who = if label.is_empty() {
            path_str.clone()
        } else {
            label
        };
        say(
            st,
            format!("Cannot decompile {who}: file not accessible on disk ({path_str})"),
        );
        return;
    }
    if st.arm_os {
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("binary")
            .to_string();
        st.workspace = "Reverse".into();
        st.tool.clear();
        st.dialog = None;
        st.pending_jobs.push(PendingJobRequest::LoadPath {
            path,
            label,
            run_decomp,
            auto_analyze: false,
        });
        say(
            st,
            if run_decomp {
                format!("Loading & decompiling {fname}…")
            } else {
                format!("Loading {fname}…")
            },
        );
        return;
    }
    match load_path(&path) {
        Ok(prog) => {
            let name = prog.name.clone();
            take_program(st, prog, Some(path), false);
            if run_decomp {
                auto_decompile(st);
            }
            if label.is_empty() {
                say(
                    st,
                    if run_decomp {
                        format!("Loaded & decompiled {name}")
                    } else {
                        format!("Loaded {name} in Reverse")
                    },
                );
            } else {
                say(
                    st,
                    if run_decomp {
                        format!("Loaded & decompiled {name} from {label}")
                    } else {
                        format!("Loaded {name} from {label} in Reverse")
                    },
                );
            }
        }
        Err(e) => say(st, format!("Cannot load {path_str}: {e}")),
    }
}

fn decompile_selected_conn(st: &mut ClickState, peer: bool) {
    let Some(idx) = st.network.selected_conn else {
        say(st, "Select a connection first");
        return;
    };
    let enriched = st.network.enriched_connections();
    let Some(row) = enriched.into_iter().find(|r| r.index == idx) else {
        say(st, "Selected connection no longer present");
        return;
    };
    if peer {
        let Some(p) = row.peer_path else {
            say(
                st,
                "No local peer binary path available for this connection",
            );
            return;
        };
        let label = format!(
            "peer {} (PID {})",
            row.peer_binary.as_deref().unwrap_or("peer"),
            row.peer_pid.unwrap_or(0)
        );
        st.picked = None;
        st.line = format!("{p}\n{label}");
        decompile_target_path(st, true);
    } else {
        let Some(p) = row.exe_path else {
            say(
                st,
                format!(
                    "Cannot decompile {} (PID {}): protected or kernel binary has no readable path",
                    row.binary_name, row.pid
                ),
            );
            return;
        };
        let label = format!("connection {} (PID {})", row.binary_name, row.pid);
        st.picked = None;
        st.line = format!("{p}\n{label}");
        decompile_target_path(st, true);
    }
}

fn run_artifacts_action(st: &mut ClickState) {
    match list_artifacts(40) {
        Ok(rows) => {
            st.hits = rows
                .iter()
                .map(|row| format!("{} {} {}", row.id, row.kind, row.entry_count))
                .collect();
            show_tool(st, "hits");
            say(st, format!("Artifacts: {}", st.hits.len()));
        }
        Err(e) => say(st, format!("error: {e}")),
    }
}

fn focus_net(st: &mut ClickState, title: &str) {
    let pane = match title {
        "Capture" => crate::network::NetworkPane::Capture,
        "Alerts" => crate::network::NetworkPane::Alerts,
        "Rules" => crate::network::NetworkPane::Rules,
        "Dig" => crate::network::NetworkPane::Dig,
        _ => crate::network::NetworkPane::Connections,
    };
    st.network.focus_tab(pane);
    st.tool.clear();
    st.palette_open = false;
    st.dialog = None;
    st.workspace = "Defend".into();
    ensure_defend(st);
    say(st, title.to_string());
}

fn focus_debug(st: &mut ClickState, title: &str) {
    use crate::debugger::DebuggerPane;
    let pane = match title {
        "Modules" => DebuggerPane::Modules,
        "Memory Bytes" => DebuggerPane::MemoryBytes,
        "Regions" => DebuggerPane::Regions,
        "Breakpoints" => DebuggerPane::Breakpoints,
        "Watches" => DebuggerPane::Watches,
        "Threads" => DebuggerPane::Threads,
        "Registers" => DebuggerPane::Registers,
        "Stack" => DebuggerPane::Stack,
        "Console" => DebuggerPane::DebuggerConsole,
        _ => DebuggerPane::Targets,
    };
    st.debugger.focus_tab(pane);
    st.tool.clear();
    st.palette_open = false;
    st.dialog = None;
    st.workspace = "Debug".into();
    say(st, title.to_string());
}

fn debug_without_session(st: &mut ClickState, label: &str, call: impl FnOnce(&mut DebuggerState)) {
    if st.debugger.session.is_none() {
        say(st, format!("no debug session - {label}"));
        return;
    }
    call(&mut st.debugger);
    say(
        st,
        st.debugger
            .live_error
            .clone()
            .unwrap_or_else(|| label.to_string()),
    );
}

fn read_debug_memory(st: &mut ClickState) {
    let Some(va) = parse_va_any(&st.line) else {
        say(st, "memory VA is not hex");
        return;
    };
    let Some(sid) = st.debugger.session.as_ref().map(|s| s.session_id.clone()) else {
        say(st, "no debug session");
        return;
    };
    match process_read(&sid, va, 64) {
        Ok(read) => {
            let msg = format!("{:#x} {} bytes {}", read.va, read.bytes_read, read.hex);
            st.debugger.mem_bytes_last = Some(read);
            say(st, msg);
        }
        Err(e) => {
            st.debugger.live_error = Some(e.clone());
            say(st, e);
        }
    }
}

fn toggle_bp(st: &mut ClickState) {
    let Some(va) = parse_va_any(&st.line).or(st.listing_va) else {
        say(st, "breakpoint VA is not hex");
        return;
    };
    st.debugger.toggle_breakpoint_live(va);
    say(
        st,
        st.debugger
            .live_error
            .clone()
            .unwrap_or_else(|| format!("breakpoint {va:#x}")),
    );
}

fn apply_reg(st: &mut ClickState) {
    let mut parts = st.line.split_whitespace();
    let Some(name) = parts.next() else {
        say(st, "register name missing");
        return;
    };
    let value = parts.next().unwrap_or("").to_string();
    let name = name.to_string();
    st.debugger.reg_edit.insert(name.clone(), value);
    st.debugger.apply_register_edit(&name);
    say(
        st,
        st.debugger
            .live_error
            .clone()
            .unwrap_or_else(|| format!("register {name}")),
    );
}

fn launch_go(st: &mut ClickState) {
    st.debugger.launch_and_populate();
    if let Some(err) = st.debugger.live_error.clone() {
        say(st, err);
    } else {
        st.dialog = None;
        st.workspace = "Debug".into();
        say(st, "launched");
    }
}

fn grok_start(st: &mut ClickState) {
    st.grok_note.clear();
    st.grok_alive = false;
    let bin_ok = ghidrust_agent::grok_binary_path().is_some();
    let cli_ok = ghidrust_agent::resolve_ghidrust_cli_bin()
        .as_ref()
        .map(|p| p.is_file())
        .unwrap_or(false);
    if let Some(msg) = grok_blockers(bin_ok, cli_ok) {
        st.grok_note = msg.clone();
        st.grok_proceed = false;
        say(st, msg);
        return;
    }
    st.grok_proceed = true;
    say(st, "Grok ready");
}

fn grok_stop(st: &mut ClickState) {
    st.grok_alive = false;
    st.grok_proceed = false;
    st.grok_note = "Grok session stopped.".into();
    say(st, st.grok_note.clone());
}

fn probe_grok(st: &mut ClickState) {
    let Some(bin) = ghidrust_agent::grok_binary_path() else {
        st.grok_note = "grok not found on PATH - install first".into();
        say(st, st.grok_note.clone());
        return;
    };
    match ghidrust_agent::probe_grok_version(&bin) {
        Ok(v) => {
            st.grok_note = format!("grok -version → {v}");
            say(st, st.grok_note.clone());
        }
        Err(e) => {
            st.grok_note = format!("(error) {e}");
            say(st, format!("grok -version failed: {e}"));
        }
    }
}

fn il2cpp_stubs(st: &mut ClickState) {
    if no_program(st) {
        return;
    }
    if st.arm_os {
        show_tool(st, "hits");
        st.pending_jobs.push(PendingJobRequest::RunSearch {
            kind: SearchJobKind::Il2CppStubs,
        });
        say(st, "Scanning IL2CPP stubs…");
        return;
    }
    let stubs = ghidrust_il2cpp::find_resolve_stubs(st.program.as_deref().unwrap(), 64);
    let n = stubs.len();
    st.hits = stubs
        .iter()
        .take(40)
        .map(|stub| format!("{:#x} {}", stub.entry, stub.icall_name.as_deref().unwrap_or("")))
        .collect();
    show_tool(st, "hits");
    say(st, format!("IL2CPP stubs: {n}"));
}

fn il2cpp_icalls(st: &mut ClickState) {
    if no_program(st) {
        return;
    }
    match ghidrust_il2cpp::resolve_icalls(st.program_mut().unwrap()) {
        Ok(report) => {
            let mut lines = Vec::new();
            for table in &report.tables {
                for entry in table.entries.iter().take(20) {
                    lines.push(format!("{:#x} {}", entry.fn_va, entry.name));
                }
            }
            let n = lines.len();
            st.hits = lines;
            show_tool(st, "hits");
            say(st, format!("IL2CPP icalls: {n} shown"));
        }
        Err(e) => say(st, format!("error: {e}")),
    }
}

fn il2cpp_touch(st: &mut ClickState) {
    let Some(path) = st.picked.clone() else {
        say(st, "Touch map cancelled");
        return;
    };
    let prog = st.program.as_deref();
    match ghidrust_il2cpp::touch_map(Some(path.as_path()), None, st.line.trim(), prog) {
        Ok(report) => {
            st.hits = report.notes.iter().take(40).cloned().collect();
            if st.hits.is_empty() {
                st.hits.push(format!("{} rows", report.row_count));
            }
            show_tool(st, "hits");
            say(st, format!("Touch map {}", path.display()));
        }
        Err(e) => say(st, format!("error: {e}")),
    }
}

fn unity_inventory(st: &mut ClickState) {
    let Some(dir) = st.picked.clone() else {
        say(st, "Unity inventory cancelled");
        return;
    };
    match ghidrust_unity_inventory::inventory_path(&dir) {
        Ok(inv) => {
            st.hits = vec![
                format!("root: {}", inv.root),
                format!("data_dir: {}", inv.data_dir.unwrap_or_default()),
                format!("app_info: {}", inv.app_info.unwrap_or_default()),
                format!("addressables: {}", inv.addressables_hint),
                format!("plugins: {}", inv.plugins.len()),
                format!("assemblies: {}", inv.scripting_assemblies.len()),
                format!("xr modules: {}", inv.xr_stock_modules.len()),
            ];
            st.hits
                .extend(inv.scripting_assemblies.iter().take(20).map(|a| format!("asm: {a}")));
            st.hits
                .extend(inv.plugins.iter().take(20).map(|p| format!("plugin: {p}")));
            show_tool(st, "hits");
            say(st, format!("Unity fields {}", inv.root));
        }
        Err(e) => say(st, format!("error: {e}")),
    }
}

fn install_scan(st: &mut ClickState, file_system: bool) {
    let root = if st.line.trim().is_empty() {
        let Some(dir) = st.picked.clone() else {
            say(
                st,
                if file_system {
                    "List folder cancelled"
                } else {
                    "Install scan cancelled"
                },
            );
            return;
        };
        dir
    } else {
        PathBuf::from(st.line.trim())
    };
    if !root.is_dir() {
        say(st, format!("not a directory: {}", root.display()));
        return;
    }
    let opts = TreeListOpts {
        max_depth: if file_system { 2 } else { 4 },
        extensions: None,
        name_glob: None,
        follow_symlinks: false,
        max_entries: 200,
    };
    let result = list_tree(&root, opts);
    st.hits = result
        .entries
        .iter()
        .take(80)
        .map(|entry| format!("{} {}", if entry.is_dir { "dir" } else { "file" }, entry.path))
        .collect();
    show_tool(st, "hits");
    say(
        st,
        format!(
            "{} {} entries{}",
            if file_system { "Folder" } else { "Install tree" },
            result.entries.len(),
            if result.truncated { " (truncated)" } else { "" }
        ),
    );
}

fn il2cpp_meta(st: &mut ClickState) {
    let Some(path) = st.picked.clone() else {
        say(st, "IL2CPP metadata cancelled");
        return;
    };
    match ghidrust_il2cpp::Il2CppMetadata::load_path_or_dir(&path) {
        Ok(meta) => {
            st.il2cpp_methods = meta
                .methods
                .iter()
                .take(80)
                .map(|method| format!("{} {}", method.index, meta.method_full_name(method)))
                .collect();
            let mut lines = vec![
                format!("images {}", meta.images.len()),
                format!("types {}", meta.types.len()),
                format!("methods {}", meta.methods.len()),
                format!("strings {}", meta.strings.len()),
            ];
            lines.extend(
                meta.types
                    .iter()
                    .take(30)
                    .map(|t| format!("type {}::{}", t.namespace, t.name)),
            );
            lines.extend(meta.methods.iter().take(30).map(|m| format!("method {}", m.name)));
            st.hits = lines;
            show_tool(st, "il2cpp");
            say(st, format!("IL2CPP metadata {}", path.display()));
        }
        Err(e) => say(st, format!("error: {e}")),
    }
}

pub(crate) fn run_script(st: &mut ClickState, name: &str) {
    let name = if name == "run" { st.line.trim() } else { name };
    if name.is_empty() {
        say(st, "Script name is empty");
        return;
    }
    if !st.arm_os {
        say(st, format!("Script {name} not launched"));
        return;
    }
    let out = run_catalog_tool(name);
    st.hits = out.lines().take(40).map(|l| l.to_string()).collect();
    let err = out.lines().find(|line| {
        let lower = line.to_ascii_lowercase();
        lower.contains("error") || lower.starts_with("spawn")
    });
    if let Some(err) = err {
        say(st, err.chars().take(240).collect::<String>());
    } else {
        say(st, format!("Script {name}"));
    }
}

fn bake_cipher(st: &mut ClickState, preset: &str) {
    if st.decrypt.input_hex.is_empty() {
        if let Some(prog) = st.program.as_ref() {
            let va = st.listing_va.or(prog.entry).unwrap_or(prog.image_base);
            if let Some(bytes) = bytes_at(prog, va, 256) {
                st.decrypt.load_bytes(Some(va), &bytes, None);
            }
        }
    }
    st.decrypt.bake_preset(preset);
    st.hits = vec![
        st.decrypt.message.clone(),
        st.decrypt.output.chars().take(200).collect(),
    ];
    say(st, format!("{preset}: {}", st.decrypt.message));
}

fn bake_recipe(st: &mut ClickState) {
    if st.recipe.is_empty() {
        st.recipe = st.line.split_whitespace().map(|s| s.to_string()).collect();
    }
    if st.recipe.is_empty() {
        say(st, "recipe op is empty");
        return;
    }
    if no_program(st) {
        return;
    }
    let prog = st.program.as_ref().unwrap();
    let va = st.listing_va.or(prog.entry).unwrap_or(prog.image_base);
    let Some(bytes) = bytes_at(prog, va, 256) else {
        say(st, format!("Decrypt: no bytes at {va:#x}"));
        return;
    };
    let ops: Vec<BakeOp> = st
        .recipe
        .iter()
        .map(|op| BakeOp {
            op: op.clone(),
            args: serde_json::json!({}),
        })
        .collect();
    let result = bake(&bytes, &ops);
    st.hits = vec![
        format!("{} applied {}", result.message, result.recipe_applied.join(",")),
        result
            .output_utf8
            .clone()
            .unwrap_or_else(|| result.output_hex.chars().take(160).collect()),
    ];
    say(
        st,
        format!("Bake {} at {va:#x}", if result.ok { "ok" } else { "failed" }),
    );
}

fn parse_scalar(text: &str) -> Result<i64, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("empty".into());
    }
    let (sign, rest) = if let Some(r) = text.strip_prefix('-') {
        (-1i64, r)
    } else {
        (1i64, text)
    };
    let (base, digits) = if let Some(r) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X"))
    {
        (16u32, r)
    } else {
        (10u32, rest)
    };
    let mag = u64::from_str_radix(digits, base).map_err(|e| e.to_string())?;
    Ok(sign * mag as i64)
}

fn parse_va(text: &str) -> Option<u64> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    parse_va_any(text)
}

pub(crate) fn parse_va_any(text: &str) -> Option<u64> {
    let text = text.trim();
    let text = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    if text.is_empty() {
        return None;
    }
    u64::from_str_radix(text, 16).ok()
}

fn parse_leading_va(text: &str) -> Option<u64> {
    let token = text.split_whitespace().next()?;
    parse_va_any(token)
}

fn display_hex(text: &str) -> String {
    if text.is_empty() {
        "-".into()
    } else {
        format!("0x{text}")
    }
}

fn split_host_port(remote: &str) -> Option<(&str, u16)> {
    let (host, port) = remote.rsplit_once(':')?;
    let port = port.parse().ok()?;
    Some((host.trim_start_matches('[').trim_end_matches(']'), port))
}

fn memory_block_line(block: &MemoryBlock) -> String {
    let end = block.va.saturating_add(block.size);
    format!(
        "{} {:#x}–{:#x} len {:#x} {} {} {}",
        block.name,
        block.va,
        end,
        block.size,
        if block.readable { "R" } else { "-" },
        if block.writable { "W" } else { "-" },
        if block.executable { "X" } else { "-" },
    )
}

fn memory_map_list(st: &mut ClickState) {
    if no_program(st) {
        return;
    }
    show_tool(st, "memory");
    st.capture_line = true;
    let blocks = &st.program.as_ref().unwrap().blocks;
    let n = blocks.len();
    st.hits = blocks.iter().take(80).map(memory_block_line).collect();
    say(st, format!("Memory Map: {n} block(s)"));
}

fn memory_map_indexed(st: &mut ClickState, rest: &str) {
    let Some((kind, idx)) = rest.split_once('-') else {
        say(st, "Memory Map · block index");
        return;
    };
    let Ok(idx) = idx.parse::<usize>() else {
        say(st, "Memory Map · block index");
        return;
    };
    match kind {
        "r" => memory_map_toggle(st, idx, 'R'),
        "w" => memory_map_toggle(st, idx, 'W'),
        "x" => memory_map_toggle(st, idx, 'X'),
        "del" => memory_map_delete(st, idx),
        "go" => memory_map_goto(st, idx),
        _ => say(st, format!("Memory Map · {rest}")),
    }
}

fn memory_map_block_mut(st: &mut ClickState, idx: usize) -> bool {
    if no_program(st) {
        return false;
    }
    let Some(prog) = st.program.as_ref() else {
        return false;
    };
    if idx >= prog.blocks.len() {
        say(st, "Memory Map · no block");
        false
    } else {
        true
    }
}

fn memory_map_toggle(st: &mut ClickState, idx: usize, which: char) {
    if !memory_map_block_mut(st, idx) {
        return;
    }
    let (name, r, w, x) = {
        let block = &mut st.program_mut().unwrap().blocks[idx];
        match which {
            'R' => block.readable = !block.readable,
            'W' => block.writable = !block.writable,
            'X' => block.executable = !block.executable,
            _ => {}
        }
        (
            block.name.clone(),
            block.readable,
            block.writable,
            block.executable,
        )
    };
    say(
        st,
        format!(
            "Memory Map · {name} {} {} {}",
            if r { "R" } else { "-" },
            if w { "W" } else { "-" },
            if x { "X" } else { "-" },
        ),
    );
}

fn memory_map_delete(st: &mut ClickState, idx: usize) {
    if !memory_map_block_mut(st, idx) {
        return;
    }
    let name = st.program_mut().unwrap().blocks.remove(idx).name;
    say(st, format!("Memory Map · deleted {name}"));
}

fn memory_map_goto(st: &mut ClickState, idx: usize) {
    if !memory_map_block_mut(st, idx) {
        return;
    }
    let va = st.program.as_ref().unwrap().blocks[idx].va;
    move_va(st, va, format!("Go to {va:#x}"));
}

fn memory_map_add(st: &mut ClickState) {
    if no_program(st) {
        return;
    }
    let mut parts = st.line.split_whitespace();
    let Some(name) = parts.next() else {
        say(st, "Memory Map · name va size");
        return;
    };
    let (Some(va_s), Some(size_s)) = (parts.next(), parts.next()) else {
        say(st, "Memory Map · name va size");
        return;
    };
    let va = match parse_address(va_s) {
        Ok(va) => va,
        Err(e) => {
            say(st, e);
            return;
        }
    };
    let size = match parse_address(size_s) {
        Ok(size) => size,
        Err(e) => {
            say(st, e);
            return;
        }
    };
    if size == 0 {
        say(st, "Memory Map · size is empty");
        return;
    }
    let flags: String = parts.map(|p| p.to_ascii_uppercase()).collect();
    let (readable, writable, executable) = if flags.is_empty() {
        (true, false, false)
    } else {
        (
            flags.contains('R'),
            flags.contains('W'),
            flags.contains('X'),
        )
    };
    let name = name.to_string();
    st.program_mut().unwrap().blocks.push(MemoryBlock {
        name: name.clone(),
        va,
        size,
        bytes: vec![0u8; size.min(0x100_0000) as usize],
        readable,
        writable,
        executable,
    });
    say(st, format!("Memory Map · added {name}"));
}

/// Symbols plus function entries, same rows as the egui symbol table.
/// A non-empty `filter` keeps names that contain it.
pub(crate) fn symbol_rows(prog: &Program, filter: &str) -> Vec<(u64, String, &'static str)> {
    let q = filter.trim().to_ascii_lowercase();
    let mut rows: Vec<(u64, String, &'static str)> = Vec::new();
    for symbol in &prog.analysis.symbols {
        rows.push((symbol.va, symbol.name.clone(), "Symbol"));
    }
    for func in &prog.analysis.functions {
        rows.push((func.entry, func.name.clone(), "Function"));
    }
    if !q.is_empty() {
        rows.retain(|(_, name, _)| name.to_ascii_lowercase().contains(&q));
    }
    rows.sort_by_key(|row| row.0);
    rows
}

fn symbol_table_list(st: &mut ClickState) {
    if no_program(st) {
        return;
    }
    show_tool(st, "symbols");
    st.capture_line = true;
    let rows = symbol_rows(st.program.as_ref().unwrap(), &st.line);
    let n = rows.len();
    st.hits = rows
        .iter()
        .take(80)
        .map(|(va, name, kind)| format!("{va:#x} {name} {kind}"))
        .collect();
    say(st, format!("Symbol Table: {n}"));
}

fn symbol_jump_hex(st: &mut ClickState, hex: &str) {
    if no_program(st) {
        return;
    }
    let Some(va) = parse_va_any(hex) else {
        say(st, "Symbol Table · address");
        return;
    };
    move_va(st, va, format!("Go to {va:#x}"));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty(id: &str) -> ClickState {
        let mut st = ClickState::default();
        perform(id, &mut st);
        assert!(!st.status.is_empty(), "{id} set no status");
        st
    }

    #[test]
    fn every_gpui_action_empty_state_sets_status() {
        let mut seen = std::collections::HashSet::new();
        for id in GPUI_ACTIONS {
            assert!(seen.insert(*id), "duplicate action id {id}");
            let st = empty(id);
            assert!(!st.status.is_empty(), "{id}");
        }
    }

    #[test]
    fn every_ledger_id_sets_status() {
        for row in crate::app::ledger::LEDGER {
            let st = empty(row.id);
            assert!(!st.status.is_empty(), "{}", row.id);
        }
    }

    #[test]
    fn empty_clicks_do_not_abort() {
        let cases = [
            ("search-memory", "No program open"),
            ("search-text", "Search: empty query"),
            ("file.save", "no active project"),
            ("file.export", "Export cancelled"),
            ("file.print", "No program open"),
            ("file.open_project", "Open project cancelled"),
            ("file.new_project", "Create project cancelled"),
            ("file.import", "Open a project first"),
            ("file.load", "Open binary cancelled"),
            ("file.parse_c", "Parse C cancelled"),
            ("file.load_pdb", "PDB selection cancelled"),
            ("file.close", "Program closed"),
            ("select.bytes", "listing address"),
            ("select.fwd_refs", "listing address"),
            ("tools.create_fn", "listing address"),
            ("tools.vtable", "no debug session"),
            ("tools.diff", "pick a second program"),
            ("graph-fn", "No program open"),
            ("graph-call", "No program open"),
            ("graph-data", "No program open"),
            ("decompile", "No program open"),
            ("gpu-run", "No program open"),
            ("stage0", "No program open"),
            ("checksum", "No program open"),
            ("il2cpp-stubs", "No program open"),
            ("il2cpp-icalls", "No program open"),
            ("il2cpp-touch", "cancelled"),
            ("unity-inv", "cancelled"),
            ("il2cpp-meta", "cancelled"),
            ("install-scan", "cancelled"),
            ("quarantine-none", "nothing was moved"),
            ("tray-allow", "no alert"),
            ("tray-always", "no alert"),
            ("block-peer", "no remote peer"),
            ("dbg-continue", "no debug session"),
            ("dbg-into", "no debug session"),
            ("dbg-over", "no debug session"),
            ("dbg-out", "no debug session"),
            ("dbg-pause", "no debug session"),
            ("dbg-attach", "no debug target"),
            ("dbg-read", "not hex"),
            ("dbg-watch", "empty"),
            ("dbg-console", "empty"),
            ("dbg-bp", "not hex"),
            ("dbg-reg", "missing"),
            ("launch-go", "launch image"),
            ("grok-copy", "No terminal selection"),
            ("term-row", "No Grok session"),
            ("script-run", "empty"),
            ("layout-save", "empty"),
            ("listing-mnem", "override"),
            ("search-repeat", "No completed search"),
            ("edit.undo", "Nothing to undo"),
            ("edit.redo", "Nothing to redo"),
            ("hex-go", "hex address"),
            ("analyze-run", "No analyzers selected"),
            ("cap-start", "not started"),
            ("cap-stop", "No capture session"),
            ("dig-use-program", "No program open"),
            ("dig-exec", "empty hint"),
            ("bm-note", "No cursor"),
            ("equate-apply", "listing address"),
            ("type-apply", "listing address"),
            ("recipe-bake", "empty"),
            ("project.file", "Open a project first"),
        ];
        for (id, needle) in cases {
            let st = empty(id);
            assert!(
                st.status.to_ascii_lowercase().contains(&needle.to_ascii_lowercase()),
                "{id} status {:?} missing {needle}",
                st.status
            );
        }
    }

    #[test]
    fn ips_and_theme_and_rail_do_not_abort() {
        let ips = empty("ips-on");
        assert!(
            ips.status.contains("privilege_required") || ips.status.contains("IPS"),
            "{}",
            ips.status
        );
        assert!(!ips.network.ips_enabled || ips.status.contains("IPS"));
        let off = empty("ips-off");
        assert!(!off.status.is_empty());
        let mut st = ClickState::default();
        assert!(!st.dark);
        perform("set-dark", &mut st);
        assert!(st.dark);
        assert!(st.status.contains("Dark"));
        perform("set-light", &mut st);
        assert!(!st.dark);
        perform("rail-Reverse", &mut st);
        assert_eq!(st.workspace, "Reverse");
        perform("rail-Project", &mut st);
        assert_eq!(st.workspace, "Project");
        perform("chrome.rail.agent", &mut st);
        assert_eq!(st.workspace, "Agent");
    }

    #[test]
    fn grok_install_does_not_spawn_from_tests() {
        let st = empty("grok-install");
        assert!(
            st.status.contains("Install ready") || st.status.contains("unsupported"),
            "{}",
            st.status
        );
        assert!(!st.status.contains("Started installer"), "{}", st.status);
    }

    #[test]
    fn terminal_helpers_without_session() {
        assert_eq!(select_terminal_row(None, 3), "No Grok session");
        assert_eq!(terminal_copy_text(None), "No terminal selection");
        assert_eq!(terminal_copy_text(Some("abc")), "Copied 3 chars");
    }

    #[test]
    fn cancel_open_create_and_recent_missing_folder() {
        let open = empty("start-open");
        assert_eq!(open.status, "Open project cancelled");
        let create = empty("start-create");
        assert_eq!(create.status, "Create project cancelled");
        let mut st = ClickState::default();
        st.picked = Some(PathBuf::from("Z:\\no-such-ghidrust-project"));
        perform("start.recent", &mut st);
        assert!(st.status.contains("error"), "{}", st.status);
        assert!(!st.workspace_ready);
    }

    #[test]
    fn create_open_round_trip_and_binary_cancel() {
        let dir = std::env::temp_dir().join(format!("ghidrust-click-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut st = ClickState::default();
        st.picked = Some(dir.clone());
        perform("start.create", &mut st);
        assert!(st.workspace_ready, "{}", st.status);
        assert!(st.project.is_some());
        let mut again = ClickState::default();
        again.picked = Some(dir.clone());
        perform("file.open_project", &mut again);
        assert!(again.workspace_ready, "{}", again.status);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn program_actions_on_tiny_fixture() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/tiny_x64.pe");
        let mut st = ClickState::default();
        st.picked = Some(path);
        perform("file.load", &mut st);
        assert!(st.program.is_some(), "{}", st.status);
        assert!(st.status.starts_with("Loaded"), "{}", st.status);
        st.line = "90".into();
        perform("search-memory", &mut st);
        assert!(st.status.contains("Memory search") || st.status.contains("error"), "{}", st.status);
        perform("search-strings", &mut st);
        assert!(st.status.starts_with("Strings"), "{}", st.status);
        perform("checksum", &mut st);
        assert!(st.status.contains("crc32"), "{}", st.status);
        perform("graph-fn", &mut st);
        assert!(st.status.contains("graph") || st.status.contains("error"), "{}", st.status);
        perform("decompile", &mut st);
        assert!(!st.status.is_empty());
        if let Some(va) = st.listing_va {
            st.line.clear();
            perform("bm-note", &mut st);
            assert!(st.status.contains("Bookmark") || st.status.contains("No program"), "{va} {}", st.status);
        }
        perform("file.close", &mut st);
        assert!(st.program.is_none());
        assert_eq!(st.status, "Program closed");
    }

    #[test]
    fn loaded_program_nav_and_tools_are_not_id_stubs() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/tiny_x64.pe");
        let mut st = ClickState::default();
        st.picked = Some(path);
        perform("file.load", &mut st);
        assert!(st.program.is_some(), "{}", st.status);
        perform("nav.entry", &mut st);
        assert!(st.status.starts_with("Go to "), "{}", st.status);
        perform("nav.next_fn", &mut st);
        assert!(
            st.status.starts_with("Function ") || st.status.contains("No functions"),
            "{}",
            st.status
        );
        perform("nav.back", &mut st);
        assert!(
            st.status.starts_with("Back ") || st.status.contains("nothing to go back"),
            "{}",
            st.status
        );
        perform("tools.benchmarks", &mut st);
        assert!(st.status.contains("function"), "{}", st.status);
        perform("tools.insn_table", &mut st);
        assert!(st.status.starts_with("Instruction table"), "{}", st.status);
        perform("chrome.nav.bookmarks", &mut st);
        assert!(
            st.status.to_ascii_lowercase().contains("bookmark"),
            "{}",
            st.status
        );
        st.line.clear();
        st.picked = None;
        perform("file.add_to_program", &mut st);
        assert!(
            st.status.to_ascii_lowercase().contains("cancelled"),
            "{}",
            st.status
        );
        perform("net.show_connections", &mut st);
        assert_eq!(st.workspace, "Defend");
        perform("dbg.wait_stop", &mut st);
        assert!(st.status.contains("no debug session"), "{}", st.status);
    }

    #[test]
    fn memory_map_and_symbol_table_empty_program_set_status() {
        for id in [
            "chrome.nav.memory_map",
            "chrome.nav.symbol_table",
            "memmap.add",
            "memmap.delete",
            "memmap.r",
            "memmap.w",
            "memmap.x",
            "memmap.goto",
            "memmap-r-0",
            "memmap-w-0",
            "memmap-x-0",
            "memmap-del-0",
            "memmap-go-0",
            "sym-filter",
            "sym-go-1000",
        ] {
            let st = empty(id);
            assert!(
                st.status.contains("No program"),
                "{id} {:?}",
                st.status
            );
        }
    }

    #[test]
    fn memory_map_edits_and_symbol_filter_on_loaded_program() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/tiny_x64.pe");
        let mut st = ClickState::default();
        st.picked = Some(path);
        perform("file.load", &mut st);
        assert!(st.program.is_some(), "{}", st.status);
        let before = st.program.as_ref().unwrap().blocks.len();
        perform("chrome.nav.memory_map", &mut st);
        assert!(st.status.starts_with("Memory Map:"), "{}", st.status);
        assert_eq!(st.workspace, "Search");
        assert_eq!(st.tool, "memory");

        st.line = "plain 10 4".into();
        perform("memmap.add", &mut st);
        assert!(st.status.contains("added plain"), "{}", st.status);
        let plain = st
            .program
            .as_ref()
            .unwrap()
            .blocks
            .iter()
            .position(|block| block.name == "plain")
            .expect("plain block");
        let block = &st.program.as_ref().unwrap().blocks[plain];
        assert!(block.readable);
        assert!(!block.writable);
        assert!(!block.executable);
        assert_eq!(block.va, 0x10);
        assert_eq!(block.size, 4);

        st.line = "extra 0x401000 0x20 RW".into();
        perform("memmap.add", &mut st);
        assert!(st.status.contains("added extra"), "{}", st.status);
        let idx = st
            .program
            .as_ref()
            .unwrap()
            .blocks
            .iter()
            .position(|block| block.name == "extra")
            .expect("extra block");
        assert!(st.program.as_ref().unwrap().blocks[idx].readable);
        assert!(st.program.as_ref().unwrap().blocks[idx].writable);
        assert!(!st.program.as_ref().unwrap().blocks[idx].executable);

        let readable = st.program.as_ref().unwrap().blocks[idx].readable;
        perform(&format!("memmap-r-{idx}"), &mut st);
        assert_eq!(
            st.program.as_ref().unwrap().blocks[idx].readable,
            !readable
        );
        st.index = idx;
        perform("memmap.w", &mut st);
        assert!(!st.program.as_ref().unwrap().blocks[idx].writable);
        perform(&format!("memmap-go-{idx}"), &mut st);
        assert_eq!(st.listing_va, Some(0x401000));
        perform("memmap-del-99999", &mut st);
        assert!(st.status.contains("no block"), "{}", st.status);
        perform(&format!("memmap-del-{idx}"), &mut st);
        assert!(st.status.contains("deleted extra"), "{}", st.status);
        assert!(st
            .program
            .as_ref()
            .unwrap()
            .blocks
            .iter()
            .all(|block| block.name != "extra"));
        perform(&format!("memmap-del-{plain}"), &mut st);
        assert_eq!(st.program.as_ref().unwrap().blocks.len(), before);

        st.line.clear();
        perform("chrome.nav.symbol_table", &mut st);
        assert!(st.status.starts_with("Symbol Table:"), "{}", st.status);
        let unfiltered = st.hits.clone();
        st.line = "___no_such_symbol___".into();
        perform("sym-filter", &mut st);
        assert_eq!(st.status, "Symbol Table: 0");
        assert!(st.hits.is_empty());
        if let Some(hit) = unfiltered.first() {
            let mut parts = hit.split_whitespace();
            let va_s = parts.next().unwrap_or("");
            let name = parts.next().unwrap_or("").to_string();
            if !name.is_empty() {
                st.line = name.clone();
                perform("sym-filter", &mut st);
                assert!(!st.hits.is_empty(), "{}", st.status);
                assert!(st.hits.iter().all(|row| {
                    row.to_ascii_lowercase().contains(&name.to_ascii_lowercase())
                }));
                let va = u64::from_str_radix(va_s.trim_start_matches("0x"), 16).unwrap();
                perform(&format!("sym-go-{va:x}-0"), &mut st);
                assert_eq!(st.listing_va, Some(va));
            }
        }
    }

    #[test]
    fn detail_rows_without_listing_sets_status_when_asked() {
        let mut st = ClickState::default();
        detail_status(&mut st);
        assert!(st.status.contains("detail"), "{}", st.status);
    }

    #[test]
    fn dialog_confirm_and_cancel() {
        let closed = empty("dlg-close");
        assert_eq!(closed.status, "Closed");
        assert!(closed.dialog.is_none());
        let mut st = ClickState::default();
        perform("dlg-analyze", &mut st);
        assert_eq!(st.dialog.as_deref(), Some("Analyze"));
        assert!(!st.analyze_on.is_empty(), "{}", st.status);
        perform("analysis.dlg.cancel", &mut st);
        assert!(st.dialog.is_none());
        let launch = empty("launch-go");
        assert!(launch.status.to_ascii_lowercase().contains("launch image") || launch.status.contains("required"), "{}", launch.status);
        assert!(launch.debugger.session.is_none());
    }

    #[test]
    fn decode_listing_and_recipe_empty() {
        let mut st = ClickState::default();
        perform("listing-syntax", &mut st);
        assert!(st.status.starts_with("Syntax"), "{}", st.status);
        let detail_before = st.decode.detail;
        perform("listing-detail", &mut st);
        assert_eq!(st.decode.detail, !detail_before);
        assert!(st.status.contains("Detail"), "{}", st.status);
        perform("dec-mode", &mut st);
        assert_ne!(st.decrypt.mode, "cbc");
        perform("preset-xor_key", &mut st);
        assert!(st.status.contains("xor_key"), "{}", st.status);
        perform("op-reverse", &mut st);
        assert_eq!(st.recipe, vec!["reverse".to_string()]);
        st.line = "12:NOP".into();
        perform("listing-mnem", &mut st);
        assert!(st.status.contains("12:NOP"), "{}", st.status);
    }

    #[test]
    fn overview_types_and_bookmarks_empty_program_set_status() {
        for id in [
            "overview.show",
            "window.center.overview",
            "pane.pane_overview_win",
            "dtm.show",
            "dtm.apply",
            "dtm.apply_cursor",
            "window.center.datatypes",
            "pane.pane_dtm_win",
            "dtm-sel-0",
            "bookmarks.add",
            "bookmarks.add_cursor",
            "chrome.nav.bookmarks",
            "pane.pane_bookmarks",
        ] {
            let st = empty(id);
            assert!(
                st.status.contains("No program"),
                "{id} {:?}",
                st.status
            );
        }
    }

    #[test]
    fn overview_types_and_bookmarks_on_loaded_program() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/tiny_x64.pe");
        let mut st = ClickState::default();
        st.picked = Some(path);
        perform("file.load", &mut st);
        assert!(st.program.is_some(), "{}", st.status);
        let expected = overview_lines(st.program.as_ref().unwrap());
        perform("overview.show", &mut st);
        assert_eq!(st.workspace, "Search");
        assert_eq!(st.tool, "overview");
        assert_eq!(st.hits, expected);
        assert!(st.status.starts_with("Overview · "), "{}", st.status);
        assert!(st.hits.iter().any(|line| line.starts_with("name ")));
        assert!(st.hits.iter().any(|line| line.starts_with("format ")));
        assert!(st.hits.iter().any(|line| line.starts_with("image base ")));
        assert!(st.hits.iter().any(|line| line.starts_with("entry ")));
        assert!(st.hits.iter().any(|line| line.starts_with("functions ")));
        assert!(st.hits.iter().any(|line| line.starts_with("strings ")));
        assert!(st.hits.iter().any(|line| line.starts_with("sections ")));

        st.program_mut()
            .unwrap()
            .edits
            .set_user_type("Widget", "struct Widget { int id; }");
        let user_count = st.program.as_ref().unwrap().edits.user_types.len();
        perform("dtm.show", &mut st);
        assert!(st.status.starts_with("Data Type Manager:"), "{}", st.status);
        assert!(st.hits.iter().any(|name| name == "void"));
        assert!(st.hits.iter().any(|name| name == "Widget"));
        assert!(st.hits.iter().all(|name| {
            BUILTIN_TYPES.contains(&name.as_str()) || name == "Widget"
        }));

        let void_idx = data_type_names(st.program.as_ref().unwrap())
            .iter()
            .position(|name| name == "void")
            .expect("void");
        perform(&format!("dtm-sel-{void_idx}"), &mut st);
        assert_eq!(st.selected_type, "void");
        perform("dtm-sel-99999", &mut st);
        assert_eq!(st.selected_type, "void");
        assert!(st.status.contains("type name"), "{}", st.status);

        let va = st
            .listing_va
            .or(st.program.as_ref().unwrap().entry)
            .unwrap_or(st.program.as_ref().unwrap().image_base);
        st.listing_va = None;
        perform("dtm.apply", &mut st);
        assert!(
            st.status.contains("listing address"),
            "{}",
            st.status
        );
        assert!(st.program.as_ref().unwrap().edits.retype_at(va).is_none());

        st.listing_va = Some(va);
        perform("dtm.apply", &mut st);
        assert_eq!(
            st.program.as_ref().unwrap().edits.retype_at(va),
            Some("void")
        );
        assert_eq!(st.program.as_ref().unwrap().edits.user_types.len(), user_count);

        st.selected_type = "NotAType".into();
        perform("dtm.apply", &mut st);
        assert_eq!(
            st.program.as_ref().unwrap().edits.retype_at(va),
            Some("void")
        );
        assert!(!st
            .program
            .as_ref()
            .unwrap()
            .edits
            .user_types
            .contains_key("NotAType"));
        assert!(st.status.contains("type name"), "{}", st.status);

        let widget_idx = data_type_names(st.program.as_ref().unwrap())
            .iter()
            .position(|name| name == "Widget")
            .expect("Widget");
        perform(&format!("dtm-sel-{widget_idx}"), &mut st);
        assert_eq!(st.selected_type, "Widget");
        perform("dtm.apply", &mut st);
        assert_eq!(
            st.program.as_ref().unwrap().edits.retype_at(va),
            Some("Widget")
        );

        st.listing_va = None;
        st.line.clear();
        let comments_before = st.program.as_ref().unwrap().edits.comments.len();
        perform("bookmarks.add", &mut st);
        assert!(
            st.status.to_ascii_lowercase().contains("cursor"),
            "{}",
            st.status
        );
        assert_eq!(
            st.program.as_ref().unwrap().edits.comments.len(),
            comments_before
        );

        st.listing_va = Some(va);
        st.line.clear();
        perform("bookmarks.add", &mut st);
        assert!(st.status.starts_with("Bookmark "), "{}", st.status);
        let rows = bookmark_rows(st.program.as_ref().unwrap());
        assert!(
            rows.iter()
                .any(|(row_va, kind, text)| *row_va == va && *kind == "Plate" && text.contains("Note")),
            "{rows:?}"
        );
        perform("chrome.nav.bookmarks", &mut st);
        assert!(st.status.starts_with("Bookmarks:"), "{}", st.status);
        assert!(st.hits.iter().any(|line| {
            line.contains(&format!("{va:#x}")) && line.contains("Plate") && line.contains("Note")
        }));
    }

    #[test]
    fn settings_pages_and_exit_flag() {
        let mut st = ClickState::default();
        perform("gear-layouts", &mut st);
        assert_eq!(st.workspace, "Settings");
        assert!(st.status.contains("Layouts"));
        perform("settings-exit", &mut st);
        assert!(st.quit);
        perform("set-neon", &mut st);
        assert!(st.dark);
        assert_eq!(st.appearance, "future_console");
    }

    #[test]
    fn every_menu_item_across_all_12_menus_has_real_handler() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/tiny_x64.pe");
        assert_eq!(crate::gpui_layout::MENUS.len(), 12);
        for menu in crate::gpui_layout::MENUS {
            for item in menu.items {
                // 1. Empty state must set a real status (never raw ID echo).
                let mut empty_st = ClickState::default();
                perform(item.id, &mut empty_st);
                assert!(
                    !empty_st.status.is_empty() && empty_st.status != item.id,
                    "Menu {} item {} echoed raw ID on empty state: {:?}",
                    menu.name,
                    item.id,
                    empty_st.status
                );
                // 2. Loaded program state must also never fall through to raw ID echo.
                let mut loaded = ClickState::default();
                loaded.picked = Some(path.clone());
                perform("file.load", &mut loaded);
                assert!(loaded.program.is_some());
                loaded.picked = None;
                perform(item.id, &mut loaded);
                assert!(
                    !loaded.status.is_empty() && loaded.status != item.id,
                    "Menu {} item {} echoed raw ID on loaded program: {:?}",
                    menu.name,
                    item.id,
                    loaded.status
                );
            }
        }
    }

    #[test]
    fn window_search_select_help_and_debug_items_open_real_surfaces() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/tiny_x64.pe");
        let mut st = ClickState::default();
        st.picked = Some(path);
        perform("file.load", &mut st);
        assert!(st.program.is_some());
        assert_eq!(st.workspace, "Reverse");
        assert!(st.tool.is_empty());

        // Window menu items previously unhandled
        perform("window.providers", &mut st);
        assert_eq!(st.tool, "providers");
        assert_eq!(st.status, "Providers");

        perform("window.center.listing", &mut st);
        assert_eq!(st.workspace, "Reverse");
        assert!(st.tool.is_empty());

        perform("window.center.decompiler", &mut st);
        assert_eq!(st.workspace, "Reverse");
        assert!(st.tool.is_empty());
        assert!(st.decomp.is_some());

        perform("window.dock.console", &mut st);
        assert_eq!(st.bottom_tab, "console");

        perform("window.dock.project", &mut st);
        assert_eq!(st.workspace, "Project");

        // Search opens real interactive search/decrypt/strings tools
        st.line = "90".into();
        perform("search.memory", &mut st);
        assert_eq!(st.tool, "search");
        assert!(st.capture_line);

        perform("search.decrypt", &mut st);
        assert_eq!(st.tool, "decrypt");

        perform("search.strings", &mut st);
        assert_eq!(st.tool, "strings");

        // Navigation clears inspector tool so user returns to Reverse listing
        perform("nav.entry", &mut st);
        assert_eq!(st.workspace, "Reverse");
        assert!(st.tool.is_empty());

        // Select table/xrefs opens visible hits inspector
        perform("select.all", &mut st);
        perform("select.table", &mut st);
        assert_eq!(st.tool, "hits");

        // Bookmarks add, navigate, and delete
        perform("nav.entry", &mut st);
        let va = st.listing_va.unwrap();
        perform("bookmarks.add", &mut st);
        assert!(st.program.as_ref().unwrap().edits.comments.len() >= 1);
        perform(&format!("bm-go-{va:x}"), &mut st);
        assert_eq!(st.listing_va, Some(va));
        perform("bookmarks.delete", &mut st);
        assert!(st.status.contains("Deleted"), "{}", st.status);

        // Help Contents opens Help (not Preferences) and Help Log opens Help
        perform("help.contents", &mut st);
        assert_eq!(st.workspace, "Settings");
        assert_eq!(st.status, "Help");
        perform("help.log", &mut st);
        assert_eq!(st.workspace, "Settings");
        assert_eq!(st.status, "Show log");

        // Debugger Attach switches directly to Debug Targets
        perform("dbg.attach", &mut st);
        assert_eq!(st.workspace, "Debug");
        assert_eq!(st.debugger.active_tab, crate::debugger::DebuggerPane::Targets);
    }

    #[test]
    fn defend_connection_and_peer_direct_decompile_workflow() {
        use crate::network::IfaceSummary;
        use ghidrust_net_schema::ConnectionView;

        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/tiny_x64.pe")
            .canonicalize()
            .unwrap();
        let fixture_str = fixture.display().to_string();

        let mut st = ClickState::default();
        st.network.iface_infos = vec![
            IfaceSummary {
                name: "Wi-Fi".into(),
                description: "Intel(R) Wi-Fi 6E AX211".into(),
                ipv4: Some("192.168.1.42".into()),
                ips: vec!["192.168.1.42".into()],
                guid: Some("{WIFI-GUID}".into()),
                up: true,
                loopback: false,
                kind: "os".into(),
            },
            IfaceSummary {
                name: "Loopback Pseudo-Interface 1".into(),
                description: "Software Loopback".into(),
                ipv4: Some("127.0.0.1".into()),
                ips: vec!["127.0.0.1".into(), "::1".into()],
                guid: None,
                up: true,
                loopback: true,
                kind: "loopback".into(),
            },
        ];
        st.network.connections = vec![
            ConnectionView {
                proto: "tcp".into(),
                local: "192.168.1.42:51234".into(),
                remote: "142.250.80.46:443".into(),
                state: "established".into(),
                pid: 4001,
                pid_confidence: Confidence::Exact,
                image_path: Some(fixture_str.clone()),
                image_confidence: Confidence::Exact,
            },
            ConnectionView {
                proto: "tcp".into(),
                local: "127.0.0.1:54321".into(),
                remote: "127.0.0.1:8080".into(),
                state: "established".into(),
                pid: 4002,
                pid_confidence: Confidence::Exact,
                image_path: Some(r"Z:\missing\client.exe".into()),
                image_confidence: Confidence::Exact,
            },
            ConnectionView {
                proto: "tcp".into(),
                local: "127.0.0.1:8080".into(),
                remote: "0.0.0.0:0".into(),
                state: "listen".into(),
                pid: 4003,
                pid_confidence: Confidence::Exact,
                image_path: Some(fixture_str.clone()),
                image_confidence: Confidence::Exact,
            },
            ConnectionView {
                proto: "tcp".into(),
                local: "0.0.0.0:135".into(),
                remote: "0.0.0.0:0".into(),
                state: "listen".into(),
                pid: 4,
                pid_confidence: Confidence::Exact,
                image_path: None,
                image_confidence: Confidence::Unknown,
            },
        ];

        // 1. Decompile selected connection target binary -> loads in Reverse + Stage-0 pseudo-C!
        st.network.selected_conn = Some(0);
        perform("net.conn.decompile", &mut st);
        assert!(st.program.is_some(), "{}", st.status);
        assert_eq!(st.workspace, "Reverse");
        assert!(st.tool.is_empty());
        assert!(st.listing_va.is_some());
        assert!(
            st.decomp.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false),
            "auto-decompile must populate pseudo-C"
        );
        assert!(st.status.contains("Loaded & decompiled"), "{}", st.status);

        // 2. Decompile correlated loopback peer binary from connection 1 -> loads server (tiny_x64.pe)!
        st.program = None;
        st.decomp = None;
        st.workspace = "Defend".into();
        st.network.selected_conn = Some(1);
        perform("net.conn.decompile_peer", &mut st);
        assert!(st.program.is_some(), "{}", st.status);
        assert_eq!(st.workspace, "Reverse");
        assert!(st.decomp.is_some());
        assert!(st.status.contains("peer"), "{}", st.status);

        // 3. Missing file on disk reports honest error without crashing
        perform("net.conn.decompile", &mut st);
        assert!(st.status.contains("not accessible on disk"), "{}", st.status);

        // 4. Protected/kernel row reports honest error without crashing
        st.network.selected_conn = Some(3);
        perform("net.conn.decompile", &mut st);
        assert!(
            st.status.contains("protected") || st.status.contains("kernel"),
            "{}",
            st.status
        );

        // 5. Connection filters
        st.line = "Wi-Fi".into();
        perform("conn-iface", &mut st);
        assert_eq!(st.network.conn_filter_iface, "Wi-Fi");
        st.line = "tiny".into();
        perform("conn-query", &mut st);
        assert_eq!(st.network.conn_filter_query, "tiny");
        perform("conn-clear-filters", &mut st);
        assert!(st.network.conn_filter_iface.is_empty());
        assert!(st.network.conn_filter_query.is_empty());
    }

    #[test]
    fn reverse_unanalyzed_to_analyzed_navigator_decompiler_and_context_menu() {
        use crate::gpui_panes::{
            function_nav_rows, import_nav_rows, program_reverse_stats, section_nav_rows,
            string_nav_rows, DecompEngine,
        };

        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/analysis_lab.pe");
        let mut st = ClickState::default();
        st.picked = Some(fixture);
        perform("file.load", &mut st);
        assert!(st.program.is_some(), "{}", st.status);
        assert_eq!(st.workspace, "Reverse");
        assert!(!st.analyzed, "freshly loaded binary must start Not analyzed");
        assert_eq!(st.left_tab, "functions");
        assert!(
            st.status.contains("not analyzed"),
            "load status should guide user: {}",
            st.status
        );

        // Before analysis: entry point is listed in Functions with ENTRY + decompiled Stage-1 C
        let prog = st.program.as_ref().unwrap();
        let entry_va = prog.entry.expect("entry");
        let funcs_before = function_nav_rows(prog, &st.decompiled_cache, "");
        assert_eq!(funcs_before.len(), 1);
        assert!(funcs_before[0].is_entry);
        assert_eq!(funcs_before[0].va, entry_va);
        assert!(funcs_before[0].is_decompiled);
        assert_eq!(
            st.decomp_record.as_ref().map(|r| r.engine),
            Some(DecompEngine::Stage1)
        );

        // 1-click Auto Analyze transitions cleanly to Analyzed and populates discovered counts
        perform("reverse.auto_analyze", &mut st);
        assert!(st.analyzed, "reverse.auto_analyze must transition to Analyzed");
        assert!(st.status.starts_with("Analyzed "), "{}", st.status);
        let prog = st.program.as_ref().unwrap();
        let stats = program_reverse_stats(prog);
        assert!(stats.function_count >= 2, "analysis_lab.pe should discover functions");
        let funcs_after = function_nav_rows(prog, &st.decompiled_cache, "");
        assert!(funcs_after.len() >= 2);
        assert!(funcs_after.iter().any(|f| f.is_entry));

        // Clicking a second discovered function jumps, selects, and caches decompiled Stage-1 C
        let second_fn = funcs_after
            .iter()
            .find(|f| f.va != entry_va)
            .expect("second function")
            .va;
        perform(&format!("fn-go-1-{second_fn:x}"), &mut st);
        assert_eq!(st.listing_va, Some(second_fn));
        assert!(st.decompiled_cache.contains_key(&second_fn));
        assert_eq!(
            st.decomp_record.as_ref().map(|r| r.entry_va),
            Some(second_fn)
        );

        // Switching left tabs (Functions / Strings / Imports / Sections) & live filter
        for (id, tab) in [
            ("reverse.tab.strings", "strings"),
            ("reverse.tab.imports", "imports"),
            ("reverse.tab.sections", "sections"),
            ("reverse.tab.functions", "functions"),
        ] {
            perform(id, &mut st);
            assert_eq!(st.left_tab, tab);
            assert!(st.status.starts_with("Navigator:"), "{}", st.status);
        }
        let prog = st.program.as_ref().unwrap();
        let secs = section_nav_rows(prog, "");
        assert!(!secs.is_empty());
        assert!(secs.iter().any(|s| s.role == "Executable Code"));
        assert!(secs.iter().all(|s| !s.role.contains("empty module")));
        let _strs = string_nav_rows(prog, "");
        let _imps = import_nav_rows(prog, "");

        st.line = "FUN_".into();
        perform("reverse.nav_filter", &mut st);
        assert_eq!(st.nav_filter, "FUN_");
        perform("reverse.nav_filter_clear", &mut st);
        assert!(st.nav_filter.is_empty());

        // Switching decompile stage: Quick (Stage-0 Preview) -> Full C (Stage-1) -> Refresh
        perform("decompile.quick", &mut st);
        assert_eq!(
            st.decomp_record.as_ref().map(|r| r.engine),
            Some(DecompEngine::Stage0)
        );
        assert!(st.status.contains("Preview (Stage 0)"), "{}", st.status);

        perform("decompile.full", &mut st);
        assert_eq!(
            st.decomp_record.as_ref().map(|r| r.engine),
            Some(DecompEngine::Stage1)
        );
        assert!(st.status.contains("Decompiled · Full C"), "{}", st.status);

        perform("decompile.refresh", &mut st);
        assert!(st.decomp_record.is_some());

        // Reverse right-click context menu actions all run real handlers
        for id in [
            "reverse.ctx.decompile",
            "reverse.ctx.decompile_full",
            "reverse.ctx.graph",
            "reverse.ctx.xrefs",
            "reverse.ctx.rename",
            "reverse.ctx.bookmark",
            "reverse.ctx.copy_va",
            "reverse.ctx.copy_insn",
        ] {
            st.line = format!("{entry_va:#x}");
            perform(id, &mut st);
            assert!(
                !st.status.is_empty() && st.status != id,
                "Context action {id} echoed raw ID: {:?}",
                st.status
            );
        }
    }

    #[test]
    fn reverse_empty_state_lists_and_opens_imported_project_binaries() {
        let dir = std::env::temp_dir().join(format!(
            "ghidrust-rev-empty-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/tiny_x64.pe");
        let mut st = ClickState::default();
        st.picked = Some(dir.clone());
        perform("file.new_project", &mut st);
        assert!(st.project.is_some());

        // Import binary into project -> loads & guides user clearly
        st.picked = Some(fixture);
        perform("file.import", &mut st);
        assert!(st.program.is_some(), "{}", st.status);
        assert!(st.status.contains("Imported"), "{}", st.status);
        let file_id = st.project.as_ref().unwrap().meta.files[0].id.clone();

        // Close program and click Reverse rail -> Reverse body with project binary ready to open
        perform("file.close", &mut st);
        assert!(st.program.is_none());
        perform("rail-Reverse", &mut st);
        assert_eq!(st.workspace, "Reverse");
        assert_eq!(
            crate::gpui_layout::body(st.workspace_ready, st.program.is_some(), &st.workspace, false, &st.tool),
            crate::gpui_layout::Body::CodeBrowser
        );
        assert_eq!(st.project.as_ref().unwrap().tree_rows().files.len(), 1);

        // "Open in Reverse" opens binary in Not analyzed state with NO silent CPU decompile
        st.line = file_id.clone();
        perform("reverse.open_file", &mut st);
        assert!(st.program.is_some(), "{}", st.status);
        assert_eq!(st.workspace, "Reverse");
        assert!(!st.analyzed);
        assert!(
            st.decomp.is_none() && st.decomp_record.is_none(),
            "Open in Reverse must not silently run Stage-1 CPU decompilation"
        );

        // Close again and click "Open & Analyze" -> opens in Reverse AND transitions to Analyzed
        perform("file.close", &mut st);
        st.line = file_id;
        perform("reverse.open_and_analyze", &mut st);
        assert!(st.program.is_some(), "{}", st.status);
        assert_eq!(st.workspace, "Reverse");
        assert!(st.analyzed, "Open & Analyze must finish analyzed: {}", st.status);
        assert!(st.decomp_record.is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn arm_os_heavy_actions_enqueue_background_jobs_without_blocking_and_guard_duplicates() {
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/analysis_lab.pe");
        let mut st = ClickState::default();
        st.picked = Some(fixture.clone());
        // Load synchronously first in test setup
        perform("file.load", &mut st);
        assert!(st.program.is_some());

        // Enable live GPUI mode (`arm_os = true`)
        st.arm_os = true;
        st.pending_jobs.clear();

        // 1. Auto Analyze returns immediately and enqueues StartAnalysis (no blocking!)
        perform("reverse.auto_analyze", &mut st);
        assert!(st.analysis_active);
        assert_eq!(st.pending_jobs.len(), 1);
        assert!(matches!(
            st.pending_jobs[0],
            PendingJobRequest::StartAnalysis { .. }
        ));

        // 2. Double-clicking Auto Analyze while active does NOT queue a duplicate job!
        st.pending_jobs.clear();
        perform("reverse.auto_analyze", &mut st);
        assert!(st.pending_jobs.is_empty(), "duplicate analysis must be guarded");
        assert!(st.status.contains("already running"), "{}", st.status);

        // 3. Cancel queues CancelAnalysis cleanly
        perform("reverse.cancel_analysis", &mut st);
        assert!(st.analysis_cancelling);
        assert_eq!(st.pending_jobs.len(), 1);
        assert!(matches!(
            st.pending_jobs[0],
            PendingJobRequest::CancelAnalysis
        ));

        // 4. Forced decompile, heavy searches, Defend refresh, and binary load all enqueue jobs
        st.pending_jobs.clear();
        perform("decompile.full", &mut st);
        perform("search.strings", &mut st);
        perform("search.crypto_constants", &mut st);
        perform("refresh-ifaces", &mut st);
        perform("dbg.attach", &mut st);
        st.picked = Some(fixture);
        perform("file.load", &mut st);
        assert_eq!(st.pending_jobs.len(), 6);
        assert!(matches!(st.pending_jobs[0], PendingJobRequest::Decompile { force: true, .. }));
        assert!(matches!(st.pending_jobs[1], PendingJobRequest::RunSearch { kind: SearchJobKind::Strings }));
        assert!(matches!(st.pending_jobs[2], PendingJobRequest::RunSearch { kind: SearchJobKind::CryptConstants }));
        assert!(matches!(st.pending_jobs[3], PendingJobRequest::RefreshDefend { include_ifaces: true }));
        assert!(matches!(st.pending_jobs[4], PendingJobRequest::RefreshDebugTargets));
        assert!(matches!(st.pending_jobs[5], PendingJobRequest::LoadPath { .. }));
    }

    #[test]
    fn gpu_decompile_ui_full_workflow_single_batch_cancel_export_and_close() {
        use crate::gpui_panes::{function_nav_rows, DecompEngine};

        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/analysis_lab.pe");
        let mut st = ClickState::default();
        st.picked = Some(fixture);
        perform("file.load", &mut st);
        assert!(st.program.is_some(), "{}", st.status);
        perform("reverse.auto_analyze", &mut st);
        assert!(st.analyzed, "{}", st.status);

        // 1. Open GPU Decompile panel -> probes backend honestly & opens Dialog::Gpu
        perform("analysis.gpu_decompile", &mut st);
        assert_eq!(st.dialog.as_deref(), Some("Gpu"));
        assert!(st.gpu_backend.is_some());
        assert!(st.status.contains("GPU Decompile"), "{}", st.status);

        perform("gpu.probe", &mut st);
        let backend = st.gpu_backend.as_ref().expect("gpu backend probed");
        assert!(!backend.summary.is_empty());
        if backend.hardware_gpu {
            assert!(
                st.status.starts_with("GPU: ") || st.status.contains("Detected device:"),
                "unexpected hardware GPU probe status: {}",
                st.status
            );
        } else {
            assert!(
                st.status.contains("CPU fallback"),
                "unexpected CPU fallback probe status: {}",
                st.status
            );
        }

        // 2. Single-function GPU chip (`reverse.decomp.gpu`) in headless mode
        perform("reverse.decomp.gpu", &mut st);
        assert!(st.dialog.is_none());
        let rec = st.decomp_record.as_ref().expect("gpu decomp record");
        assert_eq!(rec.engine, DecompEngine::Gpu);
        assert!(rec.gpu_backend.is_some());
        assert!(rec.elapsed_ms.is_some());
        assert!(rec.ir_count.is_some());
        assert!(st.decomp.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false));
        assert!(st.status.contains("Decompiled · GPU"), "{}", st.status);
        let entry_va = rec.entry_va;
        let nav_rows = function_nav_rows(st.program.as_ref().unwrap(), &st.decompiled_cache, "");
        assert!(
            nav_rows
                .iter()
                .any(|r| r.va == entry_va && r.engine == Some(DecompEngine::Gpu)),
            "Functions navigator must tag GPU-decompiled entry"
        );

        // Switch chips: Stage0 -> Stage1 -> GPU
        perform("reverse.decomp.stage0", &mut st);
        assert_eq!(st.decomp_record.as_ref().map(|r| r.engine), Some(DecompEngine::Stage0));
        perform("reverse.decomp.stage1", &mut st);
        assert_eq!(st.decomp_record.as_ref().map(|r| r.engine), Some(DecompEngine::Stage1));
        perform("reverse.decomp.gpu", &mut st);
        assert_eq!(st.decomp_record.as_ref().map(|r| r.engine), Some(DecompEngine::Gpu));

        // 3. Batch all functions (`gpu.batch`) in headless mode populates decompiled_cache for every function
        perform("gpu.batch", &mut st);
        let report = st.gpu_batch_report.as_ref().expect("gpu batch report").clone();
        assert!(report.functions_decompiled >= 2, "expected >=2 functions: {}", report.functions_decompiled);
        assert!(st.decompiled_cache.len() >= report.functions_decompiled);
        for f in &report.functions {
            let cached = st.decompiled_cache.get(&f.entry).expect("function cached");
            assert_eq!(cached.engine, DecompEngine::Gpu);
        }
        assert!(st.status.contains("GPU batch decompiled"), "{}", st.status);

        // 4. Jump from GPU batch panel result row directly into Reverse C pane
        let second = report
            .functions
            .iter()
            .find(|f| f.entry != entry_va)
            .expect("second batch function");
        st.dialog = Some("Gpu".into());
        perform(&format!("gpu-jump-{:x}", second.entry), &mut st);
        assert!(st.dialog.is_none());
        assert_eq!(st.workspace, "Reverse");
        assert_eq!(st.listing_va, Some(second.entry));
        assert_eq!(st.decomp_record.as_ref().map(|r| r.entry_va), Some(second.entry));
        assert!(st.decomp.is_some());

        // 5. Export `.gdecomp` container via `gpu.export`
        let out_file = std::env::temp_dir().join(format!(
            "ghidrust-ui-gpu-export-{}.gdecomp",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&out_file);
        st.picked = Some(out_file.clone());
        perform("gpu.export", &mut st);
        assert!(st.status.contains("Exported"), "{}", st.status);
        assert!(st.gpu_export_path.is_some());
        let raw = std::fs::read(&out_file).expect("read .gdecomp");
        assert!(raw.starts_with(b"GDEC"), "must start with GDEC magic");
        let decoded = ghidrust_decomp::gpu_decompile::decode_gdecomp_pseudo_c(&raw)
            .expect("decode GDEC");
        assert!(!decoded.trim().is_empty());
        let _ = std::fs::remove_file(&out_file);

        // 6. Live GPUI async mode (`arm_os = true`): single GPU chip, batch enqueue, duplicate guard, cancel
        st.arm_os = true;
        st.pending_jobs.clear();
        perform("reverse.decomp.gpu", &mut st);
        assert_eq!(st.pending_jobs.len(), 1);
        assert!(matches!(
            st.pending_jobs[0],
            PendingJobRequest::Decompile {
                engine: DecompEngine::Gpu,
                force: true,
                ..
            }
        ));

        st.pending_jobs.clear();
        perform("gpu.batch", &mut st);
        assert!(st.gpu_batch_active);
        assert_eq!(st.pending_jobs.len(), 1);
        assert!(matches!(
            st.pending_jobs[0],
            PendingJobRequest::StartGpuBatch { .. }
        ));

        // Duplicate batch launch while active must be guarded
        st.pending_jobs.clear();
        perform("gpu.batch", &mut st);
        assert!(st.pending_jobs.is_empty(), "duplicate GPU batch must be guarded");
        assert!(st.status.contains("already running"), "{}", st.status);

        // Cancel batch enqueues CancelGpuBatch
        perform("gpu.batch.cancel", &mut st);
        assert!(st.gpu_batch_cancelling);
        assert_eq!(st.pending_jobs.len(), 1);
        assert!(matches!(
            st.pending_jobs[0],
            PendingJobRequest::CancelGpuBatch
        ));

        // 7. Closing program resets all GPU batch & cache state cleanly
        st.arm_os = false;
        perform("file.close", &mut st);
        assert!(!st.gpu_batch_active);
        assert!(!st.gpu_batch_cancelling);
        assert!(st.gpu_batch_report.is_none());
        assert!(st.gpu_export_path.is_none());
        assert!(st.decompiled_cache.is_empty());
    }

    #[test]
    fn every_gpui_action_runs_on_loaded_program_and_covers_all_surfaces() {
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/tiny_x64.pe");
        let load_fresh = || {
            let mut st = ClickState::default();
            st.picked = Some(fixture.clone());
            perform("file.load", &mut st);
            assert!(st.program.is_some(), "{}", st.status);
            st.picked = None;
            st
        };

        let mut st = load_fresh();
        for id in GPUI_ACTIONS {
            // Reload if a previous action closed the program or flagged quit.
            if st.program.is_none() || st.quit {
                st = load_fresh();
            }
            st.picked = None;
            perform(id, &mut st);
            assert!(
                !st.status.is_empty(),
                "GPUI_ACTIONS entry `{id}` set empty status"
            );
            if id.contains('.') || id.contains('-') {
                assert!(
                    st.status != *id,
                    "GPUI_ACTIONS entry `{id}` echoed raw action ID: {:?}",
                    st.status
                );
            }
        }

        // Explicitly verify core workspace/surface switcher & action families across
        // Reverse, Defend IDS/IPS, GPU Decompile, Debug, Project, Agent, Palette, Settings.
        let mut st = load_fresh();
        let surface_actions = [
            "rail-Project",
            "rail-Reverse",
            "rail-Defend",
            "rail-Debug",
            "rail-Agent",
            "rail-Settings",
            "chrome.palette",
            "analysis.gpu_decompile",
            "gpu.probe",
            "reverse.decomp.gpu",
            "gpu.batch",
            "net.show_connections",
            "net.show_capture",
            "net.show_alerts",
            "net.show_rules",
            "net.show_dig",
            "net.refresh_connections",
            "refresh-ifaces",
            "ips-on",
            "ips-off",
            "dbg.attach",
            "dbg.refresh_debug",
            "chrome.gear.preferences",
            "window.layouts",
            "window.plugins",
            "help.about",
            "help.contents",
        ];
        for id in surface_actions {
            perform(id, &mut st);
            assert!(
                !st.status.is_empty() && st.status != id,
                "Surface action `{id}` failed or echoed raw ID: {:?}",
                st.status
            );
        }
    }

    #[test]
    fn gpu_load_and_batch_and_reverse_handoff_post_load_actions() {
        use crate::gpui_jobs::PostLoadAction;

        let dir = std::env::temp_dir().join(format!(
            "ghidrust-handoff-gpu-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/analysis_lab.pe");
        let mut st = ClickState::default();
        st.picked = Some(dir.clone());
        perform("file.new_project", &mut st);
        st.picked = Some(fixture);
        perform("file.import", &mut st);
        let file_id = st.project.as_ref().unwrap().meta.files[0].id.clone();
        perform("file.close", &mut st);
        assert!(st.program.is_none());

        // 1. Headless: Dialog::Gpu with program == None -> `gpu.load_and_batch` loads & batch-decompiles (never "No program open")
        perform("analysis.gpu_decompile", &mut st);
        assert_eq!(st.dialog.as_deref(), Some("Gpu"));
        st.line = file_id.clone();
        perform("gpu.load_and_batch", &mut st);
        assert!(st.program.is_some(), "{}", st.status);
        assert!(!st.status.contains("No program open"), "{}", st.status);
        assert_eq!(st.dialog.as_deref(), Some("Gpu"));
        assert!(st.gpu_batch_report.is_some(), "expected GPU batch report");
        assert!(!st.decompiled_cache.is_empty(), "expected GPU cached output");

        // 2. Headless: `reverse.open_and_configure` opens binary cleanly without running analysis/decomp, and opens Dialog::Analyze
        perform("file.close", &mut st);
        st.line = file_id.clone();
        perform("reverse.open_and_configure", &mut st);
        assert!(st.program.is_some(), "{}", st.status);
        assert_eq!(st.workspace, "Reverse");
        assert!(!st.analyzed, "Configure & Analyze must wait for user Run click");
        assert!(
            st.decomp.is_none() && st.decomp_record.is_none(),
            "Configure & Analyze must not silently decompile before Run"
        );
        assert_eq!(st.dialog.as_deref(), Some("Analyze"));
        assert!(!st.analyze_on.is_empty());

        // 3. Headless: `reverse.open_and_gpu_decompile` loads & runs GPU batch directly
        perform("file.close", &mut st);
        st.line = file_id.clone();
        perform("reverse.open_and_gpu_decompile", &mut st);
        assert!(st.program.is_some(), "{}", st.status);
        assert_eq!(st.dialog.as_deref(), Some("Gpu"));
        assert!(st.gpu_batch_report.is_some());

        // 4. Live GPUI async mode (`arm_os = true`): verify PostLoadAction variants & dialog state
        perform("file.close", &mut st);
        st.arm_os = true;

        // 4a. `gpu.load_and_batch` keeps Dialog::Gpu open and enqueues PostLoadAction::GpuBatchDecompile
        st.pending_jobs.clear();
        st.dialog = Some("Gpu".into());
        st.line = file_id.clone();
        perform("gpu.load_and_batch", &mut st);
        assert_eq!(st.dialog.as_deref(), Some("Gpu"));
        assert_eq!(st.pending_jobs.len(), 1);
        assert!(matches!(
            &st.pending_jobs[0],
            PendingJobRequest::LoadProjectFile {
                file_id: id,
                post_action: PostLoadAction::GpuBatchDecompile,
            } if id == &file_id
        ));

        // 4b. `reverse.open_and_configure` opens Dialog::Analyze and enqueues PostLoadAction::OpenAnalyzeDialog
        st.pending_jobs.clear();
        st.dialog = None;
        st.line = file_id.clone();
        perform("reverse.open_and_configure", &mut st);
        assert_eq!(st.dialog.as_deref(), Some("Analyze"));
        assert_eq!(st.pending_jobs.len(), 1);
        assert!(matches!(
            &st.pending_jobs[0],
            PendingJobRequest::LoadProjectFile {
                file_id: id,
                post_action: PostLoadAction::OpenAnalyzeDialog,
            } if id == &file_id
        ));

        // 4c. `reverse.open_and_gpu_decompile` opens Dialog::Gpu and enqueues PostLoadAction::GpuBatchDecompile
        st.pending_jobs.clear();
        st.dialog = None;
        st.line = file_id.clone();
        perform("reverse.open_and_gpu_decompile", &mut st);
        assert_eq!(st.dialog.as_deref(), Some("Gpu"));
        assert_eq!(st.pending_jobs.len(), 1);
        assert!(matches!(
            &st.pending_jobs[0],
            PendingJobRequest::LoadProjectFile {
                file_id: id,
                post_action: PostLoadAction::GpuBatchDecompile,
            } if id == &file_id
        ));

        // 4d. `reverse.open_file` closes dialog and enqueues PostLoadAction::None (no auto-analysis / no auto-decomp)
        st.pending_jobs.clear();
        st.line = file_id.clone();
        perform("reverse.open_file", &mut st);
        assert!(st.dialog.is_none());
        assert_eq!(st.workspace, "Reverse");
        assert_eq!(st.pending_jobs.len(), 1);
        assert!(matches!(
            &st.pending_jobs[0],
            PendingJobRequest::LoadProjectFile {
                file_id: id,
                post_action: PostLoadAction::None,
            } if id == &file_id
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn analyze_dialog_gpu_toggles_and_post_analysis_gpu_batch_chain() {
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/analysis_lab.pe");
        let mut st = ClickState::default();
        st.picked = Some(fixture);
        perform("file.load", &mut st);
        assert!(st.program.is_some());

        // Open Analyze dialog -> defaults populated, toggles start false
        perform("analysis.auto", &mut st);
        assert_eq!(st.dialog.as_deref(), Some("Analyze"));
        assert!(!st.analyze_on.is_empty());
        assert!(!st.analysis_gpu);
        assert!(!st.analysis_gpu_batch_after);

        // Defaults / All / Clear helpers behave distinctly
        perform("analysis.dlg.clear", &mut st);
        assert!(st.analyze_on.iter().all(|(_, on)| !on));
        perform("analysis.dlg.all", &mut st);
        assert!(st.analyze_on.iter().all(|(_, on)| *on));
        perform("analysis.dlg.defaults", &mut st);
        assert!(st.analyze_on.iter().any(|(_, on)| *on));

        // Toggle GPU acceleration & post-analysis GPU batch ON
        perform("analysis.dlg.gpu", &mut st);
        assert!(st.analysis_gpu);
        assert!(st.status.contains("on"), "{}", st.status);

        perform("analysis.dlg.gpu_batch_after", &mut st);
        assert!(st.analysis_gpu_batch_after);
        assert!(st.status.contains("on"), "{}", st.status);

        // Run Analysis in live GPUI mode -> enqueues StartAnalysis with use_gpu=true and gpu_batch_after=true
        st.arm_os = true;
        st.pending_jobs.clear();
        perform("analyze-run", &mut st);
        assert!(st.dialog.is_none());
        assert_eq!(st.workspace, "Reverse");
        assert_eq!(st.pending_jobs.len(), 1);
        assert!(matches!(
            &st.pending_jobs[0],
            PendingJobRequest::StartAnalysis {
                use_gpu: true,
                gpu_batch_after: true,
                mark_analyzed: true,
                ..
            }
        ));
        assert!(st.status.contains("GPU"), "{}", st.status);

        // Toggling off restores false
        perform("analysis.dlg.gpu", &mut st);
        perform("analysis.dlg.gpu_batch_after", &mut st);
        assert!(!st.analysis_gpu);
        assert!(!st.analysis_gpu_batch_after);
    }

    #[test]
    fn gpu_dialog_options_analyze_first_scope_cap_and_honest_timing() {
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/analysis_lab.pe");
        let mut st = ClickState::default();
        st.picked = Some(fixture);
        perform("file.load", &mut st);
        assert!(st.program.is_some());
        assert!(!st.analyzed);
        assert!(st.gpu_analyze_first);
        assert!(st.gpu_scope_all);
        assert_eq!(st.gpu_batch_cap, None);

        // 1. Live GPUI async mode (`arm_os = true`): unanalyzed + gpu_analyze_first => chains Auto Analysis -> GPU Batch
        st.arm_os = true;
        st.pending_jobs.clear();
        perform("analysis.gpu_decompile", &mut st);
        assert_eq!(st.dialog.as_deref(), Some("Gpu"));
        perform("gpu.dlg.run", &mut st);
        assert_eq!(st.dialog.as_deref(), Some("Gpu"));
        assert_eq!(st.pending_jobs.len(), 1);
        assert!(matches!(
            &st.pending_jobs[0],
            PendingJobRequest::StartAnalysis {
                gpu_batch_after: true,
                mark_analyzed: true,
                ..
            }
        ));

        // 2. Toggle analyze-first OFF -> gpu.dlg.run launches GPU batch directly
        st.analysis_active = false;
        st.pending_jobs.clear();
        perform("gpu.dlg.analyze_first", &mut st);
        assert!(!st.gpu_analyze_first);
        perform("gpu.dlg.cap.100", &mut st);
        assert_eq!(st.gpu_batch_cap, Some(100));
        perform("gpu.dlg.run", &mut st);
        assert_eq!(st.pending_jobs.len(), 1);
        assert!(matches!(
            &st.pending_jobs[0],
            PendingJobRequest::StartGpuBatch {
                max_functions: Some(100),
                ..
            }
        ));

        // 3. Scope = current function -> gpu.dlg.run runs single-function GPU decompile
        st.gpu_batch_active = false;
        st.pending_jobs.clear();
        perform("gpu.dlg.scope.current", &mut st);
        assert!(!st.gpu_scope_all);
        perform("gpu.dlg.run", &mut st);
        assert_eq!(st.pending_jobs.len(), 1);
        assert!(matches!(
            &st.pending_jobs[0],
            PendingJobRequest::Decompile {
                engine: DecompEngine::Gpu,
                force: true,
                ..
            }
        ));

        // 4. Headless mode: analyze-first ON + scope all -> discovers all functions & batch decompiles
        st.arm_os = false;
        st.pending_jobs.clear();
        perform("gpu.dlg.scope.all", &mut st);
        perform("gpu.dlg.cap.all", &mut st);
        perform("gpu.dlg.analyze_first", &mut st);
        assert!(st.gpu_analyze_first);
        assert!(st.gpu_scope_all);
        assert_eq!(st.gpu_batch_cap, None);
        perform("gpu.dlg.run", &mut st);
        assert!(st.analyzed, "expected Auto Analysis to complete before GPU batch");
        let rep = st.gpu_batch_report.as_ref().expect("gpu batch report");
        assert!(rep.functions_decompiled >= 2);
        assert_eq!(rep.functions_decompiled, rep.total_functions);

        // 5. Timing formatter never displays misleading "0.0 fn/s" for completed work
        let slow = format_gpu_timing(1, 65388.9, 1.0 / 65.3889);
        assert!(!slow.contains("0.0 fn/s"), "slow timing must not say 0.0 fn/s: {slow}");
        assert!(slow.contains("< 0.1 fn/s"), "{slow}");
        let fast = format_gpu_timing(10, 42.5, 235.29);
        assert!(fast.contains("42.5 ms") && fast.contains("235.3 fn/s"), "{fast}");
    }
}
