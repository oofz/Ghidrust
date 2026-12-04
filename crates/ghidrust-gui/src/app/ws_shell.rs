//! Shell chrome helpers: rail, top bar, command palette, gear menu, status line.
//!
//! `linked_alert_id` is a later Reverse field. It is not stored here.

use std::cell::{Cell, RefCell};

use super::{ledger, ConfigureSection, GhidrustApp};
use crate::agent_pane::BottomTab;
use crate::debugger::{DebuggerAction, DebuggerPane};
use crate::decrypt_ui::DecryptTab;
use crate::dock_tabs::DockTab;
use crate::icons::{m3_icon, m3_icon_button, m3_icon_in, M3Icon};
use crate::menu_actions::{address_table_hits, TextHit};
use crate::network::NetworkPane;
use crate::panes::{BookmarkKind, PaneKind};
use crate::theme::{self, RowColors};
use eframe::egui::{self, Color32, RichText, Stroke};

/// Shell mode selected from the left rail. Switching the rail only writes this.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Workspace {
    #[default]
    Reverse,
    Defend,
    Debug,
    Project,
    Agent,
}

/// Palette / focus flags kept in egui temp data so `GhidrustApp` stays unchanged.
#[derive(Clone, Default)]
pub(crate) struct ShellUi {
    palette_open: bool,
    query: String,
    focus_query: bool,
}

impl ShellUi {
    pub(crate) fn load(ctx: &egui::Context) -> Self {
        ctx.data(|d| {
            d.get_temp(egui::Id::new("ghidrust_shell_ui"))
                .unwrap_or_default()
        })
    }

    pub(crate) fn store(self, ctx: &egui::Context) {
        ctx.data_mut(|d| d.insert_temp(egui::Id::new("ghidrust_shell_ui"), self));
    }
}

/// Ctrl+K toggles the command palette.
pub(crate) fn take_palette_shortcut(ctx: &egui::Context, shell: &mut ShellUi) {
    let toggle = ctx.input_mut(|i| i.consume_key(egui::Modifiers::CTRL, egui::Key::K));
    if !toggle {
        return;
    }
    shell.palette_open = !shell.palette_open;
    if shell.palette_open {
        shell.query.clear();
        shell.focus_query = true;
    }
}

const PALETTE_GROUPS: &[&str] = &[
    "Project", "Reverse", "Search", "Analysis", "Defend", "Debug", "Agent",
];

fn gear_id(id: &str) -> bool {
    id.starts_with("chrome.gear.")
        || matches!(
            id,
            "file.configure"
                | "file.exit"
                | "edit.tool_options"
                | "edit.plugin_path"
                | "edit.key_bindings"
                | "window.plugins"
                | "window.layouts"
                | "chrome.theme_toggle"
        )
        || id.starts_with("help.")
}

fn palette_group(id: &str) -> Option<&'static str> {
    if gear_id(id) || id == "chrome.menu.help" {
        return None;
    }
    match id {
        "chrome.menu.file" => return Some("Project"),
        "chrome.menu.analysis" => return Some("Analysis"),
        "chrome.menu.search" => return Some("Search"),
        "chrome.menu.debugger" => return Some("Debug"),
        "chrome.menu.network" => return Some("Defend"),
        _ => {}
    }
    if id.starts_with("file.") {
        return Some("Project");
    }
    if id.starts_with("search.") {
        return Some("Search");
    }
    if id.starts_with("analysis.") {
        return Some("Analysis");
    }
    if id.starts_with("net.") || id.starts_with("tray.") {
        return Some("Defend");
    }
    if id.starts_with("dbg.") {
        return Some("Debug");
    }
    if id.starts_with("chrome.bottom.")
        || id.starts_with("grok.")
        || id == "pane.pane_agent_console"
    {
        return Some("Agent");
    }
    Some("Reverse")
}

fn row_matches(row: &ledger::LedgerRow, q_lower: &str) -> bool {
    if q_lower.is_empty() {
        return true;
    }
    row.label.to_ascii_lowercase().contains(q_lower)
        || row.id.to_ascii_lowercase().contains(q_lower)
}

fn rgb(c: [u8; 3]) -> Color32 {
    Color32::from_rgb(c[0], c[1], c[2])
}

struct ChromeInk {
    primary_container: Color32,
    on_primary_container: Color32,
    on_surface: Color32,
    on_surface_variant: Color32,
    surface: Color32,
    surface_container: Color32,
    surface_container_high: Color32,
    surface_container_highest: Color32,
    outline: Color32,
    outline_variant: Color32,
    error: Color32,
    on_error: Color32,
    corner: u8,
    stroke_w: f32,
}

impl ChromeInk {
    fn load(app: &GhidrustApp) -> Self {
        let t = app.tokens();
        Self {
            primary_container: rgb(t.primary_container),
            on_primary_container: rgb(t.on_primary_container),
            on_surface: rgb(t.on_surface),
            on_surface_variant: rgb(t.on_surface_variant),
            surface: rgb(t.surface),
            surface_container: rgb(t.surface_container),
            surface_container_high: rgb(t.surface_container_high),
            surface_container_highest: rgb(t.surface_container_highest),
            outline: rgb(t.outline),
            outline_variant: rgb(t.outline_variant),
            error: rgb(t.error),
            on_error: rgb(t.on_error),
            corner: t.corner_radius,
            stroke_w: t.stroke_width,
        }
    }

    fn rows(&self) -> RowColors {
        RowColors {
            text: self.on_surface,
            support: self.on_surface_variant,
            primary_container: self.primary_container,
            on_primary_container: self.on_primary_container,
        }
    }
}

fn breadcrumb(app: &GhidrustApp) -> Option<String> {
    let prog = app.program.as_ref()?;
    let place = if let Some(va) = app.listing_focus_va {
        match prog.function_containing(va) {
            Some(f) if !f.name.is_empty() => f.name.clone(),
            _ => format!("{va:#x}"),
        }
    } else if let Some(entry) = prog.entry {
        format!("{entry:#x}")
    } else {
        format!("{:#x}", prog.image_base)
    };
    Some(format!("{} / {place}", prog.name))
}

fn gear_row(
    ui: &mut egui::Ui,
    label: &str,
    id: &'static str,
    picked: &Cell<Option<&'static str>>,
    colors: &RowColors,
) {
    if theme::list_row(ui, label, None, false, false, colors).clicked() {
        picked.set(Some(id));
    }
}

const GEAR_ROWS: &[(&str, &str)] = &[
    ("Appearance", "file.configure"),
    ("Plugins", "window.plugins"),
    ("Layouts", "chrome.gear.layouts"),
    ("Preferences", "chrome.gear.preferences"),
    ("Help", "help.contents"),
    ("About", "chrome.gear.about"),
    ("Exit", "file.exit"),
];

/// Run one ledger id.
///
/// `ctx` applies the theme and closes the viewport. Callers pass the frame context.
/// One arm per id. Arms that share a callback call the same helper.
pub(crate) fn invoke(app: &mut GhidrustApp, id: &str, ctx: &egui::Context) {
    match id {
        "chrome.theme_toggle" => toggle_theme(app, ctx),
        "chrome.palette" => open_palette(ctx),
        "chrome.rail.reverse" => app.workspace = Workspace::Reverse,
        "chrome.rail.defend" => app.workspace = Workspace::Defend,
        "chrome.rail.debug" => app.workspace = Workspace::Debug,
        "chrome.rail.project" => app.workspace = Workspace::Project,
        "chrome.rail.agent" => app.workspace = Workspace::Agent,
        "chrome.menu.file" => reveal_palette(ctx, "file."),
        "chrome.menu.edit" => reveal_palette(ctx, "edit."),
        "chrome.menu.analysis" => reveal_palette(ctx, "analysis."),
        "chrome.menu.navigation" => reveal_palette(ctx, "nav."),
        "chrome.menu.search" => reveal_palette(ctx, "search."),
        "chrome.menu.select" => reveal_palette(ctx, "select."),
        "chrome.menu.tools" => reveal_palette(ctx, "tools."),
        "chrome.menu.graph" => reveal_palette(ctx, "graph."),
        "chrome.menu.window" => reveal_palette(ctx, "window."),
        "chrome.menu.debugger" => reveal_palette(ctx, "dbg."),
        "chrome.menu.network" => reveal_palette(ctx, "net."),
        "chrome.menu.help" => open_help(app),
        "chrome.banner.dismiss" => app.analysis_done_banner = None,
        "chrome.banner.overview" => {
            app.focus_center_tab(DockTab::Overview);
            app.analysis_done_banner = None;
        }
        "chrome.nav.back" => {
            let _ = app.nav_back();
        }
        "nav.back" => {
            let _ = app.nav_back();
        }
        "chrome.nav.forward" => {
            let _ = app.nav_forward();
        }
        "nav.forward" => {
            let _ = app.nav_forward();
        }
        "chrome.nav.goto" => open_goto(app),
        "nav.address" => open_goto(app),
        "chrome.nav.bookmark" => open_bookmark(app),
        "chrome.nav.bookmarks" => open_pane(app, PaneKind::Bookmarks),
        "chrome.nav.functions" => open_pane(app, PaneKind::FunctionsWindow),
        "chrome.nav.memory_map" => open_pane(app, PaneKind::MemoryMap),
        "chrome.nav.symbol_table" => open_pane(app, PaneKind::SymbolTable),
        "chrome.nav.history" => {
            app.status = format!(
                "Back: {} · Forward: {}",
                app.nav_history.len_back(),
                app.nav_history.len_forward()
            );
        }
        "file.new_project" => app.browse_and_create_project(),
        "file.open_project" => app.browse_and_open_project(),
        "file.import" => app.browse_and_import(),
        "file.load" => app.browse_and_load_binary(),
        "file.add_to_program" => add_to_program(app),
        "file.batch_import" => batch_import(app),
        "file.save" => save_analysis(app),
        "file.save_as" => save_analysis_as(app),
        "file.export" => {
            if let Err(e) = app.export_listing() {
                app.log_error(e);
            }
        }
        "file.load_pdb" => load_pdb(app),
        "file.parse_c" => parse_c_source(app),
        "file.configure" => open_configure(app),
        "file.print" => {
            if let Err(e) = app.print_listing() {
                app.log_error(e);
            }
        }
        "file.close" => close_program(app),
        "file.exit" => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
        "edit.undo" => app.edit_undo(),
        "edit.redo" => app.edit_redo(),
        "edit.clear_selection" => app.edit_clear_selection(),
        "edit.tool_options" => open_prefs(app),
        "chrome.gear.preferences" => open_prefs(app),
        "edit.program_options" => app.show_decode_options_dialog = true,
        "edit.plugin_path" => open_plugins(app),
        "window.plugins" => open_plugins(app),
        "edit.key_bindings" => open_prefs(app),
        "help.prefs" => open_prefs(app),
        "analysis.auto" => open_analysis(app),
        "analysis.run_selected" => open_analysis(app),
        "analysis.analyze_all" => open_analysis(app),
        "analysis.one_shot" => open_analysis(app),
        "analysis.gpu_decompile" => open_gpu_decompile(app),
        "analysis.dlg.target" => open_analysis(app),
        "analysis.dlg.defaults" => select_default_analyzers(app),
        "analysis.dlg.all" => {
            for enabled in &mut app.analyzer_enabled {
                *enabled = true;
            }
        }
        "analysis.dlg.clear" => {
            for enabled in &mut app.analyzer_enabled {
                *enabled = false;
            }
        }
        "analysis.dlg.row" => open_analysis(app),
        "analysis.dlg.gpu" => app.use_gpu_experimental = !app.use_gpu_experimental,
        "analysis.dlg.run" => run_analysis(app),
        "analysis.dlg.cancel" => {
            app.pending_analyze_file_id = None;
            app.show_analysis_dialog = false;
        }
        "nav.entry" => app.goto_entry(),
        "nav.next_fn" => app.nav_next_function(),
        "nav.prev_fn" => app.nav_prev_function(),
        "nav.next_data" => app.navigate_next_listing(false),
        "nav.next_undef" => app.navigate_next_listing(true),
        "nav.next_bookmark" => app.nav_next_bookmark(),
        "nav.prev_bookmark" => app.nav_prev_bookmark(),
        "search.memory" => app.show_search_memory_dialog = true,
        "search.text" => app.show_search_text_dialog = true,
        "search.strings" => open_pane(app, PaneKind::DefinedStrings),
        "search.crypto_constants" => focus_decrypt(app, DecryptTab::Constants),
        "search.recovered_strings" => focus_decrypt(app, DecryptTab::Strings),
        "search.crypto_caps" => focus_decrypt(app, DecryptTab::Capabilities),
        "search.decrypt" => open_decrypt(app),
        "search.scalars" => app.show_search_scalars_dialog = true,
        "search.addr_tables" => show_address_tables(app),
        "search.insn_patterns" => app.show_search_insn_dialog = true,
        "search.direct_refs" => app.direct_references(),
        "search.match_insn" => app.show_search_insn_dialog = true,
        "search.repeat" => app.repeat_search(),
        "search.results" => app.show_search_results = true,
        "select.all" => app.select_all_listing(),
        "select.all_in_view" => app.select_all_listing(),
        "select.clear" => app.edit_clear_selection(),
        "select.complement" => {
            if app.listing_selection.is_empty() {
                app.select_all_listing();
            } else {
                app.edit_clear_selection();
            }
        }
        "select.bytes" => app.select_focus_range("bytes"),
        "select.instructions" => app.select_focus_range("instruction"),
        "select.data" => app.select_focus_range("data"),
        "select.undefined" => app.select_focus_range("undefined data"),
        "select.function" => app.select_focus_range("function"),
        "select.subroutine" => app.select_focus_range("subroutine"),
        "select.fwd_refs" => app.select_xrefs(true),
        "select.back_refs" => app.select_xrefs(false),
        "select.table" => table_from_selection(app),
        "tools.processor" => app.show_processor_dialog = true,
        "tools.compare" => diff_picked(app, None),
        "tools.diff" => diff_picked(
            app,
            Some("Program Differences: pick a second program to diff"),
        ),
        "tools.checksum" => open_pane(app, PaneKind::ChecksumGenerator),
        "tools.bit_patterns" => app.show_search_insn_dialog = true,
        "tools.insn_table" => instruction_table(app),
        "tools.manual" => app.show_processor_dialog = true,
        "tools.benchmarks" => benchmarks(app),
        "tools.create_fn" => {
            let _ = app.tools_create_function();
        }
        "tools.vtable" => {
            let _ = app.tools_vtable_probe();
        }
        "tools.decode" => app.show_decode_options_dialog = true,
        "decomp.commit_params" => commit_decomp(app, true),
        "decomp.commit_locals" => commit_decomp(app, false),
        "decomp.edit_signature" => {
            if let Some(entry) = app.decomp_entry {
                app.open_signature_dialog(entry);
            }
        }
        "decomp.rename_function" => {
            if let Some(entry) = app.decomp_entry {
                app.open_rename_dialog(entry);
            }
        }
        "symbol.selection_nav" => app.symbol_tree_nav = !app.symbol_tree_nav,
        "graph.fn" => open_pane(app, PaneKind::FunctionGraph),
        "graph.call" => open_pane(app, PaneKind::FunctionCallGraph),
        "graph.trees" => open_pane(app, PaneKind::FunctionCallTrees),
        "graph.block" => open_pane(app, PaneKind::FunctionGraph),
        "graph.code" => open_pane(app, PaneKind::FunctionGraph),
        "graph.calls" => open_pane(app, PaneKind::FunctionCallGraph),
        "graph.data" => app.direct_references(),
        "window.dock.project" => app.show_project_tree = !app.show_project_tree,
        "window.dock.program" => app.show_program_tree = !app.show_program_tree,
        "window.dock.symbol" => app.show_symbol_tree = !app.show_symbol_tree,
        "window.dock.console" => app.show_console = !app.show_console,
        "window.center.overview" => app.focus_center_tab(DockTab::Overview),
        "window.center.listing" => app.focus_center_tab(DockTab::Listing),
        "window.center.decompiler" => app.focus_center_tab(DockTab::Decompiler),
        "window.center.datatypes" => app.focus_center_tab(DockTab::DataTypes),
        "window.providers" => reveal_palette(ctx, "pane."),
        "window.debugger" => toggle_debugger_host(app),
        "window.debugger_tabs" => reveal_palette(ctx, "dbg.tab."),
        "window.network" => toggle_network_host(app),
        "window.network_tabs" => reveal_palette(ctx, "net.tab."),
        "window.layouts" => open_layouts(app),
        "chrome.gear.layouts" => open_layouts(app),
        "dbg.launch" => app.run_debugger_action(DebuggerAction::Launch),
        "dbg.attach" => app.run_debugger_action(DebuggerAction::Attach),
        "dbg.disconnect" => app.run_debugger_action(DebuggerAction::Disconnect),
        "dbg.continue" => app.run_debugger_action(DebuggerAction::Continue),
        "dbg.interrupt" => app.run_debugger_action(DebuggerAction::Interrupt),
        "dbg.step_into" => app.run_debugger_action(DebuggerAction::StepInto),
        "dbg.step_over" => app.run_debugger_action(DebuggerAction::StepOver),
        "dbg.step_out" => app.run_debugger_action(DebuggerAction::StepOut),
        "dbg.breakpoint" => app.run_debugger_action(DebuggerAction::ToggleBreakpoint),
        "dbg.watches" => app.run_debugger_action(DebuggerAction::ShowWatches),
        "dbg.tool_mode" => toggle_debug_tool(app),
        "net.show_connections" => app.network.focus_tab(NetworkPane::Connections),
        "net.show_capture" => app.network.focus_tab(NetworkPane::Capture),
        "net.show_alerts" => app.network.focus_tab(NetworkPane::Alerts),
        "net.show_rules" => app.network.focus_tab(NetworkPane::Rules),
        "net.show_dig" => app.network.focus_tab(NetworkPane::Dig),
        "net.refresh_connections" => {
            app.network.enable_tool();
            app.network.focus_tab(NetworkPane::Connections);
            app.network.refresh_connections();
        }
        "net.tool_mode" => toggle_network_tool(app),
        "help.contents" => open_help(app),
        "help.on" => open_help(app),
        "help.api" => open_help(app),
        "help.log" => app.show_console = true,
        "help.about" => about(app),
        "chrome.gear.about" => about(app),
        "help.roadmap" => app.log("See local development notes under dev/"),
        "console.clear" => {
            app.console.clear();
            app.console_severity.clear();
        }
        "grok.start" => grok_start(app, ctx),
        "grok.stop" => app.grok_pane.stop_session(),
        "grok.restart" => {
            app.grok_pane.stop_session();
            grok_start(app, ctx);
        }
        "grok.install" => grok_install(app),
        "grok.rescan" => grok_rescan(app),
        "grok.probe" => grok_probe(app),
        other => {
            if let Some(name) = other.strip_prefix("analysis.one_shot:") {
                one_shot(app, name);
            } else if invoke_pane(app, other)
                || invoke_debug_tab(app, other)
                || invoke_net_tab(app, other)
            {
            } else {
                app.status = ledger::row(other)
                    .map(|r| r.label.to_string())
                    .unwrap_or_else(|| other.to_string());
            }
        }
    }
}

fn rail_id(mode: Workspace) -> &'static str {
    match mode {
        Workspace::Reverse => "chrome.rail.reverse",
        Workspace::Defend => "chrome.rail.defend",
        Workspace::Debug => "chrome.rail.debug",
        Workspace::Project => "chrome.rail.project",
        Workspace::Agent => "chrome.rail.agent",
    }
}

fn toggle_theme(app: &mut GhidrustApp, ctx: &egui::Context) {
    app.theme = app.theme.toggle();
    app.apply_theme(ctx);
    app.log(format!(
        "{} → {:?}",
        app.appearance.display_name(),
        app.theme
    ));
}

fn open_palette(ctx: &egui::Context) {
    let mut shell = ShellUi::load(ctx);
    shell.palette_open = true;
    shell.query.clear();
    shell.focus_query = true;
    shell.store(ctx);
}

fn reveal_palette(ctx: &egui::Context, query: &str) {
    let mut shell = ShellUi::load(ctx);
    shell.palette_open = true;
    shell.query = query.to_string();
    shell.focus_query = true;
    shell.store(ctx);
    ctx.data_mut(|d| d.insert_temp(egui::Id::new("ghidrust_palette_reveal"), true));
}

fn palette_revealed(ctx: &egui::Context) -> bool {
    let revealed = ctx
        .data(|d| d.get_temp::<bool>(egui::Id::new("ghidrust_palette_reveal")))
        .unwrap_or(false);
    if revealed {
        ctx.data_mut(|d| d.remove::<bool>(egui::Id::new("ghidrust_palette_reveal")));
    }
    revealed
}

fn open_configure(app: &mut GhidrustApp) {
    app.configure_section = ConfigureSection::Appearance;
    app.show_configure_dialog = true;
}

fn open_plugins(app: &mut GhidrustApp) {
    app.configure_section = ConfigureSection::Plugins;
    app.show_configure_dialog = true;
}

fn open_prefs(app: &mut GhidrustApp) {
    app.show_prefs_dialog = true;
}

fn open_help(app: &mut GhidrustApp) {
    app.show_help_dialog = true;
}

fn open_layouts(app: &mut GhidrustApp) {
    app.layouts_cached = crate::layouts::list_layouts();
    app.layouts_new_name = app.current_layout_name.clone();
    app.show_layouts_dialog = true;
}

fn about(app: &mut GhidrustApp) {
    let net = crate::network::network_info();
    app.status = format!(
        "Ghidrust {} - CodeBrowser shell; Ghidnet wave={} native={} capture={} caps=[{}] · {}",
        env!("CARGO_PKG_VERSION"),
        net.wave,
        net.native,
        net.capture,
        net.caps.join(","),
        crate::network::inline_block_reason()
    );
    app.log(app.status.clone());
}

fn open_goto(app: &mut GhidrustApp) {
    if let Some(prog) = &app.program {
        if let Some(e) = prog.entry {
            app.goto_input = format!("{e:#x}");
        } else {
            app.goto_input = format!("{:#x}", prog.image_base);
        }
    }
    app.show_goto_dialog = true;
}

fn open_bookmark(app: &mut GhidrustApp) {
    if let Some(va) = app.listing_focus_va {
        app.bookmark_dialog_kind = BookmarkKind::Note;
        app.bookmark_dialog_category = String::new();
        app.bookmark_dialog_description = format!("bookmark @ {va:#x}");
        app.show_bookmark_dialog = true;
    } else {
        app.status = "No cursor VA - click a Listing line first".into();
        app.log(app.status.clone());
    }
}

fn open_pane(app: &mut GhidrustApp, kind: PaneKind) {
    app.pane_open.insert(kind, true);
}

fn open_analysis(app: &mut GhidrustApp) {
    app.pending_analyze_file_id = None;
    app.show_analysis_dialog = true;
}

fn select_default_analyzers(app: &mut GhidrustApp) {
    for (i, info) in app.analyzer_infos.iter().enumerate() {
        app.analyzer_enabled[i] = info.default_enabled;
    }
}

fn run_analysis(app: &mut GhidrustApp) {
    match app.begin_analysis_job() {
        Ok(()) => app.show_analysis_dialog = false,
        Err(e) => {
            app.status = format!("error: {e}");
            app.log(app.status.clone());
        }
    }
}

fn one_shot(app: &mut GhidrustApp, name: &str) {
    for (i, info) in app.analyzer_infos.iter().enumerate() {
        app.analyzer_enabled[i] = info.name == name;
    }
    app.pending_analyze_file_id = None;
    app.show_analysis_dialog = true;
    app.status = format!("One Shot: {name}");
    app.log(app.status.clone());
}

fn open_gpu_decompile(app: &mut GhidrustApp) {
    if app.tool_panes.gpu_decompile.addr_input.trim().is_empty() {
        if let Some(prog) = &app.program {
            if let Some(e) = app.listing_focus_va.or(prog.entry) {
                app.tool_panes.gpu_decompile.addr_input = format!("{e:#x}");
            }
        }
    }
    if app
        .tool_panes
        .gpu_decompile
        .max_bytes_input
        .trim()
        .is_empty()
    {
        app.tool_panes.gpu_decompile.max_bytes_input = "256".into();
    }
    app.show_gpu_decompile_dialog = true;
}

fn add_to_program(app: &mut GhidrustApp) {
    if let Some(path) = rfd::FileDialog::new().pick_file() {
        app.menu_import_paths(vec![path]);
    }
}

fn batch_import(app: &mut GhidrustApp) {
    if let Some(paths) = rfd::FileDialog::new().pick_files() {
        app.menu_import_paths(paths);
    }
}

fn save_analysis(app: &mut GhidrustApp) {
    if let Err(e) = app.save_results() {
        app.status = format!("error: {e}");
        app.log(app.status.clone());
    }
}

fn save_analysis_as(app: &mut GhidrustApp) {
    if let Some(folder) = rfd::FileDialog::new().pick_folder() {
        if let Err(e) = app.save_results_as(folder) {
            app.log_error(e);
        }
    }
}

fn load_pdb(app: &mut GhidrustApp) {
    app.pdb_path = rfd::FileDialog::new()
        .add_filter("PDB", &["pdb"])
        .pick_file();
    app.status = app
        .pdb_path
        .as_ref()
        .map(|p| {
            format!(
                "PDB selected: {} (run analysis to consume symbols)",
                p.display()
            )
        })
        .unwrap_or_else(|| "PDB selection cancelled".into());
    app.log(app.status.clone());
}

fn parse_c_source(app: &mut GhidrustApp) {
    if let Some(path) = rfd::FileDialog::new()
        .add_filter("C source", &["c", "h"])
        .pick_file()
    {
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                if let Err(e) = app.tools_parse_c_source_text(&text) {
                    app.log_error(e);
                }
            }
            Err(e) => app.log_error(e.to_string()),
        }
    }
}

fn close_program(app: &mut GhidrustApp) {
    app.program = None;
    app.listing.clear();
    app.active_file_id = None;
    app.status = "Program closed".into();
}

fn focus_decrypt(app: &mut GhidrustApp, tab: DecryptTab) {
    app.decrypt_pane.focus(tab);
    app.pane_open.insert(PaneKind::Decrypt, true);
}

fn open_decrypt(app: &mut GhidrustApp) {
    if let Some(va) = app.listing_focus_va {
        app.open_decrypt_at(va, None);
    } else {
        app.pane_open.insert(PaneKind::Decrypt, true);
    }
}

fn show_address_tables(app: &mut GhidrustApp) {
    app.show_search_address_tables_dialog = true;
    if let Some(prog) = app.program.as_ref() {
        app.text_hits = address_table_hits(prog);
        app.memory_hits.clear();
        app.show_search_results = true;
    }
}

fn table_from_selection(app: &mut GhidrustApp) {
    app.text_hits = app
        .listing
        .iter()
        .enumerate()
        .filter(|(i, _)| app.listing_selection.contains(*i))
        .map(|(_, insn)| TextHit {
            kind: "selection",
            va: Some(insn.address),
            text: insn.text(),
        })
        .collect();
    app.show_search_results = true;
}

fn diff_picked(app: &mut GhidrustApp, cancelled: Option<&str>) {
    if let Some(path) = rfd::FileDialog::new().pick_file() {
        match ghidrust_core::load_path(&path) {
            Ok(other) => {
                let _ = app.tools_diff_with(&other);
            }
            Err(e) => app.log_error(e.to_string()),
        }
    } else if let Some(msg) = cancelled {
        app.status = msg.into();
    }
}

fn instruction_table(app: &mut GhidrustApp) {
    let mut names: Vec<_> = app.listing.iter().map(|i| i.mnemonic.clone()).collect();
    names.sort();
    names.dedup();
    app.show_tools_dialog = true;
    app.tools_dialog_title = "Instruction table".into();
    app.tools_dialog_body = names.join("\n");
}

fn commit_decomp(app: &mut GhidrustApp, params: bool) {
    let Some(entry) = app.decomp_entry else {
        return;
    };
    let result = if params {
        app.commit_params_return(entry)
    } else {
        app.commit_locals(entry)
    };
    if let Err(e) = result {
        app.status = format!("error: {e}");
        app.log_error(app.status.clone());
    }
}

fn benchmarks(app: &mut GhidrustApp) {
    app.show_tools_dialog = true;
    app.tools_dialog_title = "Benchmarks".into();
    app.tools_dialog_body = format!(
        "Listing instructions: {}\nFunctions: {}",
        app.listing.len(),
        app.program
            .as_ref()
            .map(|p| p.analysis.functions.len())
            .unwrap_or(0)
    );
}

fn toggle_debugger_host(app: &mut GhidrustApp) {
    app.debugger.host_open = !app.debugger.host_open;
    if app.debugger.host_open {
        app.debugger.enabled = true;
        if app.debugger.process_list_cache.is_empty() {
            app.debugger.refresh_process_list();
        }
    }
}

fn toggle_network_host(app: &mut GhidrustApp) {
    if app.network.host_open {
        app.network.host_open = false;
    } else {
        app.network.enable_tool();
    }
}

fn toggle_debug_tool(app: &mut GhidrustApp) {
    if app.debugger.enabled {
        app.debugger.enabled = false;
        app.debugger.host_open = false;
    } else {
        app.debugger.enable_tool();
    }
}

fn toggle_network_tool(app: &mut GhidrustApp) {
    if app.network.enabled {
        app.network.enabled = false;
        app.network.host_open = false;
    } else {
        app.network.enable_tool();
    }
}

fn invoke_pane(app: &mut GhidrustApp, id: &str) -> bool {
    let Some(kind) = PaneKind::ALL.iter().copied().find(|k| {
        let pane_id = format!("pane.{}", k.egui_id());
        pane_id == id
    }) else {
        return false;
    };
    if kind == PaneKind::AgentConsole {
        app.show_console = true;
        app.grok_pane.tab = BottomTab::Grok;
    } else {
        let open = !app.is_pane_open(kind);
        app.toggle_pane(kind, open);
    }
    true
}

fn invoke_debug_tab(app: &mut GhidrustApp, id: &str) -> bool {
    for tab in DebuggerPane::TAB_ORDER {
        let suffix = tab.egui_id().strip_prefix("pane_dbg_").unwrap_or("");
        if id == format!("dbg.tab.{suffix}") {
            app.debugger.focus_tab(*tab);
            return true;
        }
    }
    false
}

fn invoke_net_tab(app: &mut GhidrustApp, id: &str) -> bool {
    for tab in NetworkPane::TAB_ORDER {
        if id == format!("net.tab.{}", tab.short_title().to_ascii_lowercase()) {
            app.network.focus_tab(*tab);
            return true;
        }
    }
    false
}

fn grok_start(app: &mut GhidrustApp, ctx: &egui::Context) {
    if let Err(e) = app.start_grok_pty(100, 28, ctx.clone()) {
        app.grok_pane.last_error = Some(e.clone());
        app.log_error(format!("Grok TUI failed: {e}"));
    }
}

fn grok_install(app: &mut GhidrustApp) {
    let status = crate::agent_pane::spawn_install_grok();
    app.log(status.clone());
    app.grok_pane.install_status = Some(status);
}

fn grok_rescan(app: &mut GhidrustApp) {
    app.grok_pane.install_status = None;
    app.grok_pane.last_error = None;
    app.grok_pane.refresh_grok_binary();
    let msg = match &app.grok_pane.grok_bin {
        Some(p) => format!("Found grok at {}", p.display()),
        None => "grok not found on PATH - install first".into(),
    };
    app.log(msg);
}

fn grok_probe(app: &mut GhidrustApp) {
    if let Some(bin) = app.grok_pane.grok_bin.clone() {
        match ghidrust_agent::probe_grok_version(&bin) {
            Ok(v) => {
                app.log(format!("grok -version → {v}"));
                app.grok_pane.version_probe = Some(v);
            }
            Err(e) => {
                app.grok_pane.version_probe = Some(format!("(error) {e}"));
                app.log_warn(format!("grok -version failed: {e}"));
            }
        }
    }
}

impl GhidrustApp {
    pub(crate) fn draw_shell_rail(&mut self, ctx: &egui::Context) {
        let ink = ChromeInk::load(self);
        let d = self.theme_spec().density;
        let alerts = self.network.alerts.len();
        let frame = egui::Frame::side_top_panel(&ctx.style())
            .fill(ink.surface)
            .stroke(Stroke::new(ink.stroke_w, ink.outline_variant));
        egui::SidePanel::left("shell_rail")
            .exact_width(theme::RAIL_WIDTH)
            .resizable(false)
            .frame(frame)
            .show(ctx, |ui| {
                ui.spacing_mut().item_spacing.y = d.space_xs;
                ui.add_space(d.space_sm);
                for (mode, icon, label) in [
                    (Workspace::Reverse, M3Icon::Chip, "Reverse"),
                    (Workspace::Defend, M3Icon::Shield, "Defend"),
                    (Workspace::Debug, M3Icon::PlayArrow, "Debug"),
                    (Workspace::Project, M3Icon::Folder, "Project"),
                ] {
                    let badge = if mode == Workspace::Defend && alerts > 0 {
                        Some(alerts)
                    } else {
                        None
                    };
                    if rail_button(ui, label, icon, self.workspace == mode, &ink, badge) {
                        invoke(self, rail_id(mode), ctx);
                    }
                }
                let agent_h = theme::RAIL_ITEM_H;
                let rest = ui.available_height();
                if rest > agent_h {
                    ui.add_space(rest - agent_h);
                }
                if rail_button(
                    ui,
                    "Agent",
                    M3Icon::Spark,
                    self.workspace == Workspace::Agent,
                    &ink,
                    None,
                ) {
                    invoke(self, "chrome.rail.agent", ctx);
                }
            });
    }

    pub(crate) fn draw_shell_top_bar(&mut self, ctx: &egui::Context, shell: &mut ShellUi) {
        let ink = ChromeInk::load(self);
        let colors = ink.rows();
        let crumb = breadcrumb(self);
        let d = self.theme_spec().density;
        let picked: Cell<Option<&'static str>> = Cell::new(None);
        let frame = egui::Frame::side_top_panel(&ctx.style())
            .fill(ink.surface_container)
            .stroke(Stroke::new(ink.stroke_w, ink.outline_variant))
            .inner_margin(egui::Margin::symmetric(d.space_md as i8, 0));

        egui::TopBottomPanel::top("shell_top_bar")
            .frame(frame)
            .exact_height(theme::TOP_APP_BAR_H)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = d.space_md;
                    m3_icon(ui, M3Icon::Hex, theme::ICON_SIZE, ink.on_surface);
                    ui.label(theme::title_large("Ghidrust", ink.on_surface));
                    if let Some(crumb) = &crumb {
                        ui.label(theme::body_medium(crumb, ink.on_surface_variant));
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let gear = m3_icon_button(ui, M3Icon::Gear, ink.on_surface_variant)
                            .on_hover_text("Settings");
                        let gear_popup = ui.make_persistent_id("shell_gear_menu");
                        if gear.clicked() {
                            ui.memory_mut(|mem| mem.toggle_popup(gear_popup));
                        }
                        egui::popup::popup_below_widget(
                            ui,
                            gear_popup,
                            &gear,
                            egui::PopupCloseBehavior::CloseOnClick,
                            |ui| {
                                ui.set_min_width(d.field_std);
                                for &(label, id) in GEAR_ROWS {
                                    if id == "file.exit" {
                                        theme::hairline(ui, ink.outline_variant);
                                    }
                                    gear_row(ui, label, id, &picked, &colors);
                                }
                            },
                        );

                        let alerts_n = self.network.alerts.len();
                        let bell = m3_icon_button(ui, M3Icon::Bell, ink.on_surface_variant)
                            .on_hover_text("Alerts");
                        if alerts_n > 0 {
                            paint_count_badge(
                                ui.painter(),
                                bell.rect.right_top()
                                    + egui::vec2(
                                        -theme::TYPE_LABEL_MEDIUM,
                                        theme::TYPE_LABEL_MEDIUM,
                                    ),
                                alerts_n,
                                &ink,
                            );
                        }
                        if bell.clicked() {
                            self.workspace = Workspace::Defend;
                            self.network.focus_tab(NetworkPane::Alerts);
                        }

                        let search = m3_icon_button(ui, M3Icon::Search, ink.on_surface_variant)
                            .on_hover_text("Search (Ctrl+K)");
                        if search.clicked() {
                            invoke(self, "chrome.palette", ctx);
                            *shell = ShellUi::load(ctx);
                        }
                    });
                });
            });

        if let Some(id) = picked.get() {
            invoke(self, id, ctx);
        }
    }

    pub(crate) fn draw_command_palette(&mut self, ctx: &egui::Context, shell: &mut ShellUi) {
        if !shell.palette_open {
            return;
        }
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape)) {
            shell.palette_open = false;
            return;
        }
        let ink = ChromeInk::load(self);
        let colors = ink.rows();
        let d = self.theme_spec().density;
        let available = (ctx.screen_rect().width() - theme::RAIL_WIDTH - d.space_lg).max(d.space_lg);
        // Search bar band from ThemeDensity: field_wide (377) through field_xwide (610),
        // inside the Material search min 360 / max 720.
        let width = available.clamp(d.field_wide.min(available), d.field_xwide);
        let frame = egui::Frame::window(&ctx.style())
            .fill(ink.surface_container_high)
            .stroke(Stroke::new(ink.stroke_w, ink.outline_variant))
            .corner_radius(egui::CornerRadius::same(theme::SHAPE_EXTRA_LARGE))
            .inner_margin(egui::Margin::same(d.space_md as i8));
        let picked: RefCell<Option<String>> = RefCell::new(None);
        egui::Window::new("Search")
            .id(egui::Id::new("shell_command_palette"))
            .title_bar(false)
            .anchor(
                egui::Align2::LEFT_TOP,
                egui::vec2(
                    theme::RAIL_WIDTH + d.space_sm,
                    theme::TOP_APP_BAR_H + d.space_sm,
                ),
            )
            .collapsible(false)
            .resizable(true)
            .default_width(width)
            .frame(frame)
            .show(ctx, |ui| {
                draw_search_field(ui, &mut shell.query, &mut shell.focus_query, &ink);
                let q = shell.query.to_ascii_lowercase();
                let activate_first = !q.is_empty() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                egui::ScrollArea::vertical()
                    .max_height(d.scroll_md)
                    .show(ui, |ui| {
                        let mut first = true;
                        let mut any = false;
                        let mut first_group = true;
                        for group in PALETTE_GROUPS {
                            let rows: Vec<_> = ledger::LEDGER
                                .iter()
                                .filter(|r| {
                                    palette_group(r.id) == Some(*group) && row_matches(r, &q)
                                })
                                .collect();
                            let shots: Vec<String> = if *group == "Analysis" {
                                self.analyzer_infos
                                    .iter()
                                    .filter(|info| {
                                        q.is_empty() || info.name.to_ascii_lowercase().contains(&q)
                                    })
                                    .map(|info| info.name.clone())
                                    .collect()
                            } else {
                                Vec::new()
                            };
                            if rows.is_empty() && shots.is_empty() {
                                continue;
                            }
                            any = true;
                            if !first_group {
                                theme::hairline(ui, ink.outline_variant);
                            }
                            first_group = false;
                            ui.add_space(d.space_sm);
                            ui.label(theme::label_medium(*group, ink.on_surface_variant));
                            for row in rows {
                                let primary = first && !q.is_empty();
                                let clicked =
                                    theme::list_row(ui, row.label, None, false, primary, &colors)
                                        .on_hover_text(row.id)
                                        .clicked();
                                if clicked || (activate_first && first) {
                                    *picked.borrow_mut() = Some(row.id.to_string());
                                }
                                first = false;
                            }
                            for name in shots {
                                let id = format!("analysis.one_shot:{name}");
                                let primary = first && !q.is_empty();
                                let clicked =
                                    theme::list_row(ui, &name, None, false, primary, &colors)
                                        .on_hover_text(&id)
                                        .clicked();
                                if clicked || (activate_first && first) {
                                    *picked.borrow_mut() = Some(id);
                                }
                                first = false;
                            }
                        }
                        if !any {
                            ui.label(theme::body_medium("No matches", ink.on_surface_variant));
                        }
                    });
            });
        let id = picked.borrow_mut().take();
        if let Some(id) = id {
            invoke(self, &id, ctx);
            if palette_revealed(ctx) {
                *shell = ShellUi::load(ctx);
            } else {
                shell.palette_open = false;
                shell.query.clear();
            }
        }
    }

    /// Idle status: program, format, analysis, in-memory IPS flag, alert count.
    ///
    /// `network.ips_enabled` is the cheap read. `ips_enabled()` loads policy from disk.
    pub(crate) fn draw_idle_status(&mut self, ui: &mut egui::Ui) {
        let t = self.tokens();
        let variant = rgb(t.on_surface_variant);
        let error = rgb(t.error);
        let analyzed = self
            .program
            .as_ref()
            .map(|p| !p.analysis.functions.is_empty())
            .unwrap_or(false)
            || !self.last_analyzers_run.is_empty();
        let analysis = if analyzed { "Analyzed" } else { "Not analyzed" };
        let ips = if self.network.ips_enabled {
            "IPS on"
        } else {
            "IPS off"
        };
        let n = self.network.alerts.len();
        ui.horizontal(|ui| {
            if let Some(prog) = &self.program {
                ui.label(&prog.name);
                ui.label(RichText::new(&prog.format).color(variant));
            } else {
                ui.label(&self.status);
            }
            ui.label(RichText::new(analysis).color(variant));
            ui.label(
                RichText::new(format!(
                    "Back: {} · Forward: {}",
                    self.nav_history.len_back(),
                    self.nav_history.len_forward()
                ))
                .color(variant),
            );
            ui.label(RichText::new(ips).color(variant));
            let alerts = format!("{n} alerts");
            if n > 0 {
                ui.label(RichText::new(alerts).color(error));
            } else {
                ui.label(RichText::new(alerts).color(variant));
            }
            if self.program.is_some() && !self.status.is_empty() {
                ui.separator();
                ui.label(RichText::new(&self.status).color(variant));
            }
            if let Some(note) = &self.nyi_note {
                ui.separator();
                ui.weak(note);
            }
        });
    }
}

fn draw_search_field(ui: &mut egui::Ui, query: &mut String, focus: &mut bool, ink: &ChromeInk) {
    let (rect, resp) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), theme::SEARCH_FIELD_H),
        egui::Sense::click(),
    );
    let radius = egui::CornerRadius::same(ink.corner);
    ui.painter()
        .rect_filled(rect, radius, ink.surface_container_highest);
    ui.painter().rect_stroke(
        rect,
        radius,
        Stroke::new(ink.stroke_w, ink.outline),
        egui::StrokeKind::Inside,
    );
    let icon = theme::ICON_SIZE;
    let icon_rect = egui::Rect::from_center_size(
        egui::pos2(
            rect.left() + theme::LIST_PADDING + icon * 0.5,
            rect.center().y,
        ),
        egui::vec2(icon, icon),
    );
    m3_icon_in(
        ui.painter(),
        icon_rect,
        M3Icon::Search,
        ink.on_surface_variant,
    );
    let text_rect = egui::Rect::from_min_max(
        egui::pos2(icon_rect.right() + theme::LIST_PADDING * 0.5, rect.top()),
        egui::pos2(rect.right() - theme::LIST_PADDING, rect.bottom()),
    );
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(text_rect)
            .layout(egui::Layout::left_to_right(egui::Align::Center)),
    );
    let edit = child.add(
        egui::TextEdit::singleline(query)
            .hint_text("Search")
            .desired_width(text_rect.width().max(0.0))
            .frame(false),
    );
    if *focus {
        edit.request_focus();
        *focus = false;
    }
    if resp.clicked() && !edit.has_focus() {
        edit.request_focus();
    }
}

fn paint_count_badge(painter: &egui::Painter, center: egui::Pos2, n: usize, ink: &ChromeInk) {
    let text = if n > 99 {
        "99+".to_string()
    } else {
        n.to_string()
    };
    let radius = if text.len() > 2 {
        theme::TYPE_LABEL_MEDIUM
    } else {
        theme::TYPE_LABEL_SMALL
    };
    painter.circle_filled(center, radius, ink.error);
    painter.text(
        center,
        egui::Align2::CENTER_CENTER,
        text,
        egui::FontId::proportional(theme::TYPE_LABEL_SMALL),
        ink.on_error,
    );
}

fn rail_button(
    ui: &mut egui::Ui,
    label: &str,
    icon: M3Icon,
    active: bool,
    ink: &ChromeInk,
    badge: Option<usize>,
) -> bool {
    let (rect, resp) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), theme::RAIL_ITEM_H),
        egui::Sense::click(),
    );
    let indicator = egui::Rect::from_center_size(
        egui::pos2(
            rect.center().x,
            rect.top() + theme::LIST_PADDING * 0.5 + theme::RAIL_INDICATOR_H * 0.5,
        ),
        egui::vec2(
            theme::RAIL_INDICATOR_W.min(rect.width() - theme::LIST_PADDING),
            theme::RAIL_INDICATOR_H,
        ),
    );
    let radius = egui::CornerRadius::same(theme::pill_radius(theme::RAIL_INDICATOR_H));
    let fill = if active {
        ink.primary_container
    } else if let Some(layer) = theme::state_fill(ui, &resp) {
        layer
    } else {
        Color32::TRANSPARENT
    };
    let painter = ui.painter();
    if fill != Color32::TRANSPARENT {
        painter.rect_filled(indicator, radius, fill);
    }
    let icon_color = if active {
        ink.on_primary_container
    } else {
        ink.on_surface_variant
    };
    let label_color = if active {
        ink.on_surface
    } else {
        ink.on_surface_variant
    };
    let icon_rect = egui::Rect::from_center_size(
        indicator.center(),
        egui::vec2(theme::ICON_SIZE, theme::ICON_SIZE),
    );
    m3_icon_in(painter, icon_rect, icon, icon_color);
    painter.text(
        egui::pos2(rect.center().x, rect.bottom() - theme::TYPE_LABEL_MEDIUM),
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::proportional(theme::TYPE_LABEL_MEDIUM),
        label_color,
    );
    if let Some(n) = badge {
        paint_count_badge(
            painter,
            indicator.right_top() + egui::vec2(-theme::TYPE_LABEL_SMALL, theme::TYPE_LABEL_SMALL),
            n,
            ink,
        );
    }
    resp.clicked()
}
