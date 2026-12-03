//! Control ledger. Every control has one id and one owner.
//!
//! `home` stays `Unplaced` until the owning phase surfaces the row.
//! `REQUIRED` is emitted from the same rows as `LEDGER` so the two lists cannot drift.

#![allow(dead_code)]

/// One inventoried control.
pub struct LedgerRow {
    pub id: &'static str,
    pub label: &'static str,
    pub owner: &'static str,
    pub home: &'static str,
    pub calls: &'static str,
}

macro_rules! ledger_rows {
    ($($id:literal, $label:literal, $owner:literal, $calls:literal $(, $home:literal)?;)*) => {
        /// Every inventoried control. `home` is `Unplaced` unless the row lists one.
        pub const LEDGER: &[LedgerRow] = &[
            $(
                LedgerRow {
                    id: $id,
                    label: $label,
                    owner: $owner,
                    home: ledger_rows!(@home $($home)?),
                    calls: $calls,
                },
            )*
        ];

        /// Id set that must match [`LEDGER`]. Generated from the same rows.
        const REQUIRED: &[&str] = &[$($id,)*];
    };
    (@home) => {
        "Unplaced"
    };
    (@home $home:literal) => {
        $home
    };
}

ledger_rows! {
    "chrome.menu.file", "File", "shell", "draw_menubar", "palette";
    "chrome.menu.edit", "Edit", "shell", "draw_menubar", "palette";
    "chrome.menu.analysis", "Analysis", "shell", "draw_menubar", "palette";
    "chrome.menu.navigation", "Navigation", "shell", "draw_menubar", "palette";
    "chrome.menu.search", "Search", "shell", "draw_menubar", "palette";
    "chrome.menu.select", "Select", "shell", "draw_menubar", "palette";
    "chrome.menu.tools", "Tools", "shell", "draw_menubar", "palette";
    "chrome.menu.graph", "Graph", "shell", "draw_menubar", "palette";
    "chrome.menu.window", "Window", "shell", "draw_menubar", "palette";
    "chrome.menu.debugger", "Debugger", "shell", "draw_menubar", "palette";
    "chrome.menu.network", "Network", "shell", "draw_menubar", "palette";
    "chrome.menu.help", "Help", "shell", "draw_menubar", "gear";
    "chrome.theme_toggle", "Theme: Dark", "shell", "theme.toggle", "gear";
    "chrome.nav.back", "<- Back", "shell", "nav_back", "palette";
    "chrome.nav.forward", "Forward ->", "shell", "nav_forward", "palette";
    "chrome.nav.goto", "Go To…", "shell", "show_goto_dialog", "palette";
    "chrome.nav.bookmark", "Bookmark…", "shell", "show_bookmark_dialog", "palette";
    "chrome.nav.bookmarks", "Bookmarks", "shell", "PaneKind::Bookmarks", "palette";
    "chrome.nav.functions", "Functions", "shell", "PaneKind::FunctionsWindow", "palette";
    "chrome.nav.memory_map", "Memory Map", "shell", "PaneKind::MemoryMap", "palette";
    "chrome.nav.symbol_table", "Symbol Table", "shell", "PaneKind::SymbolTable", "palette";
    "chrome.nav.history", "Back / Forward", "shell", "nav_history", "status";
    "chrome.status", "Status", "shell", "status", "status";
    "chrome.analysis_progress", "Analysis progress", "shell", "analysis_progress_fraction", "status";
    "chrome.analysis_banner", "Analysis complete", "shell", "analysis_done_banner", "banner";
    "chrome.banner.dismiss", "Dismiss", "shell", "analysis_done_banner", "banner";
    "chrome.banner.overview", "Open Overview", "shell", "focus_center_tab", "banner";
    "chrome.rail.reverse", "Reverse", "shell", "Workspace::Reverse", "rail";
    "chrome.rail.defend", "Defend", "shell", "Workspace::Defend", "rail";
    "chrome.rail.debug", "Debug", "shell", "Workspace::Debug", "rail";
    "chrome.rail.project", "Project", "shell", "Workspace::Project", "rail";
    "chrome.rail.agent", "Agent", "shell", "Workspace::Agent", "rail";
    "chrome.palette", "Search", "shell", "command palette", "topbar";
    "chrome.gear.layouts", "Layouts", "shell", "show_layouts_dialog", "gear";
    "chrome.gear.preferences", "Preferences", "shell", "show_prefs_dialog", "gear";
    "chrome.gear.about", "About", "shell", "network_info", "gear";
    "chrome.console_grip", "Drag to resize console", "agent", "console_height", "workspace";
    "chrome.bottom.grok", "Grok", "agent", "BottomTab::Grok", "workspace";
    "chrome.bottom.console", "Console", "agent", "BottomTab::Console", "workspace";
    "file.new_project", "New Project…", "project", "browse_and_create_project", "palette";
    "file.open_project", "Open Project…", "project", "browse_and_open_project", "palette";
    "file.import", "Import binary into project…", "project", "browse_and_import", "palette";
    "file.load", "Open / Load binary…", "project", "browse_and_load_binary", "palette";
    "file.add_to_program", "Add To Program…", "project", "menu_import_paths", "palette";
    "file.batch_import", "Batch Import…", "project", "menu_import_paths", "palette";
    "file.save", "Save analysis results…", "project", "save_results", "palette";
    "file.save_as", "Save As…", "project", "save_results_as", "palette";
    "file.export", "Export Program…", "project", "export_listing", "palette";
    "file.load_pdb", "Load PDB File…", "project", "pdb_path", "palette";
    "file.parse_c", "Parse C Source…", "project", "tools_parse_c_source_text", "palette";
    "file.configure", "Configure…", "shell", "show_configure_dialog", "gear";
    "file.print", "Print…", "project", "print_listing", "palette";
    "file.close", "Close program", "project", "program = None", "palette";
    "file.exit", "Exit", "shell", "ViewportCommand::Close", "gear";
    "edit.undo", "Undo", "reverse", "edit_undo", "palette";
    "edit.redo", "Redo", "reverse", "edit_redo", "palette";
    "edit.clear_selection", "Clear selection", "reverse", "edit_clear_selection", "palette";
    "edit.tool_options", "Tool Options…", "shell", "show_prefs_dialog", "gear";
    "edit.program_options", "Options for program…", "dialogs", "show_decode_options_dialog", "palette";
    "edit.plugin_path", "Plugin Path…", "shell", "ConfigureSection::Plugins", "gear";
    "edit.key_bindings", "Key Bindings…", "shell", "show_prefs_dialog", "gear";
    "analysis.auto", "Auto Analyze…", "dialogs", "show_analysis_dialog", "palette";
    "analysis.run_selected", "Run selected analyzers", "dialogs", "show_analysis_dialog", "palette";
    "analysis.analyze_all", "Analyze All Open…", "dialogs", "show_analysis_dialog", "palette";
    "analysis.one_shot", "One Shot Analysis", "dialogs", "show_analysis_dialog; palette expands to each analyzer_infos[].name at runtime", "palette";
    "analysis.gpu_decompile", "GPU Decompile…", "specialty", "show_gpu_decompile_dialog", "dialog";
    "analysis.dlg.target", "Target", "dialogs", "pending_analyze_file_id", "dialog";
    "analysis.dlg.defaults", "Select defaults", "dialogs", "analyzer_enabled", "dialog";
    "analysis.dlg.all", "Select all", "dialogs", "analyzer_enabled", "dialog";
    "analysis.dlg.clear", "Clear all", "dialogs", "analyzer_enabled", "dialog";
    "analysis.dlg.row", "Analyzer row", "dialogs", "analyzer_enabled", "dialog";
    "analysis.dlg.gpu", "GPU (only analyzers with a GPU strategy)", "dialogs", "use_gpu_experimental", "dialog";
    "analysis.dlg.run", "Run Analysis", "dialogs", "begin_analysis_job", "dialog";
    "analysis.dlg.cancel", "Cancel", "dialogs", "show_analysis_dialog", "dialog";
    "nav.back", "Back", "reverse", "nav_back", "palette";
    "nav.forward", "Forward", "reverse", "nav_forward", "palette";
    "nav.entry", "Go to entry", "reverse", "goto_entry", "palette";
    "nav.address", "Go to address…", "reverse", "show_goto_dialog", "palette";
    "nav.next_fn", "Next Function (Ctrl+Down)", "reverse", "nav_next_function", "palette";
    "nav.prev_fn", "Previous Function (Ctrl+Up)", "reverse", "nav_prev_function", "palette";
    "nav.next_data", "Next Data", "reverse", "navigate_next_listing", "palette";
    "nav.next_undef", "Next Undefined", "reverse", "navigate_next_listing", "palette";
    "nav.next_bookmark", "Next Bookmark", "reverse", "nav_next_bookmark", "palette";
    "nav.prev_bookmark", "Previous Bookmark", "reverse", "nav_prev_bookmark", "palette";
    "search.memory", "Search memory…", "reverse", "show_search_memory_dialog", "palette";
    "search.text", "Search program text…", "reverse", "show_search_text_dialog", "palette";
    "search.strings", "For Strings…", "reverse", "PaneKind::DefinedStrings", "palette";
    "search.crypto_constants", "For Crypto Constants…", "crypto", "decrypt_pane.focus", "palette";
    "search.recovered_strings", "For Recovered Strings…", "crypto", "decrypt_pane.focus", "palette";
    "search.crypto_caps", "For Crypto Capabilities…", "crypto", "decrypt_pane.focus", "palette";
    "search.decrypt", "Decrypt…", "crypto", "open_decrypt_at", "palette";
    "search.scalars", "For Scalars…", "reverse", "show_search_scalars_dialog", "palette";
    "search.addr_tables", "For Address Tables…", "reverse", "address_table_hits", "palette";
    "search.insn_patterns", "Instruction Patterns…", "reverse", "show_search_insn_dialog", "palette";
    "search.direct_refs", "For Direct References…", "reverse", "direct_references", "palette";
    "search.match_insn", "For Matching Instructions…", "reverse", "show_search_insn_dialog", "palette";
    "search.repeat", "Repeat Search", "reverse", "repeat_search", "palette";
    "search.results", "Search Results", "reverse", "show_search_results", "dialog";
    "select.all", "All", "reverse", "select_all_listing", "palette";
    "select.all_in_view", "All in View", "reverse", "select_all_listing", "palette";
    "select.clear", "Clear", "reverse", "edit_clear_selection", "palette";
    "select.complement", "Complement", "reverse", "select_all_listing", "palette";
    "select.bytes", "Bytes", "reverse", "select_focus_range", "palette";
    "select.instructions", "Instructions", "reverse", "select_focus_range", "palette";
    "select.data", "Data", "reverse", "select_focus_range", "palette";
    "select.undefined", "Undefined", "reverse", "select_focus_range", "palette";
    "select.function", "Function", "reverse", "select_focus_range", "palette";
    "select.subroutine", "Subroutine", "reverse", "select_focus_range", "palette";
    "select.fwd_refs", "Forward Refs", "reverse", "select_xrefs", "palette";
    "select.back_refs", "Backward Refs", "reverse", "select_xrefs", "palette";
    "select.table", "Create Table From Selection", "reverse", "show_search_results", "palette";
    "tools.processor", "Processor options…", "catalog", "show_processor_dialog", "palette";
    "tools.compare", "Compare Program…", "catalog", "tools_diff_with", "palette";
    "tools.diff", "Program Differences…", "catalog", "tools_diff_with", "palette";
    "tools.checksum", "Generate Checksum…", "catalog", "PaneKind::ChecksumGenerator", "palette";
    "tools.bit_patterns", "Function Bit Patterns Explorer", "catalog", "show_search_insn_dialog", "palette";
    "tools.insn_table", "Instruction Table", "catalog", "show_tools_dialog", "palette";
    "tools.manual", "Processor Manual…", "catalog", "show_processor_dialog", "palette";
    "tools.benchmarks", "Benchmarks", "catalog", "show_tools_dialog", "palette";
    "tools.create_fn", "Create Function", "catalog", "tools_create_function", "palette";
    "tools.vtable", "VTable Probe", "catalog", "tools_vtable_probe", "palette";
    "tools.decode", "Decode Support", "catalog", "show_decode_options_dialog", "palette";
    "graph.fn", "Function Graph", "reverse", "PaneKind::FunctionGraph", "palette";
    "graph.call", "Function Call Graph", "reverse", "PaneKind::FunctionCallGraph", "palette";
    "graph.trees", "Function Call Trees", "reverse", "PaneKind::FunctionCallTrees", "palette";
    "graph.block", "Block Flow", "reverse", "PaneKind::FunctionGraph", "palette";
    "graph.code", "Code Flow", "reverse", "PaneKind::FunctionGraph", "palette";
    "graph.calls", "Calls", "reverse", "PaneKind::FunctionCallGraph", "palette";
    "graph.data", "Data Flow", "reverse", "direct_references", "palette";
    "window.dock.project", "Project Tree (dock)", "reverse", "show_project_tree", "project-tree";
    "window.dock.program", "Program Tree (dock)", "reverse", "show_program_tree", "program-tree";
    "window.dock.symbol", "Symbol Tree (dock)", "reverse", "show_symbol_tree", "symbol-tree";
    "window.dock.console", "Console (dock)", "agent", "show_console", "workspace";
    "window.center.overview", "Overview", "reverse", "focus_center_tab", "center.overview";
    "window.center.listing", "Listing", "reverse", "focus_center_tab", "center.listing";
    "window.center.decompiler", "Decompiler", "reverse", "focus_center_tab", "center.decompiler";
    "window.center.datatypes", "Data Type Manager", "reverse", "focus_center_tab", "center.dtm";
    "window.providers", "Providers", "reverse", "toggle_pane", "palette";
    "window.debugger", "Debugger", "debug", "debugger.host_open", "palette";
    "window.debugger_tabs", "Debugger tabs", "debug", "debugger.focus_tab", "tabs";
    "window.network", "Network", "defend", "network.host_open", "defend.center";
    "window.network_tabs", "Network tabs", "defend", "network.focus_tab", "defend.tabs";
    "window.plugins", "Configure plugins…", "shell", "ConfigureSection::Plugins", "gear";
    "window.layouts", "Save Tool Layout…", "shell", "show_layouts_dialog", "gear";
    "dbg.launch", "Launch…", "debug", "debugger.open_launch_ui", "transport";
    "dbg.attach", "Attach…", "debug", "debugger.open_attach_ui", "transport";
    "dbg.disconnect", "Disconnect", "debug", "debugger.detach_session", "transport";
    "dbg.continue", "Continue (F5)", "debug", "debugger.debug_continue", "transport";
    "dbg.interrupt", "Interrupt", "debug", "debugger.debug_pause", "transport";
    "dbg.step_into", "Step Into (F7)", "debug", "debugger.debug_step", "transport";
    "dbg.step_over", "Step Over (F8)", "debug", "debugger.debug_step", "transport";
    "dbg.step_out", "Step Out (Shift+F8)", "debug", "debugger.debug_step_out", "transport";
    "dbg.breakpoint", "Toggle Breakpoint (F3)", "debug", "debugger.toggle_breakpoint_live", "transport";
    "dbg.watches", "Show Watches Pane", "debug", "debugger.focus_tab", "transport";
    "dbg.tool_mode", "Debugger tool mode", "debug", "debugger.enable_tool", "transport";
    "net.show_connections", "Show Connections", "defend", "network.focus_tab", "palette";
    "net.show_capture", "Show Capture", "defend", "network.focus_tab", "palette";
    "net.show_alerts", "Show Alerts", "defend", "network.focus_tab", "palette";
    "net.show_rules", "Show Rules", "defend", "network.focus_tab", "palette";
    "net.show_dig", "Show Dig", "defend", "network.focus_tab", "palette";
    "net.refresh_connections", "Refresh Connections", "defend", "network.refresh_connections", "palette";
    "net.tool_mode", "Network tool mode", "defend", "network.enable_tool", "palette";
    "help.contents", "Contents (F1)", "shell", "show_help_dialog", "gear";
    "help.on", "Help On…", "shell", "show_help_dialog", "gear";
    "help.api", "API Help", "shell", "show_help_dialog", "gear";
    "help.prefs", "User Preferences", "shell", "show_prefs_dialog", "gear";
    "help.log", "Show Log", "shell", "show_console", "gear";
    "help.about", "About Ghidrust", "shell", "network_info", "gear";
    "help.roadmap", "Roadmap…", "shell", "log", "gear";
    "listing.ctx.comment", "Set Comment", "reverse", "open_comment_dialog", "center.listing";
    "listing.ctx.rename", "Rename Symbol… (L)", "reverse", "open_rename_dialog", "center.listing";
    "listing.ctx.retype", "Retype Variable… (Ctrl+L)", "reverse", "open_retype_dialog", "center.listing";
    "listing.ctx.chooser", "Choose Data Type… (T)", "reverse", "open_type_chooser", "center.listing";
    "listing.ctx.signature", "Edit Function Signature… (Alt+Enter)", "reverse", "open_signature_dialog", "center.listing";
    "listing.ctx.equate", "Set Equate…", "reverse", "show_equate_dialog", "center.listing";
    "listing.ctx.refs", "Show References To…", "reverse", "symbol_refs_target", "center.listing";
    "listing.ctx.bytes", "Show Bytes Here", "reverse", "bytes_pane_va", "center.listing";
    "listing.comment.eol", "EOL", "reverse", "CommentKind::Eol", "center.listing";
    "listing.comment.pre", "Pre", "reverse", "CommentKind::Pre", "center.listing";
    "listing.comment.post", "Post", "reverse", "CommentKind::Post", "center.listing";
    "listing.comment.plate", "Plate", "reverse", "CommentKind::Plate", "center.listing";
    "listing.comment.repeatable", "Repeatable", "reverse", "CommentKind::Repeatable", "center.listing";
    "listing.ctx.decrypt", "Decrypt selection…", "crypto", "open_decrypt_at", "pane";
    "listing.ctx.recipe", "Suggest recipe…", "crypto", "decrypt_pane.bake_preset", "pane";
    "listing.ctx.constants", "Crypto Constants at cursor…", "crypto", "decrypt_pane.focus", "pane";
    "listing.ctx.strings", "Recover strings here…", "crypto", "recover_strings_at_function", "pane";
    "decomp.ctx.decrypt", "Decrypt constant…", "crypto", "decrypt_pane.load_text", "pane";
    "decomp.ctx.copy_decode", "Copy as decode input", "reverse", "decrypt_pane.load_text", "center.decompiler";
    "decomp.ctx.rename", "Rename symbol…", "reverse", "open_rename_dialog", "center.decompiler";
    "decomp.commit_params", "Commit Params/Return", "reverse", "commit_params_return", "center.decompiler";
    "decomp.commit_locals", "Commit Locals", "reverse", "commit_locals", "center.decompiler";
    "decomp.edit_signature", "Edit signature…", "reverse", "open_signature_dialog", "center.decompiler";
    "decomp.rename_function", "Rename function…", "reverse", "open_rename_dialog", "center.decompiler";
    "symbol.selection_nav", "Selection Navigation", "reverse", "symbol_tree_nav", "symbol-tree";
    "tray.allow_once", "Allow once", "defend", "click_allow_once", "defend.alerts";
    "tray.always_allow", "Always allow this program", "defend", "click_always_allow", "defend.alerts";
    "tray.quarantine", "Quarantine", "defend", "click_quarantine", "defend.alerts";
    "startup.heading", "Ghidrust", "project", "ui_startup_picker", "project";
    "startup.tagline", "Open a project to reverse engineer", "project", "ui_startup_picker", "project";
    "startup.recents", "Recent projects", "project", "recent_projects", "project";
    "startup.empty", "No recent projects — open or create one below.", "project", "recent_projects", "project";
    "startup.open", "Open existing project…", "project", "browse_and_open_project", "project";
    "startup.name", "Name:", "project", "project_name_input", "project";
    "startup.create", "Create new project…", "project", "browse_and_create_project", "project";
    "startup.continue", "Continue without a project", "project", "show_startup_picker", "project";
    "project.files", "Project files", "project", "open_from_tree", "project-tree";
    "project.open", "Open", "project", "open_from_tree", "project-tree";
    "project.analyze", "Analyze", "project", "analyze_from_tree", "project-tree";
    "project.delete", "Delete", "project", "request_delete_file", "project-tree";
    "program.show_all", "Show All", "reverse", "listing_view_filter", "program-tree";
    "program.add", "Add", "reverse", "add fragment to listing view", "program-tree";
    "program.remove", "Remove", "reverse", "remove fragment from listing view", "program-tree";
    "program.set", "Set", "reverse", "set listing view to fragment", "program-tree";
    "symbol.apply_filter", "Apply filter", "reverse", "rebuild_rtti_filter_cache", "symbol-tree";
    "symbol.open_strings", "Open Defined Strings window", "reverse", "PaneKind::DefinedStrings", "symbol-tree";
    "overview.focus_rtti", "Focus Symbol Tree → RTTI", "reverse", "show_symbol_tree", "center.overview";
    "listing.toolbar.syntax", "Syntax:", "reverse", "ui_toolbar", "center.listing";
    "listing.toolbar.detail", "Detail", "reverse", "DecodeUiOpts.detail", "center.listing";
    "listing.toolbar.skipdata", "Skipdata", "reverse", "DecodeUiOpts.skipdata", "center.listing";
    "listing.toolbar.walk", "Walk:", "reverse", "WalkMode", "center.listing";
    "listing.toolbar.options", "Options…", "reverse", "ToolbarAction::OpenOptions", "center.listing";
    "listing.toolbar.apply", "Apply", "reverse", "apply_decode_opts", "center.listing";
    "listing.filter.clear", "Clear", "reverse", "ui_search_bar", "center.listing";
    "dtm.filter", "Filter:", "reverse", "dtm_filter", "center.dtm";
    "dtm.apply_at_address", "Apply at address…", "reverse", "apply_type_dialog.open_with", "center.dtm";
    "dtm.new", "New…", "reverse", "open_new_type_dialog", "center.dtm";
    "dtm.kind.structure", "Structure", "reverse", "NewTypeKind::Structure", "center.dtm";
    "dtm.kind.union", "Union", "reverse", "NewTypeKind::Union", "center.dtm";
    "dtm.kind.enum", "Enum", "reverse", "NewTypeKind::Enum", "center.dtm";
    "dtm.kind.typedef", "Typedef", "reverse", "NewTypeKind::Typedef", "center.dtm";
    "dtm.kind.fn_def", "Function Definition", "reverse", "NewTypeKind::FunctionDefinition", "center.dtm";
    "dtm.apply_cursor", "Apply @ cursor", "reverse", "apply_type_at", "center.dtm";
    "dtm.typedef", "+Typedef", "reverse", "new_typedef_on", "center.dtm";
    "dtm.pointer", "+Ptr", "reverse", "new_pointer_to", "center.dtm";
    "dtm.edit", "Edit…", "reverse", "open edit type dialog", "center.dtm";
    "dtm.rename", "Rename…", "reverse", "rename user type", "center.dtm";
    "dtm.typedef_on", "New Typedef on X", "reverse", "new_typedef_on", "center.dtm";
    "dtm.pointer_to", "New Pointer to X", "reverse", "new_pointer_to", "center.dtm";
    "editdlg.rename", "Rename", "reverse", "rename dialog confirm", "dialog";
    "editdlg.save", "Save", "reverse", "edit dialog save", "dialog";
    "editdlg.create", "Create", "reverse", "new type dialog create", "dialog";
    "decrypt.tab.bake", "Bake", "crypto", "DecryptTab::Bake", "pane";
    "decrypt.tab.constants", "Constants", "crypto", "DecryptTab::Constants", "pane";
    "decrypt.tab.strings", "Strings", "crypto", "DecryptTab::Strings", "pane";
    "decrypt.tab.capabilities", "Capabilities", "crypto", "DecryptTab::Capabilities", "pane";
    "grok.start", "Start Grok", "agent", "start_grok_pty", "workspace";
    "grok.stop", "Stop", "agent", "stop_session", "workspace";
    "grok.restart", "Restart", "agent", "start_grok_pty", "workspace";
    "grok.install", "Install Grok Build…", "agent", "spawn_install_grok", "workspace";
    "grok.rescan", "Re-scan for grok", "agent", "refresh_grok_binary", "workspace";
    "grok.probe", "Probe version", "agent", "probe_grok_version", "workspace";
    "console.clear", "Clear", "agent", "clear console log", "workspace";
    "pane.pane_project_tree_win", "Project Tree", "project", "draw_side_trees", "project-tree";
    "pane.pane_program_tree_win", "Program Trees", "reverse", "draw_side_trees", "program-tree";
    "pane.pane_symbol_tree_win", "Symbol Tree", "reverse", "draw_side_trees", "symbol-tree";
    "pane.pane_dtm_win", "Data Type Manager", "reverse", "ui_dtm_pane", "center.dtm";
    "pane.pane_overview_win", "Overview", "reverse", "ui_overview", "center.overview";
    "pane.pane_listing_win", "Listing", "reverse", "ui_listing_pane", "center.listing";
    "pane.pane_decompile_win", "Decompile", "reverse", "ui_decompiler_pane", "center.decompiler";
    "pane.pane_agent_console", "Grok", "agent", "render_grok_tab", "workspace";
    "pane.pane_bookmarks", "Bookmarks", "catalog", "ui_bookmarks_pane", "pane";
    "pane.pane_bytes", "Bytes", "catalog", "ui_bytes_pane", "pane";
    "pane.pane_checksum", "Checksum Generator", "catalog", "ui_checksum_generator", "pane";
    "pane.pane_comments", "Comments", "catalog", "ui_comment_window", "pane";
    "pane.pane_console_win", "Console", "agent", "render_console_tab", "workspace";
    "pane.pane_crypto_capabilities", "Crypto Capabilities", "crypto", "ui_crypto_capabilities_pane", "pane";
    "pane.pane_crypto_constants", "Crypto Constants", "crypto", "ui_crypto_constants_pane", "pane";
    "pane.pane_dtpreview", "Data Type Preview", "catalog", "ui_data_type_preview", "pane";
    "pane.pane_decrypt", "Decrypt", "crypto", "ui_decrypt_window", "pane";
    "pane.pane_defined_data", "Defined Data", "catalog", "ui_defined_data", "pane";
    "pane.pane_defined_strings", "Defined Strings", "catalog", "ui_defined_strings", "pane";
    "pane.pane_disasm_view", "Disassembled View", "catalog", "ui_disassembled_view_pane", "pane";
    "pane.pane_entropy", "Entropy", "catalog", "ui_entropy_pane", "pane";
    "pane.pane_equates", "Equates Table", "catalog", "ui_equates_table", "pane";
    "pane.pane_external_programs", "External Programs", "catalog", "ui_external_programs", "pane";
    "pane.pane_fn_call_graph", "Function Call Graph", "catalog", "ui_function_call_graph_pane", "pane";
    "pane.pane_fn_call_trees", "Function Call Trees", "catalog", "ui_function_call_trees_pane", "pane";
    "pane.pane_fn_graph", "Function Graph", "catalog", "ui_function_graph_pane", "pane";
    "pane.pane_fn_tags", "Function Tags", "catalog", "ui_function_tags", "pane";
    "pane.pane_functions", "Functions", "catalog", "ui_functions_window", "pane";
    "pane.pane_memory_map", "Memory Map", "catalog", "ui_memory_map_pane", "pane";
    "pane.pane_python", "Python", "catalog", "ui_mcp_repl_pane", "pane";
    "pane.pane_recovered_strings", "Recovered Strings", "crypto", "ui_recovered_strings_pane", "pane";
    "pane.pane_register_manager", "Register Manager", "catalog", "ui_register_manager_pane", "pane";
    "pane.pane_relocations", "Relocation Table", "catalog", "ui_relocation_table", "pane";
    "pane.pane_script_manager", "Script Manager", "catalog", "ui_script_manager_pane", "pane";
    "pane.pane_symbol_refs", "Symbol References", "catalog", "ui_symbol_references", "pane";
    "pane.pane_symbol_table", "Symbol Table", "catalog", "ui_symbol_table", "pane";
    "pane.pane_text_editor", "Text Editor", "catalog", "ui_text_editor_pane", "pane";
    "pane.pane_il2cpp_metadata", "IL2CPP Metadata", "specialty", "ui_il2cpp_metadata", "pane";
    "pane.pane_il2cpp_methods", "IL2CPP Methods", "specialty", "ui_il2cpp_methods", "pane";
    "pane.pane_il2cpp_icalls", "IL2CPP ICalls", "specialty", "ui_il2cpp_icalls", "pane";
    "pane.pane_il2cpp_touch_map", "IL2CPP Touch Map", "specialty", "ui_il2cpp_touch_map", "pane";
    "pane.pane_il2cpp_stubs", "IL2CPP Stubs", "specialty", "ui_il2cpp_stubs", "pane";
    "pane.pane_unity_inventory", "Unity Inventory", "specialty", "ui_unity_inventory", "pane";
    "pane.pane_install_inventory", "Install Inventory", "specialty", "ui_install_inventory", "pane";
    "pane.pane_fs_browser", "File System Browser", "specialty", "ui_file_system_browser", "pane";
    "pane.pane_analysis_artifacts", "Analysis Artifacts", "specialty", "ui_analysis_artifacts", "pane";
    "dbg.tab.targets", "Targets", "debug", "render_targets", "tabs";
    "dbg.tab.modules", "Modules", "debug", "render_modules", "tabs";
    "dbg.tab.membytes", "Memory Bytes", "debug", "render_memory_bytes", "tabs";
    "dbg.tab.regions", "Regions", "debug", "render_regions", "tabs";
    "dbg.tab.breakpoints", "Breakpoints", "debug", "render_breakpoints", "tabs";
    "dbg.tab.watches", "Watches", "debug", "render_watches", "tabs";
    "dbg.tab.threads", "Threads", "debug", "render_threads", "tabs";
    "dbg.tab.registers", "Registers", "debug", "render_registers", "tabs";
    "dbg.tab.stack", "Stack", "debug", "render_stack", "tabs";
    "dbg.tab.console", "Console", "debug", "render_console", "tabs";
    "dbg.launch.browse_image", "Browse…", "debug", "launch image browse", "dialog";
    "dbg.launch.browse_cwd", "Browse…", "debug", "launch cwd browse", "dialog";
    "dbg.launch.break_entry", "Break at entry", "debug", "launch break at entry", "dialog";
    "dbg.launch.confirm", "Launch", "debug", "launch confirm", "dialog";
    "dbg.launch.cancel", "Cancel", "debug", "launch cancel", "dialog";
    "dbg.resume", "Resume", "debug", "process_resume", "transport";
    "dbg.detach", "Detach", "debug", "process_detach", "transport";
    "dbg.wait_stop", "Wait stop", "debug", "process_wait", "transport";
    "dbg.refresh_debug", "Refresh debug", "debug", "debugger refresh", "transport";
    "dbg.follow_pc", "Follow PC", "debug", "follow pc", "transport";
    "dbg.targets.refresh", "Refresh process list", "debug", "process_list", "pane";
    "dbg.targets.attach_pid", "Attach by PID", "debug", "process_attach", "pane";
    "dbg.targets.attach", "Attach", "debug", "process_attach", "pane";
    "dbg.modules.refresh", "Refresh modules", "debug", "process_modules", "pane";
    "dbg.modules.memory", "Memory", "debug", "focus memory bytes", "pane";
    "dbg.modules.resolve", "Resolve", "debug", "static_to_live", "pane";
    "dbg.regions.refresh", "Refresh regions", "debug", "process_regions", "pane";
    "dbg.mem.read", "Read", "debug", "process_read", "pane";
    "dbg.bp.oneshot", "oneshot", "debug", "breakpoint oneshot", "pane";
    "dbg.bp.add", "Add", "debug", "process_break_set", "pane";
    "dbg.bp.refresh", "Refresh", "debug", "process_break_list", "pane";
    "dbg.bp.clear", "Clear", "debug", "process_break_clear", "pane";
    "dbg.watch.matrix", "matrix heuristic", "debug", "watch matrix", "pane";
    "dbg.watch.add", "Add", "debug", "process_watch_expr", "pane";
    "dbg.watch.refresh_all", "Refresh all", "debug", "refresh watches", "pane";
    "dbg.watch.scan", "Scan", "debug", "process_scan", "pane";
    "dbg.watch.delete", "Delete", "debug", "delete watch", "pane";
    "dbg.threads.refresh", "Refresh", "debug", "process_threads", "pane";
    "dbg.registers.refresh", "Refresh", "debug", "process_thread_context_get", "pane";
    "dbg.registers.set", "Set", "debug", "process_thread_context_set", "pane";
    "dbg.stack.refresh", "Refresh", "debug", "process_stack", "pane";
    "dbg.console.clear", "Clear log", "debug", "debugger console clear", "pane";
    "dbg.console.export", "Export snapshot", "debug", "process_export_snapshot", "pane";
    "dbg.console.run", "Run", "debug", "debugger console run", "pane";
    "net.tab.connections", "Connections", "defend", "render_connections", "defend.tabs";
    "net.tab.capture", "Capture", "defend", "render_capture", "defend.tabs";
    "net.tab.alerts", "Alerts", "defend", "render_alerts", "defend.tabs";
    "net.tab.rules", "Rules", "defend", "render_rules", "defend.tabs";
    "net.tab.dig", "Dig", "defend", "render_dig", "defend.tabs";
    "net.inline", "Inline", "defend", "inline block policy", "pane";
    "net.conn.refresh", "Refresh", "defend", "refresh_connections", "pane";
    "net.conn.listening", "listening", "defend", "conn_listening_only", "pane";
    "net.conn.decompile", "Decompile", "defend", "connections decompile", "pane";
    "net.block", "Block", "defend", "alert_block_peer", "pane";
    "net.block_program", "Block program", "defend", "block program", "pane";
    "net.conn.dig", "Dig", "defend", "focus Dig", "pane";
    "net.capture.refresh_ifaces", "Refresh ifaces", "defend", "list_interfaces", "pane";
    "net.capture.iface", "iface", "defend", "capture iface", "pane";
    "net.capture.browse", "Browse…", "defend", "capture browse", "pane";
    "net.capture.start", "Start", "defend", "capture_start", "pane";
    "net.capture.stop", "Stop", "defend", "capture_stop", "pane";
    "net.capture.status", "Status", "defend", "capture_status", "pane";
    "net.capture.flows", "Flows", "defend", "flows", "pane";
    "net.capture.detect", "Detect", "defend", "detect", "pane";
    "net.capture.pivots", "Pivots", "defend", "extract_pivots", "pane";
    "net.capture.export", "Export path", "defend", "capture export", "pane";
    "net.capture.dig_flow", "Dig flow", "defend", "dig flow", "pane";
    "net.capture.inline_block", "Inline block", "defend", "inline block", "pane";
    "net.capture.copy", "Copy", "defend", "copy pivots", "pane";
    "net.capture.pivot", "dns:/sni:/http: pivot", "defend", "pivot fields", "pane";
    "net.ips", "IPS", "defend", "ips checkbox", "pane";
    "net.auto_quarantine", "Auto-quarantine", "defend", "auto-quarantine", "pane";
    "net.auto_drill", "Auto-drill", "defend", "auto-drill", "pane";
    "net.aq.confirm", "Confirm", "defend", "auto-quarantine confirm", "pane";
    "net.aq.cancel", "Cancel", "defend", "auto-quarantine cancel", "pane";
    "net.alerts.refresh", "Refresh buffer", "defend", "last_alerts", "pane";
    "net.alerts.detect_capture", "Detect on capture…", "defend", "detect on capture", "pane";
    "net.alerts.detect_file", "Detect file…", "defend", "detect file", "pane";
    "net.alerts.decompile", "Decompile", "defend", "alerts decompile", "pane";
    "net.alerts.dig", "Dig", "defend", "alerts dig", "pane";
    "net.alerts.open_reverse", "Open in Reverse", "defend", "open_in_reverse", "pane";
    "net.alerts.restore", "Restore", "defend", "quarantine restore", "pane";
    "net.rules.install_mini", "Install mini ET Open", "defend", "install_et_open mini", "pane";
    "net.rules.update", "Download / update ET Open", "defend", "install_et_open update", "pane";
    "net.rules.browse", "Browse…", "defend", "rules browse", "pane";
    "net.rules.check", "Check", "defend", "rules check", "pane";
    "net.dig.browse", "Browse…", "defend", "dig browse", "pane";
    "net.dig.attach_live", "attach_live (opens Debugger)", "defend", "dig_attach_live", "pane";
    "net.dig.compile", "Compile", "defend", "compile playbook", "pane";
    "net.dig.execute", "Execute", "defend", "execute playbook", "pane";
    "net.dig.open_listing", "Open in Listing", "defend", "dig open listing", "pane";
    "il2cpp.meta.browse", "Browse…", "specialty", "ui_il2cpp_metadata browse metadata", "pane";
    "il2cpp.meta.load", "Load", "specialty", "ui_il2cpp_metadata load", "pane";
    "il2cpp.methods.use_loaded", "Use currently loaded program as the binary", "specialty", "ui_il2cpp_methods", "pane";
    "il2cpp.methods.browse_binary", "Browse…", "specialty", "ui_il2cpp_methods binary", "pane";
    "il2cpp.methods.browse_metadata", "Browse…", "specialty", "ui_il2cpp_methods metadata", "pane";
    "il2cpp.methods.correlate", "Correlate", "specialty", "ui_il2cpp_methods", "pane";
    "il2cpp.icalls.use_loaded", "Use currently loaded program as the binary", "specialty", "ui_il2cpp_icalls", "pane";
    "il2cpp.icalls.browse", "Browse…", "specialty", "ui_il2cpp_icalls", "pane";
    "il2cpp.icalls.resolve", "Resolve ICalls", "specialty", "ui_il2cpp_icalls", "pane";
    "il2cpp.touch.browse_metadata", "Browse…", "specialty", "ui_il2cpp_touch_map metadata", "pane";
    "il2cpp.touch.use_loaded", "Correlate RVA against currently loaded program (optional)", "specialty", "ui_il2cpp_touch_map", "pane";
    "il2cpp.touch.browse_binary", "Browse…", "specialty", "ui_il2cpp_touch_map binary", "pane";
    "il2cpp.touch.build", "Build touch map", "specialty", "ui_il2cpp_touch_map", "pane";
    "il2cpp.stubs.use_loaded", "Use currently loaded program as the binary", "specialty", "ui_il2cpp_stubs", "pane";
    "il2cpp.stubs.browse", "Browse…", "specialty", "ui_il2cpp_stubs", "pane";
    "il2cpp.stubs.scan", "Scan stubs", "specialty", "ui_il2cpp_stubs", "pane";
    "unity.inv.browse", "Browse…", "specialty", "ui_unity_inventory", "pane";
    "unity.inv.run", "Inventory", "specialty", "ui_unity_inventory", "pane";
    "install.inv.browse", "Browse…", "specialty", "ui_install_inventory", "pane";
    "install.inv.sha256", "Compute sha256 (slow on large trees)", "specialty", "ui_install_inventory", "pane";
    "install.inv.scan", "Scan", "specialty", "ui_install_inventory", "pane";
    "fs.browse", "Browse…", "specialty", "ui_file_system_browser", "pane";
    "fs.list", "List", "specialty", "ui_file_system_browser", "pane";
    "artifacts.refresh", "Refresh", "specialty", "ui_analysis_artifacts", "pane";
    "artifacts.select", "{kind} ({entry_count} entries)", "specialty", "ui_analysis_artifacts select", "pane";
    "artifacts.open", "Open (artifact_get)", "specialty", "ui_analysis_artifacts", "pane";
    "artifacts.paged", "Show paged preview", "specialty", "ui_analysis_artifacts", "pane";
    "artifacts.prev", "← Prev page", "specialty", "ui_analysis_artifacts", "pane";
    "artifacts.next", "Next page →", "specialty", "ui_analysis_artifacts", "pane";
    "dialogs.addr_tables.show", "Show results", "dialogs", "show_search_results", "dialog";
    "dialogs.configure.appearance", "Appearance", "dialogs", "ConfigureSection::Appearance", "dialog";
    "dialogs.configure.plugins", "Plugins", "dialogs", "ConfigureSection::Plugins", "dialog";
    "dialogs.configure.quiet", "Quiet", "dialogs", "AppearanceTheme::Quiet", "dialog";
    "dialogs.configure.classic", "Classic Ghidrust", "dialogs", "AppearanceTheme::ClassicGhidrust", "dialog";
    "dialogs.configure.modern", "Modern", "dialogs", "AppearanceTheme::Modern", "dialog";
    "dialogs.configure.future", "Future Console", "dialogs", "AppearanceTheme::FutureConsole", "dialog";
    "dialogs.configure.dark", "Dark", "dialogs", "ThemeMode::Dark", "dialog";
    "dialogs.configure.neon", "Neon", "dialogs", "ThemeMode::Dark", "dialog";
    "dialogs.configure.light", "Light", "dialogs", "ThemeMode::Light", "dialog";
    "dialogs.configure.amber", "Amber", "dialogs", "ThemeMode::Light", "dialog";
    "dialogs.configure.close", "Close", "dialogs", "show_configure_dialog", "dialog";
    "dialogs.layouts.save", "Save current layout", "dialogs", "save_layout", "dialog";
    "dialogs.layouts.restore", "Restore", "dialogs", "load_layout", "dialog";
    "dialogs.layouts.delete", "Delete", "dialogs", "delete_layout", "dialog";
    "dialogs.layouts.close", "Close", "dialogs", "show_layouts_dialog", "dialog";
    "dialogs.bookmark.note", "Note", "dialogs", "BookmarkKind::Note", "dialog";
    "dialogs.bookmark.info", "Info", "dialogs", "BookmarkKind::Info", "dialog";
    "dialogs.bookmark.analysis", "Analysis", "dialogs", "BookmarkKind::Analysis", "dialog";
    "dialogs.bookmark.error", "Error", "dialogs", "BookmarkKind::Error", "dialog";
    "dialogs.bookmark.warning", "Warning", "dialogs", "BookmarkKind::Warning", "dialog";
    "dialogs.bookmark.cancel", "Cancel", "dialogs", "show_bookmark_dialog", "dialog";
    "dialogs.bookmark.add", "Add", "dialogs", "add_bookmark", "dialog";
    "dialogs.goto.cancel", "Cancel", "dialogs", "show_goto_dialog", "dialog";
    "dialogs.goto.go", "Go", "dialogs", "goto_address_str", "dialog";
    "dialogs.search_memory.cancel", "Cancel", "dialogs", "show_search_memory_dialog", "dialog";
    "dialogs.search_memory.search", "Search", "dialogs", "search memory confirm", "dialog";
    "dialogs.search_text.case", "Case insensitive", "dialogs", "search text case flag", "dialog";
    "dialogs.search_text.cancel", "Cancel", "dialogs", "show_search_text_dialog", "dialog";
    "dialogs.search_text.search", "Search", "dialogs", "search text confirm", "dialog";
    "dialogs.search_scalars.cancel", "Cancel", "dialogs", "show_search_scalars_dialog", "dialog";
    "dialogs.search_scalars.search", "Search", "dialogs", "search scalars confirm", "dialog";
    "dialogs.search_insn.cancel", "Cancel", "dialogs", "show_search_insn_dialog", "dialog";
    "dialogs.search_insn.search", "Search", "dialogs", "search insn confirm", "dialog";
    "dialogs.equate.cancel", "Cancel", "dialogs", "show_equate_dialog", "dialog";
    "dialogs.equate.apply", "Apply", "dialogs", "equate confirm", "dialog";
    "dialogs.search_results.close", "Close", "dialogs", "show_search_results", "dialog";
    "dialogs.search_results.hit", "hit button (memory or text hit)", "dialogs", "search result goto", "dialog";
    "dialogs.processor.close", "Close", "dialogs", "show_processor_dialog", "dialog";
    "dialogs.gpu.resolve", "Resolve + Decompile", "dialogs", "gpu decompile confirm", "dialog";
    "dialogs.gpu.close", "Close", "dialogs", "show_gpu_decompile_dialog", "dialog";
    "analysis.dlg.ready", "ready", "dialogs", "AnalyzerStatus::Implemented", "dialog";
    "analysis.dlg.stub", "stub", "dialogs", "AnalyzerStatus::NotImplemented", "dialog";
    "analysis.dlg.gpu_mark", "GPU", "dialogs", "analyzer gpu mark", "dialog";
    "analysis.dlg.cpu_only", "CPU only", "dialogs", "analyzer cpu only", "dialog";
    "dialogs.decode.detail", "Detail real (arch-specific fields)", "dialogs", "DecodeUiOpts.detail_real", "dialog";
    "dialogs.decode.unsigned", "Unsigned immediates", "dialogs", "DecodeUiOpts.unsigned_imm", "dialog";
    "dialogs.decode.offset_branch", "Only offset branch targets", "dialogs", "DecodeUiOpts.only_offset_branch", "dialog";
    "dialogs.decode.skip_bad", "Skip bad bytes (listing continuity)", "dialogs", "DecodeUiOpts.skip_bad", "dialog";
    "dialogs.decode.litbase_clear", "Clear", "dialogs", "DecodeUiOpts.litbase", "dialog";
    "dialogs.decode.apply", "Apply", "dialogs", "decode options apply", "dialog";
    "dialogs.decode.cancel", "Cancel", "dialogs", "show_decode_options_dialog", "dialog";
    "dialogs.decode.arch", "arch.name()", "dialogs", "ui_processor_selectors arch", "dialog";
    "dialogs.decode.mode", "mode preset", "dialogs", "ui_processor_selectors mode", "dialog";
    "dialogs.apply_type.cancel", "Cancel", "dialogs", "apply type dialog", "dialog";
    "dialogs.apply_type.apply", "Apply", "dialogs", "apply type dialog", "dialog";
    "dialogs.apply_type.bar", "Apply at address", "dialogs", "ui_dtm_apply_bar", "dialog";
    "decrypt.hint.apply_aes", "Apply AES-CBC", "crypto", "decrypt hint", "pane";
    "decrypt.hint.bake", "Bake from hint", "crypto", "decrypt hint", "pane";
    "decrypt.bake.load_va", "Load VA", "crypto", "DecryptPaneAction::LoadVa", "pane";
    "decrypt.bake.load_file", "Load file", "crypto", "decrypt bake load file", "pane";
    "decrypt.bake.operation", "Bake operation", "crypto", "decrypt bake operation", "pane";
    "decrypt.bake.from_hint", "Bake from hint", "crypto", "decrypt bake from hint", "pane";
    "decrypt.bake.magic", "Magic", "crypto", "decrypt bake magic", "pane";
    "decrypt.bake.xor_brute", "XOR brute", "crypto", "decrypt bake xor", "pane";
    "decrypt.bake.base64", "Base64", "crypto", "decrypt bake base64", "pane";
    "decrypt.bake.gunzip", "Gunzip", "crypto", "decrypt bake gunzip", "pane";
    "decrypt.bake.apply_comment", "Apply as comment", "crypto", "DecryptPaneAction::ApplyComment", "pane";
    "decrypt.bake.apply_bookmark", "Apply as bookmark", "crypto", "DecryptPaneAction::ApplyBookmark", "pane";
    "decrypt.bake.extract_iocs", "Extract IOCs", "crypto", "decrypt extract iocs", "pane";
    "decrypt.bake.send_listing", "Send to Listing", "crypto", "DecryptPaneAction::SendToListing", "pane";
    "decrypt.constants.nearby", "Decrypt nearby…", "crypto", "DecryptPaneAction::DecryptNearby", "pane";
    "decrypt.strings.bake_remnant", "Bake remnant…", "crypto", "DecryptPaneAction::BakeRemnant", "pane";
    "decrypt.strings.decoder", "Decoder", "crypto", "decrypt strings decoder", "pane";
    "decrypt.caps.at_function", "Decrypt at function…", "crypto", "DecryptPaneAction::FocusFunction", "pane";
    "bookmarks.add_cursor", "Add at cursor…", "catalog", "ui_bookmarks_pane", "pane";
    "bookmarks.delete", "Delete", "catalog", "ui_bookmarks_pane", "pane";
    "memmap.add", "Add", "catalog", "ui_memory_map_pane", "pane";
    "memmap.r", "R", "catalog", "memory map readable", "pane";
    "memmap.w", "W", "catalog", "memory map writable", "pane";
    "memmap.x", "X", "catalog", "memory map executable", "pane";
    "memmap.delete", "Delete", "catalog", "ui_memory_map_pane", "pane";
    "symbols.refs", "Refs", "catalog", "ui_symbol_table", "pane";
    "comments.del", "Del", "catalog", "ui_comment_window", "pane";
    "bytes.follow", "Follow cursor", "catalog", "ui_bytes_pane", "pane";
    "symrefs.use_cursor", "Use cursor", "catalog", "ui_symbol_references", "pane";
    "symrefs.hide_stubs", "Hide resolve stubs", "catalog", "ui_symbol_references", "pane";
    "equates.add_cursor", "Add equate at cursor…", "catalog", "ui_equates_table", "pane";
    "equates.del", "Del", "catalog", "ui_equates_table", "pane";
    "tags.remove", "Remove", "catalog", "ui_function_tags", "pane";
    "tags.add", "Add", "catalog", "ui_function_tags", "pane";
    "tags.add_to_fn", "Add", "catalog", "ui_function_tags add to function", "pane";
    "tags.delete", "Delete", "catalog", "ui_function_tags", "pane";
    "checksum.whole", "Whole image", "catalog", "ChecksumMode::WholeImage", "pane";
    "checksum.block", "(block name)", "catalog", "ChecksumMode::Section", "pane";
    "graph.fit", "Fit", "catalog", "fn graph fit", "pane";
    "graph.layout_hierarchical", "Hierarchical", "catalog", "FunctionGraphLayout::Hierarchical", "pane";
    "graph.layout_grid", "Grid", "catalog", "FunctionGraphLayout::Grid", "pane";
    "callgraph.reset", "Reset", "catalog", "call graph reset", "pane";
    "calltrees.refresh", "Refresh", "catalog", "ui_function_call_trees_pane", "pane";
    "calltrees.hide_thunks", "Hide thunks", "catalog", "call_tree_hide_thunks", "pane";
    "calltrees.refs_only", "References only", "catalog", "call_tree_refs_only", "pane";
    "script.run", "Run", "catalog", "script manager run", "pane";
    "text.new", "New", "catalog", "text editor new", "pane";
    "text.open", "Open…", "catalog", "text editor open", "pane";
    "text.save", "Save", "catalog", "text editor save", "pane";
    "text.save_as", "Save As…", "catalog", "text editor save as", "pane";
    "text.close", "Close Tab", "catalog", "text editor close", "pane";
    "repl.run", "Run", "catalog", "mcp repl run", "pane";
    "reg.clear_filter", "Clear filter", "catalog", "register filter", "pane";
    "reg.set_value", "Set Value", "catalog", "register set value", "pane";
    "reg.clear", "Clear", "catalog", "register clear", "pane";
}

/// Look up one ledger row by id.
pub fn row(id: &str) -> Option<&'static LedgerRow> {
    LEDGER.iter().find(|r| r.id == id)
}

#[cfg(test)]
mod tests {
    use super::{row, LEDGER, REQUIRED};
    use std::collections::HashSet;

    const OWNERS: &[&str] = &[
        "shell",
        "project",
        "reverse",
        "dialogs",
        "catalog",
        "crypto",
        "specialty",
        "defend",
        "debug",
        "agent",
    ];

    #[test]
    fn ledger_ids_are_unique_and_complete() {
        let mut seen = HashSet::new();
        for r in LEDGER {
            assert!(!r.id.is_empty(), "empty id");
            assert!(!r.label.is_empty(), "empty label for {}", r.id);
            assert!(!r.owner.is_empty(), "empty owner for {}", r.id);
            if r.owner == "shell" {
                assert!(
                    matches!(
                        r.home,
                        "menubar"
                            | "toolbar"
                            | "status"
                            | "banner"
                            | "gear"
                            | "palette"
                            | "topbar"
                            | "rail"
                    ),
                    "shell row {} home {}",
                    r.id,
                    r.home
                );
            } else {
                assert!(!r.home.is_empty(), "empty home {}", r.id);
            }
            assert!(
                OWNERS.contains(&r.owner),
                "bad owner {} on {}",
                r.owner,
                r.id
            );
            assert!(seen.insert(r.id), "duplicate id {}", r.id);
        }
        assert_eq!(REQUIRED.len(), LEDGER.len());
        let required: HashSet<&str> = REQUIRED.iter().copied().collect();
        assert_eq!(seen, required);

        let one = row("analysis.one_shot").expect("analysis.one_shot");
        assert!(
            one.calls.contains("analyzer_infos[].name"),
            "one-shot calls must note the runtime analyzer palette"
        );

        let mut pane_ids = HashSet::new();
        for kind in crate::panes::PaneKind::ALL {
            let id = format!("pane.{}", kind.egui_id());
            let found = row(&id).unwrap_or_else(|| panic!("missing {id}"));
            assert_eq!(found.label, kind.title(), "{id}");
            pane_ids.insert(id);
        }
        for r in LEDGER {
            if r.id.starts_with("pane.") {
                assert!(pane_ids.contains(r.id), "extra {}", r.id);
            }
        }

        let mut dbg_ids = HashSet::new();
        for tab in crate::debugger::DebuggerPane::TAB_ORDER {
            let suffix = tab
                .egui_id()
                .strip_prefix("pane_dbg_")
                .unwrap_or_else(|| panic!("egui id {}", tab.egui_id()));
            let id = format!("dbg.tab.{suffix}");
            let found = row(&id).unwrap_or_else(|| panic!("missing {id}"));
            assert_eq!(found.label, tab.short_title(), "{id}");
            assert_eq!(found.owner, "debug", "{id}");
            dbg_ids.insert(id);
        }
        for r in LEDGER {
            if r.id.starts_with("dbg.tab.") {
                assert!(dbg_ids.contains(r.id), "extra {}", r.id);
            }
        }

        let mut net_ids = HashSet::new();
        for tab in crate::network::NetworkPane::TAB_ORDER {
            let id = format!("net.tab.{}", tab.short_title().to_ascii_lowercase());
            let found = row(&id).unwrap_or_else(|| panic!("missing {id}"));
            assert_eq!(found.label, tab.short_title(), "{id}");
            assert_eq!(found.owner, "defend", "{id}");
            net_ids.insert(id);
        }
        for r in LEDGER {
            if r.id.starts_with("net.tab.") {
                assert!(net_ids.contains(r.id), "extra {}", r.id);
            }
        }
    }
}
