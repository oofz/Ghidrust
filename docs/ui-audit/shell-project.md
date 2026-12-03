### `chrome.menu.file`
- **Label:** File
- **Owner / home:** shell / palette
- **Calls:** draw_menubar
- **Today:** Palette row in the Project group. `invoke` calls `reveal_palette` with query `file.`, which opens the command palette and keeps it open, filtered to rows whose id or label contains `file.`. `draw_menubar` is an empty stub. The frame still calls it; it draws nothing.
- **Should:** Open a File menu. Label and code disagree: activation filters the palette, and `draw_menubar` draws no menu.
- **Drawn:** palette-only

### `chrome.menu.edit`
- **Label:** Edit
- **Owner / home:** shell / palette
- **Calls:** draw_menubar
- **Today:** Palette row in the Reverse group. `invoke` calls `reveal_palette` with query `edit.`. `draw_menubar` is an empty stub.
- **Should:** Open an Edit menu. Label and code disagree: activation filters the palette, and `draw_menubar` draws no menu.
- **Drawn:** palette-only

### `chrome.menu.analysis`
- **Label:** Analysis
- **Owner / home:** shell / palette
- **Calls:** draw_menubar
- **Today:** Palette row in the Analysis group. `invoke` calls `reveal_palette` with query `analysis.`. That group also lists each `analyzer_infos[].name` as `analysis.one_shot:{name}`. `draw_menubar` is an empty stub.
- **Should:** Open an Analysis menu. Label and code disagree: activation filters the palette, and `draw_menubar` draws no menu.
- **Drawn:** palette-only

### `chrome.menu.navigation`
- **Label:** Navigation
- **Owner / home:** shell / palette
- **Calls:** draw_menubar
- **Today:** Palette row in the Reverse group. `invoke` calls `reveal_palette` with query `nav.`. The filter is a substring, so ids such as `chrome.nav.back` match as well as `nav.*`. `draw_menubar` is an empty stub.
- **Should:** Open a Navigation menu. Label and code disagree: activation filters the palette, and `draw_menubar` draws no menu.
- **Drawn:** palette-only

### `chrome.menu.search`
- **Label:** Search
- **Owner / home:** shell / palette
- **Calls:** draw_menubar
- **Today:** Palette row in the Search group. `invoke` calls `reveal_palette` with query `search.`. `draw_menubar` is an empty stub.
- **Should:** Open a Search menu. Label and code disagree: activation filters the palette, and `draw_menubar` draws no menu.
- **Drawn:** palette-only

### `chrome.menu.select`
- **Label:** Select
- **Owner / home:** shell / palette
- **Calls:** draw_menubar
- **Today:** Palette row in the Reverse group. `invoke` calls `reveal_palette` with query `select.`. `draw_menubar` is an empty stub.
- **Should:** Open a Select menu. Label and code disagree: activation filters the palette, and `draw_menubar` draws no menu.
- **Drawn:** palette-only

### `chrome.menu.tools`
- **Label:** Tools
- **Owner / home:** shell / palette
- **Calls:** draw_menubar
- **Today:** Palette row in the Reverse group. `invoke` calls `reveal_palette` with query `tools.`. `draw_menubar` is an empty stub.
- **Should:** Open a Tools menu. Label and code disagree: activation filters the palette, and `draw_menubar` draws no menu.
- **Drawn:** palette-only

### `chrome.menu.graph`
- **Label:** Graph
- **Owner / home:** shell / palette
- **Calls:** draw_menubar
- **Today:** Palette row in the Reverse group. `invoke` calls `reveal_palette` with query `graph.`. `draw_menubar` is an empty stub.
- **Should:** Open a Graph menu. Label and code disagree: activation filters the palette, and `draw_menubar` draws no menu.
- **Drawn:** palette-only

### `chrome.menu.window`
- **Label:** Window
- **Owner / home:** shell / palette
- **Calls:** draw_menubar
- **Today:** Palette row in the Reverse group. `invoke` calls `reveal_palette` with query `window.`. `draw_menubar` is an empty stub.
- **Should:** Open a Window menu. Label and code disagree: activation filters the palette, and `draw_menubar` draws no menu.
- **Drawn:** palette-only

### `chrome.menu.debugger`
- **Label:** Debugger
- **Owner / home:** shell / palette
- **Calls:** draw_menubar
- **Today:** Palette row in the Debug group. `invoke` calls `reveal_palette` with query `dbg.`. `draw_menubar` is an empty stub.
- **Should:** Open a Debugger menu. Label and code disagree: activation filters the palette, and `draw_menubar` draws no menu.
- **Drawn:** palette-only

### `chrome.menu.network`
- **Label:** Network
- **Owner / home:** shell / palette
- **Calls:** draw_menubar
- **Today:** Palette row in the Defend group. `invoke` calls `reveal_palette` with query `net.`. `draw_menubar` is an empty stub.
- **Should:** Open a Network menu. Label and code disagree: activation filters the palette, and `draw_menubar` draws no menu.
- **Drawn:** palette-only

### `chrome.menu.help`
- **Label:** Help
- **Owner / home:** shell / gear
- **Calls:** draw_menubar
- **Today:** `invoke` calls `open_help`, which sets `show_help_dialog = true`. `draw_shell_dialogs` then shows the window titled "Ghidrust Help" (version, a line pointing at Search and Settings, built-in script names, rows "Show log" and "Roadmap"). `palette_group` returns None for this id, so it is not a palette row. `draw_menubar` is an empty stub. The gear row labeled Help invokes `help.contents`, not this id.
- **Should:** Open Help. The invoke path opens the shared help window. Nothing on screen calls this id.
- **Drawn:** not drawn

### `chrome.theme_toggle`
- **Label:** Theme: Dark
- **Owner / home:** shell / gear
- **Calls:** theme.toggle
- **Today:** `invoke` calls `toggle_theme`, which runs `ThemeMode::toggle` (`Dark` ↔ `Light`), then `apply_theme`, then logs `"{appearance display_name} → {theme:?}"`. `headless` starts at `ThemeMode::Dark`. `gear_id` drops this id from the palette. `GEAR_ROWS` does not list it. No widget is labeled "Theme: Dark". That string is `AppearanceTheme::mode_label` and is written only into the Configure change log. The Configure dialog's Dark/Light (Neon/Amber on Future Console) rows assign the mode directly and do not call `toggle_theme`. `crates/ghidrust-gui/src/theme.rs` applies a spec and draws no toggle.
- **Should:** Flip light/dark and show the mode label. The flip function exists. No on-screen control calls this id.
- **Drawn:** not drawn

### `chrome.nav.back`
- **Label:** <- Back
- **Owner / home:** shell / palette
- **Calls:** nav_back
- **Today:** Palette row in the Reverse group. `invoke` calls `nav_back` and ignores the bool. `nav_back` pops `nav_history` and runs `goto_address_str` with `nav_suspended` set. Empty stack sets status `Navigation → nothing to go back to` and logs it. `goto_address_str` failure sets status `error: {e}` (`empty address`, `invalid address: …`, `no program loaded`, `no instructions at {va:#x}`). Success sets status `Back → {va:#x}`. Alt+Left in `GhidrustApp::update` calls `nav_back` directly. There is no Back button. `shell_chrome.rs` says Back and Forward live in the palette.
- **Should:** Go back one navigation stop, with those empty-stack and address errors. The label matches `nav_back`.
- **Drawn:** palette-only

### `chrome.nav.forward`
- **Label:** Forward ->
- **Owner / home:** shell / palette
- **Calls:** nav_forward
- **Today:** Palette row in the Reverse group. `invoke` calls `nav_forward` and ignores the bool. Empty stack sets status `Navigation → nothing to go forward to`. Other failures match `nav_back` (`error: {e}`). Success sets status `Forward → {va:#x}`. Alt+Right in `GhidrustApp::update` calls `nav_forward` directly. There is no Forward button.
- **Should:** Go forward one navigation stop, with those empty-stack and address errors. The label matches `nav_forward`.
- **Drawn:** palette-only

### `chrome.nav.goto`
- **Label:** Go To…
- **Owner / home:** shell / palette
- **Calls:** show_goto_dialog
- **Today:** Palette row in the Reverse group. `invoke` calls `open_goto`, which prefills `goto_input` from the program entry or image base when a program is loaded, then sets `show_goto_dialog = true`. `draw_shell_dialogs` shows the window "Go To Address". Cancel clears the flag. Go calls `goto_address_str`. Failure sets status `error: {e}` (`empty address`, `invalid address: …`, `no program loaded`, `no instructions at {va:#x}`) and leaves the dialog open. Key G, when a program is loaded and the Grok pane has not captured keys, sets the same flag without `invoke`.
- **Should:** Ask for an address and move the cursor, with those parse and load errors. The command label is "Go To…". The dialog title is "Go To Address".
- **Drawn:** palette-only

### `chrome.nav.bookmark`
- **Label:** Bookmark…
- **Owner / home:** shell / palette
- **Calls:** show_bookmark_dialog
- **Today:** Palette row in the Reverse group. `invoke` calls `open_bookmark`. With `listing_focus_va` set, it sets kind Note, clears the category, sets the description to `bookmark @ {va:#x}`, and sets `show_bookmark_dialog = true`. `draw_shell_dialogs` shows "Add Bookmark" (Kind, Category, Description, Cancel, Add). Add calls `add_bookmark` at the focus VA. With no focus VA, status and log become `No cursor VA — click a Listing line first` and the dialog stays closed.
- **Should:** Bookmark the listing cursor, or refuse when there is no cursor VA. The command label is "Bookmark…". The dialog title is "Add Bookmark".
- **Drawn:** palette-only

### `chrome.nav.bookmarks`
- **Label:** Bookmarks
- **Owner / home:** shell / palette
- **Calls:** PaneKind::Bookmarks
- **Today:** Palette row in the Reverse group. `invoke` calls `open_pane`, which sets `pane_open` for `PaneKind::Bookmarks` to true (it does not toggle closed). `draw_provider_panes` shows a window titled "Bookmarks" and calls `ui_bookmarks_pane`. Panes start closed (`default_pane_open`). The pane shows an empty line `No bookmarks yet — click Add at cursor to place one.` when the list is empty, and the same no-cursor status as Bookmark… if Add at cursor has no VA.
- **Should:** Open the Bookmarks list. The label matches the window `open_pane` shows.
- **Drawn:** both. Palette row. On screen after open: `draw_provider_panes` / `ui_bookmarks_pane`.

### `chrome.nav.functions`
- **Label:** Functions
- **Owner / home:** shell / palette
- **Calls:** PaneKind::FunctionsWindow
- **Today:** Palette row in the Reverse group. `invoke` calls `open_pane` for `PaneKind::FunctionsWindow`. `draw_provider_panes` shows a window titled "Functions" and calls `ui_functions_window`. No program: the pane says `No program loaded.` No functions: `No functions — run Function Start Search.`
- **Should:** Open the function list from `Program::analysis.functions`, with those empty states. The label matches the window.
- **Drawn:** both. Palette row. On screen after open: `draw_provider_panes` / `ui_functions_window`.

### `chrome.nav.memory_map`
- **Label:** Memory Map
- **Owner / home:** shell / palette
- **Calls:** PaneKind::MemoryMap
- **Today:** Palette row in the Reverse group. `invoke` calls `open_pane` for `PaneKind::MemoryMap`. `draw_provider_panes` shows a window titled "Memory Map" and calls `ui_memory_map_pane`. No program: `No program loaded.` Add stays disabled until name, VA, and size are non-empty.
- **Should:** Open the memory map. The label matches the window. Add is disabled until the three fields are filled.
- **Drawn:** both. Palette row. On screen after open: `draw_provider_panes` / `ui_memory_map_pane`.

### `chrome.nav.symbol_table`
- **Label:** Symbol Table
- **Owner / home:** shell / palette
- **Calls:** PaneKind::SymbolTable
- **Today:** Palette row in the Reverse group. `invoke` calls `open_pane` for `PaneKind::SymbolTable`. `draw_provider_panes` shows a window titled "Symbol Table" and calls `ui_symbol_table`. No program: `No program loaded.`
- **Should:** Open the symbol table (symbols plus function entries). The label matches the window.
- **Drawn:** both. Palette row. On screen after open: `draw_provider_panes` / `ui_symbol_table`.

### `chrome.nav.history`
- **Label:** Back / Forward
- **Owner / home:** shell / status
- **Calls:** nav_history
- **Today:** Palette row in the Reverse group. `invoke` does not navigate. It sets status to `Back: {len_back} · Forward: {len_forward}`. `draw_idle_status` always draws that same count string. It is not a button. While `analysis_progress_fraction` is Some, `draw_shell_chrome` replaces the idle line with the progress block, so the counts are hidden.
- **Should:** Show how many back and forward stops exist. The label is "Back / Forward". The drawn text is `Back: N · Forward: N`.
- **Drawn:** both. Palette row. On screen: `draw_idle_status` inside `draw_shell_chrome`.

### `chrome.status`
- **Label:** Status
- **Owner / home:** shell / status
- **Calls:** status
- **Today:** No match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so `invoke_pane`, `invoke_debug_tab`, and `invoke_net_tab` do not run. The `other` arm sets `app.status` to the ledger label `Status`. The bottom panel is drawn by `draw_shell_chrome`. With no program, `draw_idle_status` shows `self.status`. With a program it shows the program name, format, Analyzed or Not analyzed, the back/forward counts, IPS on or IPS off, `{n} alerts`, and `self.status` again after a separator when status is non-empty. Nothing is labeled "Status". During analysis the idle line is replaced by the progress block. Initial status from `GhidrustApp::new` is `Select a project to begin`. The startup picker returns before this panel is drawn.
- **Should:** Show the current status line. Palette activation only writes the word Status into that line.
- **Drawn:** both. Palette row. On screen: `draw_shell_chrome` / `draw_idle_status`.

### `chrome.analysis_progress`
- **Label:** Analysis progress
- **Owner / home:** shell / status
- **Calls:** analysis_progress_fraction
- **Today:** No match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so `invoke_pane`, `invoke_debug_tab`, and `invoke_net_tab` do not run. The `other` arm sets `app.status` to `Analysis progress`. It does not start a job. `analysis_progress_fraction` is Some only while `analysis_job` is set: `index / names.len()`, or `1.0` when `names` is empty. `draw_shell_chrome` then replaces the idle status with a label (`Analyzing {file} — {step}/{n} {current}` plus ` · GPU experimental` when `use_gpu` is set, else `Analyzing…`), `m3_linear_progress`, and a percent. `GhidrustApp::update` also opens a window titled "Analysis progress" with the file, step, current name, `GPU experimental bulk path enabled` when `use_gpu` is set, and the percent. `use_gpu_experimental` defaults to false.
- **Should:** Show analysis progress while a job is running. Palette activation only writes the label into the status string and does not show the bar.
- **Drawn:** both. Palette row. On screen while a job exists: `draw_shell_chrome` and the "Analysis progress" window in `GhidrustApp::update`.

### `chrome.analysis_banner`
- **Label:** Analysis complete
- **Owner / home:** shell / banner
- **Calls:** analysis_done_banner
- **Today:** No match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so `invoke_pane`, `invoke_debug_tab`, and `invoke_net_tab` do not run. The `other` arm sets `app.status` to `Analysis complete`. It does not set `analysis_done_banner`. The banner panel is drawn in `GhidrustApp::update` only when that field is Some. `finish_analysis_job` sets it to `Analysis complete on {file} — {n} analyzer(s) · {summary}` and appends ` · GPU experimental` when the job used GPU. The same string is copied to status and the log. The panel shows that string plus Dismiss and Open Overview.
- **Should:** Show the completion banner. Label and code disagree: palette activation writes the short label into status and does not raise the banner.
- **Drawn:** both. Palette row. On screen after a finished job: the `analysis_done_banner` panel in `GhidrustApp::update`.

### `chrome.banner.dismiss`
- **Label:** Dismiss
- **Owner / home:** shell / banner
- **Calls:** analysis_done_banner
- **Today:** Palette row in the Reverse group, and the Dismiss button on the banner panel. Both call `invoke`. The match arm sets `analysis_done_banner = None`. It does not change status. The button exists only while the banner is Some.
- **Should:** Hide the analysis-complete banner. The label matches that clear.
- **Drawn:** both. Palette row. On screen: Dismiss button in `GhidrustApp::update`.

### `chrome.banner.overview`
- **Label:** Open Overview
- **Owner / home:** shell / banner
- **Calls:** focus_center_tab
- **Today:** Palette row in the Reverse group, and the Open Overview button on the banner. `invoke` calls `focus_center_tab(DockTab::Overview)` and sets `analysis_done_banner = None`. For Overview, `focus_center_tab` calls `dock_tabs::focus_tab` and sets `center`. The button exists only while the banner is Some. `finish_analysis_job` already focuses Overview before the banner is shown.
- **Should:** Focus the Overview tab and clear the banner. The label matches that call.
- **Drawn:** both. Palette row. On screen: Open Overview button in `GhidrustApp::update`.

### `chrome.rail.reverse`
- **Label:** Reverse
- **Owner / home:** shell / rail
- **Calls:** Workspace::Reverse
- **Today:** `draw_shell_rail` draws a rail button labeled Reverse. Click calls `invoke`, which sets `app.workspace = Workspace::Reverse`. It is also a palette row in the Reverse group. Default workspace is Reverse. The startup picker returns before the rail is drawn.
- **Should:** Switch the shell to the Reverse workspace. The label matches that write.
- **Drawn:** both. `draw_shell_rail` and a palette row.

### `chrome.rail.defend`
- **Label:** Defend
- **Owner / home:** shell / rail
- **Calls:** Workspace::Defend
- **Today:** `draw_shell_rail` draws a rail button labeled Defend. Click calls `invoke`, which sets `app.workspace = Workspace::Defend`. It is also a palette row in the Reverse group. When `network.alerts` is non-empty, the button paints that count. Switching the rail does not open a network tab.
- **Should:** Switch the shell to the Defend workspace. The label matches that write. The badge is the alert count.
- **Drawn:** both. `draw_shell_rail` and a palette row.

### `chrome.rail.debug`
- **Label:** Debug
- **Owner / home:** shell / rail
- **Calls:** Workspace::Debug
- **Today:** `draw_shell_rail` draws a rail button labeled Debug. Click calls `invoke`, which sets `app.workspace = Workspace::Debug`. It is also a palette row in the Reverse group.
- **Should:** Switch the shell to the Debug workspace. The label matches that write.
- **Drawn:** both. `draw_shell_rail` and a palette row.

### `chrome.rail.project`
- **Label:** Project
- **Owner / home:** shell / rail
- **Calls:** Workspace::Project
- **Today:** `draw_shell_rail` draws a rail button labeled Project. Click calls `invoke`, which sets `app.workspace = Workspace::Project`. It is also a palette row in the Reverse group. The Project page then calls `draw_project_workspace`.
- **Should:** Switch the shell to the Project workspace. The label matches that write.
- **Drawn:** both. `draw_shell_rail` and a palette row.

### `chrome.rail.agent`
- **Label:** Agent
- **Owner / home:** shell / rail
- **Calls:** Workspace::Agent
- **Today:** `draw_shell_rail` draws an Agent button pinned to the bottom of the rail. Click calls `invoke`, which sets `app.workspace = Workspace::Agent`. It is also a palette row in the Reverse group.
- **Should:** Switch the shell to the Agent workspace. The label matches that write.
- **Drawn:** both. `draw_shell_rail` and a palette row.

### `chrome.palette`
- **Label:** Search
- **Owner / home:** shell / topbar
- **Calls:** command palette
- **Today:** `draw_shell_top_bar` draws a search icon whose hover is `Search (Ctrl+K)`. Click calls `invoke`, which calls `open_palette` (palette open, query cleared, focus requested). Ctrl+K in `take_palette_shortcut` toggles the same flag. `draw_command_palette` draws a window titled "Search" with hint "Search". Enter on a non-empty query runs the first match. Escape closes it. Empty filter text is `No matches`. Choosing a row calls `invoke` on that id. A `reveal_palette` hit leaves the palette open; any other hit closes it. This id is also a palette row in the Reverse group.
- **Should:** Open command search. The ledger label is Search. The icon's hover text is `Search (Ctrl+K)`.
- **Drawn:** both. `draw_shell_top_bar` and `draw_command_palette`.

### `chrome.gear.layouts`
- **Label:** Layouts
- **Owner / home:** shell / gear
- **Calls:** show_layouts_dialog
- **Today:** Gear row labeled Layouts in `draw_shell_top_bar` (`GEAR_ROWS`). Click calls `invoke`, which calls `open_layouts`: caches `list_layouts()`, copies `current_layout_name` into `layouts_new_name`, sets `show_layouts_dialog = true`. `gear_id` removes this id from the palette. `draw_shell_dialogs` shows the window "Tool Layouts". Save current layout is disabled while the name is empty. Save failure sets status `save layout error: {e}`. Restore failure sets `restore layout error: {e}`. Delete failure sets `delete layout error: {e}`. Empty cache shows `No layouts saved yet.`
- **Should:** Open layout save and restore. The gear label is Layouts. The window title is Tool Layouts. Save is disabled for an empty name.
- **Drawn:** on-screen. Gear row in `draw_shell_top_bar`. Dialog: `draw_shell_dialogs`.

### `chrome.gear.preferences`
- **Label:** Preferences
- **Owner / home:** shell / gear
- **Calls:** show_prefs_dialog
- **Today:** Gear row labeled Preferences. Click calls `invoke`, which calls `open_prefs` and sets `show_prefs_dialog = true`. `gear_id` removes this id from the palette. `draw_shell_dialogs` shows a window titled "Preferences" with the appearance display name, `Theme mode: {theme:?}`, and a fixed hotkey list (`F5 Continue`, `F7 Step Into`, `F8 Step Over`, `Shift+F8 Step Out`, `Ctrl+Down`, `Ctrl+Up`, `F1 Help`). The window does not edit those values. No shell key handler binds F1. F1 is sent to the Grok terminal when that pane maps keys.
- **Should:** Open preferences. The window shows the current appearance, theme mode, and a hotkey list, and it does not change them.
- **Drawn:** on-screen. Gear row in `draw_shell_top_bar`. Dialog: `draw_shell_dialogs`.

### `chrome.gear.about`
- **Label:** About
- **Owner / home:** shell / gear
- **Calls:** network_info
- **Today:** Gear row labeled About. Click calls `invoke`, which calls `about`. That reads `network_info()` (wave 5, native true, capture true, the caps list) and sets status and the log to `Ghidrust {version} — CodeBrowser shell; Ghidnet wave={wave} native={native} capture={capture} caps=[{caps}] · {inline_block_reason()}`. When `GHIDRUST_NET_INLINE` is unset, `inline_block_allowed` is false and the reason is `Inline block disabled — set GHIDRUST_NET_INLINE=1 (or true) to opt in; off by default`. No about window is opened. `gear_id` removes this id from the palette.
- **Should:** Show about information, including that inline block line when the env var is off. Label and code disagree: there is no About dialog, only status and the log.
- **Drawn:** on-screen. Gear row in `draw_shell_top_bar`. Result text: status line in `draw_idle_status`.

### `file.new_project`
- **Label:** New Project…
- **Owner / home:** project / palette
- **Calls:** browse_and_create_project
- **Today:** Palette row in the Project group. `invoke` calls `browse_and_create_project`: folder dialog titled "Select project folder", then `create_project` if `project_dir_input` is non-empty. Cancel does not clear a previous path, so a later cancel still creates at the old folder. An empty name becomes `MyProject` (`project_name_input` defaults to that). Failure sets status `error: {e}` (`set Project dir path first`, or the `Project::create` error) and logs it. Success sets status `Project open: {root}`, remembers the dir (12 entries), and sets `show_startup_picker = false`. The on-screen button "Create new project…" in `paint_project_card` calls `browse_and_create_project` directly and, if `project` is still None, sets `show_startup_picker = true`.
- **Should:** Browse a folder and create a project, with those path and create errors, including a cancelled dialog that still uses a previous folder. The label matches that call.
- **Drawn:** both. Palette row. On screen: `paint_project_card` inside `ui_startup_picker` / `draw_project_workspace`.

### `file.open_project`
- **Label:** Open Project…
- **Owner / home:** project / palette
- **Calls:** browse_and_open_project
- **Today:** Palette row in the Project group. `invoke` calls `browse_and_open_project`: the same folder dialog, then `open_project` if `project_dir_input` is non-empty. Cancel leaves a previous path in place, so open still runs. Failure sets status `error: {e}` (`set Project dir path first`, or the `Project::open` error). Success sets status `Project open: {root}`, hides the startup picker, and opens `meta.active_id` when one is set. The button "Open existing project…" calls `browse_and_open_project` directly.
- **Should:** Browse a folder and open that project, with those errors, including a stale path after cancel. The label matches that call.
- **Drawn:** both. Palette row. On screen the visible button is "Open existing project…" in `paint_project_card`, which calls the same function.

### `file.import`
- **Label:** Import binary into project…
- **Owner / home:** project / palette
- **Calls:** browse_and_import
- **Today:** Palette row in the Project group. `invoke` calls `browse_and_import`: file dialog titled "Open binary (PE / ELF)", then `import_into_project` if `path_input` is non-empty. Cancel leaves a previous path, so import still runs. Failure sets status `error: {e}` (`set binary path first`, `no project open — create or open one first`, or the import error) and logs it. Success goes through `open_project_file`.
- **Should:** Import a binary into the open project, and fail with those messages when the path or project is missing. The label matches that call.
- **Drawn:** palette-only

### `file.load`
- **Label:** Open / Load binary…
- **Owner / home:** project / palette
- **Calls:** browse_and_load_binary
- **Today:** Palette row in the Project group. `invoke` calls `browse_and_load_binary`: the same binary file dialog, then `load_binary` if `path_input` is non-empty. No project is required. Cancel leaves a previous path, so load still runs. Failure sets status `error: {e}`. Success sets status `Loaded {name} — {sections} sections, {listing} listing insns`, replaces `program` and `listing`, and clears analysis caches and nav history.
- **Should:** Load a binary without a project, with the load error and the stale-path cancel case. The label matches that call.
- **Drawn:** palette-only

### `file.add_to_program`
- **Label:** Add To Program…
- **Owner / home:** project / palette
- **Calls:** menu_import_paths
- **Today:** Palette row in the Project group. `invoke` calls `add_to_program`: `rfd` `pick_file`, then `menu_import_paths` with that one path. Cancel is a no-op. For each path, if a project is open, `import_into_project`; otherwise `load_binary`. Failure is `log_error` of `Import {path}: {e}` and does not set status.
- **Should:** Add a file to the current program. Label and code disagree: with a project it imports into the project; with no project it loads the file as the program. Errors go to the log only.
- **Drawn:** palette-only

### `file.batch_import`
- **Label:** Batch Import…
- **Owner / home:** project / palette
- **Calls:** menu_import_paths
- **Today:** Palette row in the Project group. `invoke` calls `batch_import`: `rfd` `pick_files`, then `menu_import_paths`. Cancel is a no-op. Each path is imported into the open project, or loaded with `load_binary` when no project is open. Failure is `log_error` of `Import {path}: {e}`.
- **Should:** Import several files. Label and code disagree: with no project each file is loaded as the program instead of imported. Errors go to the log only.
- **Drawn:** palette-only

### `file.save`
- **Label:** Save analysis results…
- **Owner / home:** project / palette
- **Calls:** save_results
- **Today:** Palette row in the Project group. `invoke` calls `save_analysis`, which calls `save_results`. Failure sets status `error: {e}` and logs it: `no active project file — import a binary into a project`, `no program loaded`, or `no project open`. Success sets status `Saved {id} ({functions} functions, {insns} insns)` and logs the analysis and listing-export paths.
- **Should:** Save analysis for the active project file, and surface those three missing-file errors. The label matches `save_results`.
- **Drawn:** palette-only

### `file.save_as`
- **Label:** Save As…
- **Owner / home:** project / palette
- **Calls:** save_results_as
- **Today:** Palette row in the Project group. `invoke` calls `save_analysis_as`: folder dialog, then `save_results_as`. Cancel is a no-op. `save_results_as` calls `save_results` first, then copies the analysis file and the listing export into the chosen folder. Failure is `log_error` only (status is not set to the error). That includes the `save_results` errors plus `invalid result path` and copy errors. Success sets status `Copied saved analysis to {folder}`.
- **Should:** Save analysis, then copy those two result files into a chosen folder. Failures are logged and not written to status. The label matches that copy.
- **Drawn:** palette-only

### `file.export`
- **Label:** Export Program…
- **Owner / home:** project / palette
- **Calls:** export_listing
- **Today:** Palette row in the Project group. `invoke` calls `export_listing`. A save dialog titled "Export listing" defaults the name to `ghidrust-listing.txt` and writes each listing line as `{address} {text}`. Cancel returns `Export cancelled`, which `invoke` passes to `log_error` and does not put on status. Write errors are also `log_error` only. Success sets status `Exported listing to {path}`.
- **Should:** Export the program. Label and code disagree: the file is the current listing text, and cancel or write failure is only a log line.
- **Drawn:** palette-only

### `file.load_pdb`
- **Label:** Load PDB File…
- **Owner / home:** project / palette
- **Calls:** pdb_path
- **Today:** Palette row in the Project group. `invoke` calls `load_pdb`. A PDB file dialog assigns `app.pdb_path`. A picked file sets status `PDB selected: {path} (run analysis to consume symbols)`. Cancel sets `pdb_path` to None and status `PDB selection cancelled`. Both are logged. No symbol load runs here.
- **Should:** Load a PDB. Label and code disagree: the call only stores the path and tells the user to run analysis.
- **Drawn:** palette-only

### `file.parse_c`
- **Label:** Parse C Source…
- **Owner / home:** project / palette
- **Calls:** tools_parse_c_source_text
- **Today:** Palette row in the Project group. `invoke` calls `parse_c_source`: a `.c`/`.h` file dialog, read the file, then `tools_parse_c_source_text`. Cancel is a no-op. Read errors are `log_error`. `tools_parse_c_source_text` returns `no program loaded` when `program` is None, which is `log_error`'d. Success sets status `Parse C Source: {n} type(s) into Program`, sets `show_tools_dialog = true`, title `Parse C Source`, body that same status. `draw_shell_dialogs` shows the tools window as monospace body text.
- **Should:** Parse a C file into the loaded program's types, and fail when no program is loaded. The label matches that call.
- **Drawn:** palette-only

### `file.configure`
- **Label:** Configure…
- **Owner / home:** shell / gear
- **Calls:** show_configure_dialog
- **Today:** Gear row labeled Appearance, not Configure…. Click calls `invoke`, which calls `open_configure`: `configure_section = ConfigureSection::Appearance` and `show_configure_dialog = true`. `gear_id` removes this id from the palette. `draw_shell_dialogs` shows the window "Configure" with Appearance and Plugins sections. Appearance lists Quiet, Classic Ghidrust, Modern, and Future Console, plus Dark/Light (Neon/Amber on Future Console). Plugins is a read-only grid of `PLUGIN_CATALOG` (`Ghidrust plugins are compile-time; this lists every provider shipped.`). Close sets `show_configure_dialog = false`.
- **Should:** Open configure. Label and code disagree: the gear row says Appearance, and the window title is Configure without the ellipsis.
- **Drawn:** on-screen. Gear row "Appearance" in `draw_shell_top_bar`. Dialog: `draw_shell_dialogs`.

### `file.print`
- **Label:** Print…
- **Owner / home:** project / palette
- **Calls:** print_listing
- **Today:** Palette row in the Project group. `invoke` calls `print_listing`. It writes `{temp}/ghidrust-listing.html` with the listing inside `<pre>`. On Windows it then runs `cmd /C start` on that path. Write or spawn failure is `log_error` only. The non-Windows build has no spawn. Success sets status `Opened printable listing {path}`.
- **Should:** Print the listing. Label and code disagree: it writes an HTML file and, on Windows, opens it with `start`. It does not open a print dialog. Failures are log-only.
- **Drawn:** palette-only

### `file.close`
- **Label:** Close program
- **Owner / home:** project / palette
- **Calls:** program = None
- **Today:** Palette row in the Project group. `invoke` calls `close_program`, which sets `program = None`, clears `listing`, sets `active_file_id = None`, and sets status `Program closed`. The project stays open.
- **Should:** Close the loaded program and leave the project. The label matches `close_program`.
- **Drawn:** palette-only

### `file.exit`
- **Label:** Exit
- **Owner / home:** shell / gear
- **Calls:** ViewportCommand::Close
- **Today:** Gear row labeled Exit, under a hairline. Click calls `invoke`, which runs `ctx.send_viewport_cmd(ViewportCommand::Close)`. `gear_id` removes this id from the palette.
- **Should:** Close the application window. The label matches that command.
- **Drawn:** on-screen. Gear row in `draw_shell_top_bar`.

### `edit.tool_options`
- **Label:** Tool Options…
- **Owner / home:** shell / gear
- **Calls:** show_prefs_dialog
- **Today:** `invoke` calls `open_prefs` and sets `show_prefs_dialog = true`. The dialog is the read-only Preferences window described under `chrome.gear.preferences`. `gear_id` removes this id from the palette. No gear row uses this id. The Preferences row invokes `chrome.gear.preferences`.
- **Should:** Open tool options. Label and code disagree: this opens the read-only Preferences window, and no control is labeled Tool Options….
- **Drawn:** not drawn

### `edit.plugin_path`
- **Label:** Plugin Path…
- **Owner / home:** shell / gear
- **Calls:** ConfigureSection::Plugins
- **Today:** `invoke` calls `open_plugins`: `configure_section = ConfigureSection::Plugins` and `show_configure_dialog = true`. The Plugins page is the read-only catalog described under `file.configure`. There is no path field. `gear_id` removes this id from the palette. The gear row Plugins invokes `window.plugins`, which calls the same `open_plugins`.
- **Should:** Edit a plugin path. Label and code disagree: the page only lists compile-time plugins, and nothing labeled Plugin Path… is drawn.
- **Drawn:** not drawn

### `edit.key_bindings`
- **Label:** Key Bindings…
- **Owner / home:** shell / gear
- **Calls:** show_prefs_dialog
- **Today:** `invoke` calls `open_prefs` and sets `show_prefs_dialog = true`. The window lists a fixed hotkey string and does not edit bindings. `gear_id` removes this id from the palette. No gear row uses this id.
- **Should:** Edit key bindings. Label and code disagree: the Preferences window only displays a fixed hotkey list.
- **Drawn:** not drawn

### `window.plugins`
- **Label:** Configure plugins…
- **Owner / home:** shell / gear
- **Calls:** ConfigureSection::Plugins
- **Today:** Gear row labeled Plugins. Click calls `invoke`, which calls `open_plugins` (`ConfigureSection::Plugins`, `show_configure_dialog = true`). The page is a read-only `PLUGIN_CATALOG` grid. `gear_id` removes this id from the palette.
- **Should:** Configure plugins. Label and code disagree: the gear row says Plugins, and the page says plugins are compile-time and only lists them.
- **Drawn:** on-screen. Gear row "Plugins" in `draw_shell_top_bar`. Dialog section: `draw_shell_dialogs`.

### `window.layouts`
- **Label:** Save Tool Layout…
- **Owner / home:** shell / gear
- **Calls:** show_layouts_dialog
- **Today:** `invoke` calls `open_layouts` and sets `show_layouts_dialog = true` (same dialog as `chrome.gear.layouts`, including the empty-name disable and the save/restore/delete error strings). `gear_id` removes this id from the palette. The gear row Layouts invokes `chrome.gear.layouts`, not this id.
- **Should:** Save the tool layout. The dialog can save, restore, and delete layouts. Nothing labeled Save Tool Layout… is drawn.
- **Drawn:** not drawn

### `help.contents`
- **Label:** Contents (F1)
- **Owner / home:** shell / gear
- **Calls:** show_help_dialog
- **Today:** Gear row labeled Help. Click calls `invoke` on `help.contents`, which calls `open_help` and sets `show_help_dialog = true`. The window is "Ghidrust Help", as under `chrome.menu.help`. `gear_id` removes `help.*` from the palette. No F1 handler in `GhidrustApp::update` opens this dialog. The prefs window only prints the text `F1 Help`.
- **Should:** Open help contents, including on F1. Label and code disagree: the gear row says Help, and F1 does not open it.
- **Drawn:** on-screen. Gear row "Help" in `draw_shell_top_bar`. Dialog: `draw_shell_dialogs`.

### `help.on`
- **Label:** Help On…
- **Owner / home:** shell / gear
- **Calls:** show_help_dialog
- **Today:** `invoke` calls `open_help` and sets `show_help_dialog = true` (the same "Ghidrust Help" window). `gear_id` removes it from the palette. No row calls this id. The window has no topic picker.
- **Should:** Help on the current context. Label and code disagree: this opens the same general help window, and no control is labeled Help On….
- **Drawn:** not drawn

### `help.api`
- **Label:** API Help
- **Owner / home:** shell / gear
- **Calls:** show_help_dialog
- **Today:** `invoke` calls `open_help` and sets `show_help_dialog = true`. The window lists built-in script names. It has no API reference. `gear_id` removes it from the palette. No row calls this id.
- **Should:** Open API help. Label and code disagree: this is the same general help window, and no control is labeled API Help.
- **Drawn:** not drawn

### `help.prefs`
- **Label:** User Preferences
- **Owner / home:** shell / gear
- **Calls:** show_prefs_dialog
- **Today:** `invoke` calls `open_prefs` and sets `show_prefs_dialog = true` (the read-only Preferences window). `gear_id` removes it from the palette. The gear row Preferences invokes `chrome.gear.preferences`, not this id.
- **Should:** Open user preferences. The window shows appearance, theme mode, and hotkeys and does not edit them. Nothing is labeled User Preferences.
- **Drawn:** not drawn

### `help.log`
- **Label:** Show Log
- **Owner / home:** shell / gear
- **Calls:** show_console
- **Today:** `invoke` sets `show_console = true`. It does not switch workspace. The console panel in `GhidrustApp::update` is drawn only when `show_console` is true and the workspace is not Defend or Agent. `show_console` defaults to true. `gear_id` removes this id from the palette. Inside the help window, `draw_shell_dialogs` draws a row labeled `Show log` (lowercase L) that invokes this id.
- **Should:** Show the log. The help-window label is `Show log`. On Defend and Agent the console panel stays hidden even after this set.
- **Drawn:** on-screen. Row `Show log` in `draw_shell_dialogs`.

### `help.about`
- **Label:** About Ghidrust
- **Owner / home:** shell / gear
- **Calls:** network_info
- **Today:** `invoke` calls `about`, the same status and log line as `chrome.gear.about`, including `Inline block disabled — set GHIDRUST_NET_INLINE=1 (or true) to opt in; off by default` when that variable is unset. No dialog opens. `gear_id` removes this id from the palette. The gear row About invokes `chrome.gear.about`, not this id.
- **Should:** Show About Ghidrust, including the inline-block line when it is off. Label and code disagree: there is no about dialog, and the gear row does not call this id.
- **Drawn:** not drawn

### `help.roadmap`
- **Label:** Roadmap…
- **Owner / home:** shell / gear
- **Calls:** log
- **Today:** `invoke` calls `app.log` with `See local development notes under dev/`. It does not set status and does not open a dialog. `gear_id` removes this id from the palette. The help window draws a row labeled `Roadmap` that invokes this id. The line is visible in the console when that panel is shown.
- **Should:** Open a roadmap. Label and code disagree: the row says Roadmap, and the call only appends that one log line.
- **Drawn:** on-screen. Row `Roadmap` in `draw_shell_dialogs`.

### `startup.heading`
- **Label:** Ghidrust
- **Owner / home:** project / project
- **Calls:** ui_startup_picker
- **Today:** No match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so `invoke_pane`, `invoke_debug_tab`, and `invoke_net_tab` do not run. The `other` arm sets `app.status` to `Ghidrust`. It does not open the picker. `ui_startup_picker` calls `paint_project_home` with startup true, and `paint_startup_hero` draws the title `Ghidrust`. That hero is shown for the startup picker and for the Project page when `project` is None. `GhidrustApp::new` sets `show_startup_picker` and `update` returns after the picker, so the rail and palette are not drawn yet. `draw_shell_top_bar` also draws the word Ghidrust once the shell is up. That top-bar label does not call `invoke`.
- **Should:** Show the Ghidrust heading on the project picker. Palette activation only writes that word into status.
- **Drawn:** both. Palette row in the Reverse group once the shell is up. On screen: `paint_startup_hero` via `ui_startup_picker`.

### `startup.tagline`
- **Label:** Open a project to reverse engineer
- **Owner / home:** project / project
- **Calls:** ui_startup_picker
- **Today:** No match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so `invoke_pane`, `invoke_debug_tab`, and `invoke_net_tab` do not run. The `other` arm sets `app.status` to the ledger label. `paint_startup_hero` draws that sentence under the title when the picker is in startup mode. It is not drawn on the Project page once a project is open (`paint_project_home` skips the hero).
- **Should:** Show that tagline on the picker. Palette activation only copies it into status.
- **Drawn:** both. Palette row in the Reverse group. On screen: `paint_startup_hero` via `ui_startup_picker`.

### `startup.recents`
- **Label:** Recent projects
- **Owner / home:** project / project
- **Calls:** recent_projects
- **Today:** No match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so `invoke_pane`, `invoke_debug_tab`, and `invoke_net_tab` do not run. The `other` arm sets `app.status` to `Recent projects`. `paint_project_card` draws that heading. The list is `recent_projects`, loaded by `load_recent_projects` from the recent-projects file, keeping only lines that are existing directories, capped at 12 by `remember_project`. A row shows the folder name and the full path. Click sets `project_dir_input` and calls `open_project` directly (not `invoke`). Failure sets status `error: {e}` and, on that path, sets `show_startup_picker = true`. Hover text is `Open project: {path}`.
- **Should:** List recent projects and open the one that is clicked, with the open error. Palette activation of this id only writes the heading into status and does not open a project.
- **Drawn:** both. Palette row in the Reverse group. On screen: `paint_project_card`.

### `startup.empty`
- **Label:** No recent projects — open or create one below.
- **Owner / home:** project / project
- **Calls:** recent_projects
- **Today:** No match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so `invoke_pane`, `invoke_debug_tab`, and `invoke_net_tab` do not run. The `other` arm sets `app.status` to that label. `paint_project_card` draws the same sentence when `recent_projects` is empty.
- **Should:** Show that empty-state sentence when there are no recent directories. Palette activation only copies it into status.
- **Drawn:** both. Palette row in the Reverse group. On screen: `paint_project_card` when the list is empty.

### `startup.open`
- **Label:** Open existing project…
- **Owner / home:** project / project
- **Calls:** browse_and_open_project
- **Today:** No match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so `invoke_pane`, `invoke_debug_tab`, and `invoke_net_tab` do not run. The `other` arm sets `app.status` to `Open existing project…` and does not browse. The button in `paint_project_card` calls `browse_and_open_project` directly (same folder dialog, stale-path cancel, and `error: {e}` behavior as `file.open_project`). If `project` is still None afterward, it sets `show_startup_picker = true`.
- **Should:** Browse and open a project, with those errors. Label and code disagree: the on-screen button does that, and a palette click only sets status text.
- **Drawn:** both. Palette row in the Reverse group. On screen: button in `paint_project_card`.

### `startup.name`
- **Label:** Name:
- **Owner / home:** project / project
- **Calls:** project_name_input
- **Today:** No match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so `invoke_pane`, `invoke_debug_tab`, and `invoke_net_tab` do not run. The `other` arm sets `app.status` to `Name:`. It does not focus the field. `paint_project_card` draws the label `Name:` and a single-line edit bound to `project_name_input`, hint `MyProject`. `create_project` uses that string, or `MyProject` when it is empty. The field starts as `MyProject`.
- **Should:** Edit the new project's name. The on-screen field does that. A palette click only writes Name: into status.
- **Drawn:** both. Palette row in the Reverse group. On screen: `paint_project_card`.

### `startup.create`
- **Label:** Create new project…
- **Owner / home:** project / project
- **Calls:** browse_and_create_project
- **Today:** No match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so `invoke_pane`, `invoke_debug_tab`, and `invoke_net_tab` do not run. The `other` arm sets `app.status` to the label and does not create a project. The button in `paint_project_card` calls `browse_and_create_project` directly (same dialog, stale path, empty-name `MyProject`, and `error: {e}` behavior as `file.new_project`). If `project` is still None, it sets `show_startup_picker = true`.
- **Should:** Browse and create a project, with those errors. Label and code disagree: the button does that, and a palette click only sets status text.
- **Drawn:** both. Palette row in the Reverse group. On screen: button in `paint_project_card`.

### `startup.continue`
- **Label:** Continue without a project
- **Owner / home:** project / project
- **Calls:** show_startup_picker
- **Today:** No match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so `invoke_pane`, `invoke_debug_tab`, and `invoke_net_tab` do not run. The `other` arm sets `app.status` to the label and does not change `show_startup_picker`. The link is drawn only when `paint_project_card` is in startup mode. Click sets `show_startup_picker = false` and status `No project — File → Open / Load binary, or File → Open Project`. On the first frame that flag is what `update` uses to leave the picker and show the shell (default workspace Reverse). On the Project page with `project` still None, `draw_project_workspace` calls `ui_startup_picker` again, so the link does not leave that page.
- **Should:** Leave the startup picker and keep going with no project. That is what the first-run link does. On the Project page with no project, the picker stays up. A palette click only sets status text.
- **Drawn:** both. Palette row in the Reverse group. On screen: link in `paint_project_card` when startup is true.

### `project.files`
- **Label:** Project files
- **Owner / home:** project / project-tree
- **Calls:** open_from_tree
- **Today:** No match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so `invoke_pane`, `invoke_debug_tab`, and `invoke_net_tab` do not run. The `other` arm sets `app.status` to `Project files` and does not open a file. `draw_project_tree` draws a collapsing header `Project files` when `show_project_tree` is true (default true). `draw_project_workspace` calls `draw_project_tree` only after a project is open. The header stores `project_tree_expanded` from `fully_open` (default true). It does not call `open_from_tree`. An empty project shows `Empty — Import a binary.` `draw_side_trees` would call `draw_project_tree` too, and nothing calls `draw_side_trees`.
- **Should:** Open a project file from the tree. Label and code disagree: the header only expands the file list, and a palette click only sets status text.
- **Drawn:** both. Palette row in the Reverse group. On screen: collapsing header in `draw_project_tree`.

### `project.open`
- **Label:** Open
- **Owner / home:** project / project-tree
- **Calls:** open_from_tree
- **Today:** No match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so `invoke_pane`, `invoke_debug_tab`, and `invoke_net_tab` do not run. The `other` arm sets `app.status` to `Open` and does not load a file. In `draw_project_tree`, the small button Open (hover `Load into Overview / Listing / Symbol Tree`) and a double-click on the file name call `open_from_tree`. That selects the id and calls `open_project_file`. Failure sets status `error: {e}` (`no project`, `unknown file id {id}`, or the load error). A single click on the name only sets `tree_selected_id`.
- **Should:** Load the tree file into the main view, with those errors. The button does that. A palette click only sets status text.
- **Drawn:** both. Palette row in the Reverse group. On screen: Open button in `draw_project_tree`.

### `project.analyze`
- **Label:** Analyze
- **Owner / home:** project / project-tree
- **Calls:** analyze_from_tree
- **Today:** No match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so `invoke_pane`, `invoke_debug_tab`, and `invoke_net_tab` do not run. The `other` arm sets `app.status` to `Analyze` and does not open the dialog. The small button Analyze (hover `Analysis options (analyzers + GPU)`) calls `analyze_from_tree`. If `analysis_job` is already Some, it returns `analysis already in progress`, and the tree sets status `error: analysis already in progress`. Otherwise it sets `pending_analyze_file_id`, sets `show_analysis_dialog = true`, and sets status `Choose analyzers and options, then Run Analysis`. It does not start the job. `use_gpu_experimental` defaults to false.
- **Should:** Open analyzer options for that file, and refuse when a job is already running. The button does that. A palette click only sets status text.
- **Drawn:** both. Palette row in the Reverse group. On screen: Analyze button in `draw_project_tree`.

### `project.delete`
- **Label:** Delete
- **Owner / home:** project / project-tree
- **Calls:** request_delete_file
- **Today:** No match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so `invoke_pane`, `invoke_debug_tab`, and `invoke_net_tab` do not run. The `other` arm sets `app.status` to `Delete` and does not delete. The small button Delete (hover `Remove from project (confirmation)`) calls `request_delete_file`, which sets `pending_delete` and does not remove the file. `draw_project_tree` then shows the window `Delete from project?`. Cancel calls `cancel_delete_file`. The confirm button calls `confirm_delete_file`. Failure sets status `error: {e}` (`no pending delete`, `no project open`). Success sets `Deleted {name} from project`, or `Deleted {name} — project empty` when the active file was removed and nothing remains. If another file is active in the project, that file is opened.
- **Should:** Ask, then delete the project file, with those errors. The tree button does that. A palette click only sets status text.
- **Drawn:** both. Palette row in the Reverse group. On screen: Delete button and the confirm window in `draw_project_tree`.

### `pane.pane_project_tree_win`
- **Label:** Project Tree
- **Owner / home:** project / project-tree
- **Calls:** draw_side_trees
- **Today:** No match arm. The `other` arm does not set status, because `invoke_pane` matches `pane.pane_project_tree_win` to `PaneKind::ProjectTree` (`egui_id` `pane_project_tree_win`) and toggles `pane_open`. `invoke_debug_tab` and `invoke_net_tab` are not used once `invoke_pane` returns true. `draw_provider_panes` has no Project Tree arm, so the open pane hits `empty_state`: title "Project Tree", plugin name FrontEndTool, an empty backend line, and the text `Pane is present in the shell catalog. Backing analysis and interactive actions land in later work — see internal UI notes.` That window is a stub. `draw_side_trees` is never called. The live file tree is `draw_project_tree`, gated by `show_project_tree` (default true), from `draw_project_workspace` when a project is open. Toggling this pane does not change `show_project_tree`.
- **Should:** Show the project tree. Label and code disagree: this id toggles a stub floating window, while the file tree is `draw_project_tree` and `draw_side_trees` is unused.
- **Drawn:** both. Palette row in the Reverse group. On screen after toggle: `draw_provider_panes` / `empty_state`. The side tree is `draw_project_tree`, not this id.

## On screen, missing from the ledger

### MISSING `Settings`
Gear icon hover in `draw_shell_top_bar`. Click toggles the gear popup. No ledger label is Settings.

### MISSING `Search (Ctrl+K)`
Search icon hover in `draw_shell_top_bar`. The window title and hint are the ledger label Search.

### MISSING `No matches`
Empty-filter label in `draw_command_palette`.

### MISSING `Analyzed`
Status text in `draw_idle_status` when the program has functions or `last_analyzers_run` is non-empty.

### MISSING `Not analyzed`
Status text in `draw_idle_status` otherwise.

### MISSING `Back: {n} · Forward: {n}`
Count text in `draw_idle_status`. The ledger label for that readout is `Back / Forward`.

### MISSING `IPS on`
Status text in `draw_idle_status` when `network.ips_enabled` is true.

### MISSING `IPS off`
Status text in `draw_idle_status` when `network.ips_enabled` is false. The ledger label IPS is a different string.

### MISSING `{n} alerts`
Status text in `draw_idle_status`. The ledger label Alerts is a different string.

### MISSING `Analyzing…`
Fallback progress label in `draw_shell_chrome` when a fraction is Some and `analysis_job` is None.

### MISSING `Open project: {path}`
Hover on a recent-project row in `paint_project_card`. Click calls `open_project` directly.

### MISSING `Click a recent project name to open it. Analysis uses analysis.bin for fast load.`
Caption under the continue link in `paint_project_card` (startup mode only).

### MISSING `Click = select · Double-click / Open = load into main view · Analyze = options`
Hint line at the top of `draw_project_tree`.

### MISSING `No project open.`
Label in `draw_project_tree` when `project` is None. `draw_project_workspace` does not call the tree in that state, and `draw_side_trees` is never called, so this line is currently unreachable from the frame loop.

### MISSING `New/Open a project, then Import binaries.`
Second line of that same unreachable empty project block in `draw_project_tree`.

### MISSING `Empty — Import a binary.`
Label in `draw_project_tree` when the open project has no files.

### MISSING `viewing`
Label on the tree row whose file is the active program.

### MISSING `double-click to open`
Label on a tree row that has saved analysis and is not the one being viewed.

### MISSING `Delete from project?`
Confirm window title in `draw_project_tree` after `request_delete_file`.

### MISSING `Ghidrust Help`
Window title in `draw_shell_dialogs` while `show_help_dialog` is set.

### MISSING `Use Search for commands. Appearance, plugins, layouts, and preferences are in Settings.`
Body line in that help window.

### MISSING `Built-in scripts`
Section label in that help window, above `builtin_catalog` names.

### MISSING `Show log`
Row in that help window. It invokes `help.log`. The ledger label is `Show Log`.

### MISSING `Roadmap`
Row in that help window. It invokes `help.roadmap`. The ledger label is `Roadmap…`.

### MISSING `Known hotkeys`
Section label in the Preferences window in `draw_shell_dialogs`.

### MISSING `Tool Layouts`
Window title for `show_layouts_dialog` in `draw_shell_dialogs`. The gear label is Layouts.

### MISSING `Saved layouts`
Heading in that layouts window.

### MISSING `No layouts saved yet.`
Empty-state label in that layouts window.

### MISSING `Go To Address`
Window title for `show_goto_dialog` in `draw_shell_dialogs`.

### MISSING `Address (hex, optional 0x prefix):`
Field label in that Go To window.

### MISSING `Add Bookmark`
Window title for `show_bookmark_dialog` in `draw_shell_dialogs`.

### MISSING `Kind:`
Field label in the Add Bookmark window.

### MISSING `Category:`
Field label in the Add Bookmark window.

### MISSING `Description:`
Field label in the Add Bookmark window.

### MISSING `Configure`
Window title and inner heading for `show_configure_dialog`. The ledger label is `Configure…`.

### MISSING `Select a theme family. Classic Ghidrust is the historical default.`
Body line on the Configure Appearance page.

### MISSING `Mode:`
Caption beside Dark/Light in Configure, except Future Console, which uses `Gas:`.

### MISSING `Gas:`
Caption beside Neon/Amber when the selected appearance is Future Console.

### MISSING `Plugin`
Column header on the Configure Plugins grid.

### MISSING `Kind`
Column header on the Configure Plugins grid.

### MISSING `State`
Column header on the Configure Plugins grid.

### MISSING `Description`
Column header on the Configure Plugins grid.

### MISSING `Ghidrust plugins are compile-time; this lists every provider shipped.`
Body line on the Configure Plugins page.

## Count

76
