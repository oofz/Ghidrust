# Ghidrust UI audit

Date: 2026-11-15. Source of truth is the current GUI code, not a redesign.

Every control in `crates/ghidrust-gui/src/app/ledger.rs` is below, once: 530 ids. Each entry has the ledger label, what the code does today, and the behavior that label commits to. A Material 3 layout for these same functions is in `docs/ui-google-m3.md`.

How to read an entry:

- **Today** is the path that runs. `invoke` in `crates/ghidrust-gui/src/app/ws_shell.rs` is the command-palette path. If an id has no match arm, the `other` arm sets `app.status` to the ledger label, unless the id is a `pane.*`, `dbg.tab.*`, or `net.tab.*` handled by `invoke_pane`, `invoke_debug_tab`, or `invoke_net_tab`.
- **Should** is the behavior the label and the real call commit to, including the failure text the code already returns (`privilege_required`, missing Grok, disabled stubs). Where the label and the code disagree, the entry says so.
- **Drawn** is `palette-only`, `on-screen`, or `both`.

IPS starts off (`ips_enabled: false`). Auto-quarantine starts off and asks before it arms. Quarantine of one file is a click. An unelevated process still shows `privilege_required`. The Grok surface is the real PTY (`Start Grok`, Setup, Console).

## Contents

- [Shell](#shell) — 30 controls
- [Project](#project) — 26 controls
- [Reverse](#reverse) — 199 controls
- [Specialty](#specialty) — 39 controls
- [Defend](#defend) — 59 controls
- [Debug](#debug) — 57 controls
- [Agent](#agent) — 13 controls
- [Search](#search) — 16 controls
- [Settings](#settings) — 33 controls
- [Dialogs](#dialogs) — 58 controls
- [On screen, missing from the ledger](#on-screen-missing-from-the-ledger)

## Shell

Rail, menu labels, navigation chrome, status, and the analysis banner. Menu labels open the command palette. `draw_menubar` is an empty function.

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

## Project

Startup picker, project files, and File commands that create, open, import, save, or close a program.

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

## Reverse

Listing, decompiler, trees, graphs, catalog panes, and crypto panes used while reversing. Floating `pane.*` windows that only toggle an empty provider state are marked in the entry.

### `edit.undo`

- **Label:** Undo
- **Owner / home:** reverse / palette
- **Calls:** edit_undo
- **Today:** `invoke` calls `GhidrustApp::edit_undo`. That pops `undo_stack` into `listing_selection` and pushes the previous selection onto `redo_stack`. Status is `Undo: restored selection`. An empty stack sets status `Nothing to undo`. Both strings are logged. The stack stores listing selections only (`push_selection_undo`, cap 64).
- **Should:** Undo the last listing selection change, or report `Nothing to undo`. The label does not restore comments, names, or types.
- **Drawn:** palette-only

### `edit.redo`

- **Label:** Redo
- **Owner / home:** reverse / palette
- **Calls:** edit_redo
- **Today:** `invoke` calls `GhidrustApp::edit_redo`. That pops `redo_stack` into `listing_selection` and pushes the previous selection onto `undo_stack`. Status is `Redo: restored selection`, or `Nothing to redo` when the redo stack is empty. Both strings are logged.
- **Should:** Redo the last undone listing selection, or report `Nothing to redo`.
- **Drawn:** palette-only

### `edit.clear_selection`

- **Label:** Clear selection
- **Owner / home:** reverse / palette
- **Calls:** edit_clear_selection
- **Today:** `invoke` calls `GhidrustApp::edit_clear_selection`. That records the current selection with `push_selection_undo`, sets `listing_selection` to `ListingSelection::clear()`, and sets status `Selection cleared` (logged).
- **Should:** Clear the listing selection and leave it undoable.
- **Drawn:** palette-only

### `nav.back`

- **Label:** Back
- **Owner / home:** reverse / palette
- **Calls:** nav_back
- **Today:** `invoke` calls `GhidrustApp::nav_back` and drops the bool. An empty back stack sets status `Navigation → nothing to go back to` (logged) and returns false. Otherwise it sets `nav_suspended`, calls `goto_address_str` on the previous VA, clears the suspend flag, calls `refresh_decompiler_at`, and sets status `Back → {va:#x}`. `goto_address_str` errors become status `error: {e}` (logged) and return false. Alt+Left in the frame loop calls `nav_back` directly when the Grok pane has not captured the keyboard.
- **Should:** Return to the previous navigation VA, or report that there is nothing to go back to, or surface a goto error.
- **Drawn:** palette-only

### `nav.forward`

- **Label:** Forward
- **Owner / home:** reverse / palette
- **Calls:** nav_forward
- **Today:** `invoke` calls `GhidrustApp::nav_forward` and drops the bool. An empty forward stack sets status `Navigation → nothing to go forward to` (logged) and returns false. Otherwise it sets `nav_suspended`, calls `goto_address_str` on the next VA, clears the suspend flag, calls `refresh_decompiler_at`, and sets status `Forward → {va:#x}`. Goto errors become status `error: {e}` (logged). Alt+Right in the frame loop calls `nav_forward` directly when the Grok pane has not captured the keyboard.
- **Should:** Advance to the next navigation VA, or report that there is nothing to go forward to, or surface a goto error.
- **Drawn:** palette-only

### `nav.entry`

- **Label:** Go to entry
- **Owner / home:** reverse / palette
- **Calls:** goto_entry
- **Today:** `invoke` calls `GhidrustApp::goto_entry`. That calls `focus_center_tab(DockTab::Listing)`. If `program.entry` is `Some`, it calls `goto_address_str` and returns. Otherwise status is `No entry point` (logged). A missing program takes the same failure path.
- **Should:** Focus Listing and go to the program entry, or report `No entry point`.
- **Drawn:** palette-only

### `nav.address`

- **Label:** Go to address…
- **Owner / home:** reverse / palette
- **Calls:** show_goto_dialog
- **Today:** `invoke` calls `open_goto`, which sets `show_goto_dialog = true` and prefills `goto_input` from `program.entry` or, if there is no entry, `program.image_base`. `draw_shell_dialogs` draws the `Go To Address` window. Cancel clears the flag. Go calls `goto_address_str`; success closes the dialog, and failure sets status `error: {e}` (logged). `goto_address_str` can return `no program loaded` or `no instructions at {va:#x}`. The G key, when a program is loaded and Grok has not captured the keyboard, also sets `show_goto_dialog`.
- **Should:** Open the address dialog and go to the parsed address, or report the goto error. Cancel closes the dialog.
- **Drawn:** palette-only

### `nav.next_fn`

- **Label:** Next Function (Ctrl+Down)
- **Owner / home:** reverse / palette
- **Calls:** nav_next_function
- **Today:** `invoke` calls `GhidrustApp::nav_next_function`. With no function entries it sets status `No functions — run Function Start Search` and `log_warn`s it. Otherwise it `focus_function`s the next entry after `listing_focus_va` (or 0), wrapping to the first. `focus_function` calls `goto_address_str`, sets `focused_function_entry`, `refresh_decompiler_at`, and `focus_center_tab(DockTab::Decompiler)`. Goto failure sets status `error: {e}`. Success status is `Function {name}`. Ctrl+Down in the frame loop calls the same function when Grok has not captured the keyboard.
- **Should:** Move to the next function and focus the decompiler, or report that no functions exist, or surface a goto error.
- **Drawn:** palette-only

### `nav.prev_fn`

- **Label:** Previous Function (Ctrl+Up)
- **Owner / home:** reverse / palette
- **Calls:** nav_prev_function
- **Today:** `invoke` calls `GhidrustApp::nav_prev_function`. With no function entries it sets status `No functions — run Function Start Search` and `log_warn`s it. Otherwise it `focus_function`s the previous entry before `listing_focus_va` (or `u64::MAX`), wrapping to the last. Failure and success text match `nav_next_function`. Ctrl+Up in the frame loop calls the same function when Grok has not captured the keyboard.
- **Should:** Move to the previous function and focus the decompiler, or report that no functions exist, or surface a goto error.
- **Drawn:** palette-only

### `nav.next_data`

- **Label:** Next Data
- **Owner / home:** reverse / palette
- **Calls:** navigate_next_listing
- **Today:** `invoke` calls `GhidrustApp::navigate_next_listing(false)`. That finds the next listing row with `address` greater than `listing_focus_va` (or 0) and calls `goto_address_str`. If none, status is `No next data item in listing` (`log_warn`). The `false` flag does not filter by mnemonic. The label says Next Data; the call walks to the next listing row of any mnemonic.
- **Should:** Go to the next listing row after the cursor, or report `No next data item in listing`.
- **Drawn:** palette-only

### `nav.next_undef`

- **Label:** Next Undefined
- **Owner / home:** reverse / palette
- **Calls:** navigate_next_listing
- **Today:** `invoke` calls `GhidrustApp::navigate_next_listing(true)`. That finds the next listing row after the cursor whose mnemonic equals `db` (ASCII case-insensitive) and calls `goto_address_str`. If none, status is `No next undefined byte in listing` (`log_warn`).
- **Should:** Go to the next listing row whose mnemonic is `db`, or report that none remains.
- **Drawn:** palette-only

### `nav.next_bookmark`

- **Label:** Next Bookmark
- **Owner / home:** reverse / palette
- **Calls:** nav_next_bookmark
- **Today:** `invoke` calls `GhidrustApp::nav_next_bookmark`. An empty `bookmarks` list sets status `No bookmarks — Bookmarks → Add` (logged) and returns. Otherwise it sorts bookmark VAs and calls `goto_address_str` on the next VA after `listing_focus_va` (or 0), wrapping to the first. The goto `Result` is discarded.
- **Should:** Go to the next bookmark, wrapping to the first, or report that there are no bookmarks.
- **Drawn:** palette-only

### `nav.prev_bookmark`

- **Label:** Previous Bookmark
- **Owner / home:** reverse / palette
- **Calls:** nav_prev_bookmark
- **Today:** `invoke` calls `GhidrustApp::nav_prev_bookmark`. An empty list sets status `No bookmarks — Bookmarks → Add` (logged) and returns. Otherwise it calls `goto_address_str` on the previous VA before `listing_focus_va` (or `u64::MAX`), wrapping to the last. The goto `Result` is discarded.
- **Should:** Go to the previous bookmark, wrapping to the last, or report that there are no bookmarks.
- **Drawn:** palette-only

### `select.all`

- **Label:** All
- **Owner / home:** reverse / palette
- **Calls:** select_all_listing
- **Today:** `invoke` calls `GhidrustApp::select_all_listing`. That pushes an undo snapshot, sets `listing_selection` to `ListingSelection::all(listing.len())`, sets status `Selected all {n} listing instruction(s)` (logged), and calls `focus_center_tab(DockTab::Listing)`. The view filter is not applied.
- **Should:** Select every loaded listing row and focus Listing.
- **Drawn:** palette-only

### `select.all_in_view`

- **Label:** All in View
- **Owner / home:** reverse / palette
- **Calls:** select_all_listing
- **Today:** `invoke` calls `GhidrustApp::select_all_listing`, the same function as `select.all`. The label says All in View; the call selects every loaded listing row and ignores `listing_view_filter`.
- **Should:** The shared call selects the whole loaded listing and focuses Listing. It does not limit the selection to the program-tree view.
- **Drawn:** palette-only

### `select.clear`

- **Label:** Clear
- **Owner / home:** reverse / palette
- **Calls:** edit_clear_selection
- **Today:** `invoke` calls `GhidrustApp::edit_clear_selection` (undo snapshot, `ListingSelection::clear()`, status `Selection cleared`).
- **Should:** Clear the listing selection and leave it undoable.
- **Drawn:** palette-only

### `select.complement`

- **Label:** Complement
- **Owner / home:** reverse / palette
- **Calls:** select_all_listing
- **Today:** `invoke` calls `select_all_listing` when `listing_selection` is empty, and `edit_clear_selection` otherwise. The label says Complement; the call selects every listing row or clears the selection, and does not invert the range.
- **Should:** The call selects all loaded listing rows when the selection is empty, and clears it otherwise, with those functions' status strings.
- **Drawn:** palette-only

### `select.bytes`

- **Label:** Bytes
- **Owner / home:** reverse / palette
- **Calls:** select_focus_range
- **Today:** `invoke` calls `GhidrustApp::select_focus_range("bytes")`. With no `listing_focus_va` status is `Select a listing address first` and it returns without logging. Otherwise it selects the single listing index at or before that VA (`listing_index_at_or_before`, or 0), pushes an undo snapshot, and sets status `Selected bytes at {va:#x}` (logged). The kind string is only the status text. The label says Bytes; the call selects one listing row and does not select a byte range.
- **Should:** Select the listing row at the cursor and report `Selected bytes at {va:#x}`, or report `Select a listing address first`.
- **Drawn:** palette-only

### `select.instructions`

- **Label:** Instructions
- **Owner / home:** reverse / palette
- **Calls:** select_focus_range
- **Today:** `invoke` calls `select_focus_range("instruction")`. No cursor: status `Select a listing address first`. Otherwise one listing row is selected and status is `Selected instruction at {va:#x}`. The label says Instructions; the call selects one row, not every instruction.
- **Should:** Select the listing row at the cursor and report `Selected instruction at {va:#x}`, or report `Select a listing address first`.
- **Drawn:** palette-only

### `select.data`

- **Label:** Data
- **Owner / home:** reverse / palette
- **Calls:** select_focus_range
- **Today:** `invoke` calls `select_focus_range("data")`. No cursor: status `Select a listing address first`. Otherwise one listing row is selected and status is `Selected data at {va:#x}`. The label says Data; the call does not filter to data rows.
- **Should:** Select the listing row at the cursor and report `Selected data at {va:#x}`, or report `Select a listing address first`.
- **Drawn:** palette-only

### `select.undefined`

- **Label:** Undefined
- **Owner / home:** reverse / palette
- **Calls:** select_focus_range
- **Today:** `invoke` calls `select_focus_range("undefined data")`. No cursor: status `Select a listing address first`. Otherwise one listing row is selected and status is `Selected undefined data at {va:#x}`. The label says Undefined; the call does not filter to undefined rows.
- **Should:** Select the listing row at the cursor and report `Selected undefined data at {va:#x}`, or report `Select a listing address first`.
- **Drawn:** palette-only

### `select.function`

- **Label:** Function
- **Owner / home:** reverse / palette
- **Calls:** select_focus_range
- **Today:** `invoke` calls `select_focus_range("function")`. No cursor: status `Select a listing address first`. Otherwise one listing row is selected and status is `Selected function at {va:#x}`. The label says Function; the call does not select the function's listing span.
- **Should:** Select the listing row at the cursor and report `Selected function at {va:#x}`, or report `Select a listing address first`.
- **Drawn:** palette-only

### `select.subroutine`

- **Label:** Subroutine
- **Owner / home:** reverse / palette
- **Calls:** select_focus_range
- **Today:** `invoke` calls `select_focus_range("subroutine")`. No cursor: status `Select a listing address first`. Otherwise one listing row is selected and status is `Selected subroutine at {va:#x}`. The label says Subroutine; the call selects one listing row.
- **Should:** Select the listing row at the cursor and report `Selected subroutine at {va:#x}`, or report `Select a listing address first`.
- **Drawn:** palette-only

### `select.fwd_refs`

- **Label:** Forward Refs
- **Owner / home:** reverse / palette
- **Calls:** select_xrefs
- **Today:** `invoke` calls `GhidrustApp::select_xrefs(true)`. No cursor: status `Select a listing address first` (not logged). Otherwise `xrefs_from_va` fills `text_hits`, `show_search_results` is set, and status is `{n} forward reference(s)` (logged). `listing_selection` is unchanged. The label says Forward Refs under Select; the call opens Search Results and does not select listing rows.
- **Should:** Show forward xrefs from the cursor in Search Results, or report `Select a listing address first`.
- **Drawn:** palette-only

### `select.back_refs`

- **Label:** Backward Refs
- **Owner / home:** reverse / palette
- **Calls:** select_xrefs
- **Today:** `invoke` calls `select_xrefs(false)`. No cursor: status `Select a listing address first`. Otherwise `xrefs_to_va` fills `text_hits`, `show_search_results` is set, and status is `{n} backward reference(s)` (logged). `listing_selection` is unchanged. The label says Backward Refs under Select; the call opens Search Results and does not select listing rows.
- **Should:** Show backward xrefs to the cursor in Search Results, or report `Select a listing address first`.
- **Drawn:** palette-only

### `select.table`

- **Label:** Create Table From Selection
- **Owner / home:** reverse / palette
- **Calls:** show_search_results
- **Today:** `invoke` calls `table_from_selection`. That copies listing rows whose indexes are in `listing_selection` into `text_hits` (`kind` `selection`, text `insn.text()`) and sets `show_search_results = true`. An empty selection still opens Search Results with no new hits. No data-type table is created. The label says Create Table From Selection; the call fills Search Results from the listing selection.
- **Should:** Put the selected listing rows into Search Results.
- **Drawn:** palette-only

### `tools.processor`

- **Label:** Processor options…
- **Owner / home:** catalog / palette
- **Calls:** show_processor_dialog
- **Today:** `invoke` sets `show_processor_dialog = true`. `dialogs.rs` draws the window "Processor Options". With no program the body is "Load a program to view processor / language options." With a program, `processor_info` shows language `x86:LE:64:default`, compiler `windows / gcc (inferred)`, the program format, endian `little`, pointer size 8, image base, entry, the note "Ghidrust ships a fixed x86-64 decode path (no multi-processor language editor). Processor info reflects the loaded program.", and the section list. Close is `dialogs.processor.close`.
- **Should:** Open that read-only processor info window, including the no-program line and the fixed x86-64 fields.
- **Drawn:** palette-only

### `tools.compare`

- **Label:** Compare Program…
- **Owner / home:** catalog / palette
- **Calls:** tools_diff_with
- **Today:** `invoke` calls `diff_picked(app, None)`. A picked file is loaded with `ghidrust_core::load_path`. Success calls `tools_diff_with`, which with no current program sets status `no program loaded` and returns. With a program it sets status `Program diff: {byte} byte / {fn} fn / {section} deltas`, opens `show_tools_dialog` titled "Program differences", and puts `diff_programs(...).render()` in the body. Load failure goes to `log_error` (console only). Cancelling the file dialog does nothing.
- **Should:** Pick a second program and show the program-diff dialog. Failures are `no program loaded` on the status line, a console line on load failure, and silence on cancel.
- **Drawn:** palette-only

### `tools.diff`

- **Label:** Program Differences…
- **Owner / home:** catalog / palette
- **Calls:** tools_diff_with
- **Today:** `invoke` calls `diff_picked(app, Some("Program Differences: pick a second program to diff"))`. The load and `tools_diff_with` path matches `tools.compare`. Cancelling the file dialog sets status to `Program Differences: pick a second program to diff`.
- **Should:** Pick a second program and show the same program-diff dialog. Cancel sets that status line. No program sets `no program loaded`. A bad file is console-only via `log_error`.
- **Drawn:** palette-only

### `tools.checksum`

- **Label:** Generate Checksum…
- **Owner / home:** catalog / palette
- **Calls:** PaneKind::ChecksumGenerator
- **Today:** `invoke` calls `open_pane(app, PaneKind::ChecksumGenerator)`, which sets that pane open. It does not compute a checksum. The window is `ui_checksum_generator` inside `draw_provider_panes`.
- **Should:** Open the Checksum Generator pane. Computing a sum is the Whole image and block buttons in that pane.
- **Drawn:** palette-only

### `tools.bit_patterns`

- **Label:** Function Bit Patterns Explorer
- **Owner / home:** catalog / palette
- **Calls:** show_search_insn_dialog
- **Today:** `invoke` sets `show_search_insn_dialog = true`. The window title is "Search Instruction Patterns". The hint is "Matches against decoded listing rows. Empty field = don't filter." Search calls `run_search_instruction_patterns`. An empty listing returns `no listing loaded`, and the dialog sets status `error: {e}` and logs it. Success fills search results and sets status `Instruction pattern hits: {n} for `{mnemonic} {operands}``.
- **Should:** Open the instruction-pattern search and show listing hits, with `no listing loaded` on an empty listing. The label says a function bit-pattern explorer; the window is mnemonic and operand search over decoded listing rows.
- **Drawn:** palette-only

### `tools.insn_table`

- **Label:** Instruction Table
- **Owner / home:** catalog / palette
- **Calls:** show_tools_dialog
- **Today:** `invoke` calls `instruction_table`. It collects `listing` mnemonics, sorts, dedups, sets `show_tools_dialog`, title `Instruction table`, and body to those names joined by newlines. An empty listing leaves an empty body.
- **Should:** Show the distinct mnemonics already in the listing inside the tools dialog. An empty listing produces an empty body.
- **Drawn:** palette-only

### `tools.manual`

- **Label:** Processor Manual…
- **Owner / home:** catalog / palette
- **Calls:** show_processor_dialog
- **Today:** `invoke` sets `show_processor_dialog = true`. The window is the same "Processor Options" body as `tools.processor`, including "Load a program to view processor / language options." and the fixed x86-64 `processor_info` text.
- **Should:** The calls field opens the processor-options window. The label says a processor manual; no manual document is opened.
- **Drawn:** palette-only

### `tools.benchmarks`

- **Label:** Benchmarks
- **Owner / home:** catalog / palette
- **Calls:** show_tools_dialog
- **Today:** `invoke` calls `benchmarks`. It sets `show_tools_dialog`, title `Benchmarks`, and body `Listing instructions: {listing.len()}\nFunctions: {function count or 0}`.
- **Should:** Open the tools dialog with those two counts. The label says benchmarks; the body is a count snapshot and no timing run.
- **Drawn:** palette-only

### `tools.create_fn`

- **Label:** Create Function
- **Owner / home:** catalog / palette
- **Calls:** tools_create_function
- **Today:** `invoke` calls `tools_create_function` and drops the `Result`. No listing cursor returns `Select a listing address first` with no status write. No program returns `no program loaded` with no status write. `tools_create_function_at` calls `create_function`. An empty range returns `create_function produced empty range [{entry:#x}, {end:#x})` with no status write. Success sets status `Created {name} [{entry:#x}, {end:#x}) seed_kind={seed_kind:?}`, opens the tools dialog titled "Create Function" with that status as the body, and logs it.
- **Should:** Create a function at the listing cursor and show that dialog. The three error strings above are returned and then discarded, so the status line stays unchanged.
- **Drawn:** palette-only

### `tools.vtable`

- **Label:** VTable Probe
- **Owner / home:** catalog / palette
- **Calls:** tools_vtable_probe
- **Today:** `invoke` calls `tools_vtable_probe` and drops the `Result`. No debug session sets status, logs, and opens the tools dialog titled "VTable Probe" with body `VTable Probe: no debug session (attach or launch a process first)`. No `listing_focus_va` and no program entry sets status and `log_warn` to `VTable Probe: select a listing address first` and does not open the dialog. Otherwise it calls `process_vtable_probe(session_id, va, 32)`. Success sets status `VTable probe object={:#x} vtable={:#x} slots={}` and shows pretty JSON in the tools dialog. Failure sets status and the dialog body to `VTable Probe: {error}`. `process_vtable_probe` requires session capability `read`; a missing cap displays as `capability_missing: session lacks capability 'read' (need mode=debug or higher)`. Off Windows the probe returns `platform_unsupported: Live Process Bridge is Windows-only in this release`.
- **Should:** Probe a vtable at the listing cursor, or the program entry, through a live debug session and show the JSON. The no-session, no-address, `capability_missing`, and `platform_unsupported` strings above are the failure text.
- **Drawn:** palette-only

### `tools.decode`

- **Label:** Decode Support
- **Owner / home:** catalog / palette
- **Calls:** show_decode_options_dialog
- **Today:** `invoke` sets `show_decode_options_dialog = true`. `ui_options_dialog` in `listing/options.rs` draws "Decode Options" (processor selectors, detail/unsigned/offset/skip-bad checkboxes, skipdata mnemonic, litbase, max insns, mnemonic overrides). Apply calls `apply_decode_opts`, which reloads the listing and sets status `Listing reloaded at {va:#x} ({n})`, or `decode reload: {e}` on failure. With no focus VA, no listing row, no entry, and no image base, `apply_decode_opts` returns without changing status.
- **Should:** Open the Decode Options dialog and, on Apply, reload the listing. The reload failure line is `decode reload: {e}`.
- **Drawn:** palette-only

### `graph.fn`

- **Label:** Function Graph
- **Owner / home:** reverse / palette
- **Calls:** PaneKind::FunctionGraph
- **Today:** `invoke` calls `open_pane(app, PaneKind::FunctionGraph)`, which sets that pane open. `draw_provider_panes` draws it with `ui_function_graph_pane`. No program: `No program loaded.` No containing function: `Cursor is not inside a recovered function.` An empty Stage-0 CFG paints `No Stage-0 CFG recovered for this VA.` A block click calls `goto_address_str`.
- **Should:** Open the function CFG graph for the focused function, or show those empty states.
- **Drawn:** palette-only

### `graph.call`

- **Label:** Function Call Graph
- **Owner / home:** reverse / palette
- **Calls:** PaneKind::FunctionCallGraph
- **Today:** `invoke` calls `open_pane(app, PaneKind::FunctionCallGraph)`. `draw_provider_panes` draws `ui_function_call_graph_pane`. No program: `No program loaded.` No function and no `program.entry`: `No entry point — click a function in Symbol Tree to root the call graph.` No vertices: `No call references recovered — run analyzers first.` A vertex click calls `focus_function`.
- **Should:** Open the call graph rooted at the focused function, else the entry, or show those empty states.
- **Drawn:** palette-only

### `graph.trees`

- **Label:** Function Call Trees
- **Owner / home:** reverse / palette
- **Calls:** PaneKind::FunctionCallTrees
- **Today:** `invoke` calls `open_pane(app, PaneKind::FunctionCallTrees)`. `draw_provider_panes` draws `ui_function_call_trees_pane` (incoming and outgoing trees from `build_incoming_tree` / `build_outgoing_tree`). No program: `No program loaded.` Cursor not in a function: `Cursor is not inside a recovered function.`
- **Should:** Open the incoming and outgoing call trees for the function under the cursor, or show those empty states.
- **Drawn:** palette-only

### `graph.block`

- **Label:** Block Flow
- **Owner / home:** reverse / palette
- **Calls:** PaneKind::FunctionGraph
- **Today:** `invoke` calls `open_pane(app, PaneKind::FunctionGraph)`, the same pane as `graph.fn` (`ui_function_graph_pane`, including `No program loaded.`, `Cursor is not inside a recovered function.`, and `No Stage-0 CFG recovered for this VA.`). The label says Block Flow; the call opens the function graph.
- **Should:** Open the function CFG graph, or show that pane's empty states.
- **Drawn:** palette-only

### `graph.code`

- **Label:** Code Flow
- **Owner / home:** reverse / palette
- **Calls:** PaneKind::FunctionGraph
- **Today:** `invoke` calls `open_pane(app, PaneKind::FunctionGraph)`, the same pane as `graph.fn`. The label says Code Flow; the call opens the function graph.
- **Should:** Open the function CFG graph, or show that pane's empty states.
- **Drawn:** palette-only

### `graph.calls`

- **Label:** Calls
- **Owner / home:** reverse / palette
- **Calls:** PaneKind::FunctionCallGraph
- **Today:** `invoke` calls `open_pane(app, PaneKind::FunctionCallGraph)`, the same pane as `graph.call`. The label says Calls; the call opens the function call graph.
- **Should:** Open the function call graph, or show that pane's empty states.
- **Drawn:** palette-only

### `graph.data`

- **Label:** Data Flow
- **Owner / home:** reverse / palette
- **Calls:** direct_references
- **Today:** `invoke` calls `GhidrustApp::direct_references` (same path as `search.direct_refs`): no cursor sets status `Select a listing address first`; otherwise xrefs-to fill Search Results. The label says Data Flow; the call does not open a data-flow graph.
- **Should:** Show xrefs to the listing cursor in Search Results, or report `Select a listing address first`.
- **Drawn:** palette-only

### `window.dock.project`

- **Label:** Project Tree (dock)
- **Owner / home:** reverse / project-tree
- **Calls:** show_project_tree
- **Today:** `invoke` toggles `show_project_tree` (default true). `draw_project_tree` paints the left `project_tree` side panel only when that flag is set, and the Project workspace calls it from `draw_project_workspace`. `draw_reverse_workspace` does not call `draw_project_tree` or `draw_side_trees`. Toggling the flag from the Reverse workspace does not change the Reverse layout.
- **Should:** Toggle whether `draw_project_tree` shows the project side panel. On the Reverse workspace the flag is not read.
- **Drawn:** palette-only

### `window.dock.program`

- **Label:** Program Tree (dock)
- **Owner / home:** reverse / program-tree
- **Calls:** show_program_tree
- **Today:** `invoke` toggles `show_program_tree` (default true). On Reverse, `draw_reverse_workspace` calls `draw_program_tree`, which returns after `note_reverse_tree` while the reverse stack is armed. `paint_reverse_left` then calls `ui_program_tree` when the bit is set. The panel is omitted when the flag is false.
- **Should:** Show or hide the program tree in the Reverse left column.
- **Drawn:** palette-only

### `window.dock.symbol`

- **Label:** Symbol Tree (dock)
- **Owner / home:** reverse / symbol-tree
- **Calls:** show_symbol_tree
- **Today:** `invoke` toggles `show_symbol_tree` (default true). On Reverse, `draw_symbol_tree` records the bit and `paint_reverse_left` calls `ui_symbol_tree` when the bit is set. The panel is omitted when the flag is false.
- **Should:** Show or hide the symbol tree in the Reverse left column.
- **Drawn:** palette-only

### `window.center.overview`

- **Label:** Overview
- **Owner / home:** reverse / center.overview
- **Calls:** focus_center_tab
- **Today:** `invoke` calls `focus_center_tab(DockTab::Overview)`, which calls `dock_tabs::focus_tab` and sets `center` from the tab. The center dock is drawn by `CenterTabViewer` inside `draw_reverse_center`. The Overview tab body is `ui_overview`.
- **Should:** Focus the Overview center tab, opening it on the focused leaf if it was closed.
- **Drawn:** both (`CenterTabViewer::title` / `ui_overview` in `draw_reverse_center`)

### `window.center.listing`

- **Label:** Listing
- **Owner / home:** reverse / center.listing
- **Calls:** focus_center_tab
- **Today:** `invoke` calls `focus_center_tab(DockTab::Listing)`, which calls `dock_tabs::ensure_side_by_side` so Listing and Decompiler sit in different leaves, then focuses Listing. The tab body is `ui_listing_pane` via `CenterTabViewer` in `draw_reverse_center`.
- **Should:** Focus the Listing center tab, side by side with Decompiler.
- **Drawn:** both (`CenterTabViewer::title` / `ui_listing_pane` in `draw_reverse_center`)

### `window.center.decompiler`

- **Label:** Decompiler
- **Owner / home:** reverse / center.decompiler
- **Calls:** focus_center_tab
- **Today:** `invoke` calls `focus_center_tab(DockTab::Decompiler)`, which calls `ensure_side_by_side` and focuses Decompiler. The tab title is `Decompiler`. The body is `ui_decompiler_pane`. The dock tab label is Decompiler; the floating pane title for `pane.pane_decompile_win` is `Decompile`.
- **Should:** Focus the Decompiler center tab, side by side with Listing.
- **Drawn:** both (`CenterTabViewer::title` / `ui_decompiler_pane` in `draw_reverse_center`)

### `window.center.datatypes`

- **Label:** Data Type Manager
- **Owner / home:** reverse / center.dtm
- **Calls:** focus_center_tab
- **Today:** `invoke` calls `focus_center_tab(DockTab::DataTypes)`, which calls `dock_tabs::focus_tab`. The tab body is `ui_dtm_pane` via `CenterTabViewer`. Data Types is not in `default_dock_state` until this focus (or an earlier one) pushes it.
- **Should:** Focus the Data Type Manager center tab, adding it if it is absent.
- **Drawn:** both (`CenterTabViewer::title` / `ui_dtm_pane` in `draw_reverse_center`)

### `window.providers`

- **Label:** Providers
- **Owner / home:** reverse / palette
- **Calls:** toggle_pane
- **Today:** `invoke` calls `reveal_palette(ctx, "pane.")`, which opens the command palette with query `pane.`. It does not call `toggle_pane`. The ledger calls `toggle_pane`; the arm only filters the palette.
- **Should:** The arm opens the palette filtered to ids and labels containing `pane.`.
- **Drawn:** palette-only

### `listing.ctx.comment`

- **Label:** Set Comment
- **Owner / home:** reverse / center.listing
- **Calls:** open_comment_dialog
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to the ledger label `Set Comment`. This id is not handled by `invoke_pane`, `invoke_debug_tab`, or `invoke_net_tab`. On screen, `ui_listing_pane` draws a Listing address context menu. `Set Comment` is a submenu; choosing a `CommentKind` label calls `open_comment_dialog(va, kind)`, which sets `show_comment_dialog` and loads any existing text. The menu button itself does not open the dialog. Semicolon, when a cursor exists and Grok has not captured the keyboard, calls `open_comment_dialog(va, CommentKind::Eol)` directly.
- **Should:** Open the comment dialog for a listing address and a comment kind. Palette activation only sets the status text.
- **Drawn:** both (`ui_listing_pane`)

### `listing.ctx.rename`

- **Label:** Rename Symbol… (L)
- **Owner / home:** reverse / center.listing
- **Calls:** open_rename_dialog
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Rename Symbol… (L)`. It is not a pane, debug-tab, or net-tab id. On screen, the Listing address menu button calls `open_rename_dialog(va)`, which sets `show_rename_dialog` and fills the old and new name from `display_name_at`. L, with a cursor and Grok not capturing keys, calls the same opener.
- **Should:** Open the rename dialog for that listing address. Palette activation only sets the status text.
- **Drawn:** both (`ui_listing_pane`)

### `listing.ctx.retype`

- **Label:** Retype Variable… (Ctrl+L)
- **Owner / home:** reverse / center.listing
- **Calls:** open_retype_dialog
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Retype Variable… (Ctrl+L)`. It is not a pane, debug-tab, or net-tab id. On screen, the Listing address menu button calls `open_retype_dialog(va)`, which sets `show_retype_dialog` and loads `edits.retype_at`. Ctrl+L with a cursor calls the same opener when Grok has not captured the keyboard.
- **Should:** Open the retype dialog for that address. Palette activation only sets the status text.
- **Drawn:** both (`ui_listing_pane`)

### `listing.ctx.chooser`

- **Label:** Choose Data Type… (T)
- **Owner / home:** reverse / center.listing
- **Calls:** open_type_chooser
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Choose Data Type… (T)`. It is not a pane, debug-tab, or net-tab id. On screen, the Listing address menu button calls `open_type_chooser(Some(va))`, which sets `show_type_chooser_dialog`. T does the same when `listing_focus_va` is `Some` and Grok has not captured the keyboard. The chooser window says `No cursor VA — click a Listing line first.` when `va` is `None`, and Apply calls `apply_type_at` or sets status `No cursor VA — click a Listing line first`. `apply_type_at` returns `no program loaded` as status `error: {e}`.
- **Should:** Open the data-type chooser for that address and apply the chosen type, or report a missing cursor or `no program loaded`. Palette activation only sets the status text.
- **Drawn:** both (`ui_listing_pane`; dialog in `draw_edit_dialogs`)

### `listing.ctx.signature`

- **Label:** Edit Function Signature… (Alt+Enter)
- **Owner / home:** reverse / center.listing
- **Calls:** open_signature_dialog
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Edit Function Signature… (Alt+Enter)`. It is not a pane, debug-tab, or net-tab id. On screen, the Listing address menu resolves the function containing `va` (`entry <= va < end`) or uses `va`, then calls `open_signature_dialog`, which sets `show_fn_signature_dialog`. Alt+Enter does the same from `listing_focus_va` when Grok has not captured the keyboard.
- **Should:** Open the function-signature dialog for the containing function, or for the address itself when no function contains it. Palette activation only sets the status text.
- **Drawn:** both (`ui_listing_pane`)

### `listing.ctx.equate`

- **Label:** Set Equate…
- **Owner / home:** reverse / center.listing
- **Calls:** show_equate_dialog
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Set Equate…`. It is not a pane, debug-tab, or net-tab id. On screen, the Listing address menu sets `equate_dialog_va`, `equate_dialog_op = 1`, clears the name, prefills `equate_dialog_value` from the first operand scalar, and sets `show_equate_dialog = true`. `draw_shell_dialogs` draws `Set Equate`. Apply calls `set_equate`; a value `parse_scalar_input` cannot parse becomes `0` via `unwrap_or(0)`. No VA closes the dialog without calling `set_equate`. `set_equate` returns `no program loaded` as status `error: {e}`.
- **Should:** Open the equate dialog for that address and operand, and save the name and value, or report `no program loaded`. Palette activation only sets the status text.
- **Drawn:** both (`ui_listing_pane`; dialog in `draw_shell_dialogs`)

### `listing.ctx.refs`

- **Label:** Show References To…
- **Owner / home:** reverse / center.listing
- **Calls:** symbol_refs_target
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Show References To…`. It is not a pane, debug-tab, or net-tab id. On screen, the Listing address menu sets `symbol_refs_target = Some(va)` and `pane_open` for `PaneKind::SymbolReferences` to true. `draw_provider_panes` paints that window with `ui_symbol_references`.
- **Should:** Open Symbol References targeted at that VA. Palette activation only sets the status text.
- **Drawn:** both (`ui_listing_pane`)

### `listing.ctx.bytes`

- **Label:** Show Bytes Here
- **Owner / home:** reverse / center.listing
- **Calls:** bytes_pane_va
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Show Bytes Here`. It is not a pane, debug-tab, or net-tab id. On screen, the Listing address menu sets `bytes_pane_va = Some(va)` and `pane_open` for `PaneKind::Bytes` to true. `draw_provider_panes` paints that window with `ui_bytes_pane`.
- **Should:** Open the Bytes window at that VA. Palette activation only sets the status text.
- **Drawn:** both (`ui_listing_pane`)

### `listing.comment.eol`

- **Label:** EOL
- **Owner / home:** reverse / center.listing
- **Calls:** CommentKind::Eol
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `EOL`. It is not a pane, debug-tab, or net-tab id. On screen, the `Set Comment` submenu button `EOL` (`CommentKind::label`) calls `open_comment_dialog(va, CommentKind::Eol)`.
- **Should:** Open the comment dialog with kind EOL for that listing row. Palette activation only sets the status text.
- **Drawn:** both (`ui_listing_pane`)

### `listing.comment.pre`

- **Label:** Pre
- **Owner / home:** reverse / center.listing
- **Calls:** CommentKind::Pre
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Pre`. It is not a pane, debug-tab, or net-tab id. On screen, the submenu button calls `open_comment_dialog(va, CommentKind::Pre)`.
- **Should:** Open the comment dialog with kind Pre for that listing row. Palette activation only sets the status text.
- **Drawn:** both (`ui_listing_pane`)

### `listing.comment.post`

- **Label:** Post
- **Owner / home:** reverse / center.listing
- **Calls:** CommentKind::Post
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Post`. It is not a pane, debug-tab, or net-tab id. On screen, the submenu button calls `open_comment_dialog(va, CommentKind::Post)`.
- **Should:** Open the comment dialog with kind Post for that listing row. Palette activation only sets the status text.
- **Drawn:** both (`ui_listing_pane`)

### `listing.comment.plate`

- **Label:** Plate
- **Owner / home:** reverse / center.listing
- **Calls:** CommentKind::Plate
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Plate`. It is not a pane, debug-tab, or net-tab id. On screen, the submenu button calls `open_comment_dialog(va, CommentKind::Plate)`.
- **Should:** Open the comment dialog with kind Plate for that listing row. Palette activation only sets the status text.
- **Drawn:** both (`ui_listing_pane`)

### `listing.comment.repeatable`

- **Label:** Repeatable
- **Owner / home:** reverse / center.listing
- **Calls:** CommentKind::Repeatable
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Repeatable`. It is not a pane, debug-tab, or net-tab id. On screen, the submenu button calls `open_comment_dialog(va, CommentKind::Repeatable)`.
- **Should:** Open the comment dialog with kind Repeatable for that listing row. Palette activation only sets the status text.
- **Drawn:** both (`ui_listing_pane`)

### `listing.ctx.decrypt`

- **Label:** Decrypt selection…
- **Owner / home:** crypto / pane
- **Calls:** open_decrypt_at
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so `invoke_pane`, `invoke_debug_tab`, and `invoke_net_tab` do not handle it. The `other` arm sets `app.status` to the ledger label. On screen, `ui_listing_pane` puts "Decrypt selection…" on the address context menu. The click stores `RowAction::DecryptSelection` and then calls `open_decrypt_at(va, None)` for that row VA (256 bytes, Bake tab, Decrypt pane). Hover text is "Open Decrypt pane on bytes at this VA".
- **Should:** Load Decrypt from the addressed bytes and open the Bake tab. The label says selection; the menu uses the right-clicked row VA and a fixed 256-byte window, and palette activation only sets the status text.
- **Drawn:** both. `ui_listing_pane`

### `listing.ctx.recipe`

- **Label:** Suggest recipe…
- **Owner / home:** crypto / pane
- **Calls:** decrypt_pane.bake_preset
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_listing_pane` shows "Suggest recipe…" on the address context menu. The click runs `open_decrypt_at(va, None)` and then `decrypt_pane.bake_preset("magic")`. Hover text is "Magic peel on bytes at this VA". With an empty crib, `bake_preset` calls `magic(&input, 3)` and stores `message` and output on the Decrypt pane.
- **Should:** Load the row bytes into Decrypt and run the magic peel. Palette activation only sets the status text.
- **Drawn:** both. `ui_listing_pane`

### `listing.ctx.constants`

- **Label:** Crypto Constants at cursor…
- **Owner / home:** crypto / pane
- **Calls:** decrypt_pane.focus
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_listing_pane` shows the button. The click sets `crypto_constants_focus_va`, calls `decrypt_pane.focus(DecryptTab::Constants)`, and opens the Decrypt pane. Hover text is "Focus Crypto Constants near this VA". `ui_decrypt_window` and `ui_crypto_constants_pane` then keep hits whose VA is within `0x1000` of that focus, nearest first. An empty filtered list draws "No hits — run Find Crypt analyzer."
- **Should:** Open Decrypt on Constants, limited to hits near the row VA, including that empty line. Palette activation only sets the status text.
- **Drawn:** both. `ui_listing_pane`

### `listing.ctx.strings`

- **Label:** Recover strings here…
- **Owner / home:** crypto / pane
- **Calls:** recover_strings_at_function
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_listing_pane` shows the button. Hover text is "Open Recovered Strings pane". The click calls `recover_strings_at_function(va)`, then `decrypt_pane.focus(DecryptTab::Strings)`, and opens `PaneKind::Decrypt`. With no program, `recover_strings_at_function` sets status `Recover strings requires a loaded program.` and returns; the caller still opens Decrypt on Strings. With a program it scans the containing function, or `va` when the address is outside every function, stores `obfuscated_strings`, and sets status `Recovered {n} strings in containing function {entry:#x}`.
- **Should:** Recover strings for the containing function and show them on the Decrypt Strings tab, with that no-program status line. The hover text says the Recovered Strings pane; the menu opens Decrypt. Palette activation only sets the status text.
- **Drawn:** both. `ui_listing_pane`

### `decomp.ctx.decrypt`

- **Label:** Decrypt constant…
- **Owner / home:** crypto / pane
- **Calls:** decrypt_pane.load_text
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_decompiler_pane` draws "Decrypt constant…" only on a Constant or Address token that has `tok.va` or a line `machine_addr`. The click calls `decrypt_pane.load_text(Some(va), text, "Decompiler constant")` and opens the Decrypt pane. It does not bake.
- **Should:** Copy that decompiler token into Decrypt as text from "Decompiler constant" and open the pane. The menu item exists only on constant and address tokens. Palette activation only sets the status text.
- **Drawn:** both. `ui_decompiler_pane`

### `decomp.ctx.copy_decode`

- **Label:** Copy as decode input
- **Owner / home:** reverse / center.decompiler
- **Calls:** decrypt_pane.load_text
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Copy as decode input`. It is not a pane, debug-tab, or net-tab id. On screen, `ui_decompiler_pane` shows the button on a Constant or Address token context menu. Click calls `decrypt_pane.load_text(Some(va), text, "Decompiler token")` and sets `PaneKind::Decrypt` open. `load_text` stores the token text in `input_hex` and clears output. It does not write the clipboard. The label says Copy as decode input; the call loads the token into the Decrypt pane.
- **Should:** Load that decompiler token into the Decrypt pane and open it. Palette activation only sets the status text.
- **Drawn:** both (`ui_decompiler_pane`)

### `decomp.ctx.rename`

- **Label:** Rename symbol…
- **Owner / home:** reverse / center.decompiler
- **Calls:** open_rename_dialog
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Rename symbol…`. It is not a pane, debug-tab, or net-tab id. On screen, the token context menu shows the button when the token text starts with an ASCII letter or `_`. Click calls `open_rename_dialog(va)` and then sets `rename_dialog_old_name` to the token text.
- **Should:** Open the rename dialog for that token's VA with the token text as the old name. Palette activation only sets the status text.
- **Drawn:** both (`ui_decompiler_pane`)

### `decomp.commit_params`

- **Label:** Commit Params/Return
- **Owner / home:** reverse / center.decompiler
- **Calls:** commit_params_return
- **Today:** `invoke` calls `commit_decomp(app, true)`. If `decomp_entry` is `None` it returns with no status. Otherwise it calls `commit_params_return`. That returns `no program loaded` or `no function at {entry:#x}`, which `commit_decomp` writes as status `error: {e}` and `log_error`s. Success copies `function.parameters` (or an empty list) and writes return type `undefined` via `edits.commit_params` and `edits.commit_return_type`. Status is `Commit Params/Return @ {entry:#x} ({n} param(s), return undefined)`. `ui_decompiler_pane` draws the button only when `decomp_entry` is `Some`, and the click calls `invoke` with this id.
- **Should:** Commit the function's current parameter list and the return type string `undefined`, or report no entry (silent in `commit_decomp`), `no program loaded`, or `no function at {entry:#x}`.
- **Drawn:** both (`ui_decompiler_pane`)

### `decomp.commit_locals`

- **Label:** Commit Locals
- **Owner / home:** reverse / center.decompiler
- **Calls:** commit_locals
- **Today:** `invoke` calls `commit_decomp(app, false)`. No `decomp_entry`: silent return. Otherwise `commit_locals` copies `function.stack_locals` through `edits.commit_locals`. Failures `no program loaded` and `no function at {entry:#x}` become status `error: {e}`. Success status is `Commit Locals @ {entry:#x} ({n} local(s))`. The on-screen button is drawn only when `decomp_entry` is `Some` and calls `invoke`.
- **Should:** Commit the function's stack locals, or report no entry (silent), `no program loaded`, or `no function at {entry:#x}`.
- **Drawn:** both (`ui_decompiler_pane`)

### `decomp.edit_signature`

- **Label:** Edit signature…
- **Owner / home:** reverse / center.decompiler
- **Calls:** open_signature_dialog
- **Today:** `invoke` calls `open_signature_dialog(entry)` when `decomp_entry` is `Some`, which sets `show_fn_signature_dialog` and prefills the signature text. If `decomp_entry` is `None` it does nothing and sets no status. The on-screen button is drawn only when `decomp_entry` is `Some` and calls `invoke`.
- **Should:** Open the signature dialog for `decomp_entry`. With no decompiler entry, do nothing.
- **Drawn:** both (`ui_decompiler_pane`)

### `decomp.rename_function`

- **Label:** Rename function…
- **Owner / home:** reverse / center.decompiler
- **Calls:** open_rename_dialog
- **Today:** `invoke` calls `open_rename_dialog(entry)` when `decomp_entry` is `Some`. If `decomp_entry` is `None` it does nothing and sets no status. The on-screen button is drawn only when `decomp_entry` is `Some` and calls `invoke`.
- **Should:** Open the rename dialog at the decompiler function entry. With no decompiler entry, do nothing.
- **Drawn:** both (`ui_decompiler_pane`)

### `symbol.selection_nav`

- **Label:** Selection Navigation
- **Owner / home:** reverse / symbol-tree
- **Calls:** symbol_tree_nav
- **Today:** `invoke` toggles `symbol_tree_nav` (default true). `ui_symbol_tree` draws a checkbox with this label; on change it calls `invoke` with this id. When the flag is true, `goto_address_str` sets `focused_function_entry` to the function containing the VA (`entry <= va` and `end == 0` or `va < end`).
- **Should:** Toggle whether navigation updates the focused function used by the symbol tree.
- **Drawn:** both (`ui_symbol_tree`)

### `program.show_all`

- **Label:** Show All
- **Owner / home:** reverse / program-tree
- **Calls:** listing_view_filter
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Show All`. It is not a pane, debug-tab, or net-tab id. On screen, `ui_program_tree` draws `Show All`, and the click sets `listing_view_filter = None`. `ui_listing_pane` draws another `Show All` when a filter is set, and that click does the same assignment. Neither button calls `invoke`.
- **Should:** Clear the listing view filter so the listing is not limited to named fragments. Palette activation only sets the status text.
- **Drawn:** both (`ui_program_tree` and `ui_listing_pane`)

### `program.add`

- **Label:** Add
- **Owner / home:** reverse / program-tree
- **Calls:** add fragment to listing view
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Add`. It is not a pane, debug-tab, or net-tab id. On screen, `ui_program_tree` shows `Add` unless the fragment is already in a `Some` filter. The click calls `add_to_view`, which inserts the fragment name into `listing_view_filter`, creating the set if it was `None`. A newly created set contains only that fragment, so the listing filter then hides every other fragment. The button does not call `invoke`.
- **Should:** Insert the fragment name into `listing_view_filter`. When the filter was `None`, that replaces the full-program view with a one-fragment filter. Palette activation only sets the status text.
- **Drawn:** both (`ui_program_tree`)

### `program.remove`

- **Label:** Remove
- **Owner / home:** reverse / program-tree
- **Calls:** remove fragment from listing view
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Remove`. It is not a pane, debug-tab, or net-tab id. On screen, `ui_program_tree` shows `Remove` only when a filter exists and the fragment is in it. The click calls `remove_from_view`, which removes the name. The empty-set branch does not clear `listing_view_filter`. `ui_listing_pane` treats an empty set as no rows. The button does not call `invoke`.
- **Should:** Remove that fragment name from the listing view filter. An emptied set stays `Some` and the listing shows no rows. Palette activation only sets the status text.
- **Drawn:** both (`ui_program_tree`)

### `program.set`

- **Label:** Set
- **Owner / home:** reverse / program-tree
- **Calls:** set listing view to fragment
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Set`. It is not a pane, debug-tab, or net-tab id. On screen, `ui_program_tree` always draws `Set`. The click calls `set_listing_view(Some({fragment name}))`. The button does not call `invoke`.
- **Should:** Set the listing view filter to that one fragment. Palette activation only sets the status text.
- **Drawn:** both (`ui_program_tree`)

### `symbol.apply_filter`

- **Label:** Apply filter
- **Owner / home:** reverse / symbol-tree
- **Calls:** rebuild_rtti_filter_cache
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Apply filter`. It is not a pane, debug-tab, or net-tab id. On screen, inside the Classes header of `ui_symbol_tree`, the button or Enter clears `rtti_filter_cache`. `rebuild_rtti_filter_cache` then runs. It returns immediately when the lowercase query equals the cache and `rtti_filtered_idx` is non-empty. An empty query lists every class index. A non-empty query keeps classes whose names contain the query, case-insensitive. The button is not drawn when there are zero RTTI classes (`Run WindowsPE x86 PE RTTI Analyzer, then Open the file.`). The button does not call `invoke`.
- **Should:** Rebuild the RTTI class filter from the text field. Palette activation only sets the status text.
- **Drawn:** both (`ui_symbol_tree`)

### `symbol.open_strings`

- **Label:** Open Defined Strings window
- **Owner / home:** reverse / symbol-tree
- **Calls:** PaneKind::DefinedStrings
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Open Defined Strings window`. It is not a pane, debug-tab, or net-tab id. On screen, inside the Strings header of `ui_symbol_tree`, the button sets `pane_open` for `PaneKind::DefinedStrings` to true. The header returns before the button when `strings` is empty, with text `Run ASCII Strings (session) or re-analyze.` The button does not call `invoke`. Palette activation does not open the pane.
- **Should:** Open the Defined Strings window when the session has strings. Palette activation only sets the status text.
- **Drawn:** both (`ui_symbol_tree`)

### `overview.focus_rtti`

- **Label:** Focus Symbol Tree → RTTI
- **Owner / home:** reverse / center.overview
- **Calls:** show_symbol_tree
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Focus Symbol Tree → RTTI`. It is not a pane, debug-tab, or net-tab id. On screen, `ui_overview` draws the button only when `rtti.classes` is non-empty. The click sets `show_symbol_tree = true`. It does not expand Classes or move the symbol-tree scroll. With no program, `ui_overview` returns at `No program open.` before the button. The button does not call `invoke`. The label says Focus Symbol Tree → RTTI; the click only sets `show_symbol_tree`.
- **Should:** Show the symbol tree. It does not focus the RTTI section. Palette activation only sets the status text.
- **Drawn:** both (`ui_overview`)

### `listing.toolbar.syntax`

- **Label:** Syntax:
- **Owner / home:** reverse / center.listing
- **Calls:** ui_toolbar
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Syntax:`. It is not a pane, debug-tab, or net-tab id. On screen, `ui_toolbar` (called from `ui_listing_pane`) draws the label and a combo. A syntax choice writes `DecodeUiOpts.syntax` through `syntax_storage`. The listing is not reloaded until Apply. The combo does not call `invoke`.
- **Should:** Store the chosen syntax on `DecodeUiOpts` until Apply reloads the listing. Palette activation only sets the status text.
- **Drawn:** both (`ui_toolbar` from `ui_listing_pane`)

### `listing.toolbar.detail`

- **Label:** Detail
- **Owner / home:** reverse / center.listing
- **Calls:** DecodeUiOpts.detail
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Detail`. It is not a pane, debug-tab, or net-tab id. On screen, `ui_toolbar` draws a checkbox bound to `DecodeUiOpts.detail`. The field defaults false (off by default). Changing it does not reload the listing until Apply. The checkbox does not call `invoke`.
- **Should:** Toggle `DecodeUiOpts.detail`. The listing stays stale until Apply. Palette activation only sets the status text.
- **Drawn:** both (`ui_toolbar` from `ui_listing_pane`)

### `listing.toolbar.skipdata`

- **Label:** Skipdata
- **Owner / home:** reverse / center.listing
- **Calls:** DecodeUiOpts.skipdata
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Skipdata`. It is not a pane, debug-tab, or net-tab id. On screen, `ui_toolbar` draws a checkbox bound to `DecodeUiOpts.skipdata`. The field defaults false (off by default). Changing it does not reload the listing until Apply. The checkbox does not call `invoke`.
- **Should:** Toggle `DecodeUiOpts.skipdata`. The listing stays stale until Apply. Palette activation only sets the status text.
- **Drawn:** both (`ui_toolbar` from `ui_listing_pane`)

### `listing.toolbar.walk`

- **Label:** Walk:
- **Owner / home:** reverse / center.listing
- **Calls:** WalkMode
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Walk:`. It is not a pane, debug-tab, or net-tab id. On screen, `ui_toolbar` draws the label and selectable values `Bounded`, `Flow`, and `Linear`, writing `DecodeUiOpts.walk_mode`. The default is `WalkMode::Bounded`. The listing is not reloaded until Apply. The control does not call `invoke`.
- **Should:** Store the walk mode on `DecodeUiOpts` until Apply. Palette activation only sets the status text.
- **Drawn:** both (`ui_toolbar` from `ui_listing_pane`)

### `listing.toolbar.options`

- **Label:** Options…
- **Owner / home:** reverse / center.listing
- **Calls:** ToolbarAction::OpenOptions
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Options…`. It is not a pane, debug-tab, or net-tab id. On screen, `ui_toolbar` returns `ToolbarAction::OpenOptions` and sets the `open_options` flag. `ui_listing_pane` assigns that to `show_decode_options_dialog`. `draw_shell_dialogs` then calls `ui_options_dialog` (`Decode Options`). That dialog's Apply returns true and `draw_shell_dialogs` calls `apply_decode_opts`. The toolbar button does not call `invoke`.
- **Should:** Open the decode-options dialog. Its Apply reloads the listing. Palette activation only sets the status text.
- **Drawn:** both (`ui_toolbar` from `ui_listing_pane`)

### `listing.toolbar.apply`

- **Label:** Apply
- **Owner / home:** reverse / center.listing
- **Calls:** apply_decode_opts
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Apply`. It is not a pane, debug-tab, or net-tab id. On screen, `ui_toolbar` returns `ToolbarAction::Apply`, and `ui_listing_pane` calls `apply_decode_opts`. That picks `listing_focus_va`, else the first listing address, else `program.entry`, else `image_base`. With no VA it returns and sets no status. `reload_listing_at` returns `no program loaded` or `no instructions at {va:#x}`, which become status `decode reload: {e}` (`log_error`). Success sets status `Listing reloaded at {va:#x} ({n})` and, when a project is open, calls `save_decode_prefs`. The button does not call `invoke`.
- **Should:** Reload the listing with the current decode options, or return silently when no address exists, or report `decode reload: {e}`. Palette activation only sets the status text.
- **Drawn:** both (`ui_toolbar` from `ui_listing_pane`)

### `listing.filter.clear`

- **Label:** Clear
- **Owner / home:** reverse / center.listing
- **Calls:** ui_search_bar
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Clear`. It is not a pane, debug-tab, or net-tab id. On screen, `ui_search_bar` (called from `ui_listing_pane`) draws `Clear` only when `ListingSearch::is_active` is true. The click replaces the search with `ListingSearch::default()` (empty mnemonic, id, and group). It does not change `listing_selection`. The button does not call `invoke`.
- **Should:** Clear the listing row filter fields. Palette activation only sets the status text.
- **Drawn:** both (`ui_search_bar` from `ui_listing_pane`)

### `dtm.filter`

- **Label:** Filter:
- **Owner / home:** reverse / center.dtm
- **Calls:** dtm_filter
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Filter:`. It is not a pane, debug-tab, or net-tab id. On screen, `ui_dtm_pane` draws the label and a single-line editor bound to `dtm_filter`. The list hides built-in, user, and RTTI names that do not contain the lowercase query. The field does not call `invoke`.
- **Should:** Filter the Data Type Manager lists by substring as the text changes. Palette activation only sets the status text.
- **Drawn:** both (`ui_dtm_pane`)

### `dtm.apply_at_address`

- **Label:** Apply at address…
- **Owner / home:** reverse / center.dtm
- **Calls:** apply_type_dialog.open_with
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Apply at address…`. It is not a pane, debug-tab, or net-tab id. On screen, the header button and the built-in row context item call `apply_type_dialog.open_with(listing_focus_va, dtm_selected_type or empty)`. The context item also selects that type first. `open_with` sets `apply_type_dialog.open`. `draw_edit_dialogs` draws the dialog through `ui_apply_type_at_address`. Apply is disabled while address or type is empty. A bad address sets the dialog error `invalid address (expect hex)`. A successful apply calls `apply_type_at`, which returns `no program loaded` as status `error: {e}`. The buttons do not call `invoke`.
- **Should:** Open the apply-at-address dialog and apply the type at the parsed address, or show `invalid address (expect hex)`, or report `no program loaded`. Palette activation only sets the status text.
- **Drawn:** both (`ui_dtm_pane`; dialog `ui_apply_type_at_address`)

### `dtm.new`

- **Label:** New…
- **Owner / home:** reverse / center.dtm
- **Calls:** open_new_type_dialog
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `New…`. It is not a pane, debug-tab, or net-tab id. On screen, `ui_dtm_pane` draws a `New…` menu. Each `NewTypeKind::ALL` button calls `open_new_type_dialog`, which sets `show_new_type_dialog`, clears the name, and loads `kind.template()`. The menu does not call `invoke`.
- **Should:** Open the new-type dialog for the chosen kind. Palette activation only sets the status text and does not open the dialog.
- **Drawn:** both (`ui_dtm_pane`)

### `dtm.kind.structure`

- **Label:** Structure
- **Owner / home:** reverse / center.dtm
- **Calls:** NewTypeKind::Structure
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Structure`. It is not a pane, debug-tab, or net-tab id. On screen, the `New…` menu button `Structure` calls `open_new_type_dialog(NewTypeKind::Structure)`.
- **Should:** Open the new-type dialog with the Structure template. Palette activation only sets the status text.
- **Drawn:** both (`ui_dtm_pane`)

### `dtm.kind.union`

- **Label:** Union
- **Owner / home:** reverse / center.dtm
- **Calls:** NewTypeKind::Union
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Union`. It is not a pane, debug-tab, or net-tab id. On screen, the `New…` menu button calls `open_new_type_dialog(NewTypeKind::Union)`.
- **Should:** Open the new-type dialog with the Union template. Palette activation only sets the status text.
- **Drawn:** both (`ui_dtm_pane`)

### `dtm.kind.enum`

- **Label:** Enum
- **Owner / home:** reverse / center.dtm
- **Calls:** NewTypeKind::Enum
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Enum`. It is not a pane, debug-tab, or net-tab id. On screen, the `New…` menu button calls `open_new_type_dialog(NewTypeKind::Enum)`.
- **Should:** Open the new-type dialog with the Enum template. Palette activation only sets the status text.
- **Drawn:** both (`ui_dtm_pane`)

### `dtm.kind.typedef`

- **Label:** Typedef
- **Owner / home:** reverse / center.dtm
- **Calls:** NewTypeKind::Typedef
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Typedef`. It is not a pane, debug-tab, or net-tab id. On screen, the `New…` menu button calls `open_new_type_dialog(NewTypeKind::Typedef)`.
- **Should:** Open the new-type dialog with the Typedef template. Palette activation only sets the status text.
- **Drawn:** both (`ui_dtm_pane`)

### `dtm.kind.fn_def`

- **Label:** Function Definition
- **Owner / home:** reverse / center.dtm
- **Calls:** NewTypeKind::FunctionDefinition
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Function Definition`. It is not a pane, debug-tab, or net-tab id. On screen, the `New…` menu button calls `open_new_type_dialog(NewTypeKind::FunctionDefinition)`.
- **Should:** Open the new-type dialog with the Function Definition template. Palette activation only sets the status text.
- **Drawn:** both (`ui_dtm_pane`)

### `dtm.apply_cursor`

- **Label:** Apply @ cursor
- **Owner / home:** reverse / center.dtm
- **Calls:** apply_type_at
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Apply @ cursor`. It is not a pane, debug-tab, or net-tab id. On screen, `ui_dtm_pane` draws the button on built-in, user-type, and RTTI rows. With `listing_focus_va` set, the click calls `apply_type_at(va, name)`. That returns `no program loaded` as status `error: {e}`. Success status is `Applied type {name} @ {va:#x}`. The built-in context item, when there is no cursor, selects the type and opens the apply-at-address dialog instead. User-type and RTTI context items use `add_enabled(has_va, …)` so the button stays disabled with no cursor. Inline user and RTTI buttons are omitted when there is no cursor. The built-in row `Apply` small button is a different caption. None of these buttons call `invoke`.
- **Should:** Apply the row's type at the listing cursor, or, for the built-in context item with no cursor, open the address dialog. Report `no program loaded` from `apply_type_at`. Palette activation only sets the status text.
- **Drawn:** both (`ui_dtm_pane`)

### `dtm.typedef`

- **Label:** +Typedef
- **Owner / home:** reverse / center.dtm
- **Calls:** new_typedef_on
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `+Typedef`. It is not a pane, debug-tab, or net-tab id. On screen, the built-in and RTTI row `+Typedef` buttons call `new_typedef_on`. That creates `typedef_{source}` with body `Typedef\ntypedef {source} {name};` through `define_user_type`. Failure `no program loaded` becomes status `error: {e}`. The pane then sets status `Created typedef {new_name} on {name}`. The button does not call `invoke`.
- **Should:** Create a typedef user type on that row, or report `no program loaded`. Palette activation only sets the status text.
- **Drawn:** both (`ui_dtm_pane`)

### `dtm.pointer`

- **Label:** +Ptr
- **Owner / home:** reverse / center.dtm
- **Calls:** new_pointer_to
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `+Ptr`. It is not a pane, debug-tab, or net-tab id. On screen, the built-in and RTTI row `+Ptr` buttons call `new_pointer_to`. That creates a user type named `{source} *` with body `Typedef\n{source} *`. Failure `no program loaded` becomes status `error: {e}`. The pane then sets status `Created pointer type {new_name}`. The button does not call `invoke`.
- **Should:** Create a pointer user type to that row, or report `no program loaded`. Palette activation only sets the status text.
- **Drawn:** both (`ui_dtm_pane`)

### `dtm.edit`

- **Label:** Edit…
- **Owner / home:** reverse / center.dtm
- **Calls:** open edit type dialog
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Edit…`. It is not a pane, debug-tab, or net-tab id. On screen, user-type row and context `Edit…` buttons call `open_edit_type_dialog`, which sets `show_edit_type_dialog` and loads `edits.user_type` (empty string if missing). Built-in and RTTI rows do not draw Edit…. The button does not call `invoke`.
- **Should:** Open the edit-type dialog for that user type. Palette activation only sets the status text.
- **Drawn:** both (`ui_dtm_pane`)

### `dtm.rename`

- **Label:** Rename…
- **Owner / home:** reverse / center.dtm
- **Calls:** rename user type
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Rename…`. It is not a pane, debug-tab, or net-tab id. On screen, user-type `Rename…` calls `open_edit_type_dialog`, the same opener as Edit…. `rename_user_type` is `cfg(test)` and is not called from the pane. A name change is applied later by the edit dialog's Save through `edit_user_type`. The label says Rename…; the click opens the edit-type dialog.
- **Should:** Open the edit-type dialog so Save can rename through `edit_user_type`. Palette activation only sets the status text.
- **Drawn:** both (`ui_dtm_pane`)

### `dtm.typedef_on`

- **Label:** New Typedef on X
- **Owner / home:** reverse / center.dtm
- **Calls:** new_typedef_on
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `New Typedef on X`. It is not a pane, debug-tab, or net-tab id. On screen, built-in, user-type, and RTTI context buttons call `new_typedef_on` with that row's name (same success and `no program loaded` path as `dtm.typedef`). The button does not call `invoke`.
- **Should:** Create `typedef_{source}` on the row, or report `no program loaded`. Palette activation only sets the status text.
- **Drawn:** both (`ui_dtm_pane`)

### `dtm.pointer_to`

- **Label:** New Pointer to X
- **Owner / home:** reverse / center.dtm
- **Calls:** new_pointer_to
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `New Pointer to X`. It is not a pane, debug-tab, or net-tab id. On screen, built-in, user-type, and RTTI context buttons call `new_pointer_to` (same success and `no program loaded` path as `dtm.pointer`). The button does not call `invoke`.
- **Should:** Create `{source} *` for the row, or report `no program loaded`. Palette activation only sets the status text.
- **Drawn:** both (`ui_dtm_pane`)

### `decrypt.tab.bake`

- **Label:** Bake
- **Owner / home:** crypto / pane
- **Calls:** DecryptTab::Bake
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `decrypt_tabs` inside `ui_decrypt_window` is a `selectable_value` that sets `DecryptPaneState.tab` to `DecryptTab::Bake`. `ui_decrypt_window` then calls `ui_bake_tab`.
- **Should:** Show the Bake tab. Palette activation only sets the status text.
- **Drawn:** both. `ui_decrypt_window` (`decrypt_tabs`)

### `decrypt.tab.constants`

- **Label:** Constants
- **Owner / home:** crypto / pane
- **Calls:** DecryptTab::Constants
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `decrypt_tabs` sets `DecryptTab::Constants`. The tab body is `ui_crypto_constants`. Empty hits draw "No hits — run Find Crypt analyzer."
- **Should:** Show the Constants tab, including that empty line. Palette activation only sets the status text.
- **Drawn:** both. `ui_decrypt_window` (`decrypt_tabs`)

### `decrypt.tab.strings`

- **Label:** Strings
- **Owner / home:** crypto / pane
- **Calls:** DecryptTab::Strings
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `decrypt_tabs` sets `DecryptTab::Strings`. The tab body is `ui_recovered_strings`. Empty hits draw "No hits — run Obfuscated Strings analyzer."
- **Should:** Show the Strings tab, including that empty line. Palette activation only sets the status text.
- **Drawn:** both. `ui_decrypt_window` (`decrypt_tabs`)

### `decrypt.tab.capabilities`

- **Label:** Capabilities
- **Owner / home:** crypto / pane
- **Calls:** DecryptTab::Capabilities
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `decrypt_tabs` sets `DecryptTab::Capabilities`. The tab body is `ui_crypto_capabilities`. Empty hits draw "No hits — run Crypto Capabilities analyzer."
- **Should:** Show the Capabilities tab, including that empty line. Palette activation only sets the status text.
- **Drawn:** both. `ui_decrypt_window` (`decrypt_tabs`)

### `pane.pane_program_tree_win`

- **Label:** Program Trees
- **Owner / home:** reverse / program-tree
- **Calls:** draw_side_trees
- **Today:** `invoke` has no dedicated match arm. `invoke_pane` matches `pane.pane_program_tree_win` to `PaneKind::ProgramTree` and toggles `pane_open` through `toggle_pane`. It does not set status. `draw_provider_panes` has no arm for `ProgramTree`, so the floating window is `empty_state`: title `Program Trees`, plugin `ProgramTreePlugin`, `backend_pending_message` is empty, then the note `Pane is present in the shell catalog. Backing analysis and interactive actions land in later work — see internal UI notes.` The live tree is `ui_program_tree`, gated by `show_program_tree` in `draw_reverse_workspace`, not by this pane flag. `draw_side_trees` is not called from the Reverse frame.
- **Should:** Toggle the floating Program Trees window. That window is the catalog empty state. The working tree is the Reverse side panel.
- **Drawn:** both (`draw_provider_panes` → `empty_state`; live tree `ui_program_tree`)

### `pane.pane_symbol_tree_win`

- **Label:** Symbol Tree
- **Owner / home:** reverse / symbol-tree
- **Calls:** draw_side_trees
- **Today:** `invoke` has no dedicated match arm. `invoke_pane` toggles `PaneKind::SymbolTree` (`pane.pane_symbol_tree_win`) and does not set status. `draw_provider_panes` paints that window with `empty_state` (plugin `SymbolTreePlugin`, empty pending message, plus the catalog note). The live tree is `ui_symbol_tree`, gated by `show_symbol_tree` in `draw_reverse_workspace`. `draw_side_trees` is not called from the Reverse frame.
- **Should:** Toggle the floating Symbol Tree window. That window is the catalog empty state. The working tree is the Reverse side panel.
- **Drawn:** both (`draw_provider_panes` → `empty_state`; live tree `ui_symbol_tree`)

### `pane.pane_dtm_win`

- **Label:** Data Type Manager
- **Owner / home:** reverse / center.dtm
- **Calls:** ui_dtm_pane
- **Today:** `invoke` has no dedicated match arm. `invoke_pane` toggles `PaneKind::DataTypeManager` (`pane.pane_dtm_win`) and does not set status. `draw_provider_panes` paints that window with `empty_state` (plugin `DataTypeManagerPlugin`, empty pending message, plus the catalog note). It does not call `ui_dtm_pane`. The working manager is the center dock tab, drawn by `CenterTabViewer` as `ui_dtm_pane`.
- **Should:** Toggle the floating Data Type Manager window. That window is the catalog empty state. `ui_dtm_pane` runs in the center dock.
- **Drawn:** both (`draw_provider_panes` → `empty_state`; dock body `ui_dtm_pane`)

### `pane.pane_overview_win`

- **Label:** Overview
- **Owner / home:** reverse / center.overview
- **Calls:** ui_overview
- **Today:** `invoke` has no dedicated match arm. `invoke_pane` toggles `PaneKind::Overview` (`pane.pane_overview_win`) and does not set status. `draw_provider_panes` does call `ui_overview` for this window. The same function is the Overview center-tab body. No program: `No program open.`
- **Should:** Toggle a floating Overview window that draws `ui_overview`.
- **Drawn:** both (`draw_provider_panes` → `ui_overview`)

### `pane.pane_listing_win`

- **Label:** Listing
- **Owner / home:** reverse / center.listing
- **Calls:** ui_listing_pane
- **Today:** `invoke` has no dedicated match arm. `invoke_pane` toggles `PaneKind::Listing` (`pane.pane_listing_win`) and does not set status. `draw_provider_panes` paints that window with `empty_state` (plugin `CodeBrowserPlugin`, empty pending message, plus the catalog note). It does not call `ui_listing_pane`. The working listing is the center dock tab.
- **Should:** Toggle the floating Listing window. That window is the catalog empty state. `ui_listing_pane` runs in the center dock.
- **Drawn:** both (`draw_provider_panes` → `empty_state`; dock body `ui_listing_pane`)

### `pane.pane_decompile_win`

- **Label:** Decompile
- **Owner / home:** reverse / center.decompiler
- **Calls:** ui_decompiler_pane
- **Today:** `invoke` has no dedicated match arm. `invoke_pane` toggles `PaneKind::DecompiledView` (`pane.pane_decompile_win`) and does not set status. `draw_provider_panes` paints that window with `empty_state` (plugin `DecompilePlugin`, empty pending message, plus the catalog note). It does not call `ui_decompiler_pane`. The working decompiler is the center dock tab titled `Decompiler`.
- **Should:** Toggle the floating Decompile window. That window is the catalog empty state. `ui_decompiler_pane` runs in the center dock.
- **Drawn:** both (`draw_provider_panes` → `empty_state`; dock body `ui_decompiler_pane`)

## On screen, missing from the ledger

### MISSING `Stage:`
Label beside the decompiler stage combo in `ui_decompiler_pane`.

### MISSING `Stage-0 (CFG → goto)`
Selectable in that combo (`DecompStage::Stage0`).

### MISSING `Stage-0.5 (IR-informed)`
Selectable in that combo (`DecompStage::Stage05`).

### MISSING `Stage-1 (SSA + structure + types)`
Selectable in that combo (`DecompStage::Stage1`).

### MISSING `Bounded`
Walk selectable in `ui_toolbar` (`WalkMode::Bounded`).

### MISSING `Flow`
Walk selectable in `ui_toolbar` (`WalkMode::Flow`).

### MISSING `Linear`
Walk selectable in `ui_toolbar` (`WalkMode::Linear`).

### MISSING `Default`
Syntax selectable in `ui_toolbar`.

### MISSING `Intel`
Syntax selectable in `ui_toolbar`.

### MISSING `ATT`
Syntax selectable in `ui_toolbar`.

### MISSING `NoRegName`
Syntax selectable in `ui_toolbar`.

### MISSING `MASM`
Syntax selectable in `ui_toolbar`.

### MISSING `Motorola`
Syntax selectable in `ui_toolbar`.

### MISSING `CsRegAlias`
Syntax selectable in `ui_toolbar`.

### MISSING `Percent`
Syntax selectable in `ui_toolbar`.

### MISSING `NoDollar`
Syntax selectable in `ui_toolbar`.

### MISSING `NoAliasText`
Syntax selectable in `ui_toolbar`.

### MISSING `NoAliasTextCompressed`
Syntax selectable in `ui_toolbar`.

### MISSING `Code (X)`
Collapsing header in `ui_program_tree` (title plus a count).

### MISSING `Data (RW)`
Collapsing header in `ui_program_tree` (title plus a count).

### MISSING `Read‑only (R)`
Collapsing header in `ui_program_tree` (title plus a count). The source uses U+2011 in `Read‑only`.

### MISSING `Imports`
Collapsing header in `ui_symbol_tree` (title plus a count).

### MISSING `Exports`
Collapsing header in `ui_symbol_tree` (title plus a count).

### MISSING `Labels`
Collapsing header in `ui_symbol_tree` (title plus a count).

### MISSING `Classes`
Collapsing header in `ui_symbol_tree` (title plus a count).

### MISSING `Namespaces`
Collapsing header in `ui_symbol_tree` (title plus a count).

### MISSING `Layout:`
Label beside the function-graph layout combo in `ui_function_graph_pane`.

### MISSING `Zoom:`
Label beside the function-graph zoom slider in `ui_function_graph_pane`.

### MISSING `Callers levels:`
Label beside the caller-depth slider in `ui_function_call_graph_pane`.

### MISSING `Callees levels:`
Label beside the callee-depth slider in `ui_function_call_graph_pane`.

### MISSING `Apply at:`
Label on the address field in `ui_dtm_apply_bar`, drawn from `ui_dtm_pane`.

### MISSING `Address:`
Label on the address field in `ui_apply_type_at_address`.

### MISSING `Type:`
Label on the type field in `ui_apply_type_at_address`.

### MISSING `Skipdata mnemonic:`
Label on the text field in `ui_options_dialog`.

### MISSING `Litbase:`
Label on the drag value in `ui_options_dialog`.

### MISSING `Max insns:`
Label on the drag value in `ui_options_dialog`.

### MISSING `Mnemonic overrides (id:mnemonic per line):`
Label on the multiline field in `ui_options_dialog`.

### MISSING `Min:`
Label on the scalar-search minimum field in `draw_shell_dialogs`.

### MISSING `Max:`
Label on the scalar-search maximum field in `draw_shell_dialogs`.

### MISSING `Mnemonic:`
Label on the instruction-pattern mnemonic field in `draw_shell_dialogs`.

### MISSING `Operands:`
Label on the instruction-pattern operands field in `draw_shell_dialogs`.

### MISSING `VA:`
Label on the equate dialog address field in `draw_shell_dialogs`.

### MISSING `Operand index:`
Label on the equate dialog operand field in `draw_shell_dialogs`.

### MISSING `Name:`
Label on the rename, new-type, edit-type, and equate name fields in `draw_edit_dialogs` and `draw_shell_dialogs`.

### MISSING `Value (dec / hex):`
Label on the equate value field in `draw_shell_dialogs`.

### MISSING `Kind:`
Label beside the comment-kind combo in `draw_edit_dialogs`.

### MISSING `Text:`
Label on the comment text field in `draw_edit_dialogs`.

### MISSING `New name:`
Label on the rename dialog field in `draw_edit_dialogs`.

### MISSING `Type .:`
Label on the retype dialog field in `draw_edit_dialogs`.

### MISSING `Signature:`
Label on the function-signature field in `draw_edit_dialogs`.

### MISSING `Body .:`
Label on the edit-type body field in `draw_edit_dialogs`.

### `pane.pane_bookmarks`

- **Label:** Bookmarks
- **Owner / home:** catalog / pane
- **Calls:** ui_bookmarks_pane
- **Today:** Palette `invoke` has no match arm. `invoke_pane` matches `pane.pane_bookmarks` and calls `toggle_pane`. Every pane starts closed (`default_pane_open`). Each palette activation flips `pane_open`. It does not set status. When open, `draw_provider_panes` calls `ui_bookmarks_pane`. The body is a category/description filter and the bookmark grid. An empty list draws "No bookmarks yet — click Add at cursor to place one."
- **Should:** Toggle the Bookmarks window and list bookmarks, including that empty line.
- **Drawn:** both. `draw_provider_panes` → `ui_bookmarks_pane`

### `pane.pane_bytes`

- **Label:** Bytes
- **Owner / home:** catalog / pane
- **Calls:** ui_bytes_pane
- **Today:** Palette `invoke` has no match arm. `invoke_pane` toggles `PaneKind::Bytes` (closed by default) and does not set status. When open, `draw_provider_panes` calls `ui_bytes_pane`. No program draws "No program loaded." Otherwise it shows a hex/ASCII dump around `bytes_pane_va`, defaulting that VA to the listing cursor, else the entry, else the first block. Unmapped bytes render as `??`.
- **Should:** Toggle the Bytes window and show the hex/ASCII dump, or "No program loaded."
- **Drawn:** both. `draw_provider_panes` → `ui_bytes_pane`

### `pane.pane_checksum`

- **Label:** Checksum Generator
- **Owner / home:** catalog / pane
- **Calls:** ui_checksum_generator
- **Today:** Palette `invoke` has no match arm. `invoke_pane` toggles `PaneKind::ChecksumGenerator` (closed by default) and does not set status. When open, `draw_provider_panes` calls `ui_checksum_generator`. Before a run the body says "No checksum computed yet — click Whole image or a block above." A result grid shows target, length, CRC-32 (IEEE), Adler-32, Sum-8, Sum-16, Sum-32, Fletcher-16, and Fletcher-32.
- **Should:** Toggle the Checksum Generator window and show the last report, or that not-yet line.
- **Drawn:** both. `draw_provider_panes` → `ui_checksum_generator`

### `pane.pane_comments`

- **Label:** Comments
- **Owner / home:** catalog / pane
- **Calls:** ui_comment_window
- **Today:** Palette `invoke` has no match arm. `invoke_pane` toggles `PaneKind::CommentWindow` (closed by default) and does not set status. When open, `draw_provider_panes` calls `ui_comment_window`. Rows are `Program::edits.comments` plus bookmark rows labeled Bookmark. No match draws "No comments/bookmarks match — set a comment with `;` on a Listing line, or add a Bookmark."
- **Should:** Toggle the Comments window over edited comments and bookmarks, including that empty line.
- **Drawn:** both. `draw_provider_panes` → `ui_comment_window`

### `pane.pane_crypto_capabilities`

- **Label:** Crypto Capabilities
- **Owner / home:** crypto / pane
- **Calls:** ui_crypto_capabilities_pane
- **Today:** Palette `invoke` has no match arm. `invoke_pane` toggles `PaneKind::CryptoCapabilities` (closed by default) and does not set status. When open, `draw_provider_panes` calls `ui_crypto_capabilities_pane`, which draws `ui_crypto_capabilities` over `crypto_capabilities`. Empty hits draw "No hits — run Crypto Capabilities analyzer." An address link calls `goto_address_str`.
- **Should:** Toggle the Crypto Capabilities window over stored analyzer hits, including that empty line.
- **Drawn:** both. `draw_provider_panes` → `ui_crypto_capabilities_pane`

### `pane.pane_crypto_constants`

- **Label:** Crypto Constants
- **Owner / home:** crypto / pane
- **Calls:** ui_crypto_constants_pane
- **Today:** Palette `invoke` has no match arm. `invoke_pane` toggles `PaneKind::CryptoConstants` (closed by default) and does not set status. When open, `draw_provider_panes` calls `ui_crypto_constants_pane`. With `crypto_constants_focus_va` set, hits farther than `0x1000` are dropped and the rest are sorted by distance. Empty hits draw "No hits — run Find Crypt analyzer." An address link calls `goto_address_str`.
- **Should:** Toggle the Crypto Constants window, neighborhood-filtered when a focus VA is set, including that empty line.
- **Drawn:** both. `draw_provider_panes` → `ui_crypto_constants_pane`

### `pane.pane_dtpreview`

- **Label:** Data Type Preview
- **Owner / home:** catalog / pane
- **Calls:** ui_data_type_preview
- **Today:** Palette `invoke` has no match arm. `invoke_pane` toggles `PaneKind::DataTypePreview` (closed by default) and does not set status. When open, `draw_provider_panes` calls `ui_data_type_preview`. No program draws "No program loaded." No cursor and no entry draws "No cursor / entry." Otherwise it reads 16 bytes at the cursor or entry. The Type combo stores `data_type_preview_selected` (default `dword`) from `BUILTIN_TYPES`. The grid always calls `preview_all` and does not read that selection.
- **Should:** Toggle the preview window for 16 bytes at the cursor or entry, with the no-program and no-cursor lines. The Type combo is stored and the grid still shows every `preview_all` row.
- **Drawn:** both. `draw_provider_panes` → `ui_data_type_preview`

### `pane.pane_decrypt`

- **Label:** Decrypt
- **Owner / home:** crypto / pane
- **Calls:** ui_decrypt_window
- **Today:** Palette `invoke` has no match arm. `invoke_pane` toggles `PaneKind::Decrypt` (closed by default) and does not set status. When open, `draw_provider_panes` calls `ui_decrypt_window` and applies the returned `DecryptPaneAction` (`set_comment_at`, `add_bookmark`, `goto_address_str`, `open_decrypt_at_len`, `open_decrypt_nearby`, `open_decrypt_at`, `focus_function`). The heading is "Decrypt" / "Bake input and crypto discovery results in one window." The default tab is Bake.
- **Should:** Toggle the Decrypt window and apply those pane actions. Comment failure sets status `comment failed: {e}`. Send to Listing sets `Decrypt input focused in Listing at {va:#x}; output was not written as code.`
- **Drawn:** both. `draw_provider_panes` → `ui_decrypt_window`

### `pane.pane_defined_data`

- **Label:** Defined Data
- **Owner / home:** catalog / pane
- **Calls:** ui_defined_data
- **Today:** Palette `invoke` has no match arm. `invoke_pane` toggles `PaneKind::DefinedData` (closed by default) and does not set status. When open, `draw_provider_panes` calls `ui_defined_data`. No program draws "No program loaded." No strings and no RTTI draws "No defined data (strings/RTTI) available yet — run ASCII Strings / RTTI analyzers." Rows are up to 2000 strings and up to 2000 RTTI classes. An address link calls `goto_address_str`.
- **Should:** Toggle the Defined Data window over those string and RTTI rows, including the two empty lines.
- **Drawn:** both. `draw_provider_panes` → `ui_defined_data`

### `pane.pane_defined_strings`

- **Label:** Defined Strings
- **Owner / home:** catalog / pane
- **Calls:** ui_defined_strings
- **Today:** Palette `invoke` has no match arm. `invoke_pane` toggles `PaneKind::DefinedStrings` (closed by default) and does not set status. When open, `draw_provider_panes` calls `ui_defined_strings`. An empty `strings` list draws "No strings yet — run ASCII Strings analyzer." Otherwise a substring filter and an encoding combo (`all` by default, plus `ascii` and `utf16le`) filter the table. An address link calls `goto_address_str`.
- **Should:** Toggle the Defined Strings window, filtered by substring and encoding, including that empty line.
- **Drawn:** both. `draw_provider_panes` → `ui_defined_strings`

### `pane.pane_disasm_view`

- **Label:** Disassembled View
- **Owner / home:** catalog / pane
- **Calls:** ui_disassembled_view_pane
- **Today:** Palette `invoke` has no match arm. `invoke_pane` toggles `PaneKind::DisassembledView` (closed by default) and does not set status. When open, `draw_provider_panes` calls `ui_disassembled_view_pane`. No program draws "No program loaded." No cursor and no entry draws "No cursor / entry." Otherwise `disassemble_at_opts` at the cursor or entry shows `insn.text()` and the detail pane. A decode error is `ui.colored_label` of `e.to_string()`.
- **Should:** Toggle the disassembly detail at the cursor or entry, with those two empty lines and the decode error text.
- **Drawn:** both. `draw_provider_panes` → `ui_disassembled_view_pane`

### `pane.pane_entropy`

- **Label:** Entropy
- **Owner / home:** catalog / pane
- **Calls:** ui_entropy_pane
- **Today:** Palette `invoke` has no match arm. `invoke_pane` toggles `PaneKind::Entropy` (closed by default) and does not set status. When open, `draw_provider_panes` calls `ui_entropy_pane`. No program draws "No program loaded." Otherwise `entropy_samples(prog, 256)` feeds `render_entropy_strip` and `render_overview_strip`. A strip click calls `goto_address_str`. The caption says green is exec, amber is writable, grey is readonly, cold-blue is low entropy, and warm-red is high entropy.
- **Should:** Toggle the Entropy window and go to a clicked window address, or show "No program loaded."
- **Drawn:** both. `draw_provider_panes` → `ui_entropy_pane`

### `pane.pane_equates`

- **Label:** Equates Table
- **Owner / home:** catalog / pane
- **Calls:** ui_equates_table
- **Today:** Palette `invoke` has no match arm. `invoke_pane` toggles `PaneKind::EquatesTable` (closed by default) and does not set status. When open, `draw_provider_panes` calls `ui_equates_table`. No program draws "No program loaded." No groups draw "No equates — use \"Add equate at cursor\" over a scalar operand." The right column says "Select an equate on the left to see its references." when nothing is selected.
- **Should:** Toggle the equates window over `ProgramEdits` equate groups, including those empty lines.
- **Drawn:** both. `draw_provider_panes` → `ui_equates_table`

### `pane.pane_external_programs`

- **Label:** External Programs
- **Owner / home:** catalog / pane
- **Calls:** ui_external_programs
- **Today:** Palette `invoke` has no match arm. `invoke_pane` toggles `PaneKind::ExternalPrograms` (closed by default) and does not set status. When open, `draw_provider_panes` calls `ui_external_programs`, which lists `imports_exports()`. No program draws "No program loaded." No rows draw "No imports/exports — analyzer did not populate any." Source text is `section` when the name starts with `.`, otherwise `pdb` for imports and `demangle` for exports. An address link calls `goto_address_str`.
- **Should:** Toggle the imports and exports tables from analyzer data, including those empty lines.
- **Drawn:** both. `draw_provider_panes` → `ui_external_programs`

### `pane.pane_fn_call_graph`

- **Label:** Function Call Graph
- **Owner / home:** catalog / pane
- **Calls:** ui_function_call_graph_pane
- **Today:** Palette `invoke` has no match arm. `invoke_pane` toggles `PaneKind::FunctionCallGraph` (closed by default) and does not set status. When open, `draw_provider_panes` calls `ui_function_call_graph_pane`. No program draws "No program loaded." No focused function, no containing function, and no entry draws "No entry point — click a function in Symbol Tree to root the call graph." Caller and callee level sliders run `0..=3` and default to 0 (source only). An empty layout draws "No call references recovered — run analyzers first." A node click calls `focus_function`.
- **Should:** Toggle the call graph for the focused function, containing function, or entry, including those empty lines.
- **Drawn:** both. `draw_provider_panes` → `ui_function_call_graph_pane`

### `pane.pane_fn_call_trees`

- **Label:** Function Call Trees
- **Owner / home:** catalog / pane
- **Calls:** ui_function_call_trees_pane
- **Today:** Palette `invoke` has no match arm. `invoke_pane` toggles `PaneKind::FunctionCallTrees` (closed by default) and does not set status. When open, `draw_provider_panes` calls `ui_function_call_trees_pane`. No program draws "No program loaded." No focused or containing function draws "Cursor is not inside a recovered function." Incoming and outgoing trees are built when both vecs are empty. A header click calls `focus_function`.
- **Should:** Toggle the call-tree window for the current function, including those empty lines.
- **Drawn:** both. `draw_provider_panes` → `ui_function_call_trees_pane`

### `pane.pane_fn_graph`

- **Label:** Function Graph
- **Owner / home:** catalog / pane
- **Calls:** ui_function_graph_pane
- **Today:** Palette `invoke` has no match arm. `invoke_pane` toggles `PaneKind::FunctionGraph` (closed by default) and does not set status. When open, `draw_provider_panes` calls `ui_function_graph_pane`. No program draws "No program loaded." No focused or containing function draws "Cursor is not inside a recovered function." Layout defaults to Hierarchical. `layout_function_graph` uses `STAGE0_MAX_INSNS` (128). An empty CFG draws "No Stage-0 CFG recovered for this VA." A block click calls `goto_address_str`.
- **Should:** Toggle the function CFG for the current function, including those empty lines.
- **Drawn:** both. `draw_provider_panes` → `ui_function_graph_pane`

### `pane.pane_fn_tags`

- **Label:** Function Tags
- **Owner / home:** catalog / pane
- **Calls:** ui_function_tags
- **Today:** Palette `invoke` has no match arm. `invoke_pane` toggles `PaneKind::FunctionTags` (closed by default) and does not set status. When open, `draw_provider_panes` calls `ui_function_tags`. No program draws "No program loaded." The function line uses `focused_function_entry` or `decompile_entry_for_va`, and shows `<no function>` when neither resolves a name. Assigned tags come from `function_tags_for`. An empty assignment draws "No tags — add one from the right pane, or type a new tag."
- **Should:** Toggle the tag window for the current function, including those empty lines.
- **Drawn:** both. `draw_provider_panes` → `ui_function_tags`

### `pane.pane_functions`

- **Label:** Functions
- **Owner / home:** catalog / pane
- **Calls:** ui_functions_window
- **Today:** Palette `invoke` has no match arm. `invoke_pane` toggles `PaneKind::FunctionsWindow` (closed by default) and does not set status. When open, `draw_provider_panes` calls `ui_functions_window`. No program draws "No program loaded." Zero functions draws "No functions — run Function Start Search." A name filter narrows `analysis.functions`. An entry link calls `focus_function`.
- **Should:** Toggle the functions table, including those empty lines.
- **Drawn:** both. `draw_provider_panes` → `ui_functions_window`

### `pane.pane_memory_map`

- **Label:** Memory Map
- **Owner / home:** catalog / pane
- **Calls:** ui_memory_map_pane
- **Today:** Palette `invoke` has no match arm. `invoke_pane` toggles `PaneKind::MemoryMap` (closed by default) and does not set status. When open, `draw_provider_panes` calls `ui_memory_map_pane`. No program draws "No program loaded." and the add form is not drawn. With a program the pane lists `program.blocks` (name edit, start link, end, length, R/W/X toggles, section notes). A start link calls `goto_address_str`.
- **Should:** Toggle the memory-map window over loaded blocks, or show "No program loaded."
- **Drawn:** both. `draw_provider_panes` → `ui_memory_map_pane`

### `pane.pane_python`

- **Label:** Python
- **Owner / home:** catalog / pane
- **Calls:** ui_mcp_repl_pane
- **Today:** Palette `invoke` has no match arm. `invoke_pane` toggles `PaneKind::Python` (closed by default) and does not set status. When open, `draw_provider_panes` calls `ui_mcp_repl_pane`, which calls `render_mcp_repl`. The window title is "Python". The pane heading is "Python (MCP REPL)" with subtitle "MCP REPL · ghidrust mcp stdio (tool_name or tool_name {json})".
- **Should:** Toggle the Python window and show the MCP REPL transcript. The inner heading says "Python (MCP REPL)".
- **Drawn:** both. `draw_provider_panes` → `ui_mcp_repl_pane`

### `pane.pane_recovered_strings`

- **Label:** Recovered Strings
- **Owner / home:** crypto / pane
- **Calls:** ui_recovered_strings_pane
- **Today:** Palette `invoke` has no match arm. `invoke_pane` toggles `PaneKind::RecoveredStrings` (closed by default) and does not set status. When open, `draw_provider_panes` calls `ui_recovered_strings_pane`, which draws `ui_recovered_strings` over `obfuscated_strings`. Empty hits draw "No hits — run Obfuscated Strings analyzer." An address link calls `goto_address_str`.
- **Should:** Toggle the Recovered Strings window over stored hits, including that empty line.
- **Drawn:** both. `draw_provider_panes` → `ui_recovered_strings_pane`

### `pane.pane_register_manager`

- **Label:** Register Manager
- **Owner / home:** catalog / pane
- **Calls:** ui_register_manager_pane
- **Today:** Palette `invoke` has no match arm. `invoke_pane` toggles `PaneKind::RegisterManager` (closed by default) and does not set status. When open, `draw_provider_panes` calls `ui_register_manager_pane`. A debugger session in debug mode refreshes `registers_cache` through `process_thread_context_get`. `register_manager::render` always draws the x86-64 lattice in `X86_64_REGISTERS`. With no live snapshot the pane says "No live debugger registers — attach in debug mode to sync via process_thread_context_get."
- **Should:** Toggle the register window, show the x86-64 lattice, and show live registers only while a debug-mode session can be read. The no-live line is the off state.
- **Drawn:** both. `draw_provider_panes` → `ui_register_manager_pane`

### `pane.pane_relocations`

- **Label:** Relocation Table
- **Owner / home:** catalog / pane
- **Calls:** ui_relocation_table
- **Today:** Palette `invoke` has no match arm. `invoke_pane` toggles `PaneKind::RelocationTable` (closed by default) and does not set status. When open, `draw_provider_panes` calls `ui_relocation_table`. No program draws "No program loaded." `parse_relocations` with no rows draws "No PE base-reloc / ELF RELA entries parsed — showing section metadata." and lists section name, VA, and virtual size. Parsed rows are `{va:#x}  {kind}  {detail}`.
- **Should:** Toggle the relocation window, or the section fallback, including those empty lines.
- **Drawn:** both. `draw_provider_panes` → `ui_relocation_table`

### `pane.pane_script_manager`

- **Label:** Script Manager
- **Owner / home:** catalog / pane
- **Calls:** ui_script_manager_pane
- **Today:** Palette `invoke` has no match arm. `invoke_pane` toggles `PaneKind::ScriptManager` (closed by default) and does not set status. When open, `draw_provider_panes` calls `ui_script_manager_pane`, which calls `render_script_manager` over the built-in non-`net_*` catalog. A run sets status `Script Manager · ran `{name}`` and logs the first 240 characters of the result.
- **Should:** Toggle the Script Manager and list the built-in catalog. Running a row is the Run button.
- **Drawn:** both. `draw_provider_panes` → `ui_script_manager_pane`

### `pane.pane_symbol_refs`

- **Label:** Symbol References
- **Owner / home:** catalog / pane
- **Calls:** ui_symbol_references
- **Today:** Palette `invoke` has no match arm. `invoke_pane` toggles `PaneKind::SymbolReferences` (closed by default) and does not set status. When open, `draw_provider_panes` calls `ui_symbol_references`. No program draws "No program loaded." The target is `symbol_refs_target`, else the listing cursor, else the entry. None of those draws "No target — set cursor or type a VA above." Rows come from `xrefs_to_va`. An address link calls `goto_address_str`.
- **Should:** Toggle the references table for that target, including the no-program and no-target lines.
- **Drawn:** both. `draw_provider_panes` → `ui_symbol_references`

### `pane.pane_symbol_table`

- **Label:** Symbol Table
- **Owner / home:** catalog / pane
- **Calls:** ui_symbol_table
- **Today:** Palette `invoke` has no match arm. `invoke_pane` toggles `PaneKind::SymbolTable` (closed by default) and does not set status. When open, `draw_provider_panes` calls `ui_symbol_table`. No program draws "No program loaded." Rows are `analysis.symbols` plus function entries, filtered by name. An address link calls `goto_address_str`.
- **Should:** Toggle the symbol table, including "No program loaded."
- **Drawn:** both. `draw_provider_panes` → `ui_symbol_table`

### `pane.pane_text_editor`

- **Label:** Text Editor
- **Owner / home:** catalog / pane
- **Calls:** ui_text_editor_pane
- **Today:** Palette `invoke` has no match arm. `invoke_pane` toggles `PaneKind::TextEditor` (closed by default) and does not set status. When open, `draw_provider_panes` calls `ui_text_editor_pane`, which calls `render_text_editor`. No tabs draws "No files open — click Open… or New to start."
- **Should:** Toggle the text editor. File buttons are the New, Open, Save, Save As, and Close Tab rows below.
- **Drawn:** both. `draw_provider_panes` → `ui_text_editor_pane`

### `decrypt.hint.apply_aes`

- **Label:** Apply AES-CBC
- **Owner / home:** crypto / pane
- **Calls:** decrypt hint
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_bake_tab` draws the button only when `algo_hint` is `Some` and the uppercased hint contains `AES`. The click calls `bake_preset("aes_cbc")`, which runs `BakeOp` `AESDecrypt` with `key_hex`, `iv_hex`, and `mode`. The bake message is stored on the pane. A failed bake clears output.
- **Should:** Run AES decrypt from the hint using the key, IV, and mode fields. The button is absent unless the hint mentions AES. Palette activation only sets the status text.
- **Drawn:** both. `ui_bake_tab`

### `decrypt.hint.bake`

- **Label:** Bake from hint
- **Owner / home:** crypto / pane
- **Calls:** decrypt hint
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_bake_tab` draws this button only when `algo_hint` is `Some`. The click calls `bake_preset("hint")`, which uses `suggest_recipe_for_hint` and fills key and IV into AES, RC4, and XOR ops when those fields are non-empty.
- **Should:** Bake the recipe suggested for the current hint. The button is hidden when there is no hint. Palette activation only sets the status text.
- **Drawn:** both. `ui_bake_tab`

### `decrypt.bake.load_va`

- **Label:** Load VA
- **Owner / home:** crypto / pane
- **Calls:** DecryptPaneAction::LoadVa
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_bake_tab` parses `va_input` as hex after stripping one `0x`. Failure sets pane message `VA must be hexadecimal, e.g. 401000`. Success returns `DecryptPaneAction::LoadVa { va, len: va_len }`. `draw_provider_panes` handles that with `open_decrypt_at_len`. Length is a drag value from 1 to `0x10000` and defaults to 256.
- **Should:** Load `va_len` bytes at the typed hex VA into Bake. Bad text shows `VA must be hexadecimal, e.g. 401000`. Palette activation only sets the status text.
- **Drawn:** both. `ui_bake_tab`

### `decrypt.bake.load_file`

- **Label:** Load file
- **Owner / home:** crypto / pane
- **Calls:** decrypt bake load file
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_bake_tab` reads `file_path` with `std::fs::read`. There is no file dialog. Success calls `load_bytes(None, &bytes, None)` and sets `input_source` to `File: {path}`. Failure sets pane message `file read failed: {e}`.
- **Should:** Read the typed path into the Bake input. A missing or unreadable path shows `file read failed: {e}`. Palette activation only sets the status text.
- **Drawn:** both. `ui_bake_tab`

### `decrypt.bake.operation`

- **Label:** Bake operation
- **Owner / home:** crypto / pane
- **Calls:** decrypt bake operation
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_bake_tab` calls `bake_preset` with `selected_preset` (default `magic`). Unknown presets set message `unknown preset {preset}`. `hint` with no `algo_hint` sets message `no algo hint` and returns. Bake failure clears output and keeps `r.message`.
- **Should:** Run the operation selected in the combo. Failure text is the bake message, `unknown preset {preset}`, or `no algo hint`. Palette activation only sets the status text.
- **Drawn:** both. `ui_bake_tab`

### `decrypt.bake.from_hint`

- **Label:** Bake from hint
- **Owner / home:** crypto / pane
- **Calls:** decrypt bake from hint
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_bake_tab` always draws this button next to the operation combo. The click calls `bake_preset("hint")`. With `algo_hint == None` the pane message becomes `no algo hint` and the function returns.
- **Should:** Bake the recipe for the current hint. With no hint the message is `no algo hint`. Palette activation only sets the status text.
- **Drawn:** both. `ui_bake_tab`

### `decrypt.bake.magic`

- **Label:** Magic
- **Owner / home:** crypto / pane
- **Calls:** decrypt bake magic
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_bake_tab` calls `bake_preset("magic")`. An empty crib calls `magic(&input, 3)`. A non-empty crib calls `magic_with_crib(&input, 3, Some(&crib))`. The pane message is `{message} {recipe_applied:?}`.
- **Should:** Run magic, or magic-with-crib when the crib field is non-empty, and show that message. Palette activation only sets the status text.
- **Drawn:** both. `ui_bake_tab`

### `decrypt.bake.xor_brute`

- **Label:** XOR brute
- **Owner / home:** crypto / pane
- **Calls:** decrypt bake xor
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_bake_tab` calls `bake_preset("xor_brute")`, which bakes a single `XORBrute` op. Failure clears output and shows `r.message`.
- **Should:** XOR-brute the current input and show the bake message. Palette activation only sets the status text.
- **Drawn:** both. `ui_bake_tab`

### `decrypt.bake.base64`

- **Label:** Base64
- **Owner / home:** crypto / pane
- **Calls:** decrypt bake base64
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_bake_tab` calls `bake_preset("from_b64")`, which treats the input as text and bakes `FromBase64`. Failure clears output and shows `r.message`.
- **Should:** Base64-decode the input text and show the bake message. Palette activation only sets the status text.
- **Drawn:** both. `ui_bake_tab`

### `decrypt.bake.gunzip`

- **Label:** Gunzip
- **Owner / home:** crypto / pane
- **Calls:** decrypt bake gunzip
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_bake_tab` calls `bake_preset("gunzip")`, which bakes `Gunzip` on the hex-decoded input. Failure clears output and shows `r.message`.
- **Should:** Gunzip the current input and show the bake message. Palette activation only sets the status text.
- **Drawn:** both. `ui_bake_tab`

### `decrypt.bake.apply_comment`

- **Label:** Apply as comment
- **Owner / home:** crypto / pane
- **Calls:** DecryptPaneAction::ApplyComment
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_bake_tab` disables the button unless `source_va` is `Some` and `output` is non-empty. Hover text is "Write bake output as an EOL comment at the source VA". The click returns `ApplyComment` with the first 200 output characters prefixed by `decrypted: `. `draw_provider_panes` calls `set_comment_at(va, CommentKind::Eol, text)`. Failure sets status `comment failed: {e}` (`no program loaded` when that is the error). Success sets status `applied decrypt comment @ {va:#x}`.
- **Should:** Write that EOL comment at the source VA. The button stays disabled with no source VA or empty output. Failure text is `comment failed: {e}`. Palette activation only sets the status text.
- **Drawn:** both. `ui_bake_tab`

### `decrypt.bake.apply_bookmark`

- **Label:** Apply as bookmark
- **Owner / home:** crypto / pane
- **Calls:** DecryptPaneAction::ApplyBookmark
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_bake_tab` disables the button unless `source_va` is `Some` and `output` is non-empty. The click returns `ApplyBookmark` with the first 120 output characters. `draw_provider_panes` calls `add_bookmark(va, BookmarkKind::Analysis, "decrypt", "decrypted: {text}")`, which opens the Bookmarks pane and sets status `Bookmark added at {va:#x} ({kind})`.
- **Should:** Add an Analysis bookmark at the source VA and open Bookmarks. The button stays disabled with no source VA or empty output. Palette activation only sets the status text.
- **Drawn:** both. `ui_bake_tab`

### `decrypt.bake.extract_iocs`

- **Label:** Extract IOCs
- **Owner / home:** crypto / pane
- **Calls:** decrypt extract iocs
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_bake_tab` calls `extract_iocs(&output_bytes)`. An empty list sets pane message `No IOCs found in Bake output.` Otherwise the message is `IOCs: {joined}`.
- **Should:** Scan the bake output bytes for IOCs and show one of those two messages. Palette activation only sets the status text.
- **Drawn:** both. `ui_bake_tab`

### `decrypt.bake.send_listing`

- **Label:** Send to Listing
- **Owner / home:** crypto / pane
- **Calls:** DecryptPaneAction::SendToListing
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_bake_tab` disables the button unless `source_va` is `Some` and `output` is non-empty. Hover text is "Focuses the input VA; output is not written as code." The click returns `SendToListing { va }`. `draw_provider_panes` calls `goto_address_str` and sets status `Decrypt input focused in Listing at {va:#x}; output was not written as code.`
- **Should:** Focus the source VA in the Listing and leave the output unwritten, with that status line. The button stays disabled with no source VA or empty output. Palette activation only sets the status text.
- **Drawn:** both. `ui_bake_tab`

### `decrypt.constants.nearby`

- **Label:** Decrypt nearby…
- **Owner / home:** crypto / pane
- **Calls:** DecryptPaneAction::DecryptNearby
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_crypto_constants` draws one button per hit. In the Decrypt window the click becomes `DecryptPaneAction::DecryptNearby`, and `draw_provider_panes` calls `open_decrypt_nearby`. In `ui_crypto_constants_pane` the click calls `open_decrypt_nearby` directly. That reads 256 bytes from `va.saturating_sub(32)`, sets the input source to `Bytes near crypto result at {va:#x}`, passes the algorithm as the hint, focuses Bake, and opens Decrypt. A missed read loads an empty buffer.
- **Should:** Load the 256-byte window around the hit (starting 32 bytes earlier) into Bake with the algorithm hint. Palette activation only sets the status text.
- **Drawn:** both. `ui_crypto_constants`

### `decrypt.strings.bake_remnant`

- **Label:** Bake remnant…
- **Owner / home:** crypto / pane
- **Calls:** DecryptPaneAction::BakeRemnant
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_recovered_strings` draws one button per hit. In the Decrypt window the click becomes `DecryptPaneAction::BakeRemnant`, and `draw_provider_panes` calls `open_decrypt_at(va, None)`. In `ui_recovered_strings_pane` the click calls `open_decrypt_at(va, None)` directly. That loads 256 bytes, focuses Bake, and opens Decrypt.
- **Should:** Load 256 bytes at the recovered-string VA into Bake. Palette activation only sets the status text.
- **Drawn:** both. `ui_recovered_strings`

### `decrypt.strings.decoder`

- **Label:** Decoder
- **Owner / home:** crypto / pane
- **Calls:** decrypt strings decoder
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_recovered_strings` draws "Decoder" only when `decoder_va` is `Some`; otherwise the cell is blank. In the Decrypt window the click becomes `DecryptPaneAction::FocusFunction`, and `draw_provider_panes` calls `focus_function`. In `ui_recovered_strings_pane` the click calls `focus_function` directly. `focus_function` goes to the VA, sets `focused_function_entry`, refreshes the decompiler, and focuses the Decompiler tab. `goto_address_str` failure sets status `error: {e}` and returns before the decompiler switch. Success sets status `Function {name}`.
- **Should:** Focus the decoder VA in the decompiler. The button is absent when the hit has no decoder VA. Goto failure is `error: {e}`. Palette activation only sets the status text.
- **Drawn:** both. `ui_recovered_strings`

### `decrypt.caps.at_function`

- **Label:** Decrypt at function…
- **Owner / home:** crypto / pane
- **Calls:** DecryptPaneAction::FocusFunction
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_crypto_capabilities` draws the button only when `function_va` is `Some`; otherwise the cell is blank. The click calls `on_decrypt(va, capability)`. In the Decrypt window that becomes `DecryptPaneAction::DecryptNearby`, and the host calls `open_decrypt_nearby`. In `ui_crypto_capabilities_pane` the host calls `open_decrypt_at(va, Some(hint))`. Neither path constructs `DecryptPaneAction::FocusFunction`.
- **Should:** The calls field names `DecryptPaneAction::FocusFunction`. The button loads nearby bytes in the Decrypt window, or 256 bytes at the function VA in the Crypto Capabilities pane, and passes the capability string as the hint. It is hidden when `function_va` is missing. Palette activation only sets the status text.
- **Drawn:** both. `ui_crypto_capabilities`

### `bookmarks.add_cursor`

- **Label:** Add at cursor…
- **Owner / home:** catalog / pane
- **Calls:** ui_bookmarks_pane
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_bookmarks_pane` draws "Add at cursor…". With a listing cursor it sets `bookmark_dialog_kind` to Note, clears the category, sets the description to `bookmark @ {va:#x}`, and sets `show_bookmark_dialog`. With no cursor it sets status `No cursor VA — click a Listing line first` and logs that line.
- **Should:** Open the bookmark dialog for the listing cursor. No cursor shows `No cursor VA — click a Listing line first`. Palette activation only sets the status text.
- **Drawn:** both. `ui_bookmarks_pane`

### `bookmarks.delete`

- **Label:** Delete
- **Owner / home:** catalog / pane
- **Calls:** ui_bookmarks_pane
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_bookmarks_pane` draws a per-row "Delete" after bookmarks exist. The click calls `delete_bookmark` with the unfiltered index. That removes the bookmark and sets status `Bookmark removed at {va:#x} ({kind})`.
- **Should:** Delete that bookmark and show the removed-at status line. The button is absent while the list is empty. Palette activation only sets the status text.
- **Drawn:** both. `ui_bookmarks_pane`

### `memmap.add`

- **Label:** Add
- **Owner / home:** catalog / pane
- **Calls:** ui_memory_map_pane
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_memory_map_pane` draws Add only when a program is loaded. The button stays disabled until name, VA, and size strings are non-empty. The click parses VA and size with `parse_address(...).unwrap_or(0)`. `size == 0` skips the add and writes no status. `size > 0` pushes a `MemoryBlock` whose byte vec is `size.min(0x100_0000)` zeros, using the new-block R/W/X flags, and sets status `Memory Map · added block`.
- **Should:** Append a zero-filled block and show `Memory Map · added block`. The control is missing with no program, disabled while a field is empty, and silent when the size parses as 0. The byte buffer stops at `0x100_0000`. Palette activation only sets the status text.
- **Drawn:** both. `ui_memory_map_pane`

### `memmap.r`

- **Label:** R
- **Owner / home:** catalog / pane
- **Calls:** memory map readable
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_memory_map_pane` has two widgets. The add-row checkbox labeled R binds `memory_map_new_r` (default true) and is copied onto a new block. Each existing block has an unlabeled checkbox under the R column; a change toggles `block.readable`.
- **Should:** Set readable on the new-block form (default on) and toggle readable on an existing block. Palette activation only sets the status text.
- **Drawn:** both. `ui_memory_map_pane`

### `memmap.w`

- **Label:** W
- **Owner / home:** catalog / pane
- **Calls:** memory map writable
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, the add-row checkbox labeled W binds `memory_map_new_w` (default false). Each block row has an unlabeled checkbox under the W column that toggles `block.writable`.
- **Should:** Set writable on the new-block form (default off) and toggle writable on an existing block. Palette activation only sets the status text.
- **Drawn:** both. `ui_memory_map_pane`

### `memmap.x`

- **Label:** X
- **Owner / home:** catalog / pane
- **Calls:** memory map executable
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, the add-row checkbox labeled X binds `memory_map_new_x` (default false). Each block row has an unlabeled checkbox under the X column that toggles `block.executable`.
- **Should:** Set executable on the new-block form (default off) and toggle executable on an existing block. Palette activation only sets the status text.
- **Drawn:** both. `ui_memory_map_pane`

### `memmap.delete`

- **Label:** Delete
- **Owner / home:** catalog / pane
- **Calls:** ui_memory_map_pane
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_memory_map_pane` draws a per-block "Delete". The click removes `program.blocks[i]` when the index is in range. It does not set status.
- **Should:** Remove that memory block. There is no confirmation and no status line. Palette activation only sets the status text.
- **Drawn:** both. `ui_memory_map_pane`

### `symbols.refs`

- **Label:** Refs
- **Owner / home:** catalog / pane
- **Calls:** ui_symbol_table
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_symbol_table` draws a per-row "Refs". Hover text is "Open Symbol References for this VA". The click sets `symbol_refs_target` and opens `PaneKind::SymbolReferences`.
- **Should:** Open Symbol References for that row VA. Palette activation only sets the status text.
- **Drawn:** both. `ui_symbol_table`

### `comments.del`

- **Label:** Del
- **Owner / home:** catalog / pane
- **Calls:** ui_comment_window
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_comment_window` draws "Del" only for EOL, Pre, Post, Plate, and Repeatable rows. Bookmark rows have no Del. The click calls `set_comment_at(va, kind, "")`, which clears the comment and sets status `Cleared {kind} comment at {va:#x}`. The `Result` is ignored. `no program loaded` would return before that status write.
- **Should:** Clear that comment and show the cleared-at status line. Bookmark rows have no button. Palette activation only sets the status text.
- **Drawn:** both. `ui_comment_window`

### `bytes.follow`

- **Label:** Follow cursor
- **Owner / home:** catalog / pane
- **Calls:** ui_bytes_pane
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_bytes_pane` sets `bytes_pane_va = listing_focus_va`. Hover text is "Snap to Listing cursor". A `None` cursor clears the VA; the next frame fills it from the cursor, else the entry, else the first block. Bytes/line defaults to 16. Rows default to 24.
- **Should:** Snap the byte view to the listing cursor. With no cursor the pane falls back to the entry or the first block. Palette activation only sets the status text.
- **Drawn:** both. `ui_bytes_pane`

### `symrefs.use_cursor`

- **Label:** Use cursor
- **Owner / home:** catalog / pane
- **Calls:** ui_symbol_references
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_symbol_references` sets `symbol_refs_target = listing_focus_va`. The table target is that field, else the cursor, else the entry. When all three are missing the pane draws "No target — set cursor or type a VA above."
- **Should:** Point Symbol References at the listing cursor. With no cursor, no stored target, and no entry, the pane shows that no-target line. Palette activation only sets the status text.
- **Drawn:** both. `ui_symbol_references`

### `symrefs.hide_stubs`

- **Label:** Hide resolve stubs
- **Owner / home:** catalog / pane
- **Calls:** ui_symbol_references
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_symbol_references` is a checkbox on `symbol_refs_hide_stubs`, default false. Hover text is "ghidrust_il2cpp::is_resolve_stub_va — hide IL2CPP lazy resolve thunks". When checked, rows are dropped when `classify_at` returns a stub or `is_resolve_stub_va` is true.
- **Should:** Hide IL2CPP resolve stubs in the reference table. Default is off. Palette activation only sets the status text.
- **Drawn:** both. `ui_symbol_references`

### `equates.add_cursor`

- **Label:** Add equate at cursor…
- **Owner / home:** catalog / pane
- **Calls:** ui_equates_table
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_equates_table` sets `equate_dialog_va` to `listing_focus_va` (which may be `None`), operand index 1, clears name and value, and sets `show_equate_dialog`. The button is drawn only after a program is loaded.
- **Should:** Open the Set Equate dialog seeded with the listing cursor and operand 1. A missing cursor still opens the dialog with no VA. Palette activation only sets the status text.
- **Drawn:** both. `ui_equates_table`

### `equates.del`

- **Label:** Del
- **Owner / home:** catalog / pane
- **Calls:** ui_equates_table
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_equates_table` draws "Del" on each reference of the selected equate. The click calls `set_equate(va, op, "", 0)`. An empty name clears the equate and sets status `Cleared equate @ {va:#x} op {op}`. The `Result` is ignored. `no program loaded` returns before that status write.
- **Should:** Clear the equate at that VA and operand and show the cleared-at status line. Palette activation only sets the status text.
- **Drawn:** both. `ui_equates_table`

### `tags.remove`

- **Label:** Remove
- **Owner / home:** catalog / pane
- **Calls:** ui_function_tags
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_function_tags` draws "Remove" beside each tag assigned to the current function. The click calls `remove_function_tag`. Success sets status `Tag '{tag}' removed from fn @ {entry:#x}`. A missing tag returns `fn @ {entry:#x} has no tag '{tag}'`, and the caller drops that `Result`.
- **Should:** Remove the tag from this function and show the removed-from status line. The missing-tag error is discarded. Palette activation only sets the status text.
- **Drawn:** both. `ui_function_tags`

### `tags.add`

- **Label:** Add
- **Owner / home:** catalog / pane
- **Calls:** ui_function_tags
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, this is the "Add" button beside the New field in `ui_function_tags`. An empty name does nothing. With a current function it calls `add_function_tag` and sets status `Tag '{tag}' added to fn @ {entry:#x}`. With no function it calls `create_tag` and sets status `Created tag '{tag}'`. `add_function_tag` and `create_tag` return `empty tag` or `no program loaded` on those failures; the pane drops the `Result` when it calls `create_tag` directly.
- **Should:** Add the typed tag to the current function, or create it in the tag universe when no function is current. Empty input does nothing. `empty tag` and `no program loaded` are the function errors. Palette activation only sets the status text.
- **Drawn:** both. `ui_function_tags`

### `tags.add_to_fn`

- **Label:** Add
- **Owner / home:** catalog / pane
- **Calls:** ui_function_tags add to function
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_function_tags` draws a second "Add" on each All Tags row, and only when a function entry exists. The click calls `add_function_tag(entry, tag)` and sets status `Tag '{tag}' added to fn @ {entry:#x}`. `empty tag` and `no program loaded` are returned by that function; this button is not drawn when the name is empty or when there is no entry.
- **Should:** Assign that existing tag to the current function and show the added-to status line. The row button is hidden when no function is current. Palette activation only sets the status text.
- **Drawn:** both. `ui_function_tags`

### `tags.delete`

- **Label:** Delete
- **Owner / home:** catalog / pane
- **Calls:** ui_function_tags
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_function_tags` draws "Delete" on each All Tags row. The click calls `delete_tag_everywhere`, which removes the tag from every function and from the universe and sets status `Tag '{tag}' deleted from {n} function(s)`. `no program loaded` is returned and the caller drops the `Result`.
- **Should:** Delete the tag everywhere and show that status line. Palette activation only sets the status text.
- **Drawn:** both. `ui_function_tags`

### `checksum.whole`

- **Label:** Whole image
- **Owner / home:** catalog / pane
- **Calls:** ChecksumMode::WholeImage
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_checksum_generator` calls `compute_checksums(ChecksumMode::WholeImage)` and drops the `Result`. That concatenates every block's bytes. No program returns `no program loaded` before any status write, so the click changes nothing visible. Success sets status `Checksum: crc32={:#010x} adler32={:#010x} len={}` and fills the result grid.
- **Should:** Checksum the concatenated block bytes and show that status line plus the grid. With no program the error is discarded and the pane stays on "No checksum computed yet — click Whole image or a block above." Palette activation only sets the status text.
- **Drawn:** both. `ui_checksum_generator`

### `checksum.block`

- **Label:** (block name)
- **Owner / home:** catalog / pane
- **Calls:** ChecksumMode::Section
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label `(block name)`. On screen, `ui_checksum_generator` draws one small button per `program.blocks` name. The click calls `compute_checksums(ChecksumMode::Section(name))` and drops the `Result`. A missing name returns `no block named {name}` before any status write. Success uses the same checksum status line and grid, with target `Block {name}`.
- **Should:** Checksum that block and show the report. The visible label is the block name. A missing block returns `no block named {name}` and the caller discards it. Palette activation only sets the status text to `(block name)`.
- **Drawn:** both. `ui_checksum_generator`

### `graph.fit`

- **Label:** Fit
- **Owner / home:** catalog / pane
- **Calls:** fn graph fit
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_function_graph_pane` draws Fit. Hover text is "Reset zoom to 1.0". The click sets `graph_state.fn_graph_zoom = 1.0`. The graph height is `400.0 * zoom`. The zoom slider is clamped to `0.5..=2.0`.
- **Should:** Set the function-graph zoom to 1.0. The label says Fit; the handler assigns 1.0 and does not measure the window. Palette activation only sets the status text.
- **Drawn:** both. `ui_function_graph_pane`

### `graph.layout_hierarchical`

- **Label:** Hierarchical
- **Owner / home:** catalog / pane
- **Calls:** FunctionGraphLayout::Hierarchical
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_function_graph_pane` lists Hierarchical in the Layout combo. It is the default (`FunctionGraphLayout` default). Choosing it sets `graph_state.fn_graph_layout` and `layout_function_graph` calls `layout_hierarchical`.
- **Should:** Lay the function graph out hierarchically. That is the default. Palette activation only sets the status text.
- **Drawn:** both. `ui_function_graph_pane`

### `graph.layout_grid`

- **Label:** Grid
- **Owner / home:** catalog / pane
- **Calls:** FunctionGraphLayout::Grid
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, the same Layout combo sets `FunctionGraphLayout::Grid`. `layout_function_graph` then calls `layout_grid` (one row per block, address order).
- **Should:** Lay the function graph out as a grid. Palette activation only sets the status text.
- **Drawn:** both. `ui_function_graph_pane`

### `callgraph.reset`

- **Label:** Reset
- **Owner / home:** catalog / pane
- **Calls:** call graph reset
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_function_call_graph_pane` sets `call_graph_levels_in` and `call_graph_levels_out` to 1. The struct default for both fields is 0, which the comment calls source only. The sliders clamp to `0..=3`.
- **Should:** Set caller and callee expansion to 1. Fresh state is 0, so Reset does not return to the default. Palette activation only sets the status text.
- **Drawn:** both. `ui_function_call_graph_pane`

### `calltrees.refresh`

- **Label:** Refresh
- **Owner / home:** catalog / pane
- **Calls:** ui_function_call_trees_pane
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_function_call_trees_pane` clears `call_tree_incoming` and `call_tree_outgoing`. The same function then sees both empty and rebuilds them with `build_incoming_tree` and `build_outgoing_tree`. If Hide thunks is checked, the new top level drops nodes with `is_thunk`.
- **Should:** Rebuild the incoming and outgoing trees, applying the thunk filter to the new top level. Palette activation only sets the status text.
- **Drawn:** both. `ui_function_call_trees_pane`

### `calltrees.hide_thunks`

- **Label:** Hide thunks
- **Owner / home:** catalog / pane
- **Calls:** call_tree_hide_thunks
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_function_call_trees_pane` is a checkbox on `graph_state.call_tree_hide_thunks`, default false. The top-level filter runs when the trees are rebuilt from empty. `expand_tree_node` drops thunk children when the flag is set, and it returns immediately once `children_loaded` is true.
- **Should:** Hide thunks in the call trees. Default is off. A tree that is already built keeps its current top level and already-loaded children until Refresh. Palette activation only sets the status text.
- **Drawn:** both. `ui_function_call_trees_pane`

### `calltrees.refs_only`

- **Label:** References only
- **Owner / home:** catalog / pane
- **Calls:** call_tree_refs_only
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_function_call_trees_pane` is a checkbox on `graph_state.call_tree_refs_only`, default false. When checked, the incoming column adds "Data refs to source" from `data_xrefs_to` (xrefs whose kind is not `call`, `jmp`, or `cond_jmp`). A data-ref link calls `focus_function`. The incoming and outgoing call trees stay on screen.
- **Should:** The label and the `GraphPaneState` comment say references only, with no call edges. The checkbox adds a data-ref list and still draws the call trees. Default is off. Palette activation only sets the status text.
- **Drawn:** both. `ui_function_call_trees_pane`

### `script.run`

- **Label:** Run
- **Owner / home:** catalog / pane
- **Calls:** script manager run
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `render_script_manager` draws Run on each filtered catalog row. The click calls `run_catalog_tool(name)`, which is `invoke_tool(name, {})`. A `net_*` name returns `refusing `{tool}` — network tools are not wired in Script Manager / MCP REPL`. CLI and MCP both failing returns `CLI failed ({e}); MCP failed ({m})`. The pane shows the result text. The host sets status `Script Manager · ran `{name}`` and logs a 240-character preview.
- **Should:** Run that catalog tool with empty arguments and show the result, including the `net_*` refusal and the CLI/MCP failure line. Palette activation only sets the status text.
- **Drawn:** both. `render_script_manager`

### `text.new`

- **Label:** New
- **Owner / home:** catalog / pane
- **Calls:** text editor new
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `render_text_editor` returns `TextEditorRequest::NewUntitled`, and `ui_text_editor_pane` calls `open_untitled`. That appends a tab titled `Untitled-{n}` with an empty body and selects it.
- **Should:** Open a new untitled tab named `Untitled-{n}`. Palette activation only sets the status text.
- **Drawn:** both. `render_text_editor`

### `text.open`

- **Label:** Open…
- **Owner / home:** catalog / pane
- **Calls:** text editor open
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_text_editor_pane` handles `TextEditorRequest::OpenFile` with a file dialog filtered to Scripts (`py`, `rs`, `txt`, `md`, `json`, `toml`) and All. Cancel does nothing. `open_file` reads the file as text and adds a tab. Failure sets status `open error: {e}` and logs it.
- **Should:** Pick a text file and open it as a tab. Cancel is silent. Read failure is `open error: {e}`. Palette activation only sets the status text.
- **Drawn:** both. `render_text_editor`

### `text.save`

- **Label:** Save
- **Owner / home:** catalog / pane
- **Calls:** text editor save
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_text_editor_pane` calls `save_active`. No tabs returns `Ok(())` and writes nothing. A tab with no path returns `no path — use Save As…`, and the host sets status `save error: {e}`. A path is written with `std::fs::write` and `dirty` is cleared. Other IO errors use the same `save error: {e}` status.
- **Should:** Write the active tab to its path and clear the dirty flag. No tab is a silent no-op. No path shows `save error: no path — use Save As…`. Palette activation only sets the status text.
- **Drawn:** both. `render_text_editor`

### `text.save_as`

- **Label:** Save As…
- **Owner / home:** catalog / pane
- **Calls:** text editor save as
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_text_editor_pane` handles `TextEditorRequest::SaveAs` with `rfd` `save_file`. Cancel does nothing. No active tab makes `save_active_as` return `Ok(())`. Otherwise it writes the body, sets the tab path and title, and clears `dirty`. IO failure sets status `save error: {e}`.
- **Should:** Write the active tab to a chosen path. Cancel is silent. No tab is a silent no-op. IO failure is `save error: {e}`. Palette activation only sets the status text.
- **Drawn:** both. `render_text_editor`

### `text.close`

- **Label:** Close Tab
- **Owner / home:** catalog / pane
- **Calls:** text editor close
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `ui_text_editor_pane` calls `close_active`. An empty tab list returns immediately. Otherwise it removes the active tab and steps the index back. There is no dirty prompt.
- **Should:** Close the active tab, including a dirty tab, with no confirm. An empty editor does nothing. Palette activation only sets the status text.
- **Drawn:** both. `render_text_editor`

### `repl.run`

- **Label:** Run
- **Owner / home:** catalog / pane
- **Calls:** mcp repl run
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `render_mcp_repl` runs `MacropadReplState::submit` from the Run button or Enter in the input. An empty line returns before the transcript changes. A non-empty line appends the prompt and the result of `invoke_tool_with_session`. Parse failures include `missing tool name before JSON arguments`, `invalid tool JSON arguments: {e}`, `tool arguments must be a JSON object`, and `missing tool name`. A `net_*` tool returns `refusing `{tool}` — network tools are not wired in Script Manager / MCP REPL`. Session start failure is `MCP session start failed ({e}); oneshot: {oneshot}`.
- **Should:** Send the input line to the MCP REPL and append the reply, including those parse, `net_*`, and session-start strings. An empty line does nothing. Palette activation only sets the status text.
- **Drawn:** both. `render_mcp_repl`

### `reg.clear_filter`

- **Label:** Clear filter
- **Owner / home:** catalog / pane
- **Calls:** register filter
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `register_manager::render` clears `RegisterManagerState.filter`.
- **Should:** Clear the register-name filter. Palette activation only sets the status text.
- **Drawn:** both. `register_manager::render`

### `reg.set_value`

- **Label:** Set Value
- **Owner / home:** catalog / pane
- **Calls:** register set value
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `register_manager::render` disables Set Value until a register is selected and start, end, and value are non-empty. The click parses start and end with `parse_hex` (optional `0x`). It pushes a `RegisterValueRow` only when both parse and end is greater than start. A bad hex string or `end <= start` does nothing and writes no message. The button does not call `persist_register`.
- **Should:** Store a register value for a VA range. The button is disabled until all four inputs exist. Bad hex or a range that does not increase is a silent no-op, and the value stays in `RegisterManagerState.values`. Palette activation only sets the status text.
- **Drawn:** both. `register_manager::render`

### `reg.clear`

- **Label:** Clear
- **Owner / home:** catalog / pane
- **Calls:** register clear
- **Today:** Palette `invoke` has no match arm. This id is not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so the `other` arm sets `app.status` to the ledger label. On screen, `register_manager::render` draws Clear on each user-set value row and removes that row from `state.values`. It does not change a live debugger register and does not set status. The button is absent while `state.values` is empty ("No user-set register values.").
- **Should:** Remove that local register-value row. It does not clear a live register. Palette activation only sets the status text.
- **Drawn:** both. `register_manager::render`

## On screen, missing from the ledger

Fixed chrome labels drawn in the catalog and crypto panes, the Bake combos, and the decompiler stage combo. Address links, register names, script names, and memory-block names are row data and are not listed. `Reverse` and `All` are ledger labels, so those strings are omitted here.

### MISSING `XOR key`
- Operation combo in `ui_bake_tab`. Sets `selected_preset` to `xor_key`. Bake runs when Bake operation is clicked.

### MISSING `Hex text`
- Operation combo in `ui_bake_tab`. Preset value `from_hex`.

### MISSING `Base64 → UTF-16LE`
- Operation combo in `ui_bake_tab`. Preset value `b64_utf16`.

### MISSING `Base64 → Gunzip`
- Operation combo in `ui_bake_tab`. Preset value `b64_gunzip`.

### MISSING `Inflate`
- Operation combo in `ui_bake_tab`. Preset value `inflate`.

### MISSING `Charcode`
- Operation combo in `ui_bake_tab`. Preset value `charcode`.

### MISSING `URL decode`
- Operation combo in `ui_bake_tab`. Preset value `url`.

### MISSING `HTML entities`
- Operation combo in `ui_bake_tab`. Preset value `html`.

### MISSING `ROT13`
- Operation combo in `ui_bake_tab`. Preset value `rot13`.

### MISSING `UTF-16LE`
- Operation combo in `ui_bake_tab`. Preset value `utf16`.

### MISSING `RC4`
- Operation combo in `ui_bake_tab`. Preset value `rc4`.

### MISSING `AES`
- Operation combo in `ui_bake_tab`. Preset value `aes_cbc`.

### MISSING `DES`
- Operation combo in `ui_bake_tab`. Preset value `des`.

### MISSING `Triple-DES`
- Operation combo in `ui_bake_tab`. Preset value `triple_des`.

### MISSING `Blowfish`
- Operation combo in `ui_bake_tab`. Preset value `blowfish`.

### MISSING `ChaCha20`
- Operation combo in `ui_bake_tab`. Preset value `chacha`.

### MISSING `cbc`
- Mode combo in `ui_bake_tab`. Default mode is `cbc`.

### MISSING `ecb`
- Mode combo in `ui_bake_tab`.

### MISSING `ctr`
- Mode combo in `ui_bake_tab`.

### MISSING `cfb`
- Mode combo in `ui_bake_tab`.

### MISSING `ofb`
- Mode combo in `ui_bake_tab`.

### MISSING `gcm`
- Mode combo in `ui_bake_tab`.

### MISSING `all`
- Encoding combo in `ui_defined_strings`. Default is `all`.

### MISSING `ascii`
- Encoding combo in `ui_defined_strings`.

### MISSING `utf16le`
- Encoding combo in `ui_defined_strings`.

### MISSING `8`
- Bytes/line combo in `ui_bytes_pane`.

### MISSING `12`
- Bytes/line combo in `ui_bytes_pane`.

### MISSING `16`
- Bytes/line combo in `ui_bytes_pane` (default) and Rows combo.

### MISSING `24`
- Bytes/line combo and Rows combo in `ui_bytes_pane`. Rows default is 24.

### MISSING `32`
- Bytes/line combo and Rows combo in `ui_bytes_pane`.

### MISSING `48`
- Rows combo in `ui_bytes_pane`.

### MISSING `64`
- Rows combo in `ui_bytes_pane`.

### MISSING `Live (debugger)`
- Collapsing header in `register_manager::render`, default open, drawn only when a live register snapshot exists.

### MISSING `General purpose`
- Register-kind collapsing header in `register_manager::render`. Default open.

### MISSING `Vector (XMM / YMM / ZMM)`
- Register-kind collapsing header in `register_manager::render`. Default closed.

### MISSING `Segment`
- Register-kind collapsing header in `register_manager::render`. Default closed.

### MISSING `Control / debug`
- Register-kind collapsing header in `register_manager::render`. Default closed.

### MISSING `Flags`
- Register-kind collapsing header in `register_manager::render`. Default open.

### MISSING `Instruction pointer`
- Register-kind collapsing header in `register_manager::render`. Default open.

### MISSING `Context`
- Register-kind collapsing header in `register_manager::render`. Default closed.

### MISSING `Stage-0 (CFG → goto)`
- Stage combo in `ui_decompiler_pane`.

### MISSING `Stage-0.5 (IR-informed)`
- Stage combo in `ui_decompiler_pane`.

### MISSING `Stage-1 (SSA + structure + types)`
- Stage combo in `ui_decompiler_pane`.

### MISSING `void`
- Type combo in `ui_data_type_preview`. The preview grid calls `preview_all` and does not use the selection.

### MISSING `bool`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `byte`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `sbyte`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `word`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `sword`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `dword`
- Type combo in `ui_data_type_preview`. Default selection. The preview grid does not use it.

### MISSING `sdword`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `qword`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `sqword`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `int8_t`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `uint8_t`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `int16_t`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `uint16_t`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `int32_t`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `uint32_t`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `int64_t`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `uint64_t`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `char`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `uchar`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `wchar_t`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `wchar16`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `wchar32`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `short`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `ushort`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `int`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `uint`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `long`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `ulong`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `longlong`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `ulonglong`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `float`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `double`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `longdouble`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `pointer`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `pointer32`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `pointer64`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `undefined`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `undefined1`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `undefined2`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `undefined4`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `undefined8`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `string`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `unicode`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `TerminatedCString`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### MISSING `TerminatedUnicode`
- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

## Specialty

IL2CPP, Unity, install inventory, file-system browser, and analysis-artifact panes. They are tool windows, not a rail destination.

### `analysis.gpu_decompile`

- **Label:** GPU Decompile…
- **Owner / home:** specialty / dialog
- **Calls:** show_gpu_decompile_dialog
- **Today:** `invoke` calls `open_gpu_decompile`. If `addr_input` is empty and a program is loaded, it fills the address from `listing_focus_va` or `prog.entry`. If `max_bytes_input` is empty it sets `"256"`. Then `show_gpu_decompile_dialog = true`. `draw_shell_dialogs` draws the "GPU Decompile" window. No failure text on open.
- **Should:** Open the GPU decompile dialog with the focus-or-entry address and a default max of 256 bytes when those fields are empty.
- **Drawn:** palette-only. `draw_command_palette` (Analysis). The window body is `dialogs.gpu.resolve` / `dialogs.gpu.close`.

### `pane.pane_il2cpp_metadata`

- **Label:** IL2CPP Metadata
- **Owner / home:** specialty / pane
- **Calls:** ui_il2cpp_metadata
- **Today:** No named `invoke` arm. The `other` arm calls `invoke_pane`, which matches `pane.{PaneKind::egui_id()}` for `PaneKind::Il2cppMetadata` (`pane_il2cpp_metadata`) and toggles `pane_open` through `toggle_pane`. It does not set `app.status`. Every pane starts closed. When open, `draw_provider_panes` shows a window titled "IL2CPP Metadata" and calls `ui_il2cpp_metadata`. The title-bar close sets `pane_open` false.
- **Should:** Toggle the IL2CPP Metadata window. No privilege or disabled text on the toggle.
- **Drawn:** both. On screen: `draw_provider_panes` → `ui_il2cpp_metadata`. Palette: `draw_command_palette` (Reverse).

### `pane.pane_il2cpp_methods`

- **Label:** IL2CPP Methods
- **Owner / home:** specialty / pane
- **Calls:** ui_il2cpp_methods
- **Today:** No named `invoke` arm. `other` → `invoke_pane` toggles `PaneKind::Il2cppMethods` (`pane_il2cpp_methods`) and does not set status. The pane starts closed. When open, `draw_provider_panes` passes `self.program` into `ui_il2cpp_methods`.
- **Should:** Toggle the IL2CPP Methods window.
- **Drawn:** both. On screen: `draw_provider_panes` → `ui_il2cpp_methods`. Palette: `draw_command_palette` (Reverse).

### `pane.pane_il2cpp_icalls`

- **Label:** IL2CPP ICalls
- **Owner / home:** specialty / pane
- **Calls:** ui_il2cpp_icalls
- **Today:** No named `invoke` arm. `other` → `invoke_pane` toggles `PaneKind::Il2cppIcalls` (`pane_il2cpp_icalls`) and does not set status. The pane starts closed. When open, `draw_provider_panes` passes `self.program` into `ui_il2cpp_icalls`.
- **Should:** Toggle the IL2CPP ICalls window.
- **Drawn:** both. On screen: `draw_provider_panes` → `ui_il2cpp_icalls`. Palette: `draw_command_palette` (Reverse).

### `pane.pane_il2cpp_touch_map`

- **Label:** IL2CPP Touch Map
- **Owner / home:** specialty / pane
- **Calls:** ui_il2cpp_touch_map
- **Today:** No named `invoke` arm. `other` → `invoke_pane` toggles `PaneKind::Il2cppTouchMap` (`pane_il2cpp_touch_map`) and does not set status. The pane starts closed. When open, `draw_provider_panes` passes `self.program` into `ui_il2cpp_touch_map`.
- **Should:** Toggle the IL2CPP Touch Map window.
- **Drawn:** both. On screen: `draw_provider_panes` → `ui_il2cpp_touch_map`. Palette: `draw_command_palette` (Reverse).

### `pane.pane_il2cpp_stubs`

- **Label:** IL2CPP Stubs
- **Owner / home:** specialty / pane
- **Calls:** ui_il2cpp_stubs
- **Today:** No named `invoke` arm. `other` → `invoke_pane` toggles `PaneKind::Il2cppStubs` (`pane_il2cpp_stubs`) and does not set status. The pane starts closed. When open, `draw_provider_panes` passes `self.program` into `ui_il2cpp_stubs`.
- **Should:** Toggle the IL2CPP Stubs window.
- **Drawn:** both. On screen: `draw_provider_panes` → `ui_il2cpp_stubs`. Palette: `draw_command_palette` (Reverse).

### `pane.pane_unity_inventory`

- **Label:** Unity Inventory
- **Owner / home:** specialty / pane
- **Calls:** ui_unity_inventory
- **Today:** No named `invoke` arm. `other` → `invoke_pane` toggles `PaneKind::UnityInventory` (`pane_unity_inventory`) and does not set status. The pane starts closed. When open, `draw_provider_panes` calls `ui_unity_inventory`.
- **Should:** Toggle the Unity Inventory window.
- **Drawn:** both. On screen: `draw_provider_panes` → `ui_unity_inventory`. Palette: `draw_command_palette` (Reverse).

### `pane.pane_install_inventory`

- **Label:** Install Inventory
- **Owner / home:** specialty / pane
- **Calls:** ui_install_inventory
- **Today:** No named `invoke` arm. `other` → `invoke_pane` toggles `PaneKind::InstallInventory` (`pane_install_inventory`) and does not set status. The pane starts closed. When open, `draw_provider_panes` calls `ui_install_inventory`.
- **Should:** Toggle the Install Inventory window.
- **Drawn:** both. On screen: `draw_provider_panes` → `ui_install_inventory`. Palette: `draw_command_palette` (Reverse).

### `pane.pane_fs_browser`

- **Label:** File System Browser
- **Owner / home:** specialty / pane
- **Calls:** ui_file_system_browser
- **Today:** No named `invoke` arm. `other` → `invoke_pane` toggles `PaneKind::FileSystemBrowser` (`pane_fs_browser`) and does not set status. The pane starts closed. When open, `draw_provider_panes` calls `ui_file_system_browser`.
- **Should:** Toggle the File System Browser window.
- **Drawn:** both. On screen: `draw_provider_panes` → `ui_file_system_browser`. Palette: `draw_command_palette` (Reverse).

### `pane.pane_analysis_artifacts`

- **Label:** Analysis Artifacts
- **Owner / home:** specialty / pane
- **Calls:** ui_analysis_artifacts
- **Today:** No named `invoke` arm. `other` → `invoke_pane` toggles `PaneKind::AnalysisArtifacts` (`pane_analysis_artifacts`) and does not set status. The pane starts closed. When open, `draw_provider_panes` calls `ui_analysis_artifacts`.
- **Should:** Toggle the Analysis Artifacts window.
- **Drawn:** both. On screen: `draw_provider_panes` → `ui_analysis_artifacts`. Palette: `draw_command_palette` (Reverse).

### `il2cpp.meta.browse`

- **Label:** Browse…
- **Owner / home:** specialty / pane
- **Calls:** ui_il2cpp_metadata browse metadata
- **Today:** No named `invoke` arm. Not `pane.*`, `dbg.tab.*`, or `net.tab.*`, so `invoke_pane` / `invoke_debug_tab` / `invoke_net_tab` do not handle it. The `other` arm sets `app.status` to the ledger label `Browse…`. On screen, `ui_il2cpp_metadata` draws `button("Browse…")` beside the Path field. Click opens `rfd` titled "Select global-metadata.dat" and, if a file is chosen, stores the path in `path_input`. Cancel leaves the field unchanged.
- **Should:** Pick a `global-metadata.dat` path into the metadata pane. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_il2cpp_metadata`. Palette: `draw_command_palette` (Reverse).

### `il2cpp.meta.load`

- **Label:** Load
- **Owner / home:** specialty / pane
- **Calls:** ui_il2cpp_metadata load
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Load`. On screen, `ui_il2cpp_metadata` draws Load as `add_enabled` only when `path_input` is non-empty. Click calls `Il2CppMetadata::load_path`. Success stores `loaded`. Failure sets `loaded = None` and `error` to `e.to_string()`, shown by `err_label`. Empty path leaves the button disabled. Before a successful load the pane shows "Load a global-metadata.dat to inspect types / methods / images / string heap."
- **Should:** Parse the path as IL2CPP metadata and show the error string from `load_path` on failure. The button is disabled while the path is empty. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_il2cpp_metadata`. Palette: `draw_command_palette` (Reverse).

### `il2cpp.methods.use_loaded`

- **Label:** Use currently loaded program as the binary
- **Owner / home:** specialty / pane
- **Calls:** ui_il2cpp_methods
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to this label. On screen, `ui_il2cpp_methods` draws that checkbox on `use_loaded_program`. `new_default` sets it true. While binary path, metadata path, and `map` are all empty, the function replaces the whole state with `new_default()` at the start of every frame, so an uncheck does not stick until a path is filled or a map exists. When checked, a loaded program shows `Binary: {name} (loaded)`; otherwise the muted line is "No program loaded — open a binary first or untick this box." The binary Browse row is hidden while the box is checked.
- **Should:** Use the open program as the IL2CPP binary, default on, and say when none is loaded. Palette activation only sets status text. Gap: with empty paths the checkbox is forced back on every frame.
- **Drawn:** both. On screen: `ui_il2cpp_methods`. Palette: `draw_command_palette` (Reverse).

### `il2cpp.methods.browse_binary`

- **Label:** Browse…
- **Owner / home:** specialty / pane
- **Calls:** ui_il2cpp_methods binary
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Browse…`. On screen, `ui_il2cpp_methods` draws `button("Browse…")` on the Binary row only when `use_loaded_program` is false. Click opens `rfd` titled "Select binary" and writes the path into `binary_path_input`. While the reset at the top of `ui_il2cpp_methods` still fires, this row is not drawn.
- **Should:** Pick a binary path when the loaded-program box is off. Palette activation only sets status text. The row is hidden while that box is on.
- **Drawn:** both. On screen: `ui_il2cpp_methods` (hidden while "use loaded" is checked). Palette: `draw_command_palette` (Reverse).

### `il2cpp.methods.browse_metadata`

- **Label:** Browse…
- **Owner / home:** specialty / pane
- **Calls:** ui_il2cpp_methods metadata
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Browse…`. On screen, `ui_il2cpp_methods` always draws this `button("Browse…")` on the Metadata row. Click opens `rfd` titled "Select global-metadata.dat" and writes `meta_path_input`. Filling that path also stops the empty-state reset.
- **Should:** Pick `global-metadata.dat` for method correlation. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_il2cpp_methods`. Palette: `draw_command_palette` (Reverse).

### `il2cpp.methods.correlate`

- **Label:** Correlate
- **Owner / home:** specialty / pane
- **Calls:** ui_il2cpp_methods
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Correlate`. On screen, `ui_il2cpp_methods` enables the button only when metadata path is non-empty and (use-loaded is on or the binary path is non-empty). Click clears `error` and `map`, then `Il2CppMetadata::load_path`. Metadata failure sets `error` to `metadata: {e}`. If not using the loaded program, `ghidrust_core::load_path` failure sets `binary: {e}`. If no program is available it sets `no program available — load a binary first`. Otherwise `correlate` fills `map` or sets `error` to `e.to_string()`.
- **Should:** Correlate the binary with metadata and show those error strings. Disabled until a metadata path is set and a binary source exists. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_il2cpp_methods`. Palette: `draw_command_palette` (Reverse).

### `il2cpp.icalls.use_loaded`

- **Label:** Use currently loaded program as the binary
- **Owner / home:** specialty / pane
- **Calls:** ui_il2cpp_icalls
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to this label. On screen, `ui_il2cpp_icalls` draws the checkbox on `use_loaded_program`. `new_default` sets it true. While `binary_path_input` is empty and `report` is `None`, every frame replaces the whole state with `new_default()`, which forces the box back on and clears `error`. There is no other path field while the box is on, so the box cannot stay off before a report exists. When checked, a loaded program shows `Binary: {name} (loaded)`; otherwise the muted line is "No program loaded."
- **Should:** Use the open program as the engine binary, default on. Palette activation only sets status text. Gap: before the first report, unchecking is overwritten on the next frame.
- **Drawn:** both. On screen: `ui_il2cpp_icalls`. Palette: `draw_command_palette` (Reverse).

### `il2cpp.icalls.browse`

- **Label:** Browse…
- **Owner / home:** specialty / pane
- **Calls:** ui_il2cpp_icalls
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Browse…`. On screen, `ui_il2cpp_icalls` draws `button("Browse…")` only when `use_loaded_program` is false, opening `rfd` titled "Select engine binary" into `binary_path_input`. The empty-state reset keeps `use_loaded_program` true until `report` is `Some`, so this button is not drawn on a fresh pane.
- **Should:** Pick an engine binary when the loaded-program box is off. Palette activation only sets status text. The button stays hidden until a report already exists and the box can remain off.
- **Drawn:** both. On screen: `ui_il2cpp_icalls` (hidden while the reset forces "use loaded"). Palette: `draw_command_palette` (Reverse).

### `il2cpp.icalls.resolve`

- **Label:** Resolve ICalls
- **Owner / home:** specialty / pane
- **Calls:** ui_il2cpp_icalls
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Resolve ICalls`. On screen, the button is enabled when use-loaded is on or the binary path is non-empty. Click clears `error` and `report`. Use-loaded with no program sets `no program loaded` and returns. Otherwise `resolve_icalls_via_owned` (`ghidrust_il2cpp::icall::resolve_icalls`) or `resolve_icalls_path` fills `report` or sets `error` to the error string. A failure with an empty binary path is wiped on the next frame by the `new_default()` reset, so `no program loaded` is only visible for that frame.
- **Should:** Resolve icall name/fn tables and keep the error text. Disabled only when use-loaded is off and the binary path is empty. Palette activation only sets status text. Gap: the no-program error does not survive the next frame.
- **Drawn:** both. On screen: `ui_il2cpp_icalls`. Palette: `draw_command_palette` (Reverse).

### `il2cpp.touch.browse_metadata`

- **Label:** Browse…
- **Owner / home:** specialty / pane
- **Calls:** ui_il2cpp_touch_map metadata
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Browse…`. On screen, `ui_il2cpp_touch_map` always draws this `button("Browse…")` on the Metadata row. Click opens `rfd` titled "Select global-metadata.dat" into `meta_path_input`. A non-empty metadata path stops the empty-state reset.
- **Should:** Pick `global-metadata.dat` for the touch map. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_il2cpp_touch_map`. Palette: `draw_command_palette` (Reverse).

### `il2cpp.touch.use_loaded`

- **Label:** Correlate RVA against currently loaded program (optional)
- **Owner / home:** specialty / pane
- **Calls:** ui_il2cpp_touch_map
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to this label. On screen, `ui_il2cpp_touch_map` draws that checkbox on `use_loaded_program`. `new_default` sets it true. While metadata path, `report`, and `filter` are all empty, every frame replaces state with `new_default()`, so an uncheck does not stick and a typed binary path is wiped. When checked and a program is loaded, it shows `Binary: {name} (loaded)`. The Binary row is hidden while the box is checked. Build still runs with `prog_ref = None` if the box is on and no program is loaded.
- **Should:** Optionally attach RVAs from the open program. Default on. Palette activation only sets status text. Gap: the box is forced on until a metadata path, filter, or report exists.
- **Drawn:** both. On screen: `ui_il2cpp_touch_map`. Palette: `draw_command_palette` (Reverse).

### `il2cpp.touch.browse_binary`

- **Label:** Browse…
- **Owner / home:** specialty / pane
- **Calls:** ui_il2cpp_touch_map binary
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Browse…`. On screen, `ui_il2cpp_touch_map` draws `button("Browse…")` on the Binary row only when `use_loaded_program` is false. Click opens `rfd` titled "Select binary" into `binary_path_input`. The row is absent while the empty-state reset keeps the checkbox on.
- **Should:** Pick an optional binary for RVA correlation. Palette activation only sets status text. Hidden while "use loaded" is checked.
- **Drawn:** both. On screen: `ui_il2cpp_touch_map` (hidden while "use loaded" is checked). Palette: `draw_command_palette` (Reverse).

### `il2cpp.touch.build`

- **Label:** Build touch map
- **Owner / home:** specialty / pane
- **Calls:** ui_il2cpp_touch_map
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Build touch map`. On screen, the button is enabled only when both metadata path and filter are non-empty. Click clears `error` and `report`. If use-loaded is off and the binary path is non-empty, `load_path` failure sets `binary: {e}` and returns. Then `touch_map(Some(meta), None, filter, prog_ref)` stores the report or sets `error` to `e.to_string()`. Use-loaded with no program still calls `touch_map` with `prog_ref = None`.
- **Should:** Build the touch map from metadata plus the filter, with an optional program for RVAs. Disabled until both metadata path and filter are filled. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_il2cpp_touch_map`. Palette: `draw_command_palette` (Reverse).

### `il2cpp.stubs.use_loaded`

- **Label:** Use currently loaded program as the binary
- **Owner / home:** specialty / pane
- **Calls:** ui_il2cpp_stubs
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to this label. On screen, `ui_il2cpp_stubs` draws the checkbox on `use_loaded_program`. `Default` sets it true and does not reset it each frame, so unchecking sticks. When checked, a loaded program shows `Binary: {name} (loaded)`; otherwise the muted line is "No program loaded." The Binary row is hidden while the box is checked.
- **Should:** Use the open program as the stub-scan binary, default on, and leave the box user-toggleable. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_il2cpp_stubs`. Palette: `draw_command_palette` (Reverse).

### `il2cpp.stubs.browse`

- **Label:** Browse…
- **Owner / home:** specialty / pane
- **Calls:** ui_il2cpp_stubs
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Browse…`. On screen, `ui_il2cpp_stubs` draws `button("Browse…")` only when `use_loaded_program` is false. Click opens `rfd` titled "Select binary" into `binary_path_input`.
- **Should:** Pick an IL2CPP binary when the loaded-program box is off. Palette activation only sets status text. Hidden while that box is on.
- **Drawn:** both. On screen: `ui_il2cpp_stubs` (hidden while "use loaded" is checked). Palette: `draw_command_palette` (Reverse).

### `il2cpp.stubs.scan`

- **Label:** Scan stubs
- **Owner / home:** specialty / pane
- **Calls:** ui_il2cpp_stubs
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Scan stubs`. On screen, the button is enabled when use-loaded is on or the binary path is non-empty. Click clears `error`, clears `stubs`, sets `scanned = true`. A binary `load_path` failure sets `binary: {e}`. No program sets `no program available — load a binary first`. Otherwise `find_resolve_stubs(prog, max_scan)` runs. `max_scan` defaults to 250_000 and the drag range is 1_000..=2_000_000. A non-empty filter keeps stubs for which `stub_matches_filter` is true. Before the first scan the well says "Scan an IL2CPP binary for resolve stubs."
- **Should:** Scan the chosen binary for resolve stubs, honoring max scan and the filter. Disabled until a binary source exists. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_il2cpp_stubs`. Palette: `draw_command_palette` (Reverse).

### `unity.inv.browse`

- **Label:** Browse…
- **Owner / home:** specialty / pane
- **Calls:** ui_unity_inventory
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Browse…`. On screen, `ui_unity_inventory` draws `button("Browse…")` beside "Game folder:". Click opens `rfd` titled "Select Unity game folder" (`pick_folder`) into `root_input`. Cancel leaves the field unchanged.
- **Should:** Pick a Unity player folder. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_unity_inventory`. Palette: `draw_command_palette` (Reverse).

### `unity.inv.run`

- **Label:** Inventory
- **Owner / home:** specialty / pane
- **Calls:** ui_unity_inventory
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Inventory`. On screen, the button is `add_enabled` only when `root_input` is non-empty. Click clears `error` and calls `ghidrust_unity_inventory::inventory_path`. Success stores `inventory`. Failure sets `inventory = None` and `error` to `e` (a `String`), shown by `err_label`. Empty folder leaves the button disabled. Before a result the well says "Pick a Unity player folder (exe + *_Data/) to inventory."
- **Should:** Inventory the chosen player folder and show the error string on failure. Disabled while the folder is empty. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_unity_inventory`. Palette: `draw_command_palette` (Reverse).

### `install.inv.browse`

- **Label:** Browse…
- **Owner / home:** specialty / pane
- **Calls:** ui_install_inventory
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Browse…`. On screen, `ui_install_inventory` draws `button("Browse…")` beside "Folder:". Click opens `rfd` titled "Select install folder" (`pick_folder`) into `root_input`.
- **Should:** Pick an install folder. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_install_inventory`. Palette: `draw_command_palette` (Reverse).

### `install.inv.sha256`

- **Label:** Compute sha256 (slow on large trees)
- **Owner / home:** specialty / pane
- **Calls:** ui_install_inventory
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to this label. On screen, `ui_install_inventory` draws that checkbox on `with_hash`. `Default` sets `with_hash` to `false` (off by default). Scan passes the flag to `inventory_pe_dir`. Palette activation does not toggle `with_hash`.
- **Should:** Include sha256 when scanning, off by default because it is slow on large trees. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_install_inventory`. Palette: `draw_command_palette` (Reverse).

### `install.inv.scan`

- **Label:** Scan
- **Owner / home:** specialty / pane
- **Calls:** ui_install_inventory
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Scan`. On screen, the button is enabled only when `root_input` is non-empty. Click clears `error` and calls `ghidrust_core::inventory_pe_dir(root, max_depth, with_hash)`. `max_depth` defaults to 4, drag range 0..=32. Success stores `inventory`. Failure sets `inventory = None` and `error` to `e.to_string()`. Before a result the well says "Scan a folder to catalog exe/dll/sys/scr files + VERSIONINFO."
- **Should:** Catalog PE files under the folder at the chosen depth, with sha256 only if that box is on. Disabled while the folder is empty. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_install_inventory`. Palette: `draw_command_palette` (Reverse).

### `fs.browse`

- **Label:** Browse…
- **Owner / home:** specialty / pane
- **Calls:** ui_file_system_browser
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Browse…`. On screen, `ui_file_system_browser` draws `button("Browse…")` beside "Folder:". Click opens `rfd` titled "Select folder" (`pick_folder`) into `root_input`.
- **Should:** Pick a folder to list. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_file_system_browser`. Palette: `draw_command_palette` (Reverse).

### `fs.list`

- **Label:** List
- **Owner / home:** specialty / pane
- **Calls:** ui_file_system_browser
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `List`. On screen, the button is enabled only when `root_input` is non-empty. Click clears `error`, splits Extensions on commas, treats a blank Name glob as `None`, and calls `ghidrust_core::list_tree` with `follow_symlinks: false` and `max_entries: 20_000`. `max_depth` defaults to 6, drag range 0..=64. If the path is not a directory, `result` is cleared and `error` is `not a directory: {root}`. The result line includes `truncated=`. Before a result the well says "List a folder to browse its files/directories (bounded depth + entry cap)."
- **Should:** List the folder with the extension, glob, and depth limits, refuse a non-directory with that error, and cap the walk at 20_000 entries without following symlinks. Disabled while the folder is empty. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_file_system_browser`. Palette: `draw_command_palette` (Reverse).

### `artifacts.refresh`

- **Label:** Refresh
- **Owner / home:** specialty / pane
- **Calls:** ui_analysis_artifacts
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Refresh`. On screen, the first frame of `ui_analysis_artifacts` sets `loaded_once` and calls `refresh_artifacts`. The Refresh button calls it again. `refresh_artifacts` clears `error` and calls `list_artifacts(200)`. Failure clears `artifacts` and sets `error` to `e.to_string()`. An empty list shows "No spilled artifacts yet — large MCP/CLI results spill here." The pane also prints `spill dir:` plus `artifact_dir()`.
- **Should:** Reload up to 200 spilled artifacts, including once when the pane is first drawn, and show the list error. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_analysis_artifacts`. Palette: `draw_command_palette` (Reverse).

### `artifacts.select`

- **Label:** {kind} ({entry_count} entries)
- **Owner / home:** specialty / pane
- **Calls:** ui_analysis_artifacts select
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to the ledger label `{kind} ({entry_count} entries)`. On screen, `ui_analysis_artifacts` draws `selectable_label` with `format!("{}  ({} entries)", a.kind, a.entry_count)` (two spaces). Click sets `selected_id`, resets `offset` to 0, clears `full_json`, and calls `load_preview` (`artifact_query` at offset 0, limit 32). Query failure clears `preview` and sets `error` to `e.to_string()`.
- **Should:** Select that artifact and load its first preview page. Palette activation only sets status text. Gap: the visible caption has two spaces before the parenthesis; the ledger label has one.
- **Drawn:** both. On screen: `ui_analysis_artifacts`. Palette: `draw_command_palette` (Reverse).

### `artifacts.open`

- **Label:** Open (artifact_get)
- **Owner / home:** specialty / pane
- **Calls:** ui_analysis_artifacts
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Open (artifact_get)`. On screen, the button is `add_enabled` only when `selected_id` is `Some`. Hover text is "Load full artifact JSON via ghidrust_core::artifact_get". Click calls `load_full` → `artifact_get`. Success stores pretty JSON in `full_json`. Failure clears `full_json` and sets `error` to `e.to_string()`.
- **Should:** Load the full artifact JSON for the selection. Disabled until a row is selected. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_analysis_artifacts`. Palette: `draw_command_palette` (Reverse).

### `artifacts.paged`

- **Label:** Show paged preview
- **Owner / home:** specialty / pane
- **Calls:** ui_analysis_artifacts
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Show paged preview`. On screen, `ui_analysis_artifacts` draws `button("Show paged preview")` only when `full_json` is `Some`. Click sets `full_json = None`, which returns the pane to the paged preview. It does not reload.
- **Should:** Leave the full JSON view and show the paged preview again. The button exists only while full JSON is open. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_analysis_artifacts` (only while full JSON is shown). Palette: `draw_command_palette` (Reverse).

### `artifacts.prev`

- **Label:** ← Prev page
- **Owner / home:** specialty / pane
- **Calls:** ui_analysis_artifacts
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `← Prev page`. On screen, the button is drawn in the preview branch (not while full JSON is open, and not when `preview` is `None`). It is `add_enabled` when `offset >= limit` (`limit` is 32). Click subtracts `limit` from `offset` and calls `load_preview`. Query failure sets `error` to `e.to_string()`.
- **Should:** Show the previous 32-entry page. Disabled on the first page. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_analysis_artifacts`. Palette: `draw_command_palette` (Reverse).

### `artifacts.next`

- **Label:** Next page →
- **Owner / home:** specialty / pane
- **Calls:** ui_analysis_artifacts
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Next page →`. On screen, the button is in the same preview branch and is `add_enabled` when `env.next_offset` is `Some`. Click sets `offset` to that value and calls `load_preview`. Query failure sets `error` to `e.to_string()`.
- **Should:** Show the next preview page when the envelope has `next_offset`. Disabled when it does not. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_analysis_artifacts`. Palette: `draw_command_palette` (Reverse).

## Defend

Network host, IDS/IPS strip, capture, alerts, rules, dig, and the quarantine click. IPS and auto-quarantine default off.

### `window.network`

- **Label:** Network
- **Owner / home:** defend / defend.center
- **Calls:** network.host_open
- **Today:** `invoke` calls `toggle_network_host`. If `network.host_open` is true it sets it false and does not call `stop_ids`. If it is false it calls `NetworkState::enable_tool`, which sets `enabled` and `host_open`, refreshes interfaces and the quarantine vault, syncs IPS from the OS, and `start_ids` (refresh connections, install mini ET Open when no active ruleset, and `capture_start`). `capture_start` failures with code `privilege_required` or `backend_unavailable` are stored in `ids_capture_note` and are not copied to `last_error`; any other code is `last_error`. Default `host_open` and `enabled` are false. `draw_defend_workspace` always calls `render_host_body` and does not read `host_open`. `draw_network_panes` calls `network::draw_host` only when the workspace is not Defend and `host_open` is true. The floating window's close box sets `host_open` false and calls `stop_ids` (`capture_stop`, `ids_running` false).
- **Should:** Toggle the network host. Opening runs `enable_tool` (IDS plus a capture start, with `privilege_required` / `backend_unavailable` on the capture note). Palette close does not stop IDS. The Defend center stays on screen either way.
- **Drawn:** palette-only for this id. The body is `network::render_host_body` from `draw_defend_workspace`, and `network::draw_host` on other workspaces when `host_open`.

### `window.network_tabs`

- **Label:** Network tabs
- **Owner / home:** defend / defend.tabs
- **Calls:** network.focus_tab
- **Today:** `invoke` calls `reveal_palette` with query `net.tab.`. It does not call `focus_tab`. The tab widgets are the `net.tab.*` rows inside `render_host_body`.
- **Should:** Open the palette on the network tab commands. It does not itself focus a tab. The calls field names `focus_tab`; this arm only reveals the palette.
- **Drawn:** palette-only (`draw_command_palette` via `reveal_palette`).

### `net.show_connections`

- **Label:** Show Connections
- **Owner / home:** defend / palette
- **Calls:** network.focus_tab
- **Today:** `invoke` calls `NetworkState::focus_tab(NetworkPane::Connections)`, which sets `host_open`, `enabled`, and `active_tab`. It does not call `enable_tool`, so it does not start IDS or capture. No separate button labeled `Show Connections`; the tab widget is `net.tab.connections`.
- **Should:** Focus the Connections tab and mark the network host open. It does not start IDS.
- **Drawn:** palette-only for this id.

### `net.show_capture`

- **Label:** Show Capture
- **Owner / home:** defend / palette
- **Calls:** network.focus_tab
- **Today:** `invoke` calls `focus_tab(NetworkPane::Capture)` (`host_open`, `enabled`, `active_tab`). It does not call `enable_tool`. The tab widget is `net.tab.capture`.
- **Should:** Focus the Capture tab and mark the network host open. It does not start a capture.
- **Drawn:** palette-only for this id.

### `net.show_alerts`

- **Label:** Show Alerts
- **Owner / home:** defend / palette
- **Calls:** network.focus_tab
- **Today:** `invoke` calls `focus_tab(NetworkPane::Alerts)` (`host_open`, `enabled`, `active_tab`). It does not call `enable_tool`. The tab widget is `net.tab.alerts`.
- **Should:** Focus the Alerts tab and mark the network host open. It does not refresh the alert buffer.
- **Drawn:** palette-only for this id.

### `net.show_rules`

- **Label:** Show Rules
- **Owner / home:** defend / palette
- **Calls:** network.focus_tab
- **Today:** `invoke` calls `focus_tab(NetworkPane::Rules)` (`host_open`, `enabled`, `active_tab`). It does not call `enable_tool`. The tab widget is `net.tab.rules`.
- **Should:** Focus the Rules tab and mark the network host open.
- **Drawn:** palette-only for this id.

### `net.show_dig`

- **Label:** Show Dig
- **Owner / home:** defend / palette
- **Calls:** network.focus_tab
- **Today:** `invoke` calls `focus_tab(NetworkPane::Dig)` (`host_open`, `enabled`, `active_tab`). It does not call `enable_tool`. The tab widget is `net.tab.dig`.
- **Should:** Focus the Dig tab and mark the network host open. It does not compile or execute a playbook.
- **Drawn:** palette-only for this id.

### `net.refresh_connections`

- **Label:** Refresh Connections
- **Owner / home:** defend / palette
- **Calls:** network.refresh_connections
- **Today:** `invoke` calls `enable_tool`, then `focus_tab(Connections)`, then `refresh_connections`. `enable_tool` also `start_ids`, which itself calls `refresh_connections` and may `capture_start` (`privilege_required` / `backend_unavailable` land in `ids_capture_note`). `refresh_connections` starts a worker labeled `Refresh connections` via `list_connections`. If a network job is already running, `last_error` is `network job already in progress`. The on-screen `Refresh` button is `net.conn.refresh` and does not call `enable_tool`.
- **Should:** Refresh the connections table. This palette command also turns the tool on and can start IDS capture before the refresh. A busy worker reports `network job already in progress`.
- **Drawn:** palette-only for this id. The pane button is `net.conn.refresh`.

### `net.tool_mode`

- **Label:** Network tool mode
- **Owner / home:** defend / palette
- **Calls:** network.enable_tool
- **Today:** `invoke` calls `toggle_network_tool`. If `network.enabled` it sets `enabled` and `host_open` false and does not call `stop_ids`. Otherwise it calls `enable_tool` (see `window.network` for IDS and `privilege_required` / `backend_unavailable`). Default `enabled` is false. No checkbox labeled `Network tool mode` is drawn.
- **Should:** Toggle network tool mode. On calls `enable_tool`. Off clears the host flags and leaves an IDS capture running until something else calls `stop_ids`.
- **Drawn:** palette-only.

### `tray.allow_once`

- **Label:** Allow once
- **Owner / home:** defend / defend.alerts
- **Calls:** click_allow_once
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Allow once`. `tray.rs` only exports the string constants; it draws no flyout. On screen, `render_alerts` draws the button from `tray::flyout_actions()` for each pending IPS decision and calls `NetworkState::click_allow_once`, which `enact_kind`s `DecisionKind::AllowOnce` and ignores the `Result`. `tick_pending` calls the same function when a decision times out. The strip's caption is `Pending IPS decisions (tray flyout is source of truth; ignore = Allow once)`. The strip is absent when `pending_decisions` is empty. Palette activation has no decision id, so it does not enact one.
- **Should:** Allow the pending decision once and drop it. Enact errors are discarded. Palette activation only sets the status string.
- **Drawn:** both. `render_alerts`.

### `tray.always_allow`

- **Label:** Always allow this program
- **Owner / home:** defend / defend.alerts
- **Calls:** click_always_allow
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Always allow this program`. On screen, `render_alerts` draws that label from `tray::flyout_actions()` and calls `click_always_allow` → `enact_kind(DecisionKind::AlwaysAllow)`, ignoring the `Result`. Shown only while pending decisions exist. Palette activation does not enact a decision.
- **Should:** Persist an allow for this pending program and drop the decision. Enact errors are discarded. Palette activation only sets the status string.
- **Drawn:** both. `render_alerts`.

### `tray.quarantine`

- **Label:** Quarantine
- **Owner / home:** defend / defend.alerts
- **Calls:** click_quarantine
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Quarantine`. On screen, `render_alerts` draws `Quarantine` only when that pending row has `offer_quarantine`, and calls `click_quarantine`. That returns `Ok` if the row is already quarantined, `Err("pending not found")` if the id is gone, `Err("no quarantine plan")` if `plan_id` is missing, or the `apply_confirm` error. The button discards the `Result` (`let _ =`). Palette activation does not quarantine anything.
- **Should:** Move the pending image into the GRNQ vault via `click_quarantine`. The button is hidden unless the row offers quarantine, and its errors are not shown. Palette activation only sets the status string.
- **Drawn:** both. `render_alerts`.

### `net.tab.connections`

- **Label:** Connections
- **Owner / home:** defend / defend.tabs
- **Calls:** render_connections
- **Today:** No `invoke` match arm. `invoke_net_tab` calls `focus_tab(NetworkPane::Connections)` (`host_open`, `enabled`, `active_tab`) and does not set status. On screen the tab selectable in `render_host_body` sets `active_tab` only. The body is `render_connections`. Empty table text: `(empty — Refresh)`.
- **Should:** Focus Connections and show `render_connections`. Palette focus also opens the host. The on-screen tab only changes `active_tab`.
- **Drawn:** both. Tab strip in `render_host_body`. Body: `render_connections`.

### `net.tab.capture`

- **Label:** Capture
- **Owner / home:** defend / defend.tabs
- **Calls:** render_capture
- **Today:** No `invoke` match arm. `invoke_net_tab` calls `focus_tab(NetworkPane::Capture)`. On screen the tab selectable sets `active_tab`. The body is `render_capture`, whose banner is `In-process session (same as MCP). Prefer replay for fixtures; live NIC may be stub.`
- **Should:** Focus Capture and show `render_capture`.
- **Drawn:** both. Tab strip in `render_host_body`. Body: `render_capture`.

### `net.tab.alerts`

- **Label:** Alerts
- **Owner / home:** defend / defend.tabs
- **Calls:** render_alerts
- **Today:** No `invoke` match arm. `invoke_net_tab` calls `focus_tab(NetworkPane::Alerts)`. On screen the tab selectable sets `active_tab`. The body is `render_alerts`. No selection: `Select an alert.`
- **Should:** Focus Alerts and show `render_alerts`.
- **Drawn:** both. Tab strip in `render_host_body`. Body: `render_alerts`.

### `net.tab.rules`

- **Label:** Rules
- **Owner / home:** defend / defend.tabs
- **Calls:** render_rules
- **Today:** No `invoke` match arm. `invoke_net_tab` calls `focus_tab(NetworkPane::Rules)`. On screen the tab selectable sets `active_tab`. The body is `render_rules`. Unchecked pack: `Not checked yet.` Check result paints `compile ok` or `compile failed`.
- **Should:** Focus Rules and show `render_rules`.
- **Drawn:** both. Tab strip in `render_host_body`. Body: `render_rules`.

### `net.tab.dig`

- **Label:** Dig
- **Owner / home:** defend / defend.tabs
- **Calls:** render_dig
- **Today:** No `invoke` match arm. `invoke_net_tab` calls `focus_tab(NetworkPane::Dig)`. On screen the tab selectable sets `active_tab`. The body is `render_dig`. Banner: `Compile a dig playbook from NetHint, then Execute offline analysis.`
- **Should:** Focus Dig and show `render_dig`.
- **Drawn:** both. Tab strip in `render_host_body`. Body: `render_dig`.

### `net.inline`

- **Label:** Inline
- **Owner / home:** defend / pane
- **Calls:** inline block policy
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Inline`. On screen, `render_host_body` button `Inline` is disabled unless `inline_block_allowed()` (`GHIDRUST_NET_INLINE=1` or `true`). Off by default. Hover and the click both use `inline_block_reason()`: `Inline block disabled — set GHIDRUST_NET_INLINE=1 (or true) to opt in; off by default`, or `GHIDRUST_NET_INLINE enabled — optional inline block policy is on for this process`. The click only assigns that string to `network.status`. It does not install a block. Palette activation does not change policy.
- **Should:** Report the inline-block opt-in. The button is disabled while the env flag is off, and a click only copies the reason into status. Palette activation only sets the ledger label as status.
- **Drawn:** both. `render_host_body`.

### `net.conn.refresh`

- **Label:** Refresh
- **Owner / home:** defend / pane
- **Calls:** refresh_connections
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Refresh`. On screen, `render_connections` button `Refresh` is disabled while `is_network_busy()`. Hover: `Owner-first sockets — Dig fills NetHint from the selected row.` The click calls `refresh_connections` (worker `Refresh connections`, `list_connections`). A second job sets `last_error` `network job already in progress`. Busy paints `working…`. Palette activation does not refresh. The palette command that does refresh is `net.refresh_connections`, and that one also calls `enable_tool`.
- **Should:** Reload connections through `refresh_connections`. Disabled while a network job is running. Palette activation of this id only sets the status string.
- **Drawn:** both. `render_connections`.

### `net.conn.listening`

- **Label:** listening
- **Owner / home:** defend / pane
- **Calls:** conn_listening_only
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `listening`. On screen, `render_connections` checkbox `listening` edits `conn_listening_only` (default false). The flag is copied into `ConnFilter.listening_only` on the next `refresh_connections`. Checking it does not refresh by itself. Palette activation does not toggle the box.
- **Should:** Limit the next connections refresh to listening sockets. Palette activation only sets the status string.
- **Drawn:** both. `render_connections`.

### `net.conn.decompile`

- **Label:** Decompile
- **Owner / home:** defend / pane
- **Calls:** connections decompile
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Decompile`. On screen, `render_connections` button `Decompile` is disabled while busy or when the selected row has no image path. The click calls `request_decompile_row(DecompileRow::Conn)`. No path: `last_error` `no owner image on this row — cannot decompile`. With a path it sets `pending_load_path`, focuses Dig, and starts a worker `Decompile` that runs `compile_playbook` and `execute_playbook_offline`. A busy worker sets `network job already in progress`. `draw_network_panes` later `load_binary`s `pending_load_path`; failure status is `Network Dig open failed: {e}`. Palette activation does not decompile.
- **Should:** Decompile the selected connection's image: load it and run an offline dig playbook. Disabled with no image or while a job runs. Palette activation only sets the status string.
- **Drawn:** both. `render_connections`.

### `net.block`

- **Label:** Block
- **Owner / home:** defend / pane
- **Calls:** alert_block_peer
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Block`. On screen, `render_block_buttons` (called from `render_connections` and `render_alerts`) button `Block` is disabled while busy, while not elevated (`ips_elevated` or an enforcer override), or when there is no remote peer. Hover: `privilege_required — run as Administrator to block`, or `no remote peer`, or `Block new connections to this peer (ALE). Does not quarantine.` The click calls `click_block_peer`. That returns `no remote peer` or `privilege_required — run ghidrust-gui as Administrator to block`, or sets status `blocked {ip}:{port} filters={n} kernel={bool} (new connections only)`. Errors go to `last_error`. Connections pass the row's remote; alerts use `alert_block_peer` on the flow key. Palette activation does not block.
- **Should:** Block new connections to the selected peer. Disabled, with the privilege hover, unless the process is elevated. It does not quarantine. Palette activation only sets the status string.
- **Drawn:** both. `render_block_buttons` from `render_connections` and `render_alerts`.

### `net.block_program`

- **Label:** Block program
- **Owner / home:** defend / pane
- **Calls:** block program
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Block program`. On screen, `render_block_buttons` button `Block program` is disabled while busy, not elevated, or when the owner is missing, not confident, or allowlisted. Hover: `privilege_required — run as Administrator to block`, or `needs a confident owner that is not allowlisted`, or `Block new connections from this image.` The click calls `click_block_program`, which returns `block program requires a confident owner that is not allowlisted` or `privilege_required — run ghidrust-gui as Administrator to block`, or sets status `blocked program filters={n} kernel={bool}`. Errors go to `last_error`. Palette activation does not block.
- **Should:** Block new connections from the selected image. Disabled unless elevated and the owner is confident and not allowlisted. Palette activation only sets the status string.
- **Drawn:** both. `render_block_buttons` from `render_connections` and `render_alerts`.

### `net.conn.dig`

- **Label:** Dig
- **Owner / home:** defend / pane
- **Calls:** focus Dig
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Dig`. On screen, `render_connections` button `Dig` is disabled while busy or when no row is selected. Hover: `Compile dig hint from selection`. The click calls `dig_from_connection`: fill NetHint from the row, `focus_tab(Dig)`, status `Dig hint from connection pid={pid}`. It does not compile or execute. Palette activation does not dig.
- **Should:** Focus Dig with a hint from the selected connection. Disabled with no selection or while a job runs. Palette activation only sets the status string.
- **Drawn:** both. `render_connections`.

### `net.capture.refresh_ifaces`

- **Label:** Refresh ifaces
- **Owner / home:** defend / pane
- **Calls:** list_interfaces
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Refresh ifaces`. On screen, `render_capture` button `Refresh ifaces` calls `refresh_ifaces` → `list_interfaces`. An empty list is replaced with `loopback` and `replay`, and `iface` is reset to the first name if the current one is missing. Palette activation does not refresh.
- **Should:** Reload interface names via `list_interfaces`, falling back to `loopback` and `replay` when the list is empty. Palette activation only sets the status string.
- **Drawn:** both. `render_capture`.

### `net.capture.iface`

- **Label:** iface
- **Owner / home:** defend / pane
- **Calls:** capture iface
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `iface`. On screen, `render_capture` combo labeled `iface` sets `state.iface` to a listed interface name. `start_capture` and `start_ids` pass that name on `CaptureStartRequest.iface`. Palette activation does not change the selection.
- **Should:** Choose the capture interface. Palette activation only sets the status string.
- **Drawn:** both. `render_capture`.

### `net.capture.browse`

- **Label:** Browse…
- **Owner / home:** defend / pane
- **Calls:** capture browse
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Browse…`. On screen, `render_capture` button `Browse…` opens `rfd` filtered to `grncap` and `pcap` and stores the path in `capture_replay`. Cancel leaves the field unchanged. Palette activation does not browse.
- **Should:** Pick a replay capture file into the replay path. Palette activation only sets the status string.
- **Drawn:** both. `render_capture`.

### `net.capture.start`

- **Label:** Start
- **Owner / home:** defend / pane
- **Calls:** capture_start
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Start`. On screen, `render_capture` button `Start` is disabled while `session_info.running` is true. The click calls `start_capture` → `capture_start` with iface, filter, pid, path substr, out dir, 32 MiB max, and replay path. Success clears flows and pivots, stores the session, sets status `Capture started ({backend})`, and refreshes status and flows. Failure sets `last_error` to `e.to_string()`. The pane banner says live NIC may be a stub. Palette activation does not start a capture.
- **Should:** Start a capture or replay via `capture_start`. Disabled while a capture is already running. Errors are `last_error`. Palette activation only sets the status string.
- **Drawn:** both. `render_capture`.

### `net.capture.stop`

- **Label:** Stop
- **Owner / home:** defend / pane
- **Calls:** capture_stop
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Stop`. On screen, `render_capture` button `Stop` is disabled unless a capture is running or `session_id` is set. The click calls `stop_capture` → `capture_stop`. No session id: `last_error` `No capture session`. Success sets status `Capture stopped` and refreshes flows. Failure sets `last_error`. Palette activation does not stop.
- **Should:** Stop the capture session via `capture_stop`. With no session id the error is `No capture session`. Palette activation only sets the status string.
- **Drawn:** both. `render_capture`.

### `net.capture.status`

- **Label:** Status
- **Owner / home:** defend / pane
- **Calls:** capture_status
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Status`. On screen, `render_capture` button `Status` calls `refresh_capture_status` → `capture_status`. No `session_id`: the method returns without a message. Failure sets `last_error`. No session info paints `No capture session.` Palette activation does not query status.
- **Should:** Refresh capture session status via `capture_status`. With no session id it returns quietly. Palette activation only sets the ledger label as status.
- **Drawn:** both. `render_capture`.

### `net.capture.flows`

- **Label:** Flows
- **Owner / home:** defend / pane
- **Calls:** flows
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Flows`. On screen, `render_capture` button `Flows` calls `refresh_flows` → `flows(session_id, Some(256))`. No session id: the cache is cleared and the method returns. Success sets status `Flows: {n}` and clears the selection. Failure sets `last_error`. Palette activation does not refresh flows.
- **Should:** Reload up to 256 flows for the capture session. With no session the table is cleared. Palette activation only sets the status string.
- **Drawn:** both. `render_capture`.

### `net.capture.detect`

- **Label:** Detect
- **Owner / home:** defend / pane
- **Calls:** detect
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Detect`. On screen, `render_capture` button `Detect` is disabled while a network job is busy. The click calls `run_detect_on_session`. No out path and no replay: `last_error` `No capture out_path — start capture or pick replay`. Otherwise it calls `run_detect_on_path` (rules prefetch, then a `Detect` worker). `ensure_ruleset` failure sets `last_error` and returns. A busy worker sets `network job already in progress`. Palette activation does not detect.
- **Should:** Run detection on the current capture or replay file. Missing path reports `No capture out_path — start capture or pick replay`. Palette activation only sets the status string.
- **Drawn:** both. `render_capture`.

### `net.capture.pivots`

- **Label:** Pivots
- **Owner / home:** defend / pane
- **Calls:** extract_pivots
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Pivots`. On screen, `render_capture` button `Pivots` is disabled while busy. The click calls `extract_pivots_from_capture`, which clears pivots immediately and starts a worker that `read_frames` and `extract_pivots`. No capture or replay path: `last_error` `No capture/replay path for pivots`. A busy worker sets `network job already in progress`. Palette activation does not extract.
- **Should:** Extract DNS/SNI/HTTP pivots from the capture or replay file. Missing path reports `No capture/replay path for pivots`. Palette activation only sets the status string.
- **Drawn:** both. `render_capture`.

### `net.capture.export`

- **Label:** Export path
- **Owner / home:** defend / pane
- **Calls:** capture export
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Export path`. On screen, `render_capture` button `Export path` is disabled unless `export_path()` is some (session out path, then replay). Hover: `Reveal capture out_path (copy + open folder)`. The click calls `reveal_export_path`. No path: `No capture out_path — start capture or set replay path`. A missing file still returns the path and sets status `Export path (file not written yet): {path}`; an existing file sets `Export path: {path}`. On Windows it spawns `explorer /select,`. The click also copies the path. Palette activation does not export.
- **Should:** Copy and reveal the capture export path. Disabled with no path. The missing-file status is `Export path (file not written yet): {path}`. Palette activation only sets the status string.
- **Drawn:** both. `render_capture`.

### `net.capture.dig_flow`

- **Label:** Dig flow
- **Owner / home:** defend / pane
- **Calls:** dig flow
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Dig flow`. On screen, `render_capture` button `Dig flow` is disabled while busy or when no flow is selected. The click calls `dig_from_flow`: hint from dst host, flow id, and owner, `focus_tab(Dig)`, status `Dig hint from flow`. It does not compile or execute. Palette activation does not dig.
- **Should:** Focus Dig with a hint from the selected flow. Disabled with no selection or while a job runs. Palette activation only sets the status string.
- **Drawn:** both. `render_capture`.

### `net.capture.inline_block`

- **Label:** Inline block
- **Owner / home:** defend / pane
- **Calls:** inline block
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Inline block`. On screen, `render_capture` button `Inline block` is always drawn and disabled unless `inline_block_allowed()`. Hover and click use `inline_block_reason()` (off by default: `Inline block disabled — set GHIDRUST_NET_INLINE=1 (or true) to opt in; off by default`). The click only assigns that string to `network.status`. Palette activation does not block.
- **Should:** Apply the inline-block opt-in on the capture pane. The click only copies the reason into status, and the button is disabled while the env flag is off. Palette activation only sets the ledger label as status.
- **Drawn:** both. `render_capture`.

### `net.capture.copy`

- **Label:** Copy
- **Owner / home:** defend / pane
- **Calls:** copy pivots
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Copy`. On screen, `render_capture` shows `Copy` only when `export_path()` is some. The click copies that path and sets status `Export path copied`. It copies the export path, not the pivot chips. Palette activation does not copy.
- **Should:** Copy the capture export path and set status `Export path copied`. The button is hidden with no path. The calls text says copy pivots; the button copies the export path. Palette activation only sets the status string.
- **Drawn:** both. `render_capture`.

### `net.capture.pivot`

- **Label:** dns:/sni:/http: pivot
- **Owner / home:** defend / pane
- **Calls:** pivot fields
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `dns:/sni:/http: pivot`. On screen, after pivots exist, `render_capture` draws `dns:{host}`, `sni:{host}`, and `http:{host}` buttons. A click stores the host in `dig_host` and `focus_tab(Dig)`. The buttons are absent when all three lists are empty. Palette activation does not fill a hint.
- **Should:** Send that pivot host to Dig. The drawn labels are `dns:{host}` / `sni:{host}` / `http:{host}`, not the ledger label. Palette activation only sets the ledger label as status.
- **Drawn:** both. `render_capture`.

### `net.ips`

- **Label:** IPS
- **Owner / home:** defend / pane
- **Calls:** ips checkbox
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `IPS`. On screen, `render_ips_strip` checkbox `IPS` is disabled unless `ips_elevated`. Hover is `ips_toggle_reason`: unelevated `privilege_required — run elevated to enable Wave-1 WFP/ALE IPS`; elevated and on `IPS on — drop actions may block new connections (reversible). Quarantine still needs a click.`; elevated and off `IPS off (default). Enable to block new connections on drop; files never auto-move.` A change calls `set_ips_policy`. Turning on while unelevated returns `privilege_required — run ghidrust-gui as Administrator to enable IPS` into `last_error`. Default `ips_enabled` is false. The strip also says `IPS blocks new connections on drop rules and on Block. Established flows keep going. ET alert rows do not auto-block.` Palette activation does not toggle IPS.
- **Should:** Toggle IPS policy. Disabled, with `privilege_required`, unless the process is elevated. Default off. Palette activation only sets the status string.
- **Drawn:** both. `render_ips_strip`.

### `net.auto_quarantine`

- **Label:** Auto-quarantine
- **Owner / home:** defend / pane
- **Calls:** auto-quarantine
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Auto-quarantine`. On screen, `render_ips_strip` checkbox `Auto-quarantine` is disabled unless elevated and IPS is on. Hover: `On drop with a known image, wrap into the GRNQ vault. Default off.` Otherwise `privilege_required — run as Administrator` or `requires IPS`. Turning it on before `auto_quarantine_confirmed` sets `aq_confirm_open` and waits for Confirm. Turning it off calls `set_auto_quarantine(false)`. `set_auto_quarantine(true)` returns `auto-quarantine requires IPS` or `privilege_required — run ghidrust-gui as Administrator to enable auto-quarantine`. Default off. `sync_policy_bits` forces the flag off when IPS is off. Palette activation does not toggle it.
- **Should:** Arm auto-quarantine after the confirm dialog, and only when IPS is on and the process is elevated. Default off. Palette activation only sets the status string.
- **Drawn:** both. `render_ips_strip`.

### `net.auto_drill`

- **Label:** Auto-drill
- **Owner / home:** defend / pane
- **Calls:** auto-drill
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Auto-drill`. On screen, `render_ips_strip` draws checkbox `Auto-drill` inside `add_enabled_ui(false)`, so it is always disabled. Hover: `Phase 3 — Grok summary + fingerprints`. The local flag starts false and the function assigns `state.auto_drill = false` every frame. `sync_policy_bits` also sets `auto_drill` false. Palette activation does not enable it.
- **Should:** The label names an auto-drill toggle. The checkbox is a disabled stub: it cannot be turned on, and `auto_drill` is cleared every paint. Palette activation only sets the status string.
- **Drawn:** both. `render_ips_strip`.

### `net.aq.confirm`

- **Label:** Confirm
- **Owner / home:** defend / pane
- **Calls:** auto-quarantine confirm
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Confirm`. On screen, while `aq_confirm_open`, `render_ips_strip` opens a window titled `Auto-quarantine` with the line `Future drop hits with a known image will be moved to the GRNQ vault.` Button `Confirm` calls `set_auto_quarantine(true)` (same privilege and IPS errors as the checkbox). Success clears `aq_confirm_open`. Palette activation does not confirm.
- **Should:** Confirm auto-quarantine and enable the policy. The window exists only after the checkbox is turned on before a prior confirm. Palette activation only sets the status string.
- **Drawn:** both. `render_ips_strip` (confirm window).

### `net.aq.cancel`

- **Label:** Cancel
- **Owner / home:** defend / pane
- **Calls:** auto-quarantine cancel
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Cancel`. On screen, the Auto-quarantine window's `Cancel` button sets `aq_confirm_open` false and does not change policy. Palette activation does not close the window.
- **Should:** Dismiss the auto-quarantine confirm window and leave the policy unchanged. Palette activation only sets the status string.
- **Drawn:** both. `render_ips_strip` (confirm window).

### `net.alerts.refresh`

- **Label:** Refresh buffer
- **Owner / home:** defend / pane
- **Calls:** last_alerts
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Refresh buffer`. On screen, `render_alerts` button `Refresh buffer` calls `refresh_alerts_from_buffer` → `last_alerts(Some(256))`, replaces `alerts` (including with an empty buffer), clears the selection, and sets status `Alerts buffer: {n}`. Palette activation does not refresh.
- **Should:** Replace the alert table from `last_alerts` (up to 256) and show `Alerts buffer: {n}`. Palette activation only sets the ledger label as status.
- **Drawn:** both. `render_alerts`.

### `net.alerts.detect_capture`

- **Label:** Detect on capture…
- **Owner / home:** defend / pane
- **Calls:** detect on capture
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Detect on capture…`. On screen, `render_alerts` button `Detect on capture…` is disabled while busy. The click calls `run_detect_on_session` (same path as Capture `Detect`): missing path sets `No capture out_path — start capture or pick replay`; otherwise a Detect worker. There is no file dialog on this button. Palette activation does not detect.
- **Should:** Detect on the current capture or replay. Missing path reports `No capture out_path — start capture or pick replay`. The ellipsis does not open a picker. Palette activation only sets the status string.
- **Drawn:** both. `render_alerts`.

### `net.alerts.detect_file`

- **Label:** Detect file…
- **Owner / home:** defend / pane
- **Calls:** detect file
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Detect file…`. On screen, `render_alerts` button `Detect file…` is disabled while busy. Hover: `Pick a pcap/grncap. Mini ET: fixtures/et-http-gate.bin after Install mini ET Open`. The click opens `rfd` filtered to `grncap` and `pcap`, then `run_detect_on_path`. Cancel does nothing. `ensure_ruleset` failure sets `last_error`. Palette activation does not open the picker.
- **Should:** Pick a capture file and run detection on it. Cancel leaves alerts unchanged. Palette activation only sets the status string.
- **Drawn:** both. `render_alerts`.

### `net.alerts.decompile`

- **Label:** Decompile
- **Owner / home:** defend / pane
- **Calls:** alerts decompile
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Decompile`. On screen, `render_alerts` button `Decompile` is disabled while busy or when the selected alert has no owner image. Hover: `Load owner image and decompile at host/IOC xrefs`. The click calls `request_decompile_row(DecompileRow::Alert)`, which sets the load path and then `dig_from_alert` (closed-loop dig). No image: `no owner image on this row — cannot decompile`. Alert with no path inside `dig_from_alert`: `Alert has no owner path — set Dig path then Dig again`. Palette activation does not decompile.
- **Should:** Load the alert owner's image and run a closed-loop dig. Disabled with no image or while a job runs. Palette activation only sets the status string.
- **Drawn:** both. `render_alerts`.

### `net.alerts.dig`

- **Label:** Dig
- **Owner / home:** defend / pane
- **Calls:** alerts dig
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Dig`. On screen, `render_alerts` button `Dig` is disabled while busy or when no alert is selected. Hover: `Closed-loop dig from alert (needs owner path or Dig path)`. The click calls `dig_from_alert`: apply the hint, focus Dig, and start worker `Closed-loop dig` via `execute_closed_loop`. No owner path and empty Dig path: `Alert has no owner path — set Dig path then Dig again`. A busy worker sets `network job already in progress`. If `dig_attach_live` is set, success sets `pending_focus_debugger` and status `Closed-loop dig ok — attach_live: open Debugger to attach`. Palette activation does not dig.
- **Should:** Run a closed-loop dig from the selected alert. Missing path reports `Alert has no owner path — set Dig path then Dig again`. Palette activation only sets the status string.
- **Drawn:** both. `render_alerts`.

### `net.alerts.open_reverse`

- **Label:** Open in Reverse
- **Owner / home:** defend / pane
- **Calls:** open_in_reverse
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Open in Reverse`. On screen, `render_alerts` draws `Open in Reverse` when the selected alert has an owner path or a host/IOC that parses as `0x…`. The click sets `pending_open_reverse`. `draw_defend_workspace` takes that flag and calls `GhidrustApp::open_in_reverse`, which sets the workspace to Reverse, optionally `goto_address_str` (failure status `error: {e}`), and stores `linked_alert_id`. `draw_network_panes` does not take the flag, so a click in the floating host waits until a Defend frame runs. The button is hidden when the alert has neither a path nor a VA. Palette activation does not switch workspace.
- **Should:** Switch to Reverse at the alert VA when one parses, and remember the alert id. Goto failure reports `error: {e}`. The handoff runs from `draw_defend_workspace`. Palette activation only sets the status string.
- **Drawn:** both. `render_alerts`.

### `net.alerts.restore`

- **Label:** Restore
- **Owner / home:** defend / pane
- **Calls:** quarantine restore
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Restore`. On screen, `render_alerts` draws `Restore` for each vault item, under `Quarantine vault — Restore decrypts to the original path`. The strip is absent when `vault_items` is empty. The click calls `click_restore`. Success sets status `restored {path}`. Failure sets `last_error`. Palette activation does not restore.
- **Should:** Restore that vault item to its original path and show `restored {path}`. The button exists only when the vault list is non-empty. Palette activation only sets the status string.
- **Drawn:** both. `render_alerts`.

### `net.rules.install_mini`

- **Label:** Install mini ET Open
- **Owner / home:** defend / pane
- **Calls:** install_et_open mini
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Install mini ET Open`. On screen, `render_rules` button `Install mini ET Open` (hover `Offline fixture pack — enough to fire SID 2000002 on et-http-gate.bin`) calls `install_et_open_mini`. Missing archive: `fixtures/et-open-mini.tar.gz not found — run from the repo or use Download` into `last_error`. Success sets status `mini ET Open loaded={n} skipped={n}` (and `apply_et_report` may also set status `ET Open {version} loaded=…` and `last_error` from the report). Palette activation does not install.
- **Should:** Install the bundled mini ET Open pack. Missing fixture reports `fixtures/et-open-mini.tar.gz not found — run from the repo or use Download`. Palette activation only sets the status string.
- **Drawn:** both. `render_rules`.

### `net.rules.update`

- **Label:** Download / update ET Open
- **Owner / home:** defend / pane
- **Calls:** install_et_open update
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Download / update ET Open`. On screen, `render_rules` button `Download / update ET Open` (hover `Fetch Proofpoint ET Open, verify md5, activate for Detect`) calls `install_et_open_online` → `install_et_open` with a dest root and default opts. Success status in the button handler: `ET Open {version} loaded={n} skipped={n}`. Failure sets `last_error`. Palette activation does not download.
- **Should:** Download and activate ET Open, then show the loaded/skipped counts. Failures go to `last_error`. Palette activation only sets the status string.
- **Drawn:** both. `render_rules`.

### `net.rules.browse`

- **Label:** Browse…
- **Owner / home:** defend / pane
- **Calls:** rules browse
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Browse…`. On screen, `render_rules` button `Browse…` opens `rfd` filtered to `rules` and `rule` and stores the path in `rules_path`. Cancel leaves the path unchanged. It does not call `check_rules`. Palette activation does not browse.
- **Should:** Pick a rules file into `rules_path`. Palette activation only sets the status string. This is a different Browse… from capture and from Dig.
- **Drawn:** both. `render_rules`.

### `net.rules.check`

- **Label:** Check
- **Owner / home:** defend / pane
- **Calls:** rules check
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Check`. On screen, `render_rules` button `Check` calls `check_rules` → `load_rule_pack`. Success sets `rules_check_ok`, stores the ruleset, and sets status `Rules ok ({n})`. The pane paints `compile ok`. Failure sets `rules_check_ok` false, clears the ruleset, sets `last_error`, and paints `compile failed`. Palette activation does not check.
- **Should:** Compile the rules file at `rules_path`. Success status is `Rules ok ({n})` and the pane shows `compile ok`. Failure shows `compile failed` and `last_error`. Palette activation only sets the status string.
- **Drawn:** both. `render_rules`.

### `net.dig.browse`

- **Label:** Browse…
- **Owner / home:** defend / pane
- **Calls:** dig browse
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Browse…`. On screen, `render_dig` button `Browse…` opens `rfd` filtered to `exe`, `dll`, `so`, `elf`, and `pe`, and stores the path in `dig_path`. Cancel leaves the path unchanged. Palette activation does not browse.
- **Should:** Pick a binary into the Dig path. Palette activation only sets the status string.
- **Drawn:** both. `render_dig`.

### `net.dig.attach_live`

- **Label:** attach_live (opens Debugger)
- **Owner / home:** defend / pane
- **Calls:** dig_attach_live
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `attach_live (opens Debugger)`. On screen, `render_dig` checkbox `attach_live (opens Debugger)` edits `dig_attach_live`. The checkbox itself does not open the debugger. `execute_dig` and alert closed-loop copy the flag into the worker. On a finished dig with the flag set, `pending_focus_debugger` is set. `draw_network_panes` then calls `debugger.enable_tool` (host open on Targets, refresh process list if empty). It does not attach a PID. Closed-loop status: `Closed-loop dig ok — attach_live: open Debugger to attach`. Palette activation does not toggle the box and does not open the debugger.
- **Should:** When set, a finished dig opens the debugger tool on Targets. It does not attach. The checkbox alone does not open the debugger. Palette activation only sets the status string.
- **Drawn:** both. `render_dig`.

### `net.dig.compile`

- **Label:** Compile
- **Owner / home:** defend / pane
- **Calls:** compile playbook
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Compile`. On screen, `render_dig` button `Compile` is disabled while a network job is busy. The click calls `compile_dig` → `compile_playbook` on the current hint. Success stores `dig_plan` and sets status `Playbook compiled`. Failure clears the plan and sets `last_error` to the compile error. Palette activation does not compile.
- **Should:** Compile a playbook from the Dig fields and show `Playbook compiled`. A compile error clears the previous plan into `last_error`. Disabled while a job runs. Palette activation only sets the status string.
- **Drawn:** both. `render_dig`.

### `net.dig.execute`

- **Label:** Execute
- **Owner / home:** defend / pane
- **Calls:** execute playbook
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Execute`. On screen, `render_dig` button `Execute` is disabled while busy. Hover: `Runs load+analyze off the UI thread`. The click calls `execute_dig`, which recompiles from the current fields and starts worker `Dig execute` → `execute_playbook_offline`. Compile failure sets `last_error` and returns. A busy worker sets `network job already in progress`. Success status from the worker is `Dig execute ok`. If `dig_attach_live` is set, the worker also sets `pending_focus_debugger`. A missing image fails the worker and leaves `dig_result` empty (`last_error` set). Palette activation does not execute.
- **Should:** Recompile the current Dig hint and execute the playbook off the UI thread. Disabled while a job runs. Compile and worker failures go to `last_error`. Palette activation only sets the status string.
- **Drawn:** both. `render_dig`.

### `net.dig.open_listing`

- **Label:** Open in Listing
- **Owner / home:** defend / pane
- **Calls:** dig open listing
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Open in Listing`. On screen, `render_dig` button `Open in Listing` is disabled while busy or when `dig_path` is empty. The click calls `request_open_listing`. Empty path: `last_error` `Dig path empty — cannot open Listing`. Otherwise status `Open in Listing requested` and `pending_load_path` is set. `draw_network_panes` calls `load_binary`; failure sets status `Network Dig open failed: {e}` and `last_error`. Success focuses the Listing tab. Palette activation does not load.
- **Should:** Load the Dig path and focus Listing. Disabled with an empty path or while a job runs. Empty path reports `Dig path empty — cannot open Listing`. Load failure reports `Network Dig open failed: {e}`. Palette activation only sets the status string.
- **Drawn:** both. `render_dig`.

## On screen, missing from the ledger

### MISSING `Setup`
Menu button in `setup_menu` (`agent_pane.rs` / `render_grok_pane`), drawn before a Grok session. It opens Install Grok Build…, Re-scan for grok, and Probe version. Those three items are ledger ids. `Setup` is not.

### MISSING `observe`
`selectable_value` in `draw_launch_dialog` and `render_targets`. Sets `attach_mode` to `SessionMode::Observe` (the default). Read-only attach/launch.

### MISSING `debug`
`selectable_value` in `draw_launch_dialog` and `render_targets`. Sets `attach_mode` to `SessionMode::Debug`. The visible string is `debug`. The rail label `Debug` is a different control.

### MISSING `Mode:`
Label on the launch-dialog and Targets mode combos in `draw_launch_dialog` and `render_targets`. The combo selects `observe` or `debug`.

### MISSING `Image:`
Label on the launch-image text field in `draw_launch_dialog`. The Browse… beside it is `dbg.launch.browse_image`.

### MISSING `Args:`
Label on the launch-args text field in `draw_launch_dialog`. Optional. Passed through on `launch_and_populate` when non-empty.

### MISSING `Cwd:`
Label on the launch working-directory field in `draw_launch_dialog`. The Browse… beside it is `dbg.launch.browse_cwd`.

### MISSING `PID:`
Label on the attach-by-PID field in `render_targets`. The button beside it is `dbg.targets.attach_pid`.

### MISSING `VA:`
Label on the memory-read address field in `render_memory_bytes`.

### MISSING `Size:`
Label on the memory-read size field in `render_memory_bytes`.

### MISSING `Address:`
Label on the breakpoint address field in `render_breakpoints`.

### MISSING `Expr:`
Label on the watch expression field in `render_watches`.

### MISSING `AOB:`
Label on the scan pattern field in `render_watches`.

### MISSING `String:`
Label on the scan string field in `render_watches`.

### MISSING `Module:`
Label on the static-mapping module field in `render_modules`.

### MISSING `RVA:`
Label on the static-mapping RVA field in `render_modules`.

### MISSING `>`
Prompt label on the debugger console command line in `render_console`. Run is `dbg.console.run`.

### MISSING `pid`
Field label in `render_connections` (`conn_filter_pid`), `render_capture` (`capture_pid`), and `render_dig` (`dig_pid`). Not the Targets `PID:` field.

### MISSING `path`
Field label in `render_connections` (`conn_filter_path`), `render_capture` (`capture_path_substr`), `render_rules` (`rules_path`), and `render_dig` (`dig_path`).

### MISSING `proto`
Field label in `render_connections` (`conn_filter_proto`).

### MISSING `max`
Field label in `render_connections` (`conn_max`). Hint `256`. Applied as `ConnFilter.max` on refresh.

### MISSING `filter`
Field label in `render_capture` (`capture_filter`). Passed to `capture_start` when non-empty.

### MISSING `replay`
Field label in `render_capture` (`capture_replay`). The Browse… beside it is `net.capture.browse`.

### MISSING `out`
Field label in `render_capture` (`capture_out_dir`). Hint `temp`. Passed to `capture_start` when non-empty.

### MISSING `host`
Field label in `render_dig` (`dig_host`). Pivot chips also write this field.

### MISSING `ioc`
Field label in `render_dig` (`dig_ioc`).

### MISSING `alert`
Field label in `render_dig` (`dig_alert_id`).

### MISSING `flow`
Field label in `render_dig` (`dig_flow_ref`).

### MISSING `drag top edge ↕`
Hint text in `render_bottom_dock` (`session_api.rs`), right side of the Grok/Console tab row. It is not the drag grip. The grip's hover text is the ledger label `Drag to resize console`.

## Debug

Debugger transport, launch and attach dialogs, and the debug tabs.

### `window.debugger`

- **Label:** Debugger
- **Owner / home:** debug / palette
- **Calls:** debugger.host_open
- **Today:** `invoke` calls `toggle_debugger_host`. That flips `debugger.host_open`. Opening also sets `debugger.enabled = true` and, if `process_list_cache` is empty, `refresh_process_list`. Closing sets `host_open` false and leaves `enabled` and any session alone. `draw_debugger_panes` calls `debugger::draw_host` when the workspace is not Debug and `host_open` is true. The window title is `Debugger` (or `Debugger — {name} (pid=…)` when attached). The window close box sets `host_open` false. On the Debug workspace `draw_debug_workspace` paints the session inline and `draw_debugger_panes` returns without `draw_host`. Default `host_open` and `enabled` are false.
- **Should:** Toggle the debugger host. Opening enables the tool and refreshes an empty process list. Closing the palette entry does not detach.
- **Drawn:** palette-only for this id. The host window is `debugger::draw_host`; the Debug workspace body is `GhidrustApp::draw_debug_workspace`.

### `window.debugger_tabs`

- **Label:** Debugger tabs
- **Owner / home:** debug / tabs
- **Calls:** debugger.focus_tab
- **Today:** `invoke` calls `reveal_palette` with query `dbg.tab.`, which opens the command palette filtered to those ids. It does not call `focus_tab`. The tab widgets are the `dbg.tab.*` rows, drawn by `render_tab_strip`.
- **Should:** Open the palette on the debugger tab commands. It does not itself focus a tab. The label names `focus_tab`; this arm only reveals the palette.
- **Drawn:** palette-only (`draw_command_palette` via `reveal_palette`).

### `dbg.launch`

- **Label:** Launch…
- **Owner / home:** debug / transport
- **Calls:** debugger.open_launch_ui
- **Today:** `invoke` calls `GhidrustApp::run_debugger_action(DebuggerAction::Launch)`, which calls `DebuggerState::open_launch_ui`. That calls `enable_tool` (host open, Targets tab, refresh process list if empty) and sets `show_launch_dialog`. If `path_input` is a file and the launch image/cwd fields are empty, it prefills them. Hover on the transport button: `CreateProcess CREATE_SUSPENDED + read-only session, then Resume (not a debug break-at-entry)`. The button is always enabled. `draw_debug_transport` draws it. `render_targets` also draws `Launch…`, and that button only sets `show_launch_dialog` (no `enable_tool`, no prefill). The dialog is `draw_launch_dialog`, from both `draw_debug_workspace` and `draw_host`.
- **Should:** Open the Launch process dialog, with image/cwd prefilled from the loaded path when those fields are empty. The Targets button skips prefill and `enable_tool`.
- **Drawn:** both. `GhidrustApp::draw_debug_transport` and `render_targets`. The floating host step row does not draw this button.

### `dbg.attach`

- **Label:** Attach…
- **Owner / home:** debug / transport
- **Calls:** debugger.open_attach_ui
- **Today:** `invoke` calls `run_debugger_action(DebuggerAction::Attach)` → `DebuggerState::open_attach_ui` → `enable_tool` and `active_tab = Targets`. Hover: `Open Debugger on Targets and refresh the process list`. There is no attach dialog. The button is always enabled. It is drawn in `draw_debug_transport` only, not in `render_step_buttons`.
- **Should:** Open the debugger on the Targets tab and refresh the process list when the cache is empty. The ellipsis does not open a dialog; attach itself is `Attach` / `Attach by PID` on that pane.
- **Drawn:** both. `GhidrustApp::draw_debug_transport`.

### `dbg.disconnect`

- **Label:** Disconnect
- **Owner / home:** debug / transport
- **Calls:** debugger.detach_session
- **Today:** `invoke` calls `run_debugger_action(DebuggerAction::Disconnect)` → `DebuggerState::detach_session`. If a session exists it logs `detach {session_id}` and calls `process_detach` (the error is ignored). It always `clear_live_caches`, clears `live_error`, and sets `active_tab` to Targets. Hover: `Detach the live process session (read-only bridge)`. Always enabled. Drawn in `draw_debug_transport` only. The status-bar `Detach` button is `dbg.detach`.
- **Should:** Detach the live session and clear the live caches, then show Targets. With no session it still clears caches and focuses Targets.
- **Drawn:** both. `GhidrustApp::draw_debug_transport`.

### `dbg.continue`

- **Label:** Continue (F5)
- **Owner / home:** debug / transport
- **Calls:** debugger.debug_continue
- **Today:** `invoke` calls `run_debugger_action(DebuggerAction::Continue)` → `DebuggerState::debug_continue` → `process_continue`. No session: the function returns with no status. Success logs `continue`, clears `live_error`, and `poll_stop(100)`. Failure sets `live_error`. The on-screen button in `render_step_buttons` and `draw_debug_transport` is disabled unless `is_debug_mode()`; hover then is `Requires mode=debug`, otherwise `process_continue`. F5 in `take_debug_shortcuts` calls `debug_continue` only in debug mode, and only when the Grok PTY does not own the keyboard and egui does not want keyboard input. Palette activation is not disabled in observe mode.
- **Should:** Continue the debug session via `process_continue`, then wait briefly for a stop. Disabled on screen unless mode is debug. With no session the call returns quietly.
- **Drawn:** both. `render_step_buttons` (floating host and, via the same widgets, the step keys) and `GhidrustApp::draw_debug_transport`.

### `dbg.interrupt`

- **Label:** Interrupt
- **Owner / home:** debug / transport
- **Calls:** debugger.debug_pause
- **Today:** `invoke` calls `run_debugger_action(DebuggerAction::Interrupt)` → `DebuggerState::debug_pause` → `process_pause`. No session: return with no status. Success logs `pause` and `poll_stop(2000)`. Failure sets `live_error`. The button in `render_step_buttons` and `draw_debug_transport` is disabled unless `is_debug_mode()`; hover is `process_pause` or `Requires mode=debug`. There is no Interrupt shortcut in `take_debug_shortcuts`. Palette activation is not disabled in observe mode.
- **Should:** Pause the debug session via `process_pause` and wait up to 2s for a stop. On screen it requires mode=debug. With no session the call returns quietly.
- **Drawn:** both. `render_step_buttons` and `GhidrustApp::draw_debug_transport`.

### `dbg.step_into`

- **Label:** Step Into (F7)
- **Owner / home:** debug / transport
- **Calls:** debugger.debug_step
- **Today:** `invoke` calls `run_debugger_action(DebuggerAction::StepInto)` → `debug_step(false)` → `process_step_into` on `active_thread_id`. No session: return with no status. Success logs `step into` and `poll_stop(2000)`. Failure sets `live_error`. The button is disabled unless `is_debug_mode()` (`Requires mode=debug`). F7 uses the same call under the same debug-mode and keyboard gates as F5. Palette activation is not disabled in observe mode.
- **Should:** Step into on the active thread via `process_step_into`, then wait up to 2s. On screen it requires mode=debug.
- **Drawn:** both. `render_step_buttons` and `GhidrustApp::draw_debug_transport`.

### `dbg.step_over`

- **Label:** Step Over (F8)
- **Owner / home:** debug / transport
- **Calls:** debugger.debug_step
- **Today:** `invoke` calls `run_debugger_action(DebuggerAction::StepOver)` → `debug_step(true)` → `process_step_over`. No session: return with no status. Success logs `step over` and `poll_stop(2000)`. Failure sets `live_error`. The button is disabled unless `is_debug_mode()`. F8 uses the same call under the same gates. Palette activation is not disabled in observe mode.
- **Should:** Step over on the active thread via `process_step_over`, then wait up to 2s. On screen it requires mode=debug.
- **Drawn:** both. `render_step_buttons` and `GhidrustApp::draw_debug_transport`.

### `dbg.step_out`

- **Label:** Step Out (Shift+F8)
- **Owner / home:** debug / transport
- **Calls:** debugger.debug_step_out
- **Today:** `invoke` calls `run_debugger_action(DebuggerAction::StepOut)` → `debug_step_out` → `process_step_out`. No session: return with no status. Success logs `step out` and `poll_stop(5000)`. Failure sets `live_error`. The button is disabled unless `is_debug_mode()`; hover is `process_step_out` or `Requires mode=debug`. Shift+F8 uses the same call under the same gates. Palette activation is not disabled in observe mode.
- **Should:** Step out on the active thread via `process_step_out`, then wait up to 5s. On screen it requires mode=debug.
- **Drawn:** both. `render_step_buttons` and `GhidrustApp::draw_debug_transport`.

### `dbg.breakpoint`

- **Label:** Toggle Breakpoint (F3)
- **Owner / home:** debug / transport
- **Calls:** debugger.toggle_breakpoint_live
- **Today:** `invoke` calls `run_debugger_action(DebuggerAction::ToggleBreakpoint)` → `GhidrustApp::toggle_listing_breakpoint`. With no `listing_focus_va` it sets status `Select a listing address before toggling a breakpoint` and `log_warn`s that string. With a VA it calls `DebuggerState::toggle_breakpoint_live` and `focus_tab(Breakpoints)`. In a debug-mode session, an existing live breakpoint at that VA calls `process_break_clear`; otherwise `process_break_set` (software, oneshot false). Success logs `breakpoint toggled at {va:#x}` and `refresh_debug_views`. Failure sets `live_error` and still falls through to the local `toggle_breakpoint` list. With no debug session it only toggles the local VA list. Hover: `Toggle a session-only breakpoint at the listing VA`. The button is always enabled, in `draw_debug_transport` only. F3 calls the same function even when mode is not debug, unless the Grok PTY or another widget owns the keyboard.
- **Should:** Toggle a breakpoint at the listing cursor and show the Breakpoints tab. Without a cursor it reports that status line. A debug session mirrors the toggle through `process_break_set` / `process_break_clear`.
- **Drawn:** both. `GhidrustApp::draw_debug_transport`.

### `dbg.watches`

- **Label:** Show Watches Pane
- **Owner / home:** debug / transport
- **Calls:** debugger.focus_tab
- **Today:** `invoke` calls `run_debugger_action(DebuggerAction::ShowWatches)` → `focus_tab(DebuggerPane::Watches)`, which sets `host_open`, `enabled`, and `active_tab`. Hover: `Open Debugger → Watches tab`. Always enabled. Drawn in `draw_debug_transport` only.
- **Should:** Open the debugger host on the Watches tab and enable the tool.
- **Drawn:** both. `GhidrustApp::draw_debug_transport`.

### `dbg.tool_mode`

- **Label:** Debugger tool mode
- **Owner / home:** debug / transport
- **Calls:** debugger.enable_tool
- **Today:** `invoke` calls `toggle_debug_tool`. If `debugger.enabled` it sets `enabled` and `host_open` false. Otherwise it calls `DebuggerState::enable_tool` (`enabled`, `host_open`, Targets tab, `refresh_process_list` if the cache is empty). The checkbox in `draw_debug_transport` does the same on change. Default `enabled` is false, so the box starts unchecked. The floating host does not draw this checkbox.
- **Should:** Turn debugger tool mode on through `enable_tool`, or off by closing the host flag and clearing `enabled`. Off does not detach a session.
- **Drawn:** both. `GhidrustApp::draw_debug_transport` (Debug workspace only).

### `dbg.tab.targets`

- **Label:** Targets
- **Owner / home:** debug / tabs
- **Calls:** render_targets
- **Today:** No `invoke` match arm. `invoke_debug_tab` calls `DebuggerState::focus_tab(DebuggerPane::Targets)` (`host_open`, `enabled`, `active_tab`) and does not set status. On screen `render_tab_strip` selectable `Targets` sets `active_tab` only. The body is `render_targets`: mode note `Mode observe = read-only. Mode debug = break/step/regs/stack (same as MCP process_attach mode).`, plus the Targets controls. Empty cache text: `No process list loaded — click Refresh (Windows Toolhelp32 snapshot).`
- **Should:** Focus the Targets tab and show `render_targets`. Palette focus also opens the host and enables the tool. The on-screen tab only changes `active_tab`.
- **Drawn:** both. `render_tab_strip`. Body: `render_targets`.

### `dbg.tab.modules`

- **Label:** Modules
- **Owner / home:** debug / tabs
- **Calls:** render_modules
- **Today:** No `invoke` match arm. `invoke_debug_tab` calls `focus_tab(DebuggerPane::Modules)`. On screen `render_tab_strip` sets `active_tab`. `render_modules` with no session shows `No live target — attach one from Targets first.` and returns before the buttons. With a session and an empty cache: `No modules cached — click Refresh modules.`
- **Should:** Focus Modules and show `render_modules`. Without a session the pane is that one line.
- **Drawn:** both. `render_tab_strip`. Body: `render_modules`.

### `dbg.tab.membytes`

- **Label:** Memory Bytes
- **Owner / home:** debug / tabs
- **Calls:** render_memory_bytes
- **Today:** No `invoke` match arm. `invoke_debug_tab` calls `focus_tab(DebuggerPane::MemoryBytes)`. On screen `render_tab_strip` sets `active_tab`. `render_memory_bytes` with no session shows `No live target — attach one from Targets first.` With a session and no read yet: `No read yet — enter a VA + size and click Read.`
- **Should:** Focus Memory Bytes and show `render_memory_bytes`. Without a session the pane is that one line.
- **Drawn:** both. `render_tab_strip`. Body: `render_memory_bytes`.

### `dbg.tab.regions`

- **Label:** Regions
- **Owner / home:** debug / tabs
- **Calls:** render_regions
- **Today:** No `invoke` match arm. `invoke_debug_tab` calls `focus_tab(DebuggerPane::Regions)`. On screen `render_tab_strip` sets `active_tab`. `render_regions` with no session shows `No live target — attach one from Targets first.` Empty cache: `No regions cached — click Refresh regions.`
- **Should:** Focus Regions and show `render_regions`. Without a session the pane is that one line.
- **Drawn:** both. `render_tab_strip`. Body: `render_regions`.

### `dbg.tab.breakpoints`

- **Label:** Breakpoints
- **Owner / home:** debug / tabs
- **Calls:** render_breakpoints
- **Today:** No `invoke` match arm. `invoke_debug_tab` calls `focus_tab(DebuggerPane::Breakpoints)`. On screen `render_tab_strip` sets `active_tab`. `render_breakpoints` with no session shows `No live target — attach with mode=debug to set software breakpoints.` With an observe session: `Breakpoints require mode=debug. Re-attach/launch with Mode=debug on Targets.` Empty list: `No live breakpoints.`
- **Should:** Focus Breakpoints and show `render_breakpoints`. The add/refresh/clear row is drawn only for a debug-mode session.
- **Drawn:** both. `render_tab_strip`. Body: `render_breakpoints`.

### `dbg.tab.watches`

- **Label:** Watches
- **Owner / home:** debug / tabs
- **Calls:** render_watches
- **Today:** No `invoke` match arm. `invoke_debug_tab` calls `focus_tab(DebuggerPane::Watches)`. On screen `render_tab_strip` sets `active_tab`. `render_watches` with no session shows `No live target — attach first, then add pointer-chase expressions.` Empty watch list: `No watches.`
- **Should:** Focus Watches and show `render_watches`. Without a session the pane is that one line.
- **Drawn:** both. `render_tab_strip`. Body: `render_watches`.

### `dbg.tab.threads`

- **Label:** Threads
- **Owner / home:** debug / tabs
- **Calls:** render_threads
- **Today:** No `invoke` match arm. `invoke_debug_tab` calls `focus_tab(DebuggerPane::Threads)`. On screen `render_tab_strip` sets `active_tab`. `render_threads` with no session shows `No live target.` Observe session: `Threads pane uses process_threads (debug mode).` Empty cache: `No threads — Refresh or wait for a stop.`
- **Should:** Focus Threads and show `render_threads`. The Refresh button is drawn only in debug mode.
- **Drawn:** both. `render_tab_strip`. Body: `render_threads`.

### `dbg.tab.registers`

- **Label:** Registers
- **Owner / home:** debug / tabs
- **Calls:** render_registers
- **Today:** No `invoke` match arm. `invoke_debug_tab` calls `focus_tab(DebuggerPane::Registers)`. On screen `render_tab_strip` sets `active_tab`. `render_registers` with no session shows `No live target.` Observe session: `Registers require mode=debug (process_thread_context_get / set).` No cache: `No register cache — stop on a BP or Refresh after selecting a thread.`
- **Should:** Focus Registers and show `render_registers`. Set buttons appear only after a debug-mode register cache exists.
- **Drawn:** both. `render_tab_strip`. Body: `render_registers`.

### `dbg.tab.stack`

- **Label:** Stack
- **Owner / home:** debug / tabs
- **Calls:** render_stack
- **Today:** No `invoke` match arm. `invoke_debug_tab` calls `focus_tab(DebuggerPane::Stack)`. On screen `render_tab_strip` sets `active_tab`. `render_stack` with no session shows `No live target.` Observe session: `Stack requires mode=debug (process_stack).` Empty cache: `No frames — stop on a BP then Refresh.`
- **Should:** Focus Stack and show `render_stack`. The Refresh button is drawn only in debug mode.
- **Drawn:** both. `render_tab_strip`. Body: `render_stack`.

### `dbg.tab.console`

- **Label:** Console
- **Owner / home:** debug / tabs
- **Calls:** render_console
- **Today:** No `invoke` match arm. `invoke_debug_tab` calls `focus_tab(DebuggerPane::DebuggerConsole)`. On screen `render_tab_strip` sets `active_tab`. `render_console` always draws the debugger log, `Clear log`, `Export snapshot`, and `Run`. Empty log: `No events yet — type a command below.` This is not the agent `render_console_tab`.
- **Should:** Focus the debugger console and show `render_console`.
- **Drawn:** both. `render_tab_strip`. Body: `render_console`.

### `dbg.launch.browse_image`

- **Label:** Browse…
- **Owner / home:** debug / dialog
- **Calls:** launch image browse
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Browse…`. On screen, the Image row in `draw_launch_dialog` button `Browse…` opens `rfd` filtered to `exe`. A picked file fills `launch_image` and, if cwd is empty, `launch_cwd`. Cancel leaves the fields unchanged. The dialog is open only while `show_launch_dialog` is true.
- **Should:** Pick an executable and store it as the launch image, filling cwd from the parent when cwd is empty. Palette activation only sets the status string.
- **Drawn:** both. `draw_launch_dialog`.

### `dbg.launch.browse_cwd`

- **Label:** Browse…
- **Owner / home:** debug / dialog
- **Calls:** launch cwd browse
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Browse…`. On screen, the Cwd row in `draw_launch_dialog` button `Browse…` opens `rfd` `pick_folder` and stores the folder in `launch_cwd`. Cancel leaves cwd unchanged.
- **Should:** Pick a working directory into `launch_cwd`. Palette activation only sets the status string. This is a different button from the image Browse….
- **Drawn:** both. `draw_launch_dialog`.

### `dbg.launch.break_entry`

- **Label:** Break at entry
- **Owner / home:** debug / dialog
- **Calls:** launch break at entry
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Break at entry`. On screen, `draw_launch_dialog` checkbox `Break at entry` edits `launch_break_at_entry` and is disabled unless `attach_mode == Debug`. The field defaults to true. `launch_and_populate` sets `LaunchRequest.break_at_entry` only when mode is Debug and the box is checked. The dialog banner says `CREATE_SUSPENDED spawn + read-only attach. Not a debug break-at-entry — use Resume after inspect.` Palette activation does not flip the checkbox.
- **Should:** Include break-at-entry on a debug-mode launch. The checkbox is disabled in observe mode. The banner says the spawn is not a debug break-at-entry. Palette activation only sets the status string.
- **Drawn:** both. `draw_launch_dialog`.

### `dbg.launch.confirm`

- **Label:** Launch
- **Owner / home:** debug / dialog
- **Calls:** launch confirm
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Launch`. On screen, `draw_launch_dialog` button `Launch` calls `DebuggerState::launch_and_populate`. It is disabled when the image field is empty or a session already exists; the dialog then shows `Detach the current session before launching.` Empty image, if the method runs, sets `live_error` to `launch image path is required`. `process_launch` errors become `live_error`. Success closes the dialog, stores the session, sets `suspended` from the result, refreshes modules, and in debug mode `poll_stop(2000)`.
- **Should:** Launch the image with the dialog's args, cwd, mode, and break-at-entry flag via `process_launch`. Disabled with a session or an empty image. Palette activation only sets the status string and does not launch.
- **Drawn:** both. `draw_launch_dialog`.

### `dbg.launch.cancel`

- **Label:** Cancel
- **Owner / home:** debug / dialog
- **Calls:** launch cancel
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Cancel`. On screen, `draw_launch_dialog` button `Cancel` and the window close box set `show_launch_dialog` false. Palette activation does not close the dialog.
- **Should:** Close the Launch process dialog. Palette activation only sets the status string.
- **Drawn:** both. `draw_launch_dialog`.

### `dbg.resume`

- **Label:** Resume
- **Owner / home:** debug / transport
- **Calls:** process_resume
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Resume`. On screen, `render_session_bar` shows `Resume` only when a session exists and `suspended` is true. The click calls `DebuggerState::resume_session` → `process_resume`. Hover: `ResumeThread / continue debug session`. No session, if the method runs: `live_error` `no live session to resume`. Success clears `suspended` and `live_error`. Failure sets `live_error`. Palette activation does not resume.
- **Should:** Resume a suspended session via `process_resume`. The button is hidden unless the session is suspended. Palette activation only sets the status string.
- **Drawn:** both. `render_session_bar`.

### `dbg.detach`

- **Label:** Detach
- **Owner / home:** debug / transport
- **Calls:** process_detach
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Detach`. On screen, `render_session_bar` shows `Detach` when `session` is `Some` and calls `detach_session`, which calls `process_detach` and clears live caches (same path as `dbg.disconnect`). Palette activation does not detach.
- **Should:** Detach the current session via `process_detach` and clear live caches. The button is hidden with no session. Palette activation only sets the status string.
- **Drawn:** both. `render_session_bar`.

### `dbg.wait_stop`

- **Label:** Wait stop
- **Owner / home:** debug / transport
- **Calls:** process_wait
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Wait stop`. On screen, `render_debug_extras` button `Wait stop` is disabled unless `is_debug_mode()`; hover is `process_wait 5s`. The click calls `poll_stop(5000)` → `process_wait`. Non-timeout failures become `live_error` (`wait_timeout` is ignored). A stop event updates thread, registers, `last_stop`, and, if Follow PC is on, `mem_bytes_va_input`. No debug session: `poll_stop` returns immediately. Palette activation does not wait.
- **Should:** Wait up to 5 seconds for a debug stop via `process_wait`. Disabled unless mode=debug. Palette activation only sets the status string.
- **Drawn:** both. `render_debug_extras`.

### `dbg.refresh_debug`

- **Label:** Refresh debug
- **Owner / home:** debug / transport
- **Calls:** debugger refresh
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Refresh debug`. On screen, `render_debug_extras` button `Refresh debug` is disabled unless `is_debug_mode()`. The click calls `refresh_debug_views` (breakpoints, threads, registers, stack, watches). With no debug session the method returns immediately. Palette activation does not refresh.
- **Should:** Refresh the debug views for a debug-mode session. Disabled unless mode=debug. Palette activation only sets the status string.
- **Drawn:** both. `render_debug_extras`.

### `dbg.follow_pc`

- **Label:** Follow PC
- **Owner / home:** debug / transport
- **Calls:** follow pc
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Follow PC`. On screen, `render_debug_extras` checkbox `Follow PC` edits `follow_pc`. When a stop event arrives and the box is on, `poll_stop` copies `rip` into `mem_bytes_va_input`. It does not switch tabs. Palette activation does not toggle the box.
- **Should:** While checked, a debug stop writes the instruction pointer into the Memory Bytes VA field. Palette activation only sets the status string.
- **Drawn:** both. `render_debug_extras`.

### `dbg.targets.refresh`

- **Label:** Refresh process list
- **Owner / home:** debug / pane
- **Calls:** process_list
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Refresh process list`. On screen, `render_targets` button `Refresh process list` calls `refresh_process_list` → `process_list`. Failure clears the cache and sets `live_error`. Empty cache text: `No process list loaded — click Refresh (Windows Toolhelp32 snapshot).` Palette activation does not refresh.
- **Should:** Replace the process list from `process_list`. Errors land in `live_error` and clear the cache. Palette activation only sets the status string.
- **Drawn:** both. `render_targets`.

### `dbg.targets.attach_pid`

- **Label:** Attach by PID
- **Owner / home:** debug / pane
- **Calls:** process_attach
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Attach by PID`. On screen, `render_targets` button `Attach by PID` is disabled when the PID field is empty or a session exists. The click parses the field (`unwrap_or(0)`) and calls `attach` → `attach_and_populate` → `process_attach_opts` with `attach_mode`. PID 0 sets `live_error` `invalid PID`. Attach failure clears caches and sets `live_error`. Success stores the session and calls `refresh_after_attach`. Already attached: `Already attached — use Detach in the status bar to switch targets.` Palette activation does not attach.
- **Should:** Attach the typed PID in the selected mode (observe or debug) via `process_attach`. Disabled while a session exists or the field is empty. A non-numeric field attaches PID 0 and reports `invalid PID`. Palette activation only sets the status string.
- **Drawn:** both. `render_targets`.

### `dbg.targets.attach`

- **Label:** Attach
- **Owner / home:** debug / pane
- **Calls:** process_attach
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Attach`. On screen, each process row in `render_targets` has an `Attach` button, disabled while a session exists (`can_attach`). The click calls `attach_and_populate` for that row's PID (same path as Attach by PID). Palette activation does not attach.
- **Should:** Attach the row's PID in the current mode via `process_attach`. Disabled while a session exists. Palette activation only sets the status string. This is a different control from `Attach…` and from `Attach by PID`.
- **Drawn:** both. `render_targets`.

### `dbg.modules.refresh`

- **Label:** Refresh modules
- **Owner / home:** debug / pane
- **Calls:** process_modules
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Refresh modules`. On screen, `render_modules` draws `Refresh modules` only when a session exists. The click calls `process_modules`. Failure clears `modules_cache` and sets `live_error`. Empty cache: `No modules cached — click Refresh modules.` No session: the pane returns before the button with `No live target — attach one from Targets first.` Palette activation does not refresh.
- **Should:** Reload modules for the live session via `process_modules`. The button is absent without a session. Palette activation only sets the status string.
- **Drawn:** both. `render_modules`.

### `dbg.modules.memory`

- **Label:** Memory
- **Owner / home:** debug / pane
- **Calls:** focus memory bytes
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Memory`. On screen, each module row's `Memory` button (hover `Read Memory Bytes at module base`) writes the base into `mem_bytes_va_input`, sets size `256` if that field is empty, calls `process_read` for 256 bytes, and sets `active_tab` to Memory Bytes. Read errors clear `mem_bytes_last` and set `live_error`. The button is inside `render_modules`, so it is absent without a session. Palette activation does not read.
- **Should:** Read 256 bytes at the module base and switch to Memory Bytes. Palette activation only sets the status string.
- **Drawn:** both. `render_modules`.

### `dbg.modules.resolve`

- **Label:** Resolve
- **Owner / home:** debug / pane
- **Calls:** static_to_live
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Resolve`. On screen, `render_modules` button `Resolve` calls `static_to_live` with the module name and the RVA field (`parse_hex`, or 0 if the text is not hex). Success stores `static_map_result` as `{module} base={base} rva={rva} → live_va={live_va}`. Failure clears that result and sets `live_error`. The button is absent without a session. Palette activation does not resolve.
- **Should:** Map the typed module plus RVA to a live VA via `static_to_live`. A bad RVA is sent as 0. Palette activation only sets the status string.
- **Drawn:** both. `render_modules`.

### `dbg.regions.refresh`

- **Label:** Refresh regions
- **Owner / home:** debug / pane
- **Calls:** process_regions
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Refresh regions`. On screen, `render_regions` button `Refresh regions` (session required) calls `process_regions(session_id, 4096)`. Failure clears the cache and sets `live_error`. Empty cache: `No regions cached — click Refresh regions.` Palette activation does not refresh.
- **Should:** Reload memory regions via `process_regions` with a 4096 cap. The button is absent without a session. Palette activation only sets the status string.
- **Drawn:** both. `render_regions`.

### `dbg.mem.read`

- **Label:** Read
- **Owner / home:** debug / pane
- **Calls:** process_read
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Read`. On screen, `render_memory_bytes` button `Read` calls `process_read` at the VA field (`parse_hex` or 0) for the size field (parse failure uses 256, minimum 1). `Ok` stores the bytes and copies `r.error` into `live_error`. `Err` clears the last read and sets `live_error`. The button is absent without a session. Palette activation does not read.
- **Should:** Read the typed VA and size via `process_read` and show the hex/ASCII dump. A bad VA reads address 0. Palette activation only sets the status string.
- **Drawn:** both. `render_memory_bytes`.

### `dbg.bp.oneshot`

- **Label:** oneshot
- **Owner / home:** debug / pane
- **Calls:** breakpoint oneshot
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `oneshot`. On screen, `render_breakpoints` checkbox `oneshot` edits `bp_oneshot` (default false). `Add` passes that flag to `process_break_set`. The checkbox is drawn only for a debug-mode session. Palette activation does not toggle it.
- **Should:** Mark the next added software breakpoint as oneshot. Palette activation only sets the status string.
- **Drawn:** both. `render_breakpoints` (debug-mode session only).

### `dbg.bp.add`

- **Label:** Add
- **Owner / home:** debug / pane
- **Calls:** process_break_set
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Add`. On screen, `render_breakpoints` button `Add` parses the address as hex and calls `process_break_set` (software, `bp_oneshot`). Success logs `bp set id={id} addr={va:#x}`, clears the field, and `refresh_debug_views`. Failure sets `live_error`. A non-hex address does nothing and sets no error. The button is absent unless mode is debug. Palette activation does not add a breakpoint.
- **Should:** Set a software breakpoint at the typed address via `process_break_set`, honoring oneshot. A bad address is ignored. Palette activation only sets the status string.
- **Drawn:** both. `render_breakpoints` (debug-mode session only).

### `dbg.bp.refresh`

- **Label:** Refresh
- **Owner / home:** debug / pane
- **Calls:** process_break_list
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Refresh`. On screen, `render_breakpoints` button `Refresh` calls `refresh_debug_views`, which calls `process_break_list` and also refreshes threads, registers, stack, and watches, and returns immediately unless mode is debug. The button is absent outside debug mode. Palette activation does not refresh.
- **Should:** Refresh the live breakpoint list via `process_break_list`. The button also refreshes threads, registers, stack, and watches. Palette activation only sets the status string.
- **Drawn:** both. `render_breakpoints` (debug-mode session only).

### `dbg.bp.clear`

- **Label:** Clear
- **Owner / home:** debug / pane
- **Calls:** process_break_clear
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Clear`. On screen, each breakpoint row's `Clear` button calls `process_break_clear(session_id, Some(id), None)`. Success logs `bp clear id={id}` and `refresh_debug_views`. Failure sets `live_error`. There is no clear-all button. The grid is absent without a debug session or when the list is empty. Palette activation does not clear.
- **Should:** Clear that breakpoint id via `process_break_clear`. Palette activation only sets the status string.
- **Drawn:** both. `render_breakpoints` (one button per live breakpoint).

### `dbg.watch.matrix`

- **Label:** matrix heuristic
- **Owner / home:** debug / pane
- **Calls:** watch matrix
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `matrix heuristic`. On screen, `render_watches` checkbox `matrix heuristic` edits `watch_matrix_heuristic` (default false). `refresh_watches` passes it to `process_watch_expr`. The checkbox is absent without a session. Palette activation does not toggle it.
- **Should:** Pass the matrix-heuristic flag into `process_watch_expr` on add and refresh. Palette activation only sets the status string.
- **Drawn:** both. `render_watches`.

### `dbg.watch.add`

- **Label:** Add
- **Owner / home:** debug / pane
- **Calls:** process_watch_expr
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Add`. On screen, `render_watches` button `Add` calls `add_watch` (skips empty and duplicate expressions) then `refresh_watches`, which calls `process_watch_expr` per watch. Per-watch errors are stored on the `WatchResult`, not `live_error`. The button is absent without a session. Palette activation does not add a watch.
- **Should:** Add the expression and evaluate it with `process_watch_expr`. Empty and duplicate expressions are ignored. Palette activation only sets the status string.
- **Drawn:** both. `render_watches`.

### `dbg.watch.refresh_all`

- **Label:** Refresh all
- **Owner / home:** debug / pane
- **Calls:** refresh watches
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Refresh all`. On screen, `render_watches` button `Refresh all` calls `refresh_watches` → `process_watch_expr` for every watch, using `watch_matrix_heuristic`. No session: the method returns immediately. The button is absent without a session. Palette activation does not refresh.
- **Should:** Re-evaluate every watch via `process_watch_expr`. Palette activation only sets the status string.
- **Drawn:** both. `render_watches`.

### `dbg.watch.scan`

- **Label:** Scan
- **Owner / home:** debug / pane
- **Calls:** process_scan
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Scan`. On screen, `render_watches` button `Scan` calls `process_scan_mem` with the AOB and string fields (`ScanOpts::default` for the rest). Success stores hits and logs `scan hits={n} truncated={t} bytes={n}`. Failure sets `live_error`. The button is absent without a session. Palette activation does not scan.
- **Should:** Scan the session for the AOB and/or string. The button calls `process_scan_mem`, not a function named `process_scan`. Palette activation only sets the status string.
- **Drawn:** both. `render_watches`.

### `dbg.watch.delete`

- **Label:** Delete
- **Owner / home:** debug / pane
- **Calls:** delete watch
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Delete`. On screen, each watch row's `Delete` button calls `remove_watch` then `refresh_watches`. The grid is absent when there are no watches or no session. Palette activation does not delete.
- **Should:** Remove that watch expression and refresh the remaining ones. Palette activation only sets the status string.
- **Drawn:** both. `render_watches` (one button per watch).

### `dbg.threads.refresh`

- **Label:** Refresh
- **Owner / home:** debug / pane
- **Calls:** process_threads
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Refresh`. On screen, `render_threads` button `Refresh` calls `refresh_debug_views`, which calls `process_threads` and also breakpoints, registers, stack, and watches. The method returns immediately unless mode is debug. The button is absent outside debug mode (`Threads pane uses process_threads (debug mode).`). Clicking a TID selectable sets `active_thread_id` and refreshes the same way. Palette activation does not refresh.
- **Should:** Refresh threads via `process_threads`. The button refreshes the other debug views as well. Palette activation only sets the status string.
- **Drawn:** both. `render_threads` (debug-mode session only).

### `dbg.registers.refresh`

- **Label:** Refresh
- **Owner / home:** debug / pane
- **Calls:** process_thread_context_get
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Refresh`. On screen, `render_registers` button `Refresh` calls `refresh_debug_views`, which calls `process_thread_context_get` for `active_thread_id` and also the other debug views. It returns immediately unless mode is debug. The button is absent outside debug mode. Palette activation does not refresh.
- **Should:** Refresh registers via `process_thread_context_get`. The button also refreshes breakpoints, threads, stack, and watches. Palette activation only sets the status string.
- **Drawn:** both. `render_registers` (debug-mode session only).

### `dbg.registers.set`

- **Label:** Set
- **Owner / home:** debug / pane
- **Calls:** process_thread_context_set
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Set`. On screen, each register row's `Set` button, and Enter in that row's field, calls `apply_register_edit` → `process_thread_context_set`. Errors, stored in `live_error`: `no session`, `registers require mode=debug`, `no active thread`, `bad hex for {name}: {raw}`, `unknown register {name}`, or the set error. Success logs `process_thread_context_set {name}={val:#x} tid={tid}`. Set is drawn only after a register cache exists. Palette activation does not set a register.
- **Should:** Write that register's hex field through `process_thread_context_set`. The failure strings above are the ones the method sets. Palette activation only sets the status string.
- **Drawn:** both. `render_registers` (one Set per register, after a debug-mode cache exists).

### `dbg.stack.refresh`

- **Label:** Refresh
- **Owner / home:** debug / pane
- **Calls:** process_stack
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Refresh`. On screen, `render_stack` button `Refresh` calls `refresh_debug_views`, which calls `process_stack(session_id, tid, 32)` and the other debug views. It returns immediately unless mode is debug. The button is absent outside debug mode (`Stack requires mode=debug (process_stack).`). A PC link copies `rip` into the memory VA field and switches to Memory Bytes. Palette activation does not refresh.
- **Should:** Refresh the stack via `process_stack` (32 frames). The button also refreshes the other debug views. Palette activation only sets the status string.
- **Drawn:** both. `render_stack` (debug-mode session only).

### `dbg.console.clear`

- **Label:** Clear log
- **Owner / home:** debug / pane
- **Calls:** debugger console clear
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Clear log`. On screen, `render_console` button `Clear log` clears `debugger.console_log`. It does not clear `app.console`. Palette activation does not clear the log.
- **Should:** Clear the debugger session log. The agent console log stays. Palette activation only sets the status string.
- **Drawn:** both. `render_console`.

### `dbg.console.export`

- **Label:** Export snapshot
- **Owner / home:** debug / pane
- **Calls:** process_export_snapshot
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Export snapshot`. On screen, `render_console` button `Export snapshot` is disabled when `session` is `None`. Hover: `process_export_snapshot`. The click calls `process_export_snapshot(session_id, watches, empty breakpoints slice)`. Success logs `snapshot ok bytes={n}` and the first 12 JSON lines. Failure sets `live_error`. Palette activation does not export.
- **Should:** Export a session snapshot via `process_export_snapshot` into the debugger log. Disabled with no session. Palette activation only sets the status string.
- **Drawn:** both. `render_console`.

### `dbg.console.run`

- **Label:** Run
- **Owner / home:** debug / pane
- **Calls:** debugger console run
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Run`. On screen, `render_console` button `Run` and Enter in the command field call `run_console_command`. The line is logged as `> {line}`. Built-ins with a session: `continue`/`g`/`c` → `process_continue` (`continue ok` or `continue error: {e}`); `pause`/`break`/`interrupt` → `process_pause`; `step`/`stepi`/`si` → `process_step_into` then `poll_stop(2000)`; `stepover`/`next`/`ni` → `process_step_over`; `regs`/`registers` and `threads` refresh views; `help` lists those commands. The same words with no session log `no live session — attach/launch first`. Other lines that start with `process_` or contain `{` go through `mcp_host::parse_tool_line` / `invoke_tool` (`parse error: {e}` on failure). Palette activation does not run a command.
- **Should:** Run the debugger console line: built-in continue/pause/step/regs/threads, or a `process_*` / JSON tool line. No session reports `no live session — attach/launch first` for the built-ins. Palette activation only sets the status string.
- **Drawn:** both. `render_console`.

## Agent

Grok PTY (Start, Stop, Restart, Setup) and the Console log. There is no separate chat transcript.

### `chrome.console_grip`

- **Label:** Drag to resize console
- **Owner / home:** agent / workspace
- **Calls:** console_height
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to the ledger label `Drag to resize console`. On screen the bottom `console` panel in `GhidrustApp`'s frame (`app/mod.rs`) allocates a drag strip (`Sense::drag`), paints a handle, and on drag writes `console_height` clamped between `console_min` and the screen max. Hover text is `Drag to resize console`. The panel is drawn only when `show_console` is true and the workspace is not Defend or Agent. The Dig footer grip `network_v_grip` is a different strip: it resizes `dig_footer_height` and has no hover label.
- **Should:** Dragging the console dock's top edge changes `console_height`. Palette activation only sets that status string, so the height stays put.
- **Drawn:** both. Bottom-dock grip in `app/mod.rs` (no separate function); palette row in `draw_command_palette`.

### `chrome.bottom.grok`

- **Label:** Grok
- **Owner / home:** agent / workspace
- **Calls:** BottomTab::Grok
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Grok`. On screen, `render_bottom_dock` (`session_api.rs`) selectable `Grok` sets `grok_pane.tab = BottomTab::Grok`, and the dock then calls `render_grok_tab`. That dock is hidden on Defend and Agent. On the Agent workspace, `agent_grok_column` (`ws_agent.rs`) has the same selectable and always calls `render_grok_tab`; the Console column stays visible beside it. Selecting Grok does not call `invoke`.
- **Should:** Select the Grok bottom tab so `render_grok_tab` is the dock body. On the Agent workspace both columns stay up, so the selectable only changes `grok_pane.tab` and which label is highlighted. Palette activation only sets the status string.
- **Drawn:** both. `render_bottom_dock` and `GhidrustApp::agent_grok_column`.

### `chrome.bottom.console`

- **Label:** Console
- **Owner / home:** agent / workspace
- **Calls:** BottomTab::Console
- **Today:** No `invoke` match arm. The `other` arm sets `app.status` to `Console`. On screen, `render_bottom_dock` selectable `Console` sets `grok_pane.tab = BottomTab::Console`, clears `keyboard_captured`, and calls `render_console_tab`. Hidden on Defend and Agent. On the Agent workspace, `agent_console_column` sets the same tab and always calls `render_console_tab`; the comment there says the visible Console column must not clear `keyboard_captured`.
- **Should:** Select the Console tab and show `render_console_tab`. The Agent workspace keeps both columns. Palette activation only sets the status string.
- **Drawn:** both. `render_bottom_dock` and `GhidrustApp::agent_console_column`.

### `window.dock.console`

- **Label:** Console (dock)
- **Owner / home:** agent / workspace
- **Calls:** show_console
- **Today:** `invoke` toggles `app.show_console`. Default at startup is `true`. The bottom dock in `app/mod.rs` is painted only while `show_console` is true and the workspace is not Defend or Agent. There is no on-screen control labeled `Console (dock)`. The Agent workspace paints Grok and Console in the center regardless of `show_console`.
- **Should:** Show or hide the bottom console dock. On Defend and Agent the flag does not change what that frame paints in the center.
- **Drawn:** palette-only (`draw_command_palette`).

### `grok.start`

- **Label:** Start Grok
- **Owner / home:** agent / workspace
- **Calls:** start_grok_pty
- **Today:** `invoke` calls `grok_start` → `GhidrustApp::start_grok_pty(100, 28, ctx)`. Missing binary: `Grok not found. Open Setup to install it.` Missing CLI: `ghidrust CLI not found next to the GUI or on PATH — build ghidrust (cargo build -p ghidrust-cli -release) so MCP can start`, or `ghidrust CLI missing at {path} — MCP cannot start`. `start_pty_session` can also fail with `skill write failed ({e}); expected destination {path}`. Failures go to `grok_pane.last_error` and `log_error("Grok TUI failed: {e}")`. Success stores the PTY, sets `request_term_focus` and `keyboard_captured`, and logs the project/grok/mcp paths. On screen, `render_grok_pane` shows the filled `Start Grok` button only when no session is running; the click calls `begin_session` → the same `start_grok_pty` with cols 100 and rows 28. The button stays enabled when grok is missing. The status line can read `Grok not found`, `Grok ready`, `Grok ready · {version}`, or the first line of `last_error` / `install_status`.
- **Should:** Spawn the Grok TUI in the PTY after writing MCP, skill, and context files. Failure text is the strings above. The button is the pre-session control; Stop replaces it once a session exists.
- **Drawn:** both. `render_grok_pane` via `render_grok_tab` (bottom dock when the Grok tab is selected, and `agent_grok_column`).

### `grok.stop`

- **Label:** Stop
- **Owner / home:** agent / workspace
- **Calls:** stop_session
- **Today:** `invoke` calls `GrokPaneState::stop_session`, which drops the session, clears keyboard capture and focus request, and sets status `Grok session stopped.`. On screen the filled `Stop` button in `render_grok_pane` calls the same method, and it is drawn only while a session is running.
- **Should:** Stop the Grok PTY session and show `Grok session stopped.` The on-screen button exists only while the session is up. Palette activation stops it even when the button is hidden.
- **Drawn:** both. `render_grok_pane`.

### `grok.restart`

- **Label:** Restart
- **Owner / home:** agent / workspace
- **Calls:** start_grok_pty
- **Today:** `invoke` calls `stop_session` then `grok_start` (`start_grok_pty(100, 28, ctx)`), with the same failure strings as `grok.start`. On screen, `render_grok_pane` draws a quiet `Restart` button only while a session is running; the click calls `stop_session` then `begin_session` → `start_grok_pty` at 100×28.
- **Should:** Stop the current PTY and start another. Failures match Start Grok. The on-screen button exists only while a session is running.
- **Drawn:** both. `render_grok_pane`.

### `grok.install`

- **Label:** Install Grok Build…
- **Owner / home:** agent / workspace
- **Calls:** spawn_install_grok
- **Today:** `invoke` calls `grok_install` → `agent_pane::spawn_install_grok`. The returned string is logged and stored in `grok_pane.install_status` (the status line shows its first line). Unsupported platform: `Install: unsupported platform. See https://github.com/xai-org/grok-build`. Spawn failure: `Failed to spawn installer ({e}).` plus `Run manually:` and `Docs:`. Success: `Started installer: {display}` and `When it finishes, open Setup and choose Re-scan for grok.` On screen the same call runs from the `Setup` menu item `Install Grok Build…` in `setup_menu`, which is drawn only when no session is running.
- **Should:** Spawn the platform Grok Build installer and show that status sentence. The menu item is hidden while a PTY session is running; the palette command still runs.
- **Drawn:** both. `setup_menu` inside `render_grok_pane`.

### `grok.rescan`

- **Label:** Re-scan for grok
- **Owner / home:** agent / workspace
- **Calls:** refresh_grok_binary
- **Today:** `invoke` calls `grok_rescan`: clears `install_status` and `last_error`, calls `GrokPaneState::refresh_grok_binary`, and logs `Found grok at {path}` or `grok not found on PATH — install first`. On screen the `Setup` menu item calls the same sequence from `render_grok_tab`. The menu is drawn only when no session is running.
- **Should:** Look up `grok` on PATH again and log found-or-missing. The menu item is hidden while a session is running.
- **Drawn:** both. `setup_menu` inside `render_grok_pane`.

### `grok.probe`

- **Label:** Probe version
- **Owner / home:** agent / workspace
- **Calls:** probe_grok_version
- **Today:** `invoke` calls `grok_probe`. With no `grok_bin` it returns without a log line. With a binary, `ghidrust_agent::probe_grok_version` success logs `grok -version → {v}` and stores `version_probe`. Failure stores `(error) {e}` and `log_warn`s `grok -version failed: {e}`. The status line then shows `Grok ready · {version}` or `Version probe failed` / `Version probe failed: {line}`. On screen the `Setup` menu item is `add_enabled(grok_bin.is_some())`, so it is disabled when grok was not found. The menu exists only before a session.
- **Should:** Run `grok -version` and show the version or the probe failure. Disabled on screen when no binary is known. Palette activation with no binary does nothing visible.
- **Drawn:** both. `setup_menu` inside `render_grok_pane`.

### `console.clear`

- **Label:** Clear
- **Owner / home:** agent / workspace
- **Calls:** clear console log
- **Today:** `invoke` clears `app.console` and `app.console_severity`. It does not clear the debugger console log. The Agent column `Clear` button (`agent_console_column`) and the bottom-dock `Clear` button (`render_bottom_dock`, only while the Console tab is selected) both call `invoke(self, "console.clear")`.
- **Should:** Clear the analyzer/script console log and its severity prefixes. It leaves the debugger console log alone.
- **Drawn:** both. `GhidrustApp::agent_console_column` and `render_bottom_dock`.

### `pane.pane_agent_console`

- **Label:** Grok
- **Owner / home:** agent / workspace
- **Calls:** render_grok_tab
- **Today:** No `invoke` match arm. `invoke_pane` handles `pane.*`: for `PaneKind::AgentConsole` it sets `show_console = true` and `grok_pane.tab = BottomTab::Grok`. It does not toggle `pane_open`. The next bottom-dock paint calls `render_grok_tab` when that tab is selected and the dock is visible (not Defend, not Agent). The Agent workspace already calls `render_grok_tab` from `agent_grok_column` every frame. A floating `Grok` provider window is not opened by this command. If `pane_open` were set some other way, `draw_provider_panes` would hit the `_` arm and call `panes::empty_state` (Console/AgentConsole `backend_pending_message` is `""`, plus the catalog sentence `Pane is present in the shell catalog. Backing analysis and interactive actions land in later work — see internal UI notes.`).
- **Should:** Show the bottom dock on the Grok tab, whose body is `render_grok_tab`. It does not open the empty provider window.
- **Drawn:** both. Palette row; the surface is `render_grok_tab` via `render_bottom_dock` or `agent_grok_column`.

### `pane.pane_console_win`

- **Label:** Console
- **Owner / home:** agent / workspace
- **Calls:** render_console_tab
- **Today:** No `invoke` match arm. `invoke_pane` toggles `pane_open` for `PaneKind::Console` (default false). It does not call `render_console_tab`. When that flag is true, `draw_provider_panes` has no Console arm and calls `panes::empty_state` in a window titled `Console`. The live log is `render_console_tab`, used by `render_bottom_dock` and `agent_console_column`.
- **Should:** The calls field names `render_console_tab`. Palette activation opens or closes an empty `Console` provider window instead. The log the label suggests is the bottom-dock / Agent column console.
- **Drawn:** both. Palette row, and `panes::empty_state` from `draw_provider_panes` when the pane flag is on.

## Search

Command palette and the Search commands. The palette is the menu bar.

### `chrome.menu.search`

- **Label:** Search
- **Owner / home:** shell / palette
- **Calls:** draw_menubar
- **Today:** Palette row in the Search group. `invoke` calls `reveal_palette` with query `search.`. `draw_menubar` is an empty stub.
- **Should:** Open a Search menu. Label and code disagree: activation filters the palette, and `draw_menubar` draws no menu.
- **Drawn:** palette-only

### `chrome.palette`

- **Label:** Search
- **Owner / home:** shell / topbar
- **Calls:** command palette
- **Today:** `draw_shell_top_bar` draws a search icon whose hover is `Search (Ctrl+K)`. Click calls `invoke`, which calls `open_palette` (palette open, query cleared, focus requested). Ctrl+K in `take_palette_shortcut` toggles the same flag. `draw_command_palette` draws a window titled "Search" with hint "Search". Enter on a non-empty query runs the first match. Escape closes it. Empty filter text is `No matches`. Choosing a row calls `invoke` on that id. A `reveal_palette` hit leaves the palette open; any other hit closes it. This id is also a palette row in the Reverse group.
- **Should:** Open command search. The ledger label is Search. The icon's hover text is `Search (Ctrl+K)`.
- **Drawn:** both. `draw_shell_top_bar` and `draw_command_palette`.

### `search.memory`

- **Label:** Search memory…
- **Owner / home:** reverse / palette
- **Calls:** show_search_memory_dialog
- **Today:** `invoke` sets `show_search_memory_dialog = true`. `draw_shell_dialogs` draws `Search Memory`. Cancel clears the flag. Search calls `run_search_memory`. Failure sets status `error: {e}` (logged) and leaves the dialog open. `run_search_memory` returns `no program loaded` when no program is loaded, or a hex-pattern parse error. Success stores up to 500 `memory_hits`, clears `text_hits`, sets `show_search_results`, sets `last_search_kind` to `SearchKind::Memory`, and sets status `Memory search: {n} hit(s) for '{query}'`.
- **Should:** Open the memory-pattern dialog and run the search, or report `no program loaded` or a pattern parse error.
- **Drawn:** palette-only

### `search.text`

- **Label:** Search program text…
- **Owner / home:** reverse / palette
- **Calls:** show_search_text_dialog
- **Today:** `invoke` sets `show_search_text_dialog = true`. `draw_shell_dialogs` draws `Search Program Text` with a `Case insensitive` checkbox. Cancel clears the flag. Search calls `run_search_text`. Failure sets status `error: {e}` (logged). `run_search_text` returns `no program loaded` when no program is loaded. An empty query yields zero hits and still succeeds. Success stores up to 500 `text_hits`, clears `memory_hits`, sets `show_search_results` and `last_search_kind` to `SearchKind::Text`, and sets status `Text search: {n} hit(s) for '{query}'`.
- **Should:** Open the program-text dialog and run the search, or report `no program loaded`.
- **Drawn:** palette-only

### `search.strings`

- **Label:** For Strings…
- **Owner / home:** reverse / palette
- **Calls:** PaneKind::DefinedStrings
- **Today:** `invoke` calls `open_pane(app, PaneKind::DefinedStrings)`, which sets `pane_open` for that kind to true and does not toggle it closed. `draw_provider_panes` paints the open window with `ui_defined_strings`.
- **Should:** Open the Defined Strings window.
- **Drawn:** palette-only

### `search.crypto_constants`

- **Label:** For Crypto Constants…
- **Owner / home:** crypto / palette
- **Calls:** decrypt_pane.focus
- **Today:** `invoke` matches this id and calls `focus_decrypt(app, DecryptTab::Constants)`. That calls `DecryptPaneState::focus` and sets `pane_open` for `PaneKind::Decrypt` to true. It does not set `crypto_constants_focus_va` and does not run Find Crypt. The Constants tab in `ui_decrypt_window` lists `crypt_constants` (filled when analysis copies analyzer output). An empty list draws "No hits — run Find Crypt analyzer."
- **Should:** Open Decrypt on the Constants tab over the stored Find Crypt hits, including that empty-state line. The label reads like a search; the code only focuses the tab.
- **Drawn:** palette-only

### `search.recovered_strings`

- **Label:** For Recovered Strings…
- **Owner / home:** crypto / palette
- **Calls:** decrypt_pane.focus
- **Today:** `invoke` calls `focus_decrypt(app, DecryptTab::Strings)`, which sets the Decrypt tab and opens `PaneKind::Decrypt`. It does not call `recover_strings_at_function`. The Strings tab lists `obfuscated_strings`. An empty list draws "No hits — run Obfuscated Strings analyzer."
- **Should:** Open Decrypt on the Strings tab over stored Obfuscated Strings hits, including that empty-state line. The label reads like a search; the code only focuses the tab.
- **Drawn:** palette-only

### `search.crypto_caps`

- **Label:** For Crypto Capabilities…
- **Owner / home:** crypto / palette
- **Calls:** decrypt_pane.focus
- **Today:** `invoke` calls `focus_decrypt(app, DecryptTab::Capabilities)`, which sets the Decrypt tab and opens `PaneKind::Decrypt`. The Capabilities tab lists `crypto_capabilities`. An empty list draws "No hits — run Crypto Capabilities analyzer."
- **Should:** Open Decrypt on the Capabilities tab over stored Crypto Capabilities hits, including that empty-state line. The label reads like a search; the code only focuses the tab.
- **Drawn:** palette-only

### `search.decrypt`

- **Label:** Decrypt…
- **Owner / home:** crypto / palette
- **Calls:** open_decrypt_at
- **Today:** `invoke` calls `open_decrypt`. When `listing_focus_va` is `Some`, that calls `open_decrypt_at(va, None)`, which loads up to 256 bytes via `bytes_at` (empty when the read misses), calls `DecryptPaneState::load_bytes`, focuses `DecryptTab::Bake`, sets `va_input` / `va_len`, and opens the Decrypt pane. When there is no listing cursor, `open_decrypt` only sets `pane_open` for `PaneKind::Decrypt` and does not call `open_decrypt_at`.
- **Should:** Open Decrypt loaded from the listing cursor, 256 bytes, Bake tab. With no cursor the call still opens an empty Decrypt pane and skips `open_decrypt_at`.
- **Drawn:** palette-only

### `search.scalars`

- **Label:** For Scalars…
- **Owner / home:** reverse / palette
- **Calls:** show_search_scalars_dialog
- **Today:** `invoke` sets `show_search_scalars_dialog = true`. `draw_shell_dialogs` draws `Search For Scalars`. Cancel clears the flag. Search calls `run_search_scalars`. Failure sets status `error: {e}` via `log_error`. Failures include `min: {e}`, `max: {e}` (`empty` or a parse error from `parse_scalar_input`), and `min > max`. Success stores up to 1000 `text_hits`, clears `memory_hits`, sets `show_search_results` and `last_search_kind` to `SearchKind::Scalars`, and sets status `Scalar search [{min}, {max}]: {n} hit(s)`.
- **Should:** Open the scalar-range dialog and search listing operands, or report a bound parse error or `min > max`.
- **Drawn:** palette-only

### `search.addr_tables`

- **Label:** For Address Tables…
- **Owner / home:** reverse / palette
- **Calls:** address_table_hits
- **Today:** `invoke` calls `show_address_tables`. That sets `show_search_address_tables_dialog = true`. When a program is loaded it also sets `text_hits` from `address_table_hits`, clears `memory_hits`, and sets `show_search_results = true`. With no program it still opens the dialog and leaves existing hits unchanged. `draw_shell_dialogs` draws `Address Tables` and a `Show results` button that sets `show_search_results`. `address_table_hits` maps `program.analysis.address_tables` to hits (`{count} entries starting {base:#x}`).
- **Should:** Show analyzer address tables in the Address Tables dialog and, when a program is loaded, also in Search Results.
- **Drawn:** palette-only

### `search.insn_patterns`

- **Label:** Instruction Patterns…
- **Owner / home:** reverse / palette
- **Calls:** show_search_insn_dialog
- **Today:** `invoke` sets `show_search_insn_dialog = true`. `draw_shell_dialogs` draws `Search Instruction Patterns` (mnemonic and operands; an empty field does not filter). Cancel clears the flag. Search calls `run_search_instruction_patterns`. An empty listing returns `no listing loaded`, and the dialog stays open with status `error: {e}` (`log_error`). Success stores up to 1000 `text_hits`, clears `memory_hits`, sets `show_search_results` and `last_search_kind` to `SearchKind::Instructions`, and sets status `Instruction pattern hits: {n} for \`{mnemonic} {operands}\``.
- **Should:** Open the instruction-pattern dialog and search the decoded listing, or report `no listing loaded`.
- **Drawn:** palette-only

### `search.direct_refs`

- **Label:** For Direct References…
- **Owner / home:** reverse / palette
- **Calls:** direct_references
- **Today:** `invoke` calls `GhidrustApp::direct_references`. With no `listing_focus_va` it sets status `Select a listing address first` (`log_warn`) and returns. Otherwise it fills `text_hits` from `xrefs_to_va`, clears `memory_hits`, sets `show_search_results`, and sets status `{n} direct reference(s) to {va:#x}` (logged). It does not set `last_search_kind`.
- **Should:** List xrefs to the listing cursor in Search Results, or report `Select a listing address first`.
- **Drawn:** palette-only

### `search.match_insn`

- **Label:** For Matching Instructions…
- **Owner / home:** reverse / palette
- **Calls:** show_search_insn_dialog
- **Today:** `invoke` sets `show_search_insn_dialog = true`, the same flag and dialog as `search.insn_patterns` (`Search Instruction Patterns`, `run_search_instruction_patterns`, failure `no listing loaded`). The label says For Matching Instructions…; the call opens the instruction-pattern dialog and does not run a separate matcher.
- **Should:** Open the shared instruction-pattern dialog and search the listing, or report `no listing loaded`.
- **Drawn:** palette-only

### `search.repeat`

- **Label:** Repeat Search
- **Owner / home:** reverse / palette
- **Calls:** repeat_search
- **Today:** `invoke` calls `GhidrustApp::repeat_search`. It reruns `run_search_memory`, `run_search_scalars`, `run_search_instruction_patterns`, or `run_search_text` from `last_search_kind`. `None` returns `No completed search to repeat`. Any error sets status `Search: {e}` (`log_warn`). Address-table and direct-reference searches do not set `last_search_kind`, so Repeat does not rerun them.
- **Should:** Rerun the last memory, scalar, instruction, or text search, or report `Search: No completed search to repeat` and the same errors as that search.
- **Drawn:** palette-only

### `search.results`

- **Label:** Search Results
- **Owner / home:** reverse / dialog
- **Calls:** show_search_results
- **Today:** `invoke` sets `show_search_results = true`. `draw_shell_dialogs` draws the `Search Results` window. Close clears the flag. Each memory or text hit is a button that calls `goto_address_str` when the hit has a VA. When both hit lists are empty the window shows `No hits.`
- **Should:** Show the current memory and text hits and go to a hit's address.
- **Drawn:** palette-only

## Settings

Gear menu, Appearance (including Dark and Light), layouts, preferences, plugins, and Help.

### `chrome.theme_toggle`

- **Label:** Theme: Dark
- **Owner / home:** shell / gear
- **Calls:** theme.toggle
- **Today:** `invoke` calls `toggle_theme`, which runs `ThemeMode::toggle` (`Dark` ↔ `Light`), then `apply_theme`, then logs `"{appearance display_name} → {theme:?}"`. `headless` starts at `ThemeMode::Dark`. `gear_id` drops this id from the palette. `GEAR_ROWS` does not list it. No widget is labeled "Theme: Dark". That string is `AppearanceTheme::mode_label` and is written only into the Configure change log. The Configure dialog's Dark/Light (Neon/Amber on Future Console) rows assign the mode directly and do not call `toggle_theme`. `crates/ghidrust-gui/src/theme.rs` applies a spec and draws no toggle.
- **Should:** Flip light/dark and show the mode label. The flip function exists. No on-screen control calls this id.
- **Drawn:** not drawn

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

### `file.configure`

- **Label:** Configure…
- **Owner / home:** shell / gear
- **Calls:** show_configure_dialog
- **Today:** Gear row labeled Appearance, not Configure…. Click calls `invoke`, which calls `open_configure`: `configure_section = ConfigureSection::Appearance` and `show_configure_dialog = true`. `gear_id` removes this id from the palette. `draw_shell_dialogs` shows the window "Configure" with Appearance and Plugins sections. Appearance lists Quiet, Classic Ghidrust, Modern, and Future Console, plus Dark/Light (Neon/Amber on Future Console). Plugins is a read-only grid of `PLUGIN_CATALOG` (`Ghidrust plugins are compile-time; this lists every provider shipped.`). Close sets `show_configure_dialog = false`.
- **Should:** Open configure. Label and code disagree: the gear row says Appearance, and the window title is Configure without the ellipsis.
- **Drawn:** on-screen. Gear row "Appearance" in `draw_shell_top_bar`. Dialog: `draw_shell_dialogs`.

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

### `dialogs.configure.appearance`

- **Label:** Appearance
- **Owner / home:** dialogs / dialog
- **Calls:** ConfigureSection::Appearance
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Appearance`. On screen, `draw_shell_dialogs` draws `selectable_label(..., "Appearance")` in the "Configure" window while `show_configure_dialog` is set. Click sets `configure_section` to `ConfigureSection::Appearance` and shows the theme list. `open_configure` (not this id) also starts on Appearance.
- **Should:** Switch the Configure dialog to the Appearance section. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.configure.plugins`

- **Label:** Plugins
- **Owner / home:** dialogs / dialog
- **Calls:** ConfigureSection::Plugins
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Plugins`. On screen, the matching `selectable_label` sets `configure_section` to `ConfigureSection::Plugins`. That page states "Ghidrust plugins are compile-time; this lists every provider shipped." and draws a read-only grid of `PLUGIN_CATALOG` (Plugin, Kind, State, Description). Nothing in the grid toggles a plugin.
- **Should:** Show the compile-time plugin catalog. It does not enable or disable plugins. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.configure.quiet`

- **Label:** Quiet
- **Owner / home:** dialogs / dialog
- **Calls:** AppearanceTheme::Quiet
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Quiet`. On screen, `draw_shell_dialogs` loops `AppearanceTheme::ALL` and `selectable_label` uses `theme.display_name()`, which is `Quiet` for `AppearanceTheme::Quiet`. Click sets `appearance` and calls `apply_theme` immediately. Hover text is `theme.description()`: "Neutral warm-gray surfaces with a single periwinkle accent." The log line is `Appearance → {display_name} ({mode_label})`.
- **Should:** Select the Quiet appearance and apply it immediately. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.configure.classic`

- **Label:** Classic Ghidrust
- **Owner / home:** dialogs / dialog
- **Calls:** AppearanceTheme::ClassicGhidrust
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Classic Ghidrust`. On screen, the same `AppearanceTheme::ALL` loop selects `AppearanceTheme::ClassicGhidrust` when that `display_name()` row is clicked, then `apply_theme`. Hover text: "Original Ghidrust CodeBrowser palette (M3-inspired purple)." The section caption says "Classic Ghidrust is the historical default."
- **Should:** Select Classic Ghidrust and apply it immediately. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.configure.modern`

- **Label:** Modern
- **Owner / home:** dialogs / dialog
- **Calls:** AppearanceTheme::Modern
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Modern`. On screen, clicking the `Modern` `display_name()` row sets `AppearanceTheme::Modern` and calls `apply_theme`. Hover text: "Google Material 3 baseline color roles with light and dark schemes."
- **Should:** Select the Modern appearance and apply it immediately. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.configure.future`

- **Label:** Future Console
- **Owner / home:** dialogs / dialog
- **Calls:** AppearanceTheme::FutureConsole
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Future Console`. On screen, clicking that `display_name()` row sets `AppearanceTheme::FutureConsole` and calls `apply_theme`. Hover text: "Amber Console industrial CRT / neon plasma panel (ported design tokens)." When this theme is selected the mode caption becomes "Gas:" and the mode buttons read "Neon" and "Amber". A muted line says "Future Console tokens transcribed 1:1 from Amber Console (BSD-3-Clause)."
- **Should:** Select Future Console and apply it immediately, which also renames the mode buttons to Neon and Amber. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.configure.dark`

- **Label:** Dark
- **Owner / home:** dialogs / dialog
- **Calls:** ThemeMode::Dark
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Dark`. On screen there is one selectable, caption `Dark` unless appearance is `FutureConsole`, in which case the caption is `Neon`. Click sets `theme` to `ThemeMode::Dark` and calls `apply_theme`. `headless` starts on `ThemeMode::Dark`.
- **Should:** Set dark mode. Gap: the widget is shared with Neon; the visible caption is "Dark" only when appearance is not Future Console.
- **Drawn:** both. On screen: `draw_shell_dialogs` (same widget as `dialogs.configure.neon`). Palette: `draw_command_palette` (Reverse).

### `dialogs.configure.neon`

- **Label:** Neon
- **Owner / home:** dialogs / dialog
- **Calls:** ThemeMode::Dark
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Neon`. There is no second widget. The dark-mode selectable is labeled `Neon` only while appearance is `FutureConsole`, and clicking it sets `ThemeMode::Dark` and calls `apply_theme`. `mode_label` for that pair is "Gas: Neon".
- **Should:** Set `ThemeMode::Dark` under the Neon caption. Gap: Neon is the Future Console caption of the same control as Dark, not a separate mode.
- **Drawn:** both. On screen: `draw_shell_dialogs` (same widget as `dialogs.configure.dark`, caption "Neon" only for Future Console). Palette: `draw_command_palette` (Reverse).

### `dialogs.configure.light`

- **Label:** Light
- **Owner / home:** dialogs / dialog
- **Calls:** ThemeMode::Light
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Light`. On screen one selectable is captioned `Light` unless appearance is `FutureConsole`, in which case the caption is `Amber`. Click sets `ThemeMode::Light` and calls `apply_theme`.
- **Should:** Set light mode. Gap: the widget is shared with Amber; the visible caption is "Light" only when appearance is not Future Console.
- **Drawn:** both. On screen: `draw_shell_dialogs` (same widget as `dialogs.configure.amber`). Palette: `draw_command_palette` (Reverse).

### `dialogs.configure.amber`

- **Label:** Amber
- **Owner / home:** dialogs / dialog
- **Calls:** ThemeMode::Light
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Amber`. The light-mode selectable is labeled `Amber` only while appearance is `FutureConsole`, and clicking it sets `ThemeMode::Light` and calls `apply_theme`. `mode_label` for that pair is "Gas: Amber".
- **Should:** Set `ThemeMode::Light` under the Amber caption. Gap: Amber is the Future Console caption of the same control as Light, not a separate mode.
- **Drawn:** both. On screen: `draw_shell_dialogs` (same widget as `dialogs.configure.light`, caption "Amber" only for Future Console). Palette: `draw_command_palette` (Reverse).

### `dialogs.configure.close`

- **Label:** Close
- **Owner / home:** dialogs / dialog
- **Calls:** show_configure_dialog
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Close`. On screen, `button("Close")` in the Configure window sets `show_configure_dialog = false`. Theme clicks have already called `apply_theme` before Close. The window has no `.open` flag, so this button is the close path in code.
- **Should:** Close the Configure dialog. Appearance changes already applied stay applied. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.layouts.save`

- **Label:** Save current layout
- **Owner / home:** dialogs / dialog
- **Calls:** save_layout
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Save current layout`. On screen, `draw_shell_dialogs` enables `Button::new("Save current layout")` only when `layouts_new_name` is non-empty. Click calls `save_layout_named`. Success sets status `Layout saved → {path}`. Failure sets `save layout error: {e}` and `log_error`. The dialog text says files land under `%APPDATA%/ghidrust/layouts/<name>.tool.json`.
- **Should:** Save the current pane layout under the typed name. Disabled while the name is empty. Failure text is `save layout error: {e}`. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.layouts.restore`

- **Label:** Restore
- **Owner / home:** dialogs / dialog
- **Calls:** load_layout
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Restore`. On screen, each cached name has `small_button("Restore")`, drawn only when `layouts_cached` is non-empty. Click calls `restore_layout_named` (which calls `layouts::load_layout`) then `apply_theme`. Success sets `Layout restored → {name}`. Failure sets `restore layout error: {e}`. An empty cache shows the label "No layouts saved yet." and no Restore button.
- **Should:** Load the named layout and apply its theme. Failure text is `restore layout error: {e}`. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.layouts.delete`

- **Label:** Delete
- **Owner / home:** dialogs / dialog
- **Calls:** delete_layout
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Delete`. On screen, `small_button("Delete")` sits on each saved-layout row. Click calls `layouts::delete_layout`. Failure sets `delete layout error: {e}` and `log_error`. Success sets no status. The cache is refreshed from `list_layouts` either way.
- **Should:** Delete that layout file. Failure text is `delete layout error: {e}`. Success is silent aside from the row disappearing. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.layouts.close`

- **Label:** Close
- **Owner / home:** dialogs / dialog
- **Calls:** show_layouts_dialog
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Close`. On screen, `button("Close")` in the "Tool Layouts" window sets `show_layouts_dialog = false`. The window has no `.open` flag.
- **Should:** Close the layouts dialog. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

## Dialogs

Analysis, go-to, bookmark, search, equate, processor, decode, and apply-type dialogs.

### `edit.program_options`

- **Label:** Options for program…
- **Owner / home:** dialogs / palette
- **Calls:** show_decode_options_dialog
- **Today:** `invoke` matches this id and sets `app.show_decode_options_dialog = true`. `draw_shell_dialogs` then calls `ui_options_dialog`, which opens the "Decode Options" window. No failure text on the open itself.
- **Should:** Open the program options dialog. The flag it sets is the decode-options dialog, titled "Decode Options".
- **Drawn:** palette-only. `draw_command_palette` (Reverse). The window it opens is the decode-option ids below.

### `analysis.auto`

- **Label:** Auto Analyze…
- **Owner / home:** dialogs / palette
- **Calls:** show_analysis_dialog
- **Today:** `invoke` calls `open_analysis`, which sets `pending_analyze_file_id = None` and `show_analysis_dialog = true`. It does not call `begin_analysis_job`. `draw_shell_dialogs` draws "Analysis options" only while `show_analysis_dialog` is set and `analysis_job` is `None`.
- **Should:** Open the analysis options dialog and leave analyzer checks as they are. Opening clears a project-tree target that `analyze_from_tree` had stored.
- **Drawn:** palette-only. `draw_command_palette` (Analysis).

### `analysis.run_selected`

- **Label:** Run selected analyzers
- **Owner / home:** dialogs / palette
- **Calls:** show_analysis_dialog
- **Today:** `invoke` calls the same `open_analysis` as `analysis.auto`: clear `pending_analyze_file_id`, set `show_analysis_dialog = true`. It does not read `analyzer_enabled` and does not call `begin_analysis_job`.
- **Should:** Run the analyzers that are already checked. Gap: the handler only opens the dialog.
- **Drawn:** palette-only. `draw_command_palette` (Analysis).

### `analysis.analyze_all`

- **Label:** Analyze All Open…
- **Owner / home:** dialogs / palette
- **Calls:** show_analysis_dialog
- **Today:** `invoke` calls the same `open_analysis` as `analysis.auto`. It does not walk open programs. It clears `pending_analyze_file_id`, so a project-tree target is dropped.
- **Should:** Analyze every open program. Gap: the handler only opens the single-target analysis dialog and clears any pending file id.
- **Drawn:** palette-only. `draw_command_palette` (Analysis).

### `analysis.one_shot`

- **Label:** One Shot Analysis
- **Owner / home:** dialogs / palette
- **Calls:** show_analysis_dialog; palette expands to each analyzer_infos[].name at runtime
- **Today:** The exact id matches `invoke` and calls `open_analysis` (clear pending file, show the dialog). It does not change `analyzer_enabled`. `draw_command_palette` also appends one row per `analyzer_infos[].name` with id `analysis.one_shot:{name}`. That id hits the `other` arm, which calls `one_shot`: enable only the analyzer whose `info.name` equals that name, clear `pending_analyze_file_id`, set `show_analysis_dialog = true`, set status and log to `One Shot: {name}`. `one_shot` does not call `begin_analysis_job`.
- **Should:** Offer each analyzer by name and run that one analyzer. Gap: the parent id only opens the dialog with the current checks, and each expanded row only preselects that analyzer and opens the dialog.
- **Drawn:** palette-only. `draw_command_palette` (Analysis), including the runtime name rows.

### `analysis.dlg.target`

- **Label:** Target
- **Owner / home:** dialogs / dialog
- **Calls:** pending_analyze_file_id
- **Today:** `invoke` matches this id and calls `open_analysis`, which sets `pending_analyze_file_id = None` and opens the dialog. On screen, `draw_shell_dialogs` draws `Target: {name}` only when `pending_analyze_file_id` is `Some`. The name comes from the project file `display_name`, or the raw id. The text is a label, not a control. `analyze_from_tree` is what sets the id, after refusing with `"analysis already in progress"` when a job exists.
- **Should:** Show the project file that Run will open. Gap: palette activation clears `pending_analyze_file_id` instead of choosing a target.
- **Drawn:** both. On screen: `draw_shell_dialogs` (label, only when a pending file id is set). Palette: `draw_command_palette` (Analysis).

### `analysis.dlg.defaults`

- **Label:** Select defaults
- **Owner / home:** dialogs / dialog
- **Calls:** analyzer_enabled
- **Today:** `invoke` calls `select_default_analyzers`, which sets each `analyzer_enabled[i]` from `analyzer_infos[i].default_enabled`. The same loop runs from the `small_button("Select defaults")` in `draw_shell_dialogs`. `analyzer_catalog` sets `default_enabled` for "ASCII Strings", "Unicode Strings", "WindowsPE x86 PE RTTI Analyzer", "Function Start Search", "Create Address Tables", "Embedded Media", "Demangler Microsoft", and "Find Crypt". Every other catalog name starts false. Startup copies those same flags into `analyzer_enabled`.
- **Should:** Check only the catalog default analyzers. Palette and the dialog button both do that.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Analysis).

### `analysis.dlg.all`

- **Label:** Select all
- **Owner / home:** dialogs / dialog
- **Calls:** analyzer_enabled
- **Today:** `invoke` sets every `analyzer_enabled` entry to `true`. The dialog `small_button("Select all")` does the same loop. No failure text.
- **Should:** Check every analyzer row.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Analysis).

### `analysis.dlg.clear`

- **Label:** Clear all
- **Owner / home:** dialogs / dialog
- **Calls:** analyzer_enabled
- **Today:** `invoke` sets every `analyzer_enabled` entry to `false`. The dialog `small_button("Clear all")` does the same. Run Analysis then stays disabled on screen, and `begin_analysis_job` returns `"select at least one analyzer"`.
- **Should:** Uncheck every analyzer row. A later run fails until something is checked again.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Analysis).

### `analysis.dlg.row`

- **Label:** Analyzer row
- **Owner / home:** dialogs / dialog
- **Calls:** analyzer_enabled
- **Today:** `invoke` calls `open_analysis` (clear pending file, show the dialog). It does not toggle a row. On screen, `draw_shell_dialogs` draws one checkbox per `analyzer_infos` entry, bound to `analyzer_enabled[i]`, captioned with `info.name` (not the ledger label). The dialog is omitted while `analysis_job` is `Some`.
- **Should:** Toggle that analyzer's `analyzer_enabled` flag. Gap: palette activation only opens the dialog and clears any pending file id.
- **Drawn:** both. On screen: `draw_shell_dialogs` checkbox. Palette: `draw_command_palette` (Analysis).

### `analysis.dlg.gpu`

- **Label:** GPU (only analyzers with a GPU strategy)
- **Owner / home:** dialogs / dialog
- **Calls:** use_gpu_experimental
- **Today:** `invoke` toggles `app.use_gpu_experimental`. The dialog checkbox in `draw_shell_dialogs` writes the same bool. `headless` initializes it to `false` (off by default). The checkbox's following `ui.small` text says wgpu is used only for analyzers marked GPU, large images are chunked, and the path falls back to CPU on failure. `begin_analysis_job` passes the flag to the worker. A worker panic is reported as `analyzer '{name}' panicked (GPU/validation); try again with GPU off`.
- **Should:** Toggle the master GPU flag, off by default, and let the job fall back or report that panic text. Palette and the checkbox both toggle the flag.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Analysis).

### `analysis.dlg.run`

- **Label:** Run Analysis
- **Owner / home:** dialogs / dialog
- **Calls:** begin_analysis_job
- **Today:** `invoke` calls `run_analysis`, which calls `begin_analysis_job`. `Ok` closes the dialog. `Err` sets status and log to `error: {e}`. The dialog button is `add_enabled` only when some `analyzer_enabled` is true and (`program` is `Some` or `pending_analyze_file_id` is `Some`), then calls `begin_analysis_job` the same way. The window is not drawn while `analysis_job` is `Some`. `begin_analysis_job` returns `"analysis already in progress"`, `"no program loaded — open or import a binary first"`, `"select at least one analyzer"`, `"failed to spawn analysis worker: {e}"`, `"analysis worker exited before receiving program"`, or the `open_from_tree` errors `"no project"` and `"unknown file id {id}"` when a pending file id is set. On success it sets status to `Analyzing {file_label}…` and logs the analyzer count and `gpu=` flag.
- **Should:** Start `begin_analysis_job` for the checked analyzers, close the dialog on success, and surface those errors. The on-screen button stays disabled when nothing is checked or nothing is loaded; palette Run still calls `begin_analysis_job` and shows the error.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Analysis).

### `analysis.dlg.cancel`

- **Label:** Cancel
- **Owner / home:** dialogs / dialog
- **Calls:** show_analysis_dialog
- **Today:** `invoke` sets `pending_analyze_file_id = None` and `show_analysis_dialog = false`. The dialog button does the same. It does not cancel an `analysis_job` that has already started, and the dialog is not drawn while a job exists.
- **Should:** Close the analysis dialog and drop the pending project-tree file id. It does not stop a job already running.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Analysis).

### `editdlg.rename`

- **Label:** Rename
- **Owner / home:** reverse / dialog
- **Calls:** rename dialog confirm
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Rename`. It is not a pane, debug-tab, or net-tab id. On screen, `draw_edit_dialogs` draws `Rename` in the `Rename` window. The click, or Enter leaving the name field, calls `rename_at`. Failures `empty name` and `no program loaded` become status `error: {e}` (`log_error`). Success status is `Renamed {va:#x} → {name}` and the dialog closes. The button does not call `invoke`.
- **Should:** Confirm the rename dialog, or report `empty name` or `no program loaded`. Palette activation only sets the status text.
- **Drawn:** both (`draw_edit_dialogs`)

### `editdlg.save`

- **Label:** Save
- **Owner / home:** reverse / dialog
- **Calls:** edit dialog save
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Save`. It is not a pane, debug-tab, or net-tab id. On screen, the edit-type dialog `Save` in `draw_edit_dialogs` calls `edit_user_type`. Failures `empty type name`, `no program loaded`, and `no type named {orig}` become status `error: {e}`. Success status is `Edited type {name}` and the dialog closes. The comment dialog `Save` calls `set_comment_at` (`no program loaded`; status `Set {kind} comment at {va:#x}` or `Cleared {kind} comment at {va:#x}`). The signature dialog `Save` calls `set_function_signature` (`no program loaded`; status `Function signature @ {entry:#x} → {signature}`). Those three buttons share the label `Save` and none call `invoke`.
- **Should:** The edit-type Save writes the type through `edit_user_type`. The comment and signature Save buttons write those edits. Palette activation only sets the status text and does not save.
- **Drawn:** both (`draw_edit_dialogs`)

### `editdlg.create`

- **Label:** Create
- **Owner / home:** reverse / dialog
- **Calls:** new type dialog create
- **Today:** `invoke` has no match arm. The `other` arm sets `app.status` to `Create`. It is not a pane, debug-tab, or net-tab id. On screen, the new-type dialog `Create` in `draw_edit_dialogs` calls `define_user_type` with body `{kind label}\n{body field}`. Failures `empty type name` and `no program loaded` become status `error: {e}`. Success status is `New type: {name}` and the dialog closes. The button does not call `invoke`.
- **Should:** Create the user type from the dialog, or report `empty type name` or `no program loaded`. Palette activation only sets the status text.
- **Drawn:** both (`draw_edit_dialogs`)

### `dialogs.addr_tables.show`

- **Label:** Show results
- **Owner / home:** dialogs / dialog
- **Calls:** show_search_results
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Show results`. On screen, `draw_shell_dialogs` draws `button("Show results")` in the "Address Tables" window while `show_search_address_tables_dialog` is set. Click sets `show_search_results = true` and leaves the Address Tables window open. The window lists `text_hits` as monospace lines and closes itself from the title-bar `open` flag.
- **Should:** Open the Search Results window on the current hits. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.bookmark.note`

- **Label:** Note
- **Owner / home:** dialogs / dialog
- **Calls:** BookmarkKind::Note
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Note`. On screen, the "Add Bookmark" combo lists `BookmarkKind::ALL` via `k.label()`, and "Note" sets `bookmark_dialog_kind` to `BookmarkKind::Note`. `open_bookmark` also starts the dialog on Note, and refuses to open it with status `No cursor VA — click a Listing line first` when `listing_focus_va` is `None`.
- **Should:** Choose the Note bookmark kind. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs` combo. Palette: `draw_command_palette` (Reverse).

### `dialogs.bookmark.info`

- **Label:** Info
- **Owner / home:** dialogs / dialog
- **Calls:** BookmarkKind::Info
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Info`. On screen, the bookmark kind combo entry "Info" sets `BookmarkKind::Info`.
- **Should:** Choose the Info bookmark kind. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs` combo. Palette: `draw_command_palette` (Reverse).

### `dialogs.bookmark.analysis`

- **Label:** Analysis
- **Owner / home:** dialogs / dialog
- **Calls:** BookmarkKind::Analysis
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Analysis`. On screen, the combo entry "Analysis" sets `BookmarkKind::Analysis`.
- **Should:** Choose the Analysis bookmark kind. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs` combo. Palette: `draw_command_palette` (Reverse).

### `dialogs.bookmark.error`

- **Label:** Error
- **Owner / home:** dialogs / dialog
- **Calls:** BookmarkKind::Error
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Error`. On screen, the combo entry "Error" sets `BookmarkKind::Error`.
- **Should:** Choose the Error bookmark kind. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs` combo. Palette: `draw_command_palette` (Reverse).

### `dialogs.bookmark.warning`

- **Label:** Warning
- **Owner / home:** dialogs / dialog
- **Calls:** BookmarkKind::Warning
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Warning`. On screen, the combo entry "Warning" sets `BookmarkKind::Warning`.
- **Should:** Choose the Warning bookmark kind. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs` combo. Palette: `draw_command_palette` (Reverse).

### `dialogs.bookmark.cancel`

- **Label:** Cancel
- **Owner / home:** dialogs / dialog
- **Calls:** show_bookmark_dialog
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Cancel`. On screen, `button("Cancel")` sets `show_bookmark_dialog = false` and does not call `add_bookmark`.
- **Should:** Close the Add Bookmark dialog without adding. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.bookmark.add`

- **Label:** Add
- **Owner / home:** dialogs / dialog
- **Calls:** add_bookmark
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Add`. On screen, `button("Add")` closes the dialog and, only if `listing_focus_va` is `Some`, calls `add_bookmark(va, kind, category, description)`. That pushes the bookmark, opens the Bookmarks pane, and sets status `Bookmark added at {va:#x} ({kind})`. If the cursor VA is missing, the dialog still closes and nothing is added, with no error status.
- **Should:** Add a bookmark at the listing cursor and open Bookmarks. If the cursor VA is gone, Add closes the dialog and adds nothing. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.goto.cancel`

- **Label:** Cancel
- **Owner / home:** dialogs / dialog
- **Calls:** show_goto_dialog
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Cancel`. On screen, `button("Cancel")` in "Go To Address" sets `show_goto_dialog = false`.
- **Should:** Close Go To without navigating. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.goto.go`

- **Label:** Go
- **Owner / home:** dialogs / dialog
- **Calls:** goto_address_str
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Go`. On screen, `button("Go")` calls `goto_address_str` on `goto_input`. `Ok` closes the dialog. `Err` sets status and log to `error: {e}` and leaves the dialog open. `goto_address_str` returns `"empty address"`, `"invalid address: {e}"`, `"no program loaded"` when the VA is outside the current listing, or `"no instructions at {va:#x}"`. Success sets `Go to {va:#x}`, focuses the Listing tab, and selects that row.
- **Should:** Go to the typed address, close on success, and show `error: {e}` for those failures. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.search_memory.cancel`

- **Label:** Cancel
- **Owner / home:** dialogs / dialog
- **Calls:** show_search_memory_dialog
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Cancel`. On screen, `button("Cancel")` in "Search Memory" sets `show_search_memory_dialog = false`.
- **Should:** Close Search Memory without searching. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.search_memory.search`

- **Label:** Search
- **Owner / home:** dialogs / dialog
- **Calls:** search memory confirm
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Search`. On screen, `button("Search")` calls `run_search_memory`. `Ok` closes the dialog, fills `memory_hits` (cap 500), clears `text_hits`, and sets `show_search_results = true`. Status is `Memory search: {n} hit(s) for '{query}'`. `Err` sets `error: {e}` and leaves the dialog open. Failures from this path: `"no program loaded"`, `"empty pattern"`, `"hex pattern length must be even"`, `"invalid hex digit '{c}'"`.
- **Should:** Search the loaded image for the hex pattern ( `??` wildcards) and open Search Results. Those failure strings stay in the status line. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.search_text.case`

- **Label:** Case insensitive
- **Owner / home:** dialogs / dialog
- **Calls:** search text case flag
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Case insensitive`. On screen, `draw_shell_dialogs` draws `checkbox(..., "Case insensitive")` on `search_text_case_insensitive`. `headless` initializes that flag to `true`. `run_search_text` passes it through. Palette activation does not toggle the flag.
- **Should:** Toggle case-insensitive program-text search. The flag starts checked. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.search_text.cancel`

- **Label:** Cancel
- **Owner / home:** dialogs / dialog
- **Calls:** show_search_text_dialog
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Cancel`. On screen, `button("Cancel")` in "Search Program Text" sets `show_search_text_dialog = false`.
- **Should:** Close Search Program Text without searching. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.search_text.search`

- **Label:** Search
- **Owner / home:** dialogs / dialog
- **Calls:** search text confirm
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Search`. On screen, `button("Search")` calls `run_search_text`. `Ok` closes the dialog, stores up to 500 `text_hits`, clears `memory_hits`, and opens Search Results. Status is `Text search: {n} hit(s) for '{query}'`. `Err` sets `error: {e}`. The only `Err` in `run_search_text` is `"no program loaded"`. An empty query is still passed through.
- **Should:** Search listing, symbols, functions, and memory text, honoring the case flag, and open results. Failure text is `no program loaded`. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.search_scalars.cancel`

- **Label:** Cancel
- **Owner / home:** dialogs / dialog
- **Calls:** show_search_scalars_dialog
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Cancel`. On screen, `button("Cancel")` in "Search For Scalars" sets `show_search_scalars_dialog = false`.
- **Should:** Close scalar search without searching. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.search_scalars.search`

- **Label:** Search
- **Owner / home:** dialogs / dialog
- **Calls:** search scalars confirm
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Search`. On screen, `button("Search")` calls `run_search_scalars`. `Ok` closes the dialog and opens Search Results (cap 1000). Status is `Scalar search [{min}, {max}]: {n} hit(s)`. `Err` sets `error: {e}` via `log_error`. Failures: `min: empty`, `max: empty`, `min: {parse error}`, `max: {parse error}`, and `min > max`. The scan uses the current listing, not the whole image.
- **Should:** Find listing operand scalars in the inclusive min/max range. Those failure strings stay on the status line. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.search_insn.cancel`

- **Label:** Cancel
- **Owner / home:** dialogs / dialog
- **Calls:** show_search_insn_dialog
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Cancel`. On screen, `button("Cancel")` in "Search Instruction Patterns" sets `show_search_insn_dialog = false`.
- **Should:** Close instruction search without searching. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.search_insn.search`

- **Label:** Search
- **Owner / home:** dialogs / dialog
- **Calls:** search insn confirm
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Search`. On screen, `button("Search")` calls `run_search_instruction_patterns`. The dialog says "Matches against decoded listing rows. Empty field = don't filter." `Ok` closes the dialog and opens Search Results (cap 1000). Status is `Instruction pattern hits: {n} for `{mnemonic} {operands}``. `Err` is `no listing loaded`, logged with `log_error` as `error: {e}`.
- **Should:** Filter the current listing by mnemonic and operands, treating an empty field as unused. Failure text is `no listing loaded`. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.equate.cancel`

- **Label:** Cancel
- **Owner / home:** dialogs / dialog
- **Calls:** show_equate_dialog
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Cancel`. On screen, `button("Cancel")` in "Set Equate" sets `show_equate_dialog = false`.
- **Should:** Close Set Equate without writing an equate. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.equate.apply`

- **Label:** Apply
- **Owner / home:** dialogs / dialog
- **Calls:** equate confirm
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Apply`. On screen, `button("Apply")` parses the value with `parse_scalar_input(...).unwrap_or(0)`, so a bad value becomes 0 with no error. If `equate_dialog_va` is `Some`, it calls `set_equate`. `Err` (`"no program loaded"`) sets `error: {e}` and leaves the dialog open. `Ok` closes it and sets status `Set equate {name} = {value} @ {va:#x} op {op}`, or `Cleared equate @ {va:#x} op {op}` when the name is empty. If the VA field did not parse, Apply closes the dialog and does not call `set_equate`. VA and operand edits commit on `lost_focus`; a bad operand parse keeps the previous index.
- **Should:** Set or clear the equate at the VA and operand. Failure text is `no program loaded`. An unparsed VA closes the dialog without applying. A bad value is stored as 0. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.search_results.close`

- **Label:** Close
- **Owner / home:** dialogs / dialog
- **Calls:** show_search_results
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Close`. On screen, `button("Close")` in "Search Results" sets `show_search_results = false`. The window is not given an `.open` flag. An empty hit list shows the label "No hits."
- **Should:** Close Search Results. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.search_results.hit`

- **Label:** hit button (memory or text hit)
- **Owner / home:** dialogs / dialog
- **Calls:** search result goto
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to the ledger label. On screen, `draw_shell_dialogs` draws one button per `memory_hits` entry, caption `{va:#x} {block} +{offset:#x}`, and one per `text_hits` entry, caption `[{kind}] {va:#x}: {text}` or `[{kind}] {text}` when `va` is `None`. Click calls `goto_address_str` and ignores `Err` (`let _`). A text hit with no VA does nothing.
- **Should:** Go to that hit's address. `goto_address_str` errors are discarded, and a text hit with no VA does not navigate. Palette activation only sets status text. The visible caption is the hit text, not the ledger label.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.processor.close`

- **Label:** Close
- **Owner / home:** dialogs / dialog
- **Calls:** show_processor_dialog
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Close`. On screen, `button("Close")` in "Processor Options" sets `show_processor_dialog = false`. With no program the body says "Load a program to view processor / language options." With a program it shows `processor_info` (language, compiler, format, endian, pointer size, image base, entry, notes, sections). There is no apply button.
- **Should:** Close the read-only processor dialog. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.gpu.resolve`

- **Label:** Resolve + Decompile
- **Owner / home:** dialogs / dialog
- **Calls:** gpu decompile confirm
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Resolve + Decompile`. On screen, `draw_shell_dialogs` draws the button only when `program` is `Some`. Otherwise it draws the muted label "No program loaded." and no button. Click calls `run_gpu_decompile_dialog`. That clears prior error, resolve, and summary; parses max bytes with `unwrap_or(256).max(32)`; uses entry or image base when the address is blank. Errors stored on the dialog: `no program loaded`, `bad address: {e}`, `resolve_function: {e}`, `address did not resolve to a function — see resolve_status above`, `gpu_decompile_to_file: {e}`. Success fills the summary (backend, device, timings, dump path, pseudo-C preview) and logs `GPU Decompile · {entry:#x} · backend=...`.
- **Should:** Resolve the address to a function and decompile it, with CPU fallback inside `gpu_decompile_to_file`, and show those error strings. The button is omitted when no program is loaded. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs` (button) plus `ui_gpu_decompile_dialog_header` / `ui_gpu_decompile_dialog_result`. Palette: `draw_command_palette` (Reverse).

### `dialogs.gpu.close`

- **Label:** Close
- **Owner / home:** dialogs / dialog
- **Calls:** show_gpu_decompile_dialog
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Close`. On screen, `button("Close")` sets `show_gpu_decompile_dialog = false`. It does not clear the address, summary, or error.
- **Should:** Close the GPU Decompile dialog and leave the last result in state. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

### `analysis.dlg.ready`

- **Label:** ready
- **Owner / home:** dialogs / dialog
- **Calls:** AnalyzerStatus::Implemented
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `ready`. On screen, `draw_shell_dialogs` draws a muted label `ready` when `info.status` is `AnalyzerStatus::Implemented`. The label is not a button. `analyzer_catalog` sets every entry to `Implemented`, and `analyzer_infos` is that catalog, so every shipped row takes this arm.
- **Should:** Mark an implemented analyzer as ready. The shipped catalog always does. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs` label. Palette: `draw_command_palette` (Analysis).

### `analysis.dlg.stub`

- **Label:** stub
- **Owner / home:** dialogs / dialog
- **Calls:** AnalyzerStatus::NotImplemented
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `stub`. On screen, `draw_shell_dialogs` draws a muted label `stub` when `info.status` is `AnalyzerStatus::NotImplemented`. `analyzer_catalog` sets every status to `Implemented`, so the shipped dialog does not draw this label.
- **Should:** Mark a not-implemented analyzer as stub. Gap: the catalog never uses `NotImplemented`, so the label is not shown for current rows.
- **Drawn:** both. On screen: `draw_shell_dialogs` label (branch present; catalog does not hit it). Palette: `draw_command_palette` (Analysis).

### `analysis.dlg.gpu_mark`

- **Label:** GPU
- **Owner / home:** dialogs / dialog
- **Calls:** analyzer gpu mark
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `GPU`. On screen, `draw_shell_dialogs` draws a small `GPU` label when `analyzer_supports_gpu(&info.name)` is true. That function is `ANALYZER_NAMES.contains`, so every catalog row shows it. While `use_gpu_experimental` is false (the start value) the mark is muted and the hover text is "GPU strategy available — enable the master GPU checkbox to use it. Currently CPU." When the master flag is on, the mark is strong and the hover text says the analyzer will use its GPU strategy and fall back to CPU on failure. The label does not toggle anything.
- **Should:** Show that the row has a GPU strategy, muted while the master GPU flag is off. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs` label. Palette: `draw_command_palette` (Analysis).

### `analysis.dlg.cpu_only`

- **Label:** CPU only
- **Owner / home:** dialogs / dialog
- **Calls:** analyzer cpu only
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `CPU only`. On screen, `draw_shell_dialogs` draws a muted `CPU only` label when `analyzer_supports_gpu` is false, with hover "No GPU strategy for this analyzer — always runs on CPU." `analyzer_supports_gpu` is true for every `ANALYZER_NAMES` entry, and the dialog only lists that catalog, so shipped rows do not draw this label.
- **Should:** Mark an analyzer that has no GPU strategy. Gap: every shipped analyzer name passes `analyzer_supports_gpu`, so the label is not shown.
- **Drawn:** both. On screen: `draw_shell_dialogs` label (branch present; catalog does not hit it). Palette: `draw_command_palette` (Analysis).

### `dialogs.decode.detail`

- **Label:** Detail real (arch-specific fields)
- **Owner / home:** dialogs / dialog
- **Calls:** DecodeUiOpts.detail_real
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to this label. On screen, `ui_options_dialog` draws `checkbox(..., "Detail real (arch-specific fields)")` on `opts.detail_real`. `DecodeUiOpts::default` sets `detail_real` to `false` (off by default). The checkbox writes the struct immediately. Apply is what reloads the listing. Cancel closes without reloading and does not restore the previous value.
- **Should:** Toggle arch-specific detail fields, off by default, and have Apply reload the listing. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_options_dialog` (from `draw_shell_dialogs`). Palette: `draw_command_palette` (Reverse).

### `dialogs.decode.unsigned`

- **Label:** Unsigned immediates
- **Owner / home:** dialogs / dialog
- **Calls:** DecodeUiOpts.unsigned_imm
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Unsigned immediates`. On screen, `ui_options_dialog` checkboxes `opts.unsigned_imm`, which defaults to `false`. The write is immediate; listing reload waits for Apply.
- **Should:** Toggle unsigned immediates, off by default, applied to the listing on Apply. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_options_dialog`. Palette: `draw_command_palette` (Reverse).

### `dialogs.decode.offset_branch`

- **Label:** Only offset branch targets
- **Owner / home:** dialogs / dialog
- **Calls:** DecodeUiOpts.only_offset_branch
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to this label. On screen, `ui_options_dialog` checkboxes `opts.only_offset_branch`, which defaults to `false`. The write is immediate; listing reload waits for Apply.
- **Should:** Toggle offset-only branch targets, off by default, applied on Apply. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_options_dialog`. Palette: `draw_command_palette` (Reverse).

### `dialogs.decode.skip_bad`

- **Label:** Skip bad bytes (listing continuity)
- **Owner / home:** dialogs / dialog
- **Calls:** DecodeUiOpts.skip_bad
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to this label. On screen, `ui_options_dialog` checkboxes `opts.skip_bad`. `DecodeUiOpts::default` sets `skip_bad` to `true`. The write is immediate; listing reload waits for Apply.
- **Should:** Toggle skipping bad bytes so the listing stays continuous. It starts on. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_options_dialog`. Palette: `draw_command_palette` (Reverse).

### `dialogs.decode.litbase_clear`

- **Label:** Clear
- **Owner / home:** dialogs / dialog
- **Calls:** DecodeUiOpts.litbase
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Clear`. On screen, `ui_options_dialog` draws `small_button("Clear")` beside the Litbase drag value. Click sets `opts.litbase = None`. The drag value, when changed, sets `opts.litbase = Some(lit)` starting from 0 when it was `None`. Clear does not reload the listing; Apply does.
- **Should:** Clear the litbase override. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_options_dialog`. Palette: `draw_command_palette` (Reverse).

### `dialogs.decode.apply`

- **Label:** Apply
- **Owner / home:** dialogs / dialog
- **Calls:** decode options apply
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Apply`. On screen, `button("Apply")` in `ui_options_dialog` closes the dialog and returns true. `draw_shell_dialogs` then calls `apply_decode_opts`. If no focus VA, listing address, entry, or image base exists, `apply_decode_opts` returns without status. Otherwise `reload_listing_at` runs. Success sets `Listing reloaded at {va:#x} ({count})`. Failure sets `decode reload: {e}`, including `"no program loaded"` and `"no instructions at {va:#x}"`.
- **Should:** Close Decode Options and reload the listing with the current `DecodeUiOpts`. Silent no-op when no address exists. Failure text is `decode reload: {e}`. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_options_dialog`. Palette: `draw_command_palette` (Reverse).

### `dialogs.decode.cancel`

- **Label:** Cancel
- **Owner / home:** dialogs / dialog
- **Calls:** show_decode_options_dialog
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Cancel`. On screen, `button("Cancel")` sets the open flag false and returns false, so `apply_decode_opts` is not called. Checkbox and field edits already stored on `decode_opts` stay stored.
- **Should:** Close Decode Options without reloading the listing. Edits already written into `decode_opts` remain. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_options_dialog`. Palette: `draw_command_palette` (Reverse).

### `dialogs.decode.arch`

- **Label:** arch.name()
- **Owner / home:** dialogs / dialog
- **Calls:** ui_processor_selectors arch
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `arch.name()`. On screen, `ui_processor_selectors` draws a combo (`decode_arch`) whose closed caption is `cur_arch.name()` and whose rows are `arch.name()` for each `Arch::ALL` entry that `Engine::support(SupportQuery::Arch)` accepts. Click sets `opts.arch` to that name and `opts.mode` to the first `mode_presets` entry. If the stored arch fails `Engine::support`, the dialog shows `Architecture {name} is not supported by the decode engine.` `sync_machine_from_program` fills arch only when it is `None`.
- **Should:** Pick a supported architecture by its `arch.name()` and seed a mode preset. Unsupported stored names show that error. Palette activation only sets status text. The ledger label is the placeholder `arch.name()`, not one fixed caption.
- **Drawn:** both. On screen: `ui_processor_selectors` (from `ui_options_dialog`). Palette: `draw_command_palette` (Reverse).

### `dialogs.decode.mode`

- **Label:** mode preset
- **Owner / home:** dialogs / dialog
- **Calls:** ui_processor_selectors mode
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `mode preset`. On screen, `ui_processor_selectors` draws a combo (`decode_mode`). The closed caption is `format_mode`, which is `0x{bits:x}`, not the preset name. Rows are `mode_presets(arch)` labels (`16`, `32`, `64`, `ARM`, `Thumb`, `M-class`, `LE`, `V8`, `MIPS32`, `MIPS64`, `PPC32`, `PPC64`, `RV32`, `RV64`, `+C`, `Classic`, `Extended`, `6502`, `65C02`, or `LE`/`BE` for other arches), skipping modes where `is_valid_for` is false. Click sets `opts.mode` to that preset's bits. A "Raw bits:" drag value in the same popup writes `opts.mode` directly.
- **Should:** Pick a mode preset for the current architecture. Gap: the closed combo shows raw hex bits, not the preset label.
- **Drawn:** both. On screen: `ui_processor_selectors`. Palette: `draw_command_palette` (Reverse).

### `dialogs.apply_type.cancel`

- **Label:** Cancel
- **Owner / home:** dialogs / dialog
- **Calls:** apply type dialog
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Cancel`. On screen, `ui_apply_type_at_address` (called from `draw_edit_dialogs`) draws `button("Cancel")` in "Apply Data Type at Address" while `apply_type_dialog.open` is set. Click sets `open = false` and clears `error`. It does not call `apply_type_at`.
- **Should:** Close the apply-type dialog without applying. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_apply_type_at_address` from `draw_edit_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.apply_type.apply`

- **Label:** Apply
- **Owner / home:** dialogs / dialog
- **Calls:** apply type dialog
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Apply`. On screen, Apply is `add_enabled` only when both address and type name are non-empty. Click uses `parse_hex`. Failure sets `state.error` to `invalid address (expect hex)` and leaves the dialog open. Success closes the dialog and returns `(va, type_name)`. `draw_edit_dialogs` then calls `apply_type_at`. `Err` sets `error: {e}`; the only error in `apply_type_at` is `"no program loaded"`. Success sets `Applied type {type_name} @ {va:#x}`.
- **Should:** Apply the named type at the hex address. Disabled while either field is empty. Bad hex shows `invalid address (expect hex)`. No program shows `error: no program loaded`. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_apply_type_at_address` from `draw_edit_dialogs`. Palette: `draw_command_palette` (Reverse).

### `dialogs.apply_type.bar`

- **Label:** Apply at address
- **Owner / home:** dialogs / dialog
- **Calls:** ui_dtm_apply_bar
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Apply at address`. On screen, `ui_dtm_pane` calls `ui_dtm_apply_bar`, which draws `Button::new("Apply at address")`. Hover text: "Apply the selected type at the address (no drag-and-drop needed)". The button is enabled only when the address is non-empty, a type is selected, and `parse_hex` succeeds. Click returns the type name. `ui_dtm_pane` then `parse_address`s the field and calls `apply_type_at`. `Err` sets `error: {e}` (`no program loaded`). If `parse_address` fails it sets `Apply at address: invalid hex address`. An empty `dtm_apply_addr_input` is prefilled from `listing_focus_va` when that exists. The selected-type caption is `(select a type below)` until a type is selected.
- **Should:** Apply the selected data type at the typed address without drag-and-drop. Disabled until the address parses as hex and a type is selected. Failure texts are `error: no program loaded` and `Apply at address: invalid hex address`. Palette activation only sets status text.
- **Drawn:** both. On screen: `ui_dtm_apply_bar` from `ui_dtm_pane`. Palette: `draw_command_palette` (Reverse).

## On screen, missing from the ledger

### MISSING `Show log`
- `draw_shell_dialogs` help window `list_row`. Click calls `invoke(..., "help.log")`. Ledger label for that id is `Show Log`.

### MISSING `Roadmap`
- `draw_shell_dialogs` help window `list_row`. Click calls `invoke(..., "help.roadmap")`. Ledger label for that id is `Roadmap…`.

### MISSING `Name:`
- Layouts dialog name field in `draw_shell_dialogs`. Set Equate also has a `Name:` field in the same function.

### MISSING `Category:`
- Add Bookmark category field in `draw_shell_dialogs`.

### MISSING `Description:`
- Add Bookmark description field in `draw_shell_dialogs`.

### MISSING `Address (hex, optional 0x prefix):`
- Go To Address field label in `draw_shell_dialogs`.

### MISSING `Byte pattern (hex; ?? = wildcard):`
- Search Memory field label in `draw_shell_dialogs`.

### MISSING `Query (listing / symbols / functions / memory text):`
- Search Program Text field label in `draw_shell_dialogs`.

### MISSING `Min:`
- Search For Scalars field label in `draw_shell_dialogs`.

### MISSING `Max:`
- Search For Scalars field label in `draw_shell_dialogs`.

### MISSING `Mnemonic:`
- Search Instruction Patterns field label in `draw_shell_dialogs`.

### MISSING `Operands:`
- Search Instruction Patterns field label in `draw_shell_dialogs`.

### MISSING `VA:`
- Set Equate address field in `draw_shell_dialogs`.

### MISSING `Operand index:`
- Set Equate operand field in `draw_shell_dialogs`.

### MISSING `Value (dec / hex):`
- Set Equate value field in `draw_shell_dialogs`.

### MISSING `Skipdata mnemonic:`
- Text field in `ui_options_dialog`. Default text is `.byte`. Not a ledger id.

### MISSING `Litbase:`
- Drag value beside the ledgered Clear button in `ui_options_dialog`. Writes `DecodeUiOpts.litbase = Some(lit)`.

### MISSING `Max insns:`
- Drag value in `ui_options_dialog` on `opts.max_insns`, range 8..=4096. Default is 128.

### MISSING `Mnemonic overrides (id:mnemonic per line):`
- Multiline editor in `ui_options_dialog`. Writes `opts.mnem_overrides` through `parse_overrides`.

### MISSING `Raw bits:`
- Drag value inside the mode combo in `ui_processor_selectors`. Writes `opts.mode` directly.

### MISSING `Address:`
- GPU Decompile address field in `ui_gpu_decompile_dialog_header` (hint `0x140001000 (blank = entry)`). Apply Data Type dialog also labels its address field `Address:` in `ui_apply_type_at_address`.

### MISSING `Max bytes:`
- GPU Decompile field in `ui_gpu_decompile_dialog_header`. Hint `256`.

### MISSING `Pseudo-C preview`
- Collapsing header in `ui_gpu_decompile_dialog_result`, drawn when a summary exists. Default open.

### MISSING `Type:`
- Type name field in `ui_apply_type_at_address`. Hint `dword / MyStruct…`.

### MISSING `Apply at:`
- Address field label in `ui_dtm_apply_bar`. The button next to it is the ledgered `Apply at address`.

### MISSING `Path:`
- Metadata path field in `ui_il2cpp_metadata`. Hint `global-metadata.dat`.

### MISSING `Binary:`
- Path field in `ui_il2cpp_methods`, `ui_il2cpp_icalls`, `ui_il2cpp_touch_map`, and `ui_il2cpp_stubs`, each only while that pane's use-loaded box is off.

### MISSING `Metadata:`
- Path field in `ui_il2cpp_methods` and `ui_il2cpp_touch_map`.

### MISSING `Filter:`
- Text fields in `ui_il2cpp_methods`, `ui_il2cpp_icalls`, `ui_il2cpp_touch_map`, `ui_il2cpp_stubs`, `ui_install_inventory`, and `ui_file_system_browser`. Touch-map filter is required before Build is enabled.

### MISSING `Max scan:`
- Drag value in `ui_il2cpp_stubs` on `max_scan`. Default 250_000, range 1_000..=2_000_000.

### MISSING `Game folder:`
- Path field in `ui_unity_inventory`.

### MISSING `Folder:`
- Path field in `ui_install_inventory` and `ui_file_system_browser`.

### MISSING `Max depth:`
- Drag value in `ui_install_inventory` (default 4, range 0..=32) and `ui_file_system_browser` (default 6, range 0..=64).

### MISSING `Extensions:`
- Text field in `ui_file_system_browser`. Hint `exe,dll (blank = all)`.

### MISSING `Name glob:`
- Text field in `ui_file_system_browser`. Hint `*.dll`.

### MISSING `Tables`
- Collapsing header in `ui_il2cpp_icalls` after a report with tables. Default closed.

### MISSING `Types ({n})`
- Collapsing header in `ui_il2cpp_metadata` after a successful load. Default open. Caption is `Types ({count})`.

### MISSING `Methods ({n})`
- Collapsing header in `ui_il2cpp_metadata`. Default closed. Caption is `Methods ({count})`.

### MISSING `Images ({n})`
- Collapsing header in `ui_il2cpp_metadata`. Default closed. Caption is `Images ({count})`.

### MISSING `Scripting assemblies ({n})`
- Collapsing header in `ui_unity_inventory`. Default open.

### MISSING `Plugins ({n})`
- Collapsing header in `ui_unity_inventory`. Default closed. Visible text is `Plugins ({count})`, not the ledger label `Plugins`.

### MISSING `Notes ({n})`
- Collapsing header in `ui_unity_inventory` and `ui_install_inventory`. Default closed. Drawn only for install when `notes` is non-empty.

`ws_specialty.rs` and `ws_dialogs.rs` draw no widgets. `provider_panes.rs` specialty arms only call the `ui_*` functions above.

## On screen, missing from the ledger

These visible strings are drawn in the files the audit read, and they are not ledger labels. Type names inside a combo are listed when the combo draws them as choices. They are not extra product features.

### From `shell-project.md`

#### `Settings`

Gear icon hover in `draw_shell_top_bar`. Click toggles the gear popup. No ledger label is Settings.

#### `Search (Ctrl+K)`

Search icon hover in `draw_shell_top_bar`. The window title and hint are the ledger label Search.

#### `No matches`

Empty-filter label in `draw_command_palette`.

#### `Analyzed`

Status text in `draw_idle_status` when the program has functions or `last_analyzers_run` is non-empty.

#### `Not analyzed`

Status text in `draw_idle_status` otherwise.

#### `Back: {n} · Forward: {n}`

Count text in `draw_idle_status`. The ledger label for that readout is `Back / Forward`.

#### `IPS on`

Status text in `draw_idle_status` when `network.ips_enabled` is true.

#### `IPS off`

Status text in `draw_idle_status` when `network.ips_enabled` is false. The ledger label IPS is a different string.

#### `{n} alerts`

Status text in `draw_idle_status`. The ledger label Alerts is a different string.

#### `Analyzing…`

Fallback progress label in `draw_shell_chrome` when a fraction is Some and `analysis_job` is None.

#### `Open project: {path}`

Hover on a recent-project row in `paint_project_card`. Click calls `open_project` directly.

#### `Click a recent project name to open it. Analysis uses analysis.bin for fast load.`

Caption under the continue link in `paint_project_card` (startup mode only).

#### `Click = select · Double-click / Open = load into main view · Analyze = options`

Hint line at the top of `draw_project_tree`.

#### `No project open.`

Label in `draw_project_tree` when `project` is None. `draw_project_workspace` does not call the tree in that state, and `draw_side_trees` is never called, so this line is currently unreachable from the frame loop.

#### `New/Open a project, then Import binaries.`

Second line of that same unreachable empty project block in `draw_project_tree`.

#### `Empty — Import a binary.`

Label in `draw_project_tree` when the open project has no files.

#### `viewing`

Label on the tree row whose file is the active program.

#### `double-click to open`

Label on a tree row that has saved analysis and is not the one being viewed.

#### `Delete from project?`

Confirm window title in `draw_project_tree` after `request_delete_file`.

#### `Ghidrust Help`

Window title in `draw_shell_dialogs` while `show_help_dialog` is set.

#### `Use Search for commands. Appearance, plugins, layouts, and preferences are in Settings.`

Body line in that help window.

#### `Built-in scripts`

Section label in that help window, above `builtin_catalog` names.

#### `Show log`

Row in that help window. It invokes `help.log`. The ledger label is `Show Log`.

#### `Roadmap`

Row in that help window. It invokes `help.roadmap`. The ledger label is `Roadmap…`.

#### `Known hotkeys`

Section label in the Preferences window in `draw_shell_dialogs`.

#### `Tool Layouts`

Window title for `show_layouts_dialog` in `draw_shell_dialogs`. The gear label is Layouts.

#### `Saved layouts`

Heading in that layouts window.

#### `No layouts saved yet.`

Empty-state label in that layouts window.

#### `Go To Address`

Window title for `show_goto_dialog` in `draw_shell_dialogs`.

#### `Address (hex, optional 0x prefix):`

Field label in that Go To window.

#### `Add Bookmark`

Window title for `show_bookmark_dialog` in `draw_shell_dialogs`.

#### `Kind:`

Field label in the Add Bookmark window.

#### `Category:`

Field label in the Add Bookmark window.

#### `Description:`

Field label in the Add Bookmark window.

#### `Configure`

Window title and inner heading for `show_configure_dialog`. The ledger label is `Configure…`.

#### `Select a theme family. Classic Ghidrust is the historical default.`

Body line on the Configure Appearance page.

#### `Mode:`

Caption beside Dark/Light in Configure, except Future Console, which uses `Gas:`.

#### `Gas:`

Caption beside Neon/Amber when the selected appearance is Future Console.

#### `Plugin`

Column header on the Configure Plugins grid.

#### `Kind`

Column header on the Configure Plugins grid.

#### `State`

Column header on the Configure Plugins grid.

#### `Description`

Column header on the Configure Plugins grid.

#### `Ghidrust plugins are compile-time; this lists every provider shipped.`

Body line on the Configure Plugins page.

### From `reverse.md`

#### `Stage:`

Label beside the decompiler stage combo in `ui_decompiler_pane`.

#### `Stage-0 (CFG → goto)`

Selectable in that combo (`DecompStage::Stage0`).

#### `Stage-0.5 (IR-informed)`

Selectable in that combo (`DecompStage::Stage05`).

#### `Stage-1 (SSA + structure + types)`

Selectable in that combo (`DecompStage::Stage1`).

#### `Bounded`

Walk selectable in `ui_toolbar` (`WalkMode::Bounded`).

#### `Flow`

Walk selectable in `ui_toolbar` (`WalkMode::Flow`).

#### `Linear`

Walk selectable in `ui_toolbar` (`WalkMode::Linear`).

#### `Default`

Syntax selectable in `ui_toolbar`.

#### `Intel`

Syntax selectable in `ui_toolbar`.

#### `ATT`

Syntax selectable in `ui_toolbar`.

#### `NoRegName`

Syntax selectable in `ui_toolbar`.

#### `MASM`

Syntax selectable in `ui_toolbar`.

#### `Motorola`

Syntax selectable in `ui_toolbar`.

#### `CsRegAlias`

Syntax selectable in `ui_toolbar`.

#### `Percent`

Syntax selectable in `ui_toolbar`.

#### `NoDollar`

Syntax selectable in `ui_toolbar`.

#### `NoAliasText`

Syntax selectable in `ui_toolbar`.

#### `NoAliasTextCompressed`

Syntax selectable in `ui_toolbar`.

#### `Code (X)`

Collapsing header in `ui_program_tree` (title plus a count).

#### `Data (RW)`

Collapsing header in `ui_program_tree` (title plus a count).

#### `Read‑only (R)`

Collapsing header in `ui_program_tree` (title plus a count). The source uses U+2011 in `Read‑only`.

#### `Imports`

Collapsing header in `ui_symbol_tree` (title plus a count).

#### `Exports`

Collapsing header in `ui_symbol_tree` (title plus a count).

#### `Labels`

Collapsing header in `ui_symbol_tree` (title plus a count).

#### `Classes`

Collapsing header in `ui_symbol_tree` (title plus a count).

#### `Namespaces`

Collapsing header in `ui_symbol_tree` (title plus a count).

#### `Layout:`

Label beside the function-graph layout combo in `ui_function_graph_pane`.

#### `Zoom:`

Label beside the function-graph zoom slider in `ui_function_graph_pane`.

#### `Callers levels:`

Label beside the caller-depth slider in `ui_function_call_graph_pane`.

#### `Callees levels:`

Label beside the callee-depth slider in `ui_function_call_graph_pane`.

#### `Apply at:`

Label on the address field in `ui_dtm_apply_bar`, drawn from `ui_dtm_pane`.

#### `Address:`

Label on the address field in `ui_apply_type_at_address`.

#### `Type:`

Label on the type field in `ui_apply_type_at_address`.

#### `Skipdata mnemonic:`

Label on the text field in `ui_options_dialog`.

#### `Litbase:`

Label on the drag value in `ui_options_dialog`.

#### `Max insns:`

Label on the drag value in `ui_options_dialog`.

#### `Mnemonic overrides (id:mnemonic per line):`

Label on the multiline field in `ui_options_dialog`.

#### `Min:`

Label on the scalar-search minimum field in `draw_shell_dialogs`.

#### `Max:`

Label on the scalar-search maximum field in `draw_shell_dialogs`.

#### `Mnemonic:`

Label on the instruction-pattern mnemonic field in `draw_shell_dialogs`.

#### `Operands:`

Label on the instruction-pattern operands field in `draw_shell_dialogs`.

#### `VA:`

Label on the equate dialog address field in `draw_shell_dialogs`.

#### `Operand index:`

Label on the equate dialog operand field in `draw_shell_dialogs`.

#### `Name:`

Label on the rename, new-type, edit-type, and equate name fields in `draw_edit_dialogs` and `draw_shell_dialogs`.

#### `Value (dec / hex):`

Label on the equate value field in `draw_shell_dialogs`.

#### `Kind:`

Label beside the comment-kind combo in `draw_edit_dialogs`.

#### `Text:`

Label on the comment text field in `draw_edit_dialogs`.

#### `New name:`

Label on the rename dialog field in `draw_edit_dialogs`.

#### `Type .:`

Label on the retype dialog field in `draw_edit_dialogs`.

#### `Signature:`

Label on the function-signature field in `draw_edit_dialogs`.

#### `Body .:`

Label on the edit-type body field in `draw_edit_dialogs`.

### From `catalog-crypto.md`

#### `XOR key`

- Operation combo in `ui_bake_tab`. Sets `selected_preset` to `xor_key`. Bake runs when Bake operation is clicked.

#### `Hex text`

- Operation combo in `ui_bake_tab`. Preset value `from_hex`.

#### `Base64 → UTF-16LE`

- Operation combo in `ui_bake_tab`. Preset value `b64_utf16`.

#### `Base64 → Gunzip`

- Operation combo in `ui_bake_tab`. Preset value `b64_gunzip`.

#### `Inflate`

- Operation combo in `ui_bake_tab`. Preset value `inflate`.

#### `Charcode`

- Operation combo in `ui_bake_tab`. Preset value `charcode`.

#### `URL decode`

- Operation combo in `ui_bake_tab`. Preset value `url`.

#### `HTML entities`

- Operation combo in `ui_bake_tab`. Preset value `html`.

#### `ROT13`

- Operation combo in `ui_bake_tab`. Preset value `rot13`.

#### `UTF-16LE`

- Operation combo in `ui_bake_tab`. Preset value `utf16`.

#### `RC4`

- Operation combo in `ui_bake_tab`. Preset value `rc4`.

#### `AES`

- Operation combo in `ui_bake_tab`. Preset value `aes_cbc`.

#### `DES`

- Operation combo in `ui_bake_tab`. Preset value `des`.

#### `Triple-DES`

- Operation combo in `ui_bake_tab`. Preset value `triple_des`.

#### `Blowfish`

- Operation combo in `ui_bake_tab`. Preset value `blowfish`.

#### `ChaCha20`

- Operation combo in `ui_bake_tab`. Preset value `chacha`.

#### `cbc`

- Mode combo in `ui_bake_tab`. Default mode is `cbc`.

#### `ecb`

- Mode combo in `ui_bake_tab`.

#### `ctr`

- Mode combo in `ui_bake_tab`.

#### `cfb`

- Mode combo in `ui_bake_tab`.

#### `ofb`

- Mode combo in `ui_bake_tab`.

#### `gcm`

- Mode combo in `ui_bake_tab`.

#### `all`

- Encoding combo in `ui_defined_strings`. Default is `all`.

#### `ascii`

- Encoding combo in `ui_defined_strings`.

#### `utf16le`

- Encoding combo in `ui_defined_strings`.

#### `8`

- Bytes/line combo in `ui_bytes_pane`.

#### `12`

- Bytes/line combo in `ui_bytes_pane`.

#### `16`

- Bytes/line combo in `ui_bytes_pane` (default) and Rows combo.

#### `24`

- Bytes/line combo and Rows combo in `ui_bytes_pane`. Rows default is 24.

#### `32`

- Bytes/line combo and Rows combo in `ui_bytes_pane`.

#### `48`

- Rows combo in `ui_bytes_pane`.

#### `64`

- Rows combo in `ui_bytes_pane`.

#### `Live (debugger)`

- Collapsing header in `register_manager::render`, default open, drawn only when a live register snapshot exists.

#### `General purpose`

- Register-kind collapsing header in `register_manager::render`. Default open.

#### `Vector (XMM / YMM / ZMM)`

- Register-kind collapsing header in `register_manager::render`. Default closed.

#### `Segment`

- Register-kind collapsing header in `register_manager::render`. Default closed.

#### `Control / debug`

- Register-kind collapsing header in `register_manager::render`. Default closed.

#### `Flags`

- Register-kind collapsing header in `register_manager::render`. Default open.

#### `Instruction pointer`

- Register-kind collapsing header in `register_manager::render`. Default open.

#### `Context`

- Register-kind collapsing header in `register_manager::render`. Default closed.

#### `Stage-0 (CFG → goto)`

- Stage combo in `ui_decompiler_pane`.

#### `Stage-0.5 (IR-informed)`

- Stage combo in `ui_decompiler_pane`.

#### `Stage-1 (SSA + structure + types)`

- Stage combo in `ui_decompiler_pane`.

#### `void`

- Type combo in `ui_data_type_preview`. The preview grid calls `preview_all` and does not use the selection.

#### `bool`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `byte`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `sbyte`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `word`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `sword`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `dword`

- Type combo in `ui_data_type_preview`. Default selection. The preview grid does not use it.

#### `sdword`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `qword`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `sqword`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `int8_t`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `uint8_t`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `int16_t`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `uint16_t`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `int32_t`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `uint32_t`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `int64_t`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `uint64_t`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `char`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `uchar`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `wchar_t`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `wchar16`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `wchar32`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `short`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `ushort`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `int`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `uint`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `long`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `ulong`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `longlong`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `ulonglong`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `float`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `double`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `longdouble`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `pointer`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `pointer32`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `pointer64`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `undefined`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `undefined1`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `undefined2`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `undefined4`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `undefined8`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `string`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `unicode`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `TerminatedCString`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

#### `TerminatedUnicode`

- Type combo in `ui_data_type_preview`. The preview grid does not use the selection.

### From `dialogs-specialty.md`

#### `Show log`

- `draw_shell_dialogs` help window `list_row`. Click calls `invoke(..., "help.log")`. Ledger label for that id is `Show Log`.

#### `Roadmap`

- `draw_shell_dialogs` help window `list_row`. Click calls `invoke(..., "help.roadmap")`. Ledger label for that id is `Roadmap…`.

#### `Name:`

- Layouts dialog name field in `draw_shell_dialogs`. Set Equate also has a `Name:` field in the same function.

#### `Category:`

- Add Bookmark category field in `draw_shell_dialogs`.

#### `Description:`

- Add Bookmark description field in `draw_shell_dialogs`.

#### `Address (hex, optional 0x prefix):`

- Go To Address field label in `draw_shell_dialogs`.

#### `Byte pattern (hex; ?? = wildcard):`

- Search Memory field label in `draw_shell_dialogs`.

#### `Query (listing / symbols / functions / memory text):`

- Search Program Text field label in `draw_shell_dialogs`.

#### `Min:`

- Search For Scalars field label in `draw_shell_dialogs`.

#### `Max:`

- Search For Scalars field label in `draw_shell_dialogs`.

#### `Mnemonic:`

- Search Instruction Patterns field label in `draw_shell_dialogs`.

#### `Operands:`

- Search Instruction Patterns field label in `draw_shell_dialogs`.

#### `VA:`

- Set Equate address field in `draw_shell_dialogs`.

#### `Operand index:`

- Set Equate operand field in `draw_shell_dialogs`.

#### `Value (dec / hex):`

- Set Equate value field in `draw_shell_dialogs`.

#### `Skipdata mnemonic:`

- Text field in `ui_options_dialog`. Default text is `.byte`. Not a ledger id.

#### `Litbase:`

- Drag value beside the ledgered Clear button in `ui_options_dialog`. Writes `DecodeUiOpts.litbase = Some(lit)`.

#### `Max insns:`

- Drag value in `ui_options_dialog` on `opts.max_insns`, range 8..=4096. Default is 128.

#### `Mnemonic overrides (id:mnemonic per line):`

- Multiline editor in `ui_options_dialog`. Writes `opts.mnem_overrides` through `parse_overrides`.

#### `Raw bits:`

- Drag value inside the mode combo in `ui_processor_selectors`. Writes `opts.mode` directly.

#### `Address:`

- GPU Decompile address field in `ui_gpu_decompile_dialog_header` (hint `0x140001000 (blank = entry)`). Apply Data Type dialog also labels its address field `Address:` in `ui_apply_type_at_address`.

#### `Max bytes:`

- GPU Decompile field in `ui_gpu_decompile_dialog_header`. Hint `256`.

#### `Pseudo-C preview`

- Collapsing header in `ui_gpu_decompile_dialog_result`, drawn when a summary exists. Default open.

#### `Type:`

- Type name field in `ui_apply_type_at_address`. Hint `dword / MyStruct…`.

#### `Apply at:`

- Address field label in `ui_dtm_apply_bar`. The button next to it is the ledgered `Apply at address`.

#### `Path:`

- Metadata path field in `ui_il2cpp_metadata`. Hint `global-metadata.dat`.

#### `Binary:`

- Path field in `ui_il2cpp_methods`, `ui_il2cpp_icalls`, `ui_il2cpp_touch_map`, and `ui_il2cpp_stubs`, each only while that pane's use-loaded box is off.

#### `Metadata:`

- Path field in `ui_il2cpp_methods` and `ui_il2cpp_touch_map`.

#### `Filter:`

- Text fields in `ui_il2cpp_methods`, `ui_il2cpp_icalls`, `ui_il2cpp_touch_map`, `ui_il2cpp_stubs`, `ui_install_inventory`, and `ui_file_system_browser`. Touch-map filter is required before Build is enabled.

#### `Max scan:`

- Drag value in `ui_il2cpp_stubs` on `max_scan`. Default 250_000, range 1_000..=2_000_000.

#### `Game folder:`

- Path field in `ui_unity_inventory`.

#### `Folder:`

- Path field in `ui_install_inventory` and `ui_file_system_browser`.

#### `Max depth:`

- Drag value in `ui_install_inventory` (default 4, range 0..=32) and `ui_file_system_browser` (default 6, range 0..=64).

#### `Extensions:`

- Text field in `ui_file_system_browser`. Hint `exe,dll (blank = all)`.

#### `Name glob:`

- Text field in `ui_file_system_browser`. Hint `*.dll`.

#### `Tables`

- Collapsing header in `ui_il2cpp_icalls` after a report with tables. Default closed.

#### `Types ({n})`

- Collapsing header in `ui_il2cpp_metadata` after a successful load. Default open. Caption is `Types ({count})`.

#### `Methods ({n})`

- Collapsing header in `ui_il2cpp_metadata`. Default closed. Caption is `Methods ({count})`.

#### `Images ({n})`

- Collapsing header in `ui_il2cpp_metadata`. Default closed. Caption is `Images ({count})`.

#### `Scripting assemblies ({n})`

- Collapsing header in `ui_unity_inventory`. Default open.

#### `Plugins ({n})`

- Collapsing header in `ui_unity_inventory`. Default closed. Visible text is `Plugins ({count})`, not the ledger label `Plugins`.

#### `Notes ({n})`

- Collapsing header in `ui_unity_inventory` and `ui_install_inventory`. Default closed. Drawn only for install when `notes` is non-empty.

`ws_specialty.rs` and `ws_dialogs.rs` draw no widgets. `provider_panes.rs` specialty arms only call the `ui_*` functions above.

### From `defend-debug-agent.md`

#### `Setup`

Menu button in `setup_menu` (`agent_pane.rs` / `render_grok_pane`), drawn before a Grok session. It opens Install Grok Build…, Re-scan for grok, and Probe version. Those three items are ledger ids. `Setup` is not.

#### `observe`

`selectable_value` in `draw_launch_dialog` and `render_targets`. Sets `attach_mode` to `SessionMode::Observe` (the default). Read-only attach/launch.

#### `debug`

`selectable_value` in `draw_launch_dialog` and `render_targets`. Sets `attach_mode` to `SessionMode::Debug`. The visible string is `debug`. The rail label `Debug` is a different control.

#### `Mode:`

Label on the launch-dialog and Targets mode combos in `draw_launch_dialog` and `render_targets`. The combo selects `observe` or `debug`.

#### `Image:`

Label on the launch-image text field in `draw_launch_dialog`. The Browse… beside it is `dbg.launch.browse_image`.

#### `Args:`

Label on the launch-args text field in `draw_launch_dialog`. Optional. Passed through on `launch_and_populate` when non-empty.

#### `Cwd:`

Label on the launch working-directory field in `draw_launch_dialog`. The Browse… beside it is `dbg.launch.browse_cwd`.

#### `PID:`

Label on the attach-by-PID field in `render_targets`. The button beside it is `dbg.targets.attach_pid`.

#### `VA:`

Label on the memory-read address field in `render_memory_bytes`.

#### `Size:`

Label on the memory-read size field in `render_memory_bytes`.

#### `Address:`

Label on the breakpoint address field in `render_breakpoints`.

#### `Expr:`

Label on the watch expression field in `render_watches`.

#### `AOB:`

Label on the scan pattern field in `render_watches`.

#### `String:`

Label on the scan string field in `render_watches`.

#### `Module:`

Label on the static-mapping module field in `render_modules`.

#### `RVA:`

Label on the static-mapping RVA field in `render_modules`.

#### `>`

Prompt label on the debugger console command line in `render_console`. Run is `dbg.console.run`.

#### `pid`

Field label in `render_connections` (`conn_filter_pid`), `render_capture` (`capture_pid`), and `render_dig` (`dig_pid`). Not the Targets `PID:` field.

#### `path`

Field label in `render_connections` (`conn_filter_path`), `render_capture` (`capture_path_substr`), `render_rules` (`rules_path`), and `render_dig` (`dig_path`).

#### `proto`

Field label in `render_connections` (`conn_filter_proto`).

#### `max`

Field label in `render_connections` (`conn_max`). Hint `256`. Applied as `ConnFilter.max` on refresh.

#### `filter`

Field label in `render_capture` (`capture_filter`). Passed to `capture_start` when non-empty.

#### `replay`

Field label in `render_capture` (`capture_replay`). The Browse… beside it is `net.capture.browse`.

#### `out`

Field label in `render_capture` (`capture_out_dir`). Hint `temp`. Passed to `capture_start` when non-empty.

#### `host`

Field label in `render_dig` (`dig_host`). Pivot chips also write this field.

#### `ioc`

Field label in `render_dig` (`dig_ioc`).

#### `alert`

Field label in `render_dig` (`dig_alert_id`).

#### `flow`

Field label in `render_dig` (`dig_flow_ref`).

#### `drag top edge ↕`

Hint text in `render_bottom_dock` (`session_api.rs`), right side of the Grok/Console tab row. It is not the drag grip. The grip's hover text is the ledger label `Drag to resize console`.
