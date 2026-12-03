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

### `analysis.gpu_decompile`
- **Label:** GPU Decompile…
- **Owner / home:** specialty / dialog
- **Calls:** show_gpu_decompile_dialog
- **Today:** `invoke` calls `open_gpu_decompile`. If `addr_input` is empty and a program is loaded, it fills the address from `listing_focus_va` or `prog.entry`. If `max_bytes_input` is empty it sets `"256"`. Then `show_gpu_decompile_dialog = true`. `draw_shell_dialogs` draws the "GPU Decompile" window. No failure text on open.
- **Should:** Open the GPU decompile dialog with the focus-or-entry address and a default max of 256 bytes when those fields are empty.
- **Drawn:** palette-only. `draw_command_palette` (Analysis). The window body is `dialogs.gpu.resolve` / `dialogs.gpu.close`.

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

### `dialogs.addr_tables.show`
- **Label:** Show results
- **Owner / home:** dialogs / dialog
- **Calls:** show_search_results
- **Today:** No named `invoke` arm. Not a pane/debug/net tab id, so `other` sets `app.status` to `Show results`. On screen, `draw_shell_dialogs` draws `button("Show results")` in the "Address Tables" window while `show_search_address_tables_dialog` is set. Click sets `show_search_results = true` and leaves the Address Tables window open. The window lists `text_hits` as monospace lines and closes itself from the title-bar `open` flag.
- **Should:** Open the Search Results window on the current hits. Palette activation only sets status text.
- **Drawn:** both. On screen: `draw_shell_dialogs`. Palette: `draw_command_palette` (Reverse).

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

## Count

109
