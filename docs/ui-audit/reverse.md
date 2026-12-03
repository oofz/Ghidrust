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

## Count

109
