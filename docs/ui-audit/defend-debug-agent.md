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

## Count

129
