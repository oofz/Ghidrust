# Ghidrust on Material 3

This is a layout prescription for the desktop shell. Sizes come from Material 3 pages fetched on 2026-11-15. Where a page did not return a measurement, this document does not invent one. Product behavior is taken from the current `ghidrust-gui` code and is not changed by this file.

Google publishes component and window sizes in density-independent pixels (dp). A dp is one physical pixel at 160 dpi (`https://m3.material.io/foundations/layout/understanding-layout/density`; the same ratio is `px = dp × (dpi/160)` on `https://m3.material.io/blog/device-metrics`). Material 3 does not publish a desktop application window in pixels. Any pixel figure below is either that dp value under a 1 dp = 1 px mapping at 160 dpi, or a size the Ghidrust process already uses. It is not a Google pixel size.

## Sources (URLs actually fetched, and the date you fetched them: 2026-11-15)

Fetched and used:

- `https://m3.material.io/components/navigation-rail/` — rail overview. May 2025 expressive update: collapsed and expanded rails replace the original rail; the expanded rail replaces the navigation drawer. 3–7 destinations. Use the rail in medium, expanded, large, and extra-large windows.
- `https://m3.material.io/components/navigation-rail/guidelines` — collapsed rail on the leading edge, 3–7 items, not hidden. Compact windows (width smaller than 600 dp) use a navigation bar. Collapsed rail from medium (600–839 dp) through extra-large (1600 dp and wider). Expanded rail is standard (beside content) or modal (overlaps), and opens from a menu icon. The rail is the only visible navigation element.
- `https://m3.material.io/components/navigation-drawer` and `https://m3.material.io/components/navigation-drawer/specs` — drawer deprecated in the May 2025 expressive update. Spec table still published: container width 360 dp, icon 24 dp, active indicator 56 dp high and 336 dp wide, corner shape 28 dp, left and right padding 28 dp.
- `https://m3.material.io/components/navigation-drawer/guidelines` — window classes repeated: compact under 600 dp, medium 600–839 dp, expanded 840–1199 dp, large 1200–1599 dp, extra-large 1600 dp and wider.
- `https://m3.material.io/components/search/specs` — search bar and search view measurements (table in Window and component sizes).
- `https://m3.material.io/components/search/accessibility` — placeholder is the accessible name; on desktop, Tab moves to trailing icons.
- `https://m3.material.io/components/dialogs/specs` — basic and full-screen dialog measurements and color roles.
- `https://m3.material.io/components/lists` and `https://m3.material.io/components/lists/overview` — list item height is 56 dp, 72 dp, or 88 dp.
- `https://m3.material.io/components/lists/guidelines` — label plus supporting text (one to three lines). Switches toggle a setting on or off. Checkboxes select. Trailing switch is a list slot.
- `https://m3.material.io/components/menus` — menus show a temporary set of choices. November 2025 expressive update adds vertical menus; the baseline menu remains. Context menus open with a secondary click.
- `https://m3.material.io/components/menus/guidelines` — targets 48×48 dp or larger. Do not put a switch or another direct control inside a menu item. On medium and expanded windows, menus stay in context and may use submenus. On compact windows a bottom sheet can replace a menu.
- `https://m3.material.io/components/buttons` — default button height 40 dp, fully rounded corners. Small-button padding 16 dp is the recommended expressive padding.
- `https://m3.material.io/components/icon-buttons/guidelines` — extra small 32 dp, small 40 dp (default), medium 56 dp, large 96 dp, extra large 136 dp.
- `https://m3.material.io/components/icon-buttons/overview` — on web, show a tooltip while hovering.
- `https://m3.material.io/components/switch/specs` — switch color roles. Adjacent label uses On surface. Supporting text uses On surface variant.
- `https://m3.material.io/components/bottom-sheets` and `https://m3.material.io/components/bottom-sheets/specs` — bottom sheets for compact and medium windows. Max width 640 dp. Top corner radius 28 dp. Above 640 dp, top and side margins are 56 dp.
- `https://m3.material.io/components/side-sheets/guidelines` — standard side sheets for medium through expanded windows. Modal side sheets for compact windows.
- `https://m3.material.io/foundations/layout/applying-layout` — pane counts by window class. Fixed pane 412 dp. Side sheet default maximum 400 dp. Snap widths 360 dp and 412 dp.
- `https://m3.material.io/foundations/layout/understanding-layout/spacing` — same five width classes, and margins that change with the class.
- `https://m3.material.io/foundations/layout/understanding-layout/density` — dp definition at 160 dpi. Density scale steps of 4 dp.
- `https://m3.material.io/foundations/layout/canonical-layouts` — list-detail and supporting pane.
- `https://m3.material.io/styles/color` — one color system, baseline static scheme, built-in dark theme as the low-light version of the same roles. 26 or more color roles. Tone-based surfaces (February 2023): Surface, Surface container lowest through highest. Default light surface moved to tone 98.
- `https://m3.material.io/styles/color/choosing-a-scheme` — baseline is the default static scheme and includes light and dark.
- `https://m3.material.io/blog/tone-based-surface-color-m3` — surface container roles in light and dark.
- `https://m3.material.io/blog/building-with-m3-expressive` — expressive is an evolution of Material 3, not a second system.
- `https://developer.android.com/develop/adaptive-apps/guides/use-window-size-classes` (page updated 2026-11-10) — the breakpoint table Material’s own component pages quote. Large and extra-large were added for desktop. Width and height are classified separately.
- `https://m2.material.io/archive/guidelines/patterns/settings.html` — settings language: short labels, sentence case, a status line under a switch (“On” or “Off”), longer explanation on a second screen. This is the archived settings pattern. Current Material 3 list and switch pages say the same jobs (label, supporting text, switch) without a newer settings-pattern page in the fetches above.

Fetches that did not return a usable measurement:

- `https://m3.material.io/components/navigation-rail/overview` and `https://m3.material.io/components/navigation-rail/specs` — the page reader returned no body. Direct HTTP requests timed out at 25 seconds. No collapsed or expanded rail width was in any fetched text. This document does not prescribe a rail width.
- `https://m3.material.io/components/top-app-bar/overview` — resolved to the app bars overview (`https://m3.material.io/components/app-bars/overview`). The page reader returned no body. Searches of the app bars specs did not return a container-height table. No top app bar height is prescribed.
- `https://m3.material.io/components/search/overview` — page reader returned no body. Measurements below are from the specs URL, which search did return.
- `https://m3.material.io/components/menus/specs` — no measurement table came back. Menu min and max width are not prescribed.
- `https://m3.material.io/components/lists/specs` — the height set 56 / 72 / 88 dp came from the lists overview, not from a specs measurement table. Padding inside a list row is not prescribed from a specs table.
- `https://m3.material.io/foundations/layout/applying-layout/window-size-classes` — web fetch returned only the title “Material Design”. The same breakpoints are quoted on the rail, drawer, menu, side sheet, and spacing pages, and are tabulated on the Android window-size-class page above.
- `https://m3.material.io/styles/color/system/overview` and `https://m3.material.io/styles/color/the-color-system/color-roles` — web fetch returned only the title “Material Design”. Role names used below are the ones printed on the color, dialog, switch, and surface pages that did return text. No hex values are prescribed.

## Window and component sizes (table: token, Google spec, prescribed dp/px, where it applies)

Google’s window classes are width breakpoints in dp. They are not a monitor size. Height is a second class: compact under 480 dp, medium from 480 dp up to 900 dp, expanded at 900 dp and above (`https://developer.android.com/develop/adaptive-apps/guides/use-window-size-classes`).

One desktop application of the large width class: a window whose width is at least 1200 dp and under 1600 dp. At 160 dpi that is 1200–1599 physical pixels. Ghidrust already opens at an inner size of 1280×800 points (`crates/ghidrust-gui/src/app/mod.rs`, `with_inner_size([1280.0, 800.0])`). Treat that as the large width class only when 1 point is 1 dp. On a 96 dpi Windows desktop the same 1280 pixels are about 2133 dp (`px × 160/96`), which is extra-large. The prescription is the large class, kept as the existing 1280×800 point window. Google did not publish 1280 or 800.

| Token | Google spec | Prescribed dp/px | Where it applies |
| --- | --- | --- | --- |
| Compact width | Width under 600 dp. Navigation bar, not a standard rail. One pane. | Not the Ghidrust first window. | Phone-sized window only. |
| Medium width | 600 dp through 839 dp. One pane, two allowed. Collapsed rail or navigation bar. | Not the first window. | Narrowed desktop window. |
| Expanded width | 840 dp through 1199 dp. Two panes recommended. Rail, not a bar. | Use when the window is resized into this class. | Reverse can drop to list then detail. |
| Large width | 1200 dp through 1599 dp. Two panes recommended. Desktop. | First open: 1280×800 points, read as large only at 1 dp = 1 point. | Whole shell. |
| Extra-large width | 1600 dp and wider. Two panes, one or three allowed. | Optional third pane. Do not add it at 1280. | Ultra-wide only. |
| Pane count | Compact 1. Medium 1 (2 allowed). Expanded, large 2 (1 allowed). Extra-large 2 (1 or 3 allowed). `https://m3.material.io/foundations/layout/applying-layout` | Large first window: two panes inside a workspace. | Reverse, Agent. |
| Fixed pane | 412 dp recommended. | 412 dp for a fixed side pane. | Reverse trees, Defend detail when the window is large. |
| Snap widths | 360 dp and 412 dp. | Snap resizable side panes to those two. | Reverse left stack, inspector. |
| Side sheet max | 400 dp default maximum on the applying-layout page. | Cap a supporting sheet at 400 dp. | Reverse inspector when it is a sheet. |
| Navigation rail | 3–7 destinations. Leading edge. Only navigation element. Collapsed from medium upward. Expanded rail replaces the drawer (May 2025). Container width: not in fetched text. | Five destinations: Project, Reverse, Defend, Debug, Agent. Collapsed rail. No width prescribed. | Shell rail. |
| Deprecated drawer | Container 360 dp, icon 24 dp, indicator 56×336 dp, padding 28 dp. `https://m3.material.io/components/navigation-drawer/specs` | Do not build a drawer. 24 dp is the icon size to reuse. | Icons in the rail and top bar. |
| Search bar | Width min 360 dp, max 720 dp. Height 56 dp. Horizontal padding 16 dp. `https://m3.material.io/components/search/specs` | 56 dp tall. Width clamped to 360–720 dp. | Command palette field. |
| Docked search view | Width min 360 dp, max 720 dp. Height min 240 dp, max 2/3 of the screen. Docked header 56 dp. | Dock the palette under the top bar inside those limits. | Search. |
| Basic dialog | Width min 280 dp, max 560 dp. Corner radius 28 dp. Padding 24 dp. Icon 24 dp. Title-to-body 16 dp. Body-to-actions 24 dp. Gap between buttons 8 dp. `https://m3.material.io/components/dialogs/specs` | Clamp every dialog to 280–560 dp. Radius 28 dp. Padding 24 dp. | Configure, preferences, layouts, confirmations, Launch. |
| Full-screen dialog | Header 56 dp, bottom action bar 56 dp, max width 560 dp, square corners. | Use only if a dialog’s content cannot fit the basic max. | Not the first-open path. |
| List row | Height 56 dp, 72 dp, or 88 dp, from the tallest line. `https://m3.material.io/components/lists/overview` | One line 56 dp. Label plus one supporting line 72 dp. Two supporting lines 88 dp. | Gear menu, settings, project recents, alert rows. |
| Menu target | 48×48 dp or larger. No switch inside a menu item. `https://m3.material.io/components/menus/guidelines` | Menu rows at least 48 dp. Settings switches live on a list, not in the menu. | Gear menu, Setup menu, listing context menu. |
| Button | Default height 40 dp. `https://m3.material.io/components/buttons` | 40 dp for text and filled buttons (Start Grok, Confirm, Quarantine). | Agent, dialogs, Defend actions. |
| Icon button | Small 40 dp is the default. `https://m3.material.io/components/icon-buttons/guidelines` | 40 dp hit target, 24 dp icon, tooltip on hover. | Search, alerts bell, gear. |
| Bottom sheet | Max width 640 dp. Compact and medium. | Do not replace a menu with a sheet on a large window. | Unused at the first-open size. |

## Light and dark

Material treats light and dark as two themes of one scheme. The baseline scheme is the default static scheme and ships both (`https://m3.material.io/styles/color/choosing-a-scheme`). A dark theme is the low-light version of the same color roles (`https://m3.material.io/styles/color`). Surfaces are tone-based roles — Surface, and Surface container lowest, low, container, high, highest — in both themes (`https://m3.material.io/blog/tone-based-surface-color-m3`).

Light is the default scheme for Ghidrust. Dark is a selectable theme in Appearance. It is the same product with the same layout, the same five destinations, and the same switches.

A new session starts on light. `GhidrustApp::headless` sets `theme: ThemeMode::Light` (`crates/ghidrust-gui/src/app/mod.rs`). The GPUI shell starts with `dark: false`, and `ink` uses `ThemeMode::Light` until Appearance selects Dark (`crates/ghidrust-gui/src/gpui_shell.rs`). The appearance default is Quiet. Appearance offers Dark and Light (Future Console renames those Neon and Amber). The gear menu opens that dialog; it does not paint a separate theme product.

Map chrome with roles, not with a second palette:

- Window and rail: Surface.
- Top bar and cards: Surface container.
- Search and dialogs: Surface container high (dialogs name this role explicitly).
- Text: On surface. Supporting lines: On surface variant.
- Selected rail destination and the filled Start Grok button: Primary container / On primary container, or Primary / On primary.
- Errors and a failed rules check: the error role.
- A modal dialog scrim: Scrim.

No hex values are prescribed. The color-role catalog URLs did not return a body.

## Navigation, top bar, search, menus

The shell is a collapsed navigation rail plus a top bar. Five destinations fit the 3–7 rule: Project, Reverse, Defend, Debug, Agent. Ledger ids are `chrome.rail.project`, `chrome.rail.reverse`, `chrome.rail.defend`, `chrome.rail.debug`, and `chrome.rail.agent`. Order on the rail today is Reverse, Defend, Debug, Project, with Agent pinned to the bottom. Keep that order. Search is `chrome.palette`, a top-bar control, not a sixth destination. Settings are the gear menu.

On a large window the rail stays on the leading edge and is the only navigation element. A navigation bar is for compact width. A navigation drawer is deprecated; an expanded rail is the replacement if a later window needs secondary destinations, and it opens from a menu icon. Do not show a rail and a drawer together.

The top bar holds the product name, the workspace breadcrumb, Search, the alerts bell, and the gear. Search opens the command palette (Ctrl+K). The bell switches to Defend and focuses Alerts. The gear opens a menu. Those are icon buttons with tooltips (“Search”, “Alerts”, “Settings”).

The gear menu painted today is Appearance, Plugins, Layouts, Preferences, Help, About, and Exit (`GEAR_ROWS` in `crates/ghidrust-gui/src/app/ws_shell.rs`). Appearance opens Configure. Layouts and Preferences are the layout and preference dialogs. Theme mode lives inside Appearance. Exit is the last row, after a divider. Menu rows are at least 48 dp. They are actions, not switches.

In-page tabs are for content inside one destination (Reverse dock, Defend network panes, Debug panes). They do not replace the rail.

## Project

Layout: the Project destination is one pane on a large window. With no project open, that pane is the startup picker (`ui_startup_picker`): title “Ghidrust”, the line “Open a project to reverse engineer”, recent projects, “Open existing project…”, a name field, and “Create new project…”. With a project open, the same card sits beside the project tree.

Grouping: recent projects are a list. One line of name is 56 dp. A name plus a path is 72 dp. Create and Open are 40 dp buttons. The name field uses the search-field height, 56 dp, because that is the published text-field-adjacent search height; a separate text-field spec was not in the fetched pages.

Menus: project actions that are temporary (delete a file, close a program) are menus or a basic dialog. They are not new rail items.

First-open window: the large class, the existing 1280×800 point inner size, as qualified above. The picker card is centered. Its width follows the fixed-pane guidance, 412 dp, and stays inside the window.

The project tree, once a project exists, is the fixed pane at 412 dp, snapping to 360 dp if the user drags it narrower.

## Reverse

Layout: supporting pane, which is the canonical layout for a primary surface plus a secondary surface (`https://m3.material.io/foundations/layout/canonical-layouts`). On the large first window: a fixed left pane, a flexible center, and a supporting right pane. Left is the symbol tree stacked over the program tree. Center is the dock: Listing and Overview on the left leaf, Decompiler on the right leaf, Data Type Manager dockable. Right is the inspector for the listing cursor and one linked alert card.

The dock tabs are content tabs inside Reverse. They are not a second navigation rail.

Grouping: tree rows are lists (56 dp for a name, 72 dp when a type or address is the supporting line). The inspector is a side sheet at most 400 dp, snapping to 360 or 412 dp. The left stack uses the same snap widths. Default left width in code is `panel_program` (233 points). The prescription is 412 dp when the window is large.

Menus: listing and decompiler context menus (Set Comment, Rename Symbol…, Retype Variable…, and the rest of the ledger `listing.ctx.*` rows) stay context menus opened with a secondary click. Rows are at least 48 dp. A menu item does not contain a switch.

First-open: Reverse is the workspace `headless` selects. It opens inside the same 1280×800 point window. At 1 dp = 1 point the center still has room beside a 412 dp tree. If the user shrinks the window into the expanded class (840–1199 dp), keep the tree and the dock and let the inspector become a temporary sheet. In the medium class, show one pane at a time.

## Defend (include the IDS/IPS enable path as numbered steps)

Layout: one flexible center pane, the network host, under the same rail and top bar. The host is not a second window on this destination (`draw_defend_workspace` paints `render_host_body`). A floating Network window still exists for `window.network`; closing that floating window calls `stop_ids`.

Grouping: a status strip, then in-page tabs in this order: Connections, Capture, Alerts, Rules, Dig. Tabs switch content. They are not rail destinations. Alert rows are lists. Pending decisions are a row of buttons, not a menu of switches.

The strip’s IPS and Auto-quarantine controls are switches with a label and a status line, using the words the code already returns. They stay on the Defend strip. They are not gear-menu items, and a menu must not contain the switch (`https://m3.material.io/components/menus/guidelines`).

First-open of this destination: the large window. The host fills the center. A side detail (alert detail, Dig plan) uses the 400 dp sheet maximum when it sits beside the list, and stacks under the list when the window is only medium.

Component sizes: tab labels sit in a 48 dp target. Switches use a 72 dp list row when the status line is visible (56 dp when it is only the label). Quarantine, Allow once, Always allow, Block, and Block program are 40 dp buttons. The rules path field is 56 dp tall.

### How a person enables IDS and IPS

IPS stays off until the user enables it. `NetworkState::default` sets `ips_enabled: false` and `auto_quarantine: false`. `IpsPolicy::default` is the same, and a missing `ips.json` loads as false (`crates/ghidrust-net-enforce/src/ips_policy.rs`). Turning IPS on does not turn auto-quarantine on. `set_ips_enabled(false)` clears auto-quarantine. Quarantine of a file is a click (`click_quarantine`), from the tray or from the alert row. The tray labels are “Allow once”, “Always allow this program”, and “Quarantine” (`crates/ghidrust-gui/src/tray.rs`).

Unelevated hosts still show `privilege_required`. `ips_toggle_reason(false)` returns `privilege_required — run elevated to enable Wave-1 WFP/ALE IPS`. The IPS checkbox is disabled unless `ips_elevated` is true. Block is disabled with the hover `privilege_required — run as Administrator to block`.

ET Open rules are the IDS content path. Installing or checking a rules pack does not call `set_ips_enabled`.

1. Open Ghidrust. IPS is off. Auto-quarantine is off. Nothing has been quarantined.
2. Choose Defend on the rail. The center shows the network host. The strip reads “IDS off” until the tool is enabled. Opening Defend does not call `start_ids`.
3. Turn the network tool on. Search, then “Network tool mode” (`net.tool_mode` → `enable_tool`), or choose Window → Network while the floating host is closed (`window.network` → `enable_tool`). “Refresh Connections” also calls `enable_tool` before it refreshes. `enable_tool` calls `start_ids`.
4. `start_ids` sets IDS live, loads an active ET ruleset, or installs the bundled mini ET Open pack, and tries capture. The strip then reads “IDS live” plus the ET label and the capture note. That step loads rules so Detect has something to run. It does not enable IPS.
5. If the process is not elevated, live capture fails closed. The capture note becomes the code `privilege_required` (or `backend_unavailable`). Those two codes are not copied into `last_error`. The strip still shows the code. The IPS switch stays disabled. Its status line is `ips_toggle_reason(false)`, which contains `privilege_required`. Run the process elevated to change that.
6. Rules, still separate from IPS: Defend → Rules. The line on that tab is “GNR / ET Open pack — Check before Detect.” Use “Install mini ET Open” for the offline pack, or “Download / update ET Open” to fetch the Proofpoint pack, then “Check”. The default path is `rules/ghidrust-minimal.rules`. None of those buttons write `ips.json`.
7. IPS, only after elevation: turn the IPS switch on. `set_ips_policy(true)` writes the policy. The status line becomes “IPS on — drop actions may block new connections (reversible). Quarantine still needs a click.” The off line is “IPS off (default). Enable to block new connections on drop; files never auto-move.” Established flows keep going. ET alert rows do not auto-block. The supporting line under the strip already says that.
8. Auto-quarantine stays off. Its switch is enabled only when the host is elevated and IPS is on. The off status is “Default off” (hover: “On drop with a known image, wrap into the GRNQ vault. Default off.”). Turning it on opens the Auto-quarantine dialog. Confirm calls `set_auto_quarantine(true)`. Cancel leaves it off. Enabling IPS does not check this switch and does not open this dialog.
9. Quarantine stays a click. On an alert with a pending decision, the buttons are “Allow once”, “Always allow this program”, and “Quarantine”. The same three are the tray flyout. Quarantine calls `click_quarantine`. A timeout calls Allow once. Restore on a vault row decrypts back to the original path. There is no second confirmation in front of that click; the click is the action. Auto-quarantine is the control that asks first.

## Debug

Layout: one center pane. A transport row, a session line, then tabs. The tabs are Targets, Modules, Memory Bytes, Regions, Breakpoints, Watches, Threads, Registers, Stack, and Console. Ten tabs are content inside Debug, not ten rail destinations. Observe is the read-only mode; debug mode enables break, step, registers, and stack.

Grouping: transport actions are buttons in one row — Launch…, Attach…, Disconnect, Continue (F5), Interrupt, Step Into (F7), Step Over (F8), Step Out (Shift+F8), Toggle Breakpoint (F3), Show Watches Pane. They are 40 dp tall. The row scrolls horizontally rather than becoming a menu of switches. Launch and Attach open a basic dialog (280–560 dp, 28 dp corners, 24 dp padding).

The floating debugger host can still open from Window → Debugger. The workspace itself is the center pane, same as Defend.

First-open of Debug: the same large window. Tables fill the pane. A watches or breakpoint side list, if split out, uses 360 or 412 dp.

## Agent (the AI surface stays the real Grok PTY: Start Grok, Setup, Console. Do not design a fake chat transcript.)

Layout: two panes in the large window, which matches the recommended pane count. The left pane is the Grok session, about 58 percent of the width in the current layout (`draw_agent_workspace`). The right pane is Console. If Script Manager, Text Editor, or Python is open, a third band up to 40 percent of the height sits under both. On an extra-large window that third band can sit as a third pane. On a medium window, stack Grok and Console.

The left pane is the embedded terminal. Before a session the bar is a status sentence, a Setup menu, and a filled “Start Grok” button. Setup contains “Install Grok Build…”, “Re-scan for grok”, and “Probe version” (probe is enabled when a binary was found). After Start, the rest of the pane is the live PTY. Stop is the filled button. Restart is a text button. There is no designed chat transcript, no message bubbles, and no fake conversation.

Console is the log column already used by the shell, with Info, Warn, and Error prefixes and a Clear button (48 dp target). Choosing Console does not clear the terminal’s keyboard capture.

Grouping: Start Grok is the primary filled button, 40 dp, Primary / On primary. Setup is a menu, rows at least 48 dp, and it does not contain a switch. The status sentence is On surface, one line, with the error or the binary path on hover.

First-open of Agent: the same 1280×800 point window. The PTY keeps the columns and rows the session already requests (100×28). That character grid is the product’s terminal size, not a Material measurement.

## Search

Search is chrome, not a workspace. The top-bar search icon and Ctrl+K open `chrome.palette`.

The field follows the search bar spec: 56 dp tall, width at least 360 dp and at most 720 dp, 16 dp horizontal padding, hint text as the accessible name. The open view is the docked search view: same width clamp, at least 240 dp tall, at most two thirds of the window, header 56 dp. It anchors under the top bar. Results are list rows, 56 dp for a command name and 72 dp when the ledger group is the supporting line. Enter runs the first match. Escape closes the view.

The palette lists real commands (project, network tool mode, layouts, Start Grok). It is not a results page and not an AI transcript.

On a window narrower than 600 dp the spec allows a full-screen search view. The first-open window is large, so the view stays docked.

## Settings

Settings are the gear menu: layouts, preferences, configure, and theme. The painted rows are Appearance, Plugins, Layouts, Preferences, Help, About, and Exit. Appearance is Configure. Theme is the Dark / Light choice inside Appearance.

Use plain names. “Appearance”, “Layouts”, “Preferences”, “Plugins”. The label is the setting. A switch gets one status line under it, On surface variant, for example “On” or “Off”, or a short clause about what the on state does (`https://m2.material.io/archive/guidelines/patterns/settings.html`, and the list supporting-text rule). Do not repeat the label in the status line.

Switches that exist today:

- Theme mode is a two-way choice, Dark or Light, inside Appearance. Light is the default. Dark is selectable.
- IPS and Auto-quarantine stay on the Defend strip, as switches with the status lines in the Defend section. They are not copied into the gear menu.
- Auto-quarantine is the destructive setting that asks first. The dialog title stays “Auto-quarantine”. The body stays “Future drop hits with a known image will be moved to the GRNQ vault.” Actions are Confirm and Cancel. Confirm is the filled button. Cancel is the text button. Gap between them is 8 dp.

Layouts, Preferences, Help, and About open basic dialogs: 280–560 dp wide, 28 dp corners, 24 dp padding, start-aligned text because they have no hero icon. Lists inside them use 56 / 72 / 88 dp rows. Exit is the last menu row and closes the window. It is not a switch.

A longer explanation than one line goes on the second screen (the dialog), not into the menu row.

## Dialogs

Use the basic dialog for Configure, Preferences, Layouts, Help, About, Auto-quarantine, Launch, and the listing editors (rename, retype, comment, signature).

Size from `https://m3.material.io/components/dialogs/specs`: width at least 280 dp and at most 560 dp, corner radius 28 dp, padding 24 dp on every side, 16 dp between title and body, 24 dp between body and actions, 8 dp between buttons, icon 24 dp when an icon is used. With an icon, center the title. Without one, start-align it. Color roles: Surface container high, Secondary, On surface, On surface variant, Primary, Scrim.

Full-screen dialogs (56 dp header, 56 dp action bar, square corners) are for compact windows. On the large first window, keep the basic dialog.

Destructive confirmation is the Auto-quarantine dialog. Quarantine of one pending decision stays the single click labeled “Quarantine”. Block does not quarantine.

The shell’s Fibonacci window tiers (`win_xl` is 987×610 points) are wider than 560 dp. Those tiers are for tool hosts (the floating network or debugger window), not for dialogs. Dialogs clamp to 560 dp.

## What the current egui shell already matches

`crates/ghidrust-gui/src/theme.rs` labels its constants as Material 3 dp. They are the shell’s numbers. They are not Google’s spec. Comparison uses only values this document could fetch.

| Shell constant | Shell value | Fetched Google value | Match |
| --- | --- | --- | --- |
| `RAIL_WIDTH` | 80 | Rail container width was not in the fetched text. | Unknown. Do not treat 80 as the spec. |
| `TOUCH_TARGET` | 48 | Menu targets 48×48 dp. | Matches the menu target. |
| `ICON_SIZE` | 24 | Dialog icon and deprecated-drawer icon are 24 dp. | Matches those icons. |
| `RAIL_INDICATOR_W` / `H` | 56 × 32 | Drawer indicator is 56 dp high and 336 dp wide. No rail indicator size was fetched. | Height matches the drawer indicator height only. Width does not. |
| `RAIL_ITEM_H` | 72 | List two-line height is 72 dp. No rail item height was fetched. | Matches a two-line list row, not a published rail token. |
| `TOP_APP_BAR_H` | 64 | App bar specs did not return a height. | Unknown. |
| `SEARCH_FIELD_H` | 56 | Search bar height 56 dp. | Matches. |
| `LIST_ROW_TWO` | 64 | List heights are 56, 72, or 88 dp. | Does not match. A row with supporting text is 72 dp. |
| `LIST_PADDING` | 16 | Search bar padding is 16 dp. List specs padding was not fetched. | Matches the search bar inset. |
| `SHAPE_EXTRA_LARGE` | 28 | Dialog corner radius 28 dp. Bottom sheet top radius 28 dp. | Matches dialogs. The shell applies it as `window_corner_radius`, so tool windows get it too. |
| Rail destination count | 5, leading edge, no bottom bar | 3–7, leading edge, only navigation element, from medium width upward. | Matches for a large window. |
| Search palette | Docked under the top bar, 28 dp corners. | Docked search view, width 360–720 dp, height at least 240 dp. | Shape and role match. Width is not clamped to 720 dp today. |
| Dialogs | Fibonacci window sizes, 28 dp window corners. | 280–560 dp, 28 dp corners, 24 dp padding. | Corner matches. Width and padding do not. |
| Theme at process start | `ThemeMode::Light` | Light and dark are themes of one scheme. Light is the default. Dark is selectable. | The process starts light. |
| IPS, quarantine, rules | IPS default false. Auto-quarantine default false and confirmed in its own dialog. Quarantine is a click. Unelevated hosts show `privilege_required`. Rules install does not set IPS. | Not a Material size. The behavior already matches the Defend path above. | Matches the product rules this document keeps. |

Density elsewhere in the shell is the Fibonacci scale in `ghidrust-core` (`ThemeDensity::FIB_DESKTOP`): side panes 233, fields 55 through 610, window tiers from 377×233 up to 987×610. Material’s published snaps for those jobs are 360 dp and 412 dp for panes, 400 dp for a side sheet, and 560 dp for a dialog. The Fibonacci scale can stay for type and spacing steps of a few points. Pane and dialog widths should follow the fetched dp limits when the shell is next edited. This document does not edit it.
