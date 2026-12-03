# Desktop Material 3 critique of the GPUI window

Compared with the pages Google publishes for Material 3 and with the toolbar Chrome actually ships. Phone dp targets are listed so they are not copied onto this desktop window.

## Pages used

- Color roles: [m3.material.io/styles/color/roles](https://m3.material.io/styles/color/roles). Surface is the background. On-surface is text and icons. On-surface-variant is the lower-emphasis text. Primary and primary-container are emphasis fills. Outline is a real boundary. Outline-variant is the divider. Error is the badge and the failure color. Dark is the same role names at different tones, not a second vocabulary.
- Color system: [m3.material.io/styles/color/system/overview](https://m3.material.io/styles/color/system/overview). Tone-based surface containers replaced the old elevation overlays (+1 through +5). A panel changes color by role. It does not grow a drop shadow to look raised.
- Baseline light hex, from the published Material 3 color tokens (the same values `modern_colors` stores for `AppearanceTheme::Modern`): surface `#FEF7FF`, surface-container-low `#F7F2FA`, surface-container `#F3EDF7`, surface-container-high `#ECE6F0`, on-surface `#1D1B20`, on-surface-variant `#49454F`, primary `#6750A4`, on-primary `#FFFFFF`, primary-container `#EADDFF`, outline `#79747E`, outline-variant `#CAC4D0`, error `#B3261E`. Dark baseline keeps those names (primary `#D0BCFF`, surface near `#141218`).
- Type: [m3.material.io/styles/typography/type-scale-tokens](https://m3.material.io/styles/typography/type-scale-tokens). The scale is anchored at 14 for body. Body medium is 14px, label medium is 12px, label large and title small are 14px, title medium is 16px. Title large is 22px and is the headline of the 64dp small app bar, which is the wrong size for a 40px desktop toolbar.
- Shape: corner small is 8px (menus, fields, buttons). Corner extra-large is 28px (dialogs). Corner full is the pill, and only the selected navigation destination uses it.
- App bar spec: [m3.material.io/components/app-bars/specs](https://m3.material.io/components/app-bars/specs). The small top app bar token is 64dp, with a 24dp icon. That measurement includes a touch target. It is not the height of Chrome's desktop toolbar.
- Navigation rail: [m3.material.io/components/navigation-rail/guidelines](https://m3.material.io/components/navigation-rail/guidelines) and the rail tokens. Container width 80dp, elevation 0, surface color, icon 24dp, active indicator a full pill. The 64dp item height is again a touch measurement.
- Dialogs: basic dialog container is surface-container-high, shape extra-large (28px), width at most 560px, padding 24px. The title is on-surface. Supporting text is on-surface-variant, body medium. Actions are text buttons at the end: dismiss, then the primary action.
- Chrome desktop, current `chrome/browser/ui/layout_constants.cc` on main ([chromium source](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/chrome/browser/ui/layout_constants.cc)): when touch UI is off, `kToolbarButtonHeight` is 34 (48 when touch is on), `kLocationBarHeight` is 34 (36 when touch is on), `kLocationBarIconSize` is 16 (20 when touch is on), `kLocationBarTrailingIconSize` is 20, `kBookmarkBarButtonHeight` is 28 (36 when touch is on), `kToolbarCornerRadius` is 8. The omnibox is a field in that bar, not a button labeled Search. Menu labels in that toolbar sit in the 13px range.
- Gmail and Drive on the desktop web are one header row: product name, a search field with a magnifying-glass icon and a hint, then trailing icon buttons (about 20px artwork in about a 40px hit target). Alerts are a bell with a badge when there is a count. Settings is a gear. Neither product paints a second bar whose only job is to repeat the product name.

## What the GPUI chrome was doing

`gpui_shell.rs` `Render` stacked `menu_bar` and then `top_bar`.

- `menu_bar` (`gpui_menu.rs`) was a full-width strip, 48px tall, 14px labels, its own background and bottom border.
- `top_bar` was a second strip, 64px tall, 18px type. It painted the word Ghidrust again, then a filled button whose label was `Search` or `Search` plus the query, then text buttons `Alerts` / `N alerts` and `Settings`.
- `button` was 48px tall for every row: rail destinations, lists, dialogs, dock tabs, terminal lines. `list_row` was 72px with a 16px title. The start card opened with a 28px wordmark.
- `ink` mapped a handful of roles and used `outline` (the strong boundary) on every hairline. Surfaces did not step from surface to container-low to container-high. Selected rows used a primary fill, so a selected tab looked like a filled button.
- Icons lived in `icons.rs` for the egui shell (24 viewBox strokes). The GPUI window did not paint them. Search, alerts, and settings were words.
- Dialogs (`dialog_view`) replaced the center with a scrolling stack of 48px buttons, Close first.
- Listing and decompiler were two columns, which was the right structure, but the decompiler header was another 48px bar and both panes shared one surface color.
- `gpui_click.rs` `perform` for `chrome.palette` already opened the command filter and set `capture_line`. Ctrl+K already called that. The behavior was a filter. The control on screen was a tall button.
- `gpui_extra.rs` tool panels still open from that filter. Empty tool results were already a single line (`No results`). The surrounding chrome was the part that did not match a Google desktop app.

The 48px and 64px numbers are the phone minimums (`theme::TOUCH_TARGET` is 48, `theme::TOP_APP_BAR_H` is 64, used by the egui shell). Applied to every GPUI row, they make a desktop window look like a phone screenshot scaled up.

## What the window does now

Constants in `gpui_layout.rs`:

| Token | px | Role |
| --- | --- | --- |
| `DESKTOP_BAR_H` | 40 | the only top bar |
| `DESKTOP_ICON` | 20 | stroke icon, 24 viewBox |
| `DESKTOP_HIT` | 32 | icon button and search field height |
| `DESKTOP_MENU` | 13 | menu label |
| `DESKTOP_MENU_ROW_H` | 32 | menu row and single-line row |
| `DESKTOP_BODY` | 14 | body |
| `DESKTOP_LABEL` | 12 | rail label, badge, supporting line under a title |
| `DESKTOP_CODE` | 13 | Consolas listing, decompiler, terminal |
| `DESKTOP_TITLE` | 16 | dialog and start title |
| `DESKTOP_LIST_ROW_H` | 36 | text action and filled start action |
| `DESKTOP_TWO_LINE` | 40 | recent-project row |
| `DESKTOP_RAIL_W` | 80 | navigation rail |
| `DESKTOP_RADIUS` | 8 | menus, fields, buttons |
| `DESKTOP_DIALOG_RADIUS` | 28 | dialog and start card |
| `DESKTOP_INSET` | 16 | page padding |
| `DESKTOP_SPACE` | 8 | gap |
| `DESKTOP_DIALOG_W` | 560 | dialog max width |

`ink` (`gpui_shell.rs`) still calls `theme_tokens(appearance, mode)`. Light is the default (`dark: false`, Quiet). Dark writes the same fields. The window uses surface, surface-container-low, surface-container, surface-container-high, on-surface, on-surface-variant, primary, primary-container, outline-variant, and error. Quiet light is the product default (surface `#F2F3F6`, primary `#4C63E0`). Choosing Modern in Settings is the baseline `#FEF7FF` / `#6750A4` scheme. GPUI does not keep a private palette.

`chrome_bar` is the only bar: Ghidrust, then File, Edit, Analysis, Navigation, Search, Select, Tools, Graph, Window, Debugger, Network, Help, then the search field, then the bell and the gear. Menus still open only their own dropdown (`menu_popup`). The field shows a search stroke and the hint `Search`. Ctrl+K and a click call `chrome.palette`, which focuses the line and filters commands in the center. It is not a second row and not a substitute for the menus. The bell and gear are 20px strokes inside 32px targets, with tooltips. The error badge is drawn only when `network.alerts` is non-empty. Paths are in `gpui_icons.rs`, stroked on the 24 viewBox, same geometry as `icons.rs`.

The rail is 80px, surface, no shadow. Each destination is a 20px stroke and a 12px label. The selected destination is a 32px-tall pill in primary-container. Other controls use an 8px corner.

Listing and decompiler stay side by side. Listing is surface. The decompiler is surface-container-low. The split is a 1px outline-variant. Tree dock is surface-container-low. The bottom Grok dock is surface-container with a 40px tab row. Terminal lines are 20px Consolas, not 48px buttons.

Dialogs are a centered card, 560px wide, 28px corner, surface-container-high, title, body, then Cancel and the primary action as text buttons at the end. Empty copy is one sentence in on-surface-variant.

`gpui_click.rs` is unchanged for file dialogs (`begin_dialog` off the click stack), empty clicks (status, no abort), IPS (off until the enable click), quarantine (a click), and the Grok PTY. `gpui_extra.rs` tool panels still open from Search. There is no checklist and no Ask field.
