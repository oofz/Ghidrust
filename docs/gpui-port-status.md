# GPUI port status

Date: 2026-12-03.

`cargo run -p ghidrust-gui` opens the GPUI window. The package `default-run` is `ghidrust-gpui`, and `gpui-shell` is a default feature. The egui shell still builds as the `ghidrust-gui` bin. On Windows the release image that is launched as `target\release\ghidrust-gui.exe` is that GPUI build, copied from `target\release\ghidrust-gpui.exe` after `cargo build -p ghidrust-gui --release --bin ghidrust-gpui`. The egui release image is kept as `target\release\ghidrust-egui.exe`.

```
cargo run -p ghidrust-gui
cargo build -p ghidrust-gui --release --bin ghidrust-gpui
cargo build -p ghidrust-gui --release --bin ghidrust-gui
```

Light is the default (`AppearanceTheme::Quiet`, `ThemeMode::Light`). Dark is selectable from the Start card quick toggle (`start-appearance`) and from Settings → Appearance (`Quiet`, `Classic Ghidrust`, `Modern`, `Future Console`, plus `Light`/`Dark` and `Neon`/`Amber` with a vector check icon on the active mode). Colors resolve from `ghidrust_core::theme_tokens`. Code panes (`Listing`, `Decompiler`, `Grok`, `Console`, `Debug`) use `surface_container_high` in Light mode and `surface_container_lowest` in Dark mode so code stays distinct from chrome surfaces.

## Icons & Chrome

All UI icons are embedded 24×24 Material 3 vector SVGs under `crates/ghidrust-gui/assets/icons/*.svg`, served by `gpui_icons::IconAssets` (`gpui::AssetSource` registered on `Application::new().with_assets(...)`) and rendered via GPUI's native `svg()`:

- Top bar (40px, single row): `hex` mark + `Ghidrust` title, the 12 menus (`File`, `Edit`, `Analysis`, `Navigation`, `Search`, `Select`, `Tools`, `Graph`, `Window`, `Debugger`, `Network`, `Help`), a rounded M3 search pill (`search` icon, `"Search"` hint, `Ctrl+K`), and circular 32×32 `bell` (error badge only when alerts > 0) and `gear` icon buttons with hover state layers.
- Dropdown menus open directly beneath their own label (`y = 40`, `x = label_left`) with 8px corners, 1px `outline-variant` border, subtle shadow, 32px rows, right-aligned shortcut hints, and logical separators. The Settings popup right-aligns below the gear button at `y = 40`. Escape and outside click close any open popup.
- Navigation rail (80px, shown once a project/program is open or past Start): 56×32 rounded stadium pills (`primary-container` when selected, hover layer when inactive) containing 20px SVG icons (`chip` Reverse, `shield` Defend with error badge only when alerts > 0, `play` Debug, `folder` Project, and `spark` Agent pinned at the bottom).

## What the window shows

First open, with no project: centered 560px elevated M3 card (`surface-container`, 16px corners, 1px border, subtle shadow) with the `hex` badge, `Ghidrust` heading, subtitle, top-right Light/Dark switch, filled primary pill **Open project**, outlined secondary pill **Create project**, and the **Recent** section (12px tracked label + hairline + clickable rows with `chevron_right`).

Reverse, with no binary open, renders a Material 3 **Reverse Workspace** empty-state card listing imported project binaries (filename, path, size, `Analyzed` / `Not analyzed` badge) with primary filled **`Open & Analyze`** and outlined **`Open in Reverse`** actions plus **`Import binary…`** / **`Open binary…`** so users are never stranded after importing a binary.

Reverse, with a binary open, is the CodeBrowser:
- Top **Program & Analysis Status Bar**: binary name, format/arch chip (`PE32+ · x86-64`), entry point, section/size summary, and an unmistakable analysis state badge:
  - **`Not analyzed`** (amber tonal pill) with plain-English guidance + prominent filled primary **`Auto Analyze`** (1-click default analyzer run) + **`Options…`**;
  - **`Analyzing…`** with live stage name, percentage, and progress bar;
  - **`Analyzed`** (green checkmark badge) with concrete counts (`N functions · M strings · K imports · X xrefs`) + **`Re-analyze`** + **`Options…`**.
- Single-row **Quick Action Toolbar**: `Back`, `Forward`, `Entry`, `Go to… (G)`, `Graph`, `Xrefs`, `Rename (L)`, `Bookmark`, plus active function/section/VA context.
- Left 284px **Navigator** with 4 non-overlapping tabs—**`Functions`** (default, showing `ENTRY` and `✓ C`/`S0`/`GPU` decompiled badges plus an inline unanalyzed callout with quick `Auto Analyze`), **`Strings`**, **`Imports`**, and **`Sections`** (human-readable roles such as `Executable Code` / `Read-Only Data` + permission pills + formatted byte sizes, with zero `(empty module)` noise)—plus a live filter box.
- Center split with **Listing** (function/section/xrefs context header, Address/Bytes/Mnemonic/Operands monospace rows, right-click **`ReverseContextMenu`**) beside **Decompiler** (defaults to real **Stage-1 Structured SSA-C** via `ghidrust_decomp::decompile_stage1_at` with per-function `decompiled_cache`, explicit **`Not decompiled`** / **`Preview (Stage 0)`** / **`✓ Decompiled · Full C`** / **`✓ Decompiled · GPU`** status badge, block/insn/line/lift-ratio metrics, **`Full C` | `Quick` | `GPU`** stage selector, syntax coloring from `ThemeSpec::semantics`, and cursor-synchronized line highlighting via `decomp_tokens::line_for_va`).
- Compact 136px bottom dock with `Grok` and `Console` tabs, concise status (`Grok ready` / `Grok not found` / `Grok running`), filled **Start Grok** pill button, and quiet **Setup** button (`Install`, `Re-scan`, `Probe`). No start checklist and no "Ask about this program" field.
- Other tools (Memory Map, Symbol Table, Strings, Entropy, Relocations, Bytes, Bookmarks, Equates, Comments, Data Type Manager, Data Type Preview, External Programs, Function Tags, Register Manager, Overview, Graphs, Search, Decrypt/Recipe, Rename/Signature, Text Editor, Python REPL, Script Manager, IL2CPP/Unity Specialty) open cleanly in the center with a live click-to-type input bar (`line_input_row`) and **Close** button (`close` icon); `Window → Providers` exposes all of them in a grouped directory. Every item across all 12 menus and the Command Palette maps to a verified non-echo handler.

Defend starts with IPS off (`privilege_required` shown honestly when unelevated). Enable IPS, Quarantine, and Auto-quarantine (with Confirm/Cancel confirmation panel when elevated + IPS enabled) are explicit clicks. Tabs are `Connections`, `Capture`, `Alerts`, `Rules`, and `Dig`:
- **Connections**: live search/filter bar, `Listening only` toggle, clickable **Interfaces** filter strip with friendly OS adapter names (`Wi-Fi`, `Ethernet`, `Loopback Pseudo-Interface 1`, `vEthernet (WSL)` via `GetAdaptersAddresses`) and active named binaries per interface, aligned tabular rows (`Binary / Process` with Toolhelp32 fallback for protected/kernel processes, `Origin / Interface`, `Local`, `Remote / Target` with local/loopback peer binary correlation, `Proto / State`, inline **`Decompile`** pill), **Selected Connection Detail Card**, and a viewport-clamped **right-click context menu** (`Decompile target binary`, `Decompile peer binary`, `Inspect disassembly in Reverse`, `Attach Debugger`, `Dig remote target`, `Filter by binary`, `Filter by interface`, `Copy binary path`, `Copy connection details`, `Allow once`, `Always allow this program`, `Quarantine`). Direct decompile loads the binary on disk into Reverse, focuses entry, and runs Stage-0 pseudo-C immediately.
- **Capture**: rich **Network Interfaces** cards showing friendly name, UP/DOWN/LOOPBACK/REPLAY badge, hardware description, IPv4/IPv6 addresses, quiet secondary GUID, active connection count, and clickable/right-clickable named binary chips, alongside capture start/stop/flows/detect/pivots controls.
- **Alerts**, **Rules**, **Dig**: clickable & right-clickable alert rows with inline `Decompile`, three explicit decision actions (`Allow once`, `Always allow this program`, `Quarantine`), mini ET Open install + rules browse/check, and Dig target/host/PID controls with direct `Decompile in Reverse`.

Debug shows session status + clickable mode toggle pill (`mode: observe`/`debug`), an M3 transport bar (**Launch** with `play` icon, `Attach`, `Continue`, `Pause`, `Stop`, `Step into`, `Step over`, `Step out`), all 10 tabs (`Targets`, `Modules`, `Memory Bytes`, `Regions`, `Breakpoints`, `Watches`, `Threads`, `Registers`, `Stack`, `Console`), live input bars for PID/VA/breakpoints/watches/registers/console, and refresh controls.

Agent expands the Grok PTY surface beside a dedicated 340px `Console` panel with the same single **Start Grok** + **Setup** bar (switching to **Stop** / **Restart** / **Copy** / **Paste** when running).

Function Graph draws straight vector connector lines with arrowheads between clickable layout blocks (clicking a block jumps to its VA in Reverse) via GPUI `canvas` + `PathBuilder`, alongside the clickable hit & edge lists below the canvas.

File dialogs (open project, create, import, open binary, export, and pickers) run on a background thread (`begin_dialog`) so the native dialog never re-enters the GPUI frame loop.

## Non-blocking Background Threading (`gpui_jobs`)

All heavy operations run on dedicated OS worker threads (`std::thread::Builder` + `std::sync::mpsc` + `Arc<AtomicBool>` cancellation) with zero-copy `Arc<Program>` sharing and non-blocking `Shell::poll_background` polling (50 ms while active, 120 ms when idle) calling `cx.notify()`:

- **Auto Analysis (`ghidrust-gpui-analysis`)**: Clones `Program` on the worker thread so Listing, Sections, Defend, Debug, and Agent stay 100% responsive while analyzing; streams per-analyzer `StageStarted` / `StageFinished` progress, elapsed seconds, and live discovered counts (`fn` / `str` / `xref`); supports cooperative **Cancel** (`reverse.cancel_analysis` / `analysis.cancel`), guards against duplicate overlapping runs, and precomputes `ReverseCacheBundle`, `PaneCacheBundle`, initial Stage-1 decompilation, and project save off-thread before handing results back.
- **Binary Loading & Project Import (`ghidrust-gpui-loader`)**: Offloads `load_path`, project file load, and `import_file` with a non-blocking **`Loading…`** card/header and **`Cancel`** button; `Open & Analyze` smoothly chains directly into background Auto Analysis once loaded.
- **Decompilation (`ghidrust-gpui-decomp`)**: Instant `decompiled_cache` hit on UI thread (0 ms); cache misses and `Full C` / `Quick` / `GPU` / `Re-decompile` run off-thread with monotonic `program_gen` + `decomp_gen` guards so rapid function switching cleanly supersedes stale responses while showing a **`Decompiling…`** badge.
- **Pane / Reverse Caches & Heavy Searches (`ghidrust-gpui-cache`, `ghidrust-gpui-search`)**: Single-pass `compute_reverse_cache_bundle`, Entropy/Relocations/Strings/Data pane scans, and whole-binary searches (`memory`, `text`, `strings`, `crypto_constants`, `recovered_strings`, `crypto_caps`, `addr_tables`, `checksum`, `il2cpp_stubs`, `direct_refs`) run off-thread with live **`Scanning…`** indicators and **`Cancel`**.
- **Defend & Debug Refresh (`ghidrust-network`, `ghidrust-gpui-dbg-*`)**: `NetworkState::refresh_defend_async` collects OS interfaces (`GetAdaptersAddresses`) + host sockets + process names together on the network worker thread with a **`Refreshing…`** indicator and non-blocking row selection (`select_connection_fast`); debugger process list refresh and `wait_stop` run on dedicated background worker threads.

## Remaining limitations

- Curved spline routing for graph edges is not implemented; straight vector connector lines with arrowheads plus the edge list are rendered instead.
- There is no OS system-tray icon (`tray.rs` supplies the three action labels rendered inside Defend).
- The egui binary (`ghidrust-gui` bin / `ghidrust-egui.exe`) still paints its own dock independently.

`cargo test -p ghidrust-gui --lib gpui --offline` verifies the click ledger, layout rules, icon assets, and off-screen verification renders (`docs/ui-review/live/*.png`).
