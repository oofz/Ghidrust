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

## Count

107
