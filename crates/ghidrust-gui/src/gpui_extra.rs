//! Inspector tool panes, interactive line input, extra dialogs, specialty tools,
//! and graph/search/decrypt/catalog surfaces for the GPUI shell.

use super::{
    button, frame, push_lines, scroll, section_head, support, text_line, Dialog, Ink, LastSearch,
    Shell, Workspace,
};
use crate::listing::WalkMode;
use crate::menu_actions::processor_info;
use ghidrust_core::{disassemble_range_ex_opts, CommentKind, DisasmMode, Program};
use gpui::{div, prelude::*, px, rgb, Context, MouseButton, MouseUpEvent, SharedString};

impl Shell {
    pub(super) fn type_line(&mut self, key: &gpui::Keystroke) {
        let mods = key.modifiers;
        crate::gpui_actions::apply_line_key(
            &mut self.line,
            &mut self.capture_line,
            key.key.as_str(),
            key.key_char.as_deref(),
            mods.control,
            mods.alt,
            mods.shift,
            mods.platform,
        );
    }

    pub(super) fn submit_captured_line(&mut self) {
        if self.palette_open {
            self.run_first_palette_command();
            return;
        }
        if let Some(dialog) = self.dialog {
            match dialog {
                Dialog::Bookmark => self.act("bm-note"),
                Dialog::Equate => self.act("equate-apply"),
                Dialog::ApplyType => self.act("type-apply"),
                Dialog::Launch => self.act("dbg-launch-args"),
                _ => {}
            }
            return;
        }
        if self.workspace == Workspace::Reverse && self.tool.is_empty() {
            self.nav_filter = self.line.trim().to_string();
            return;
        }
        if self.workspace == Workspace::Defend {
            match self.network.active_tab {
                crate::network::NetworkPane::Connections => {
                    self.network.conn_filter_query = self.line.trim().to_string();
                }
                crate::network::NetworkPane::Dig => {
                    self.act("dig-host");
                }
                _ => {}
            }
            return;
        }
        if self.workspace == Workspace::Debug {
            use crate::debugger::DebuggerPane;
            match self.debugger.active_tab {
                DebuggerPane::Targets => self.act("dbg-attach"),
                DebuggerPane::MemoryBytes => self.act("dbg-read"),
                DebuggerPane::Breakpoints => self.act("dbg-bp"),
                DebuggerPane::Watches => self.act("dbg-watch"),
                DebuggerPane::Registers => self.act("dbg-reg"),
                DebuggerPane::DebuggerConsole => self.act("dbg-console"),
                _ => {}
            }
            return;
        }
        if self.workspace == Workspace::Settings && self.settings_page == "Layouts" {
            self.act("layout-save");
            return;
        }
        match self.tool.as_str() {
            "search" => match self.last_search {
                Some(LastSearch::Memory) => self.act("search-memory"),
                Some(LastSearch::Scalars) => self.act("search-scalars"),
                Some(LastSearch::Insn) => self.act("search-insn"),
                _ => self.act("search-text"),
            },
            "symbols" => self.act("sym-filter"),
            "memory" => self.act("memmap.add"),
            "python" => self.act("repl.run"),
            "tags" => self.act("tags.add"),
            "rename" => self.act("listing.ctx.rename"),
            "registers" => self.act("reg.set_value"),
            "decrypt" => self.act("recipe-bake"),
            _ => {}
        }
    }

    pub(super) fn line_input_row(
        &mut self,
        id: &'static str,
        placeholder: &'static str,
        ink: Ink,
        cx: &mut Context<Self>,
    ) -> gpui::AnyElement {
        let focused = self.capture_line;
        let empty = self.line.is_empty();
        let shown = if empty {
            if focused {
                format!("{placeholder}|")
            } else {
                placeholder.to_string()
            }
        } else if focused {
            format!("{}|", self.line)
        } else {
            self.line.clone()
        };
        let mut row = div()
            .flex()
            .items_center()
            .gap(px(6.))
            .px(px(12.))
            .py(px(6.))
            .child(
                div()
                    .id(id)
                    .flex()
                    .flex_1()
                    .items_center()
                    .h(px(30.))
                    .px(px(10.))
                    .rounded(px(crate::gpui_layout::DESKTOP_RADIUS))
                    .bg(rgb(ink.surface))
                    .border_1()
                    .border_color(rgb(if focused { ink.primary } else { ink.outline_strong }))
                    .cursor(gpui::CursorStyle::IBeam)
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_size(px(crate::gpui_layout::DESKTOP_MENU))
                    .text_color(rgb(if empty { ink.variant } else { ink.on_surface }))
                    .child(shown)
                    .on_mouse_up(
                        MouseButton::Left,
                        cx.listener(|this, _: &MouseUpEvent, window, cx| {
                            this.capture_line = true;
                            this.focus.focus(window);
                            cx.notify();
                        }),
                    ),
            );
        if !empty {
            row = row.child(frame::compact_action(
                SharedString::from(format!("{id}-clear")),
                "Clear",
                ink,
                false,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.line.clear();
                    cx.notify();
                }),
            ));
        }
        row.into_any_element()
    }

    pub(super) fn tool_view(&mut self, ink: Ink, cx: &mut Context<Self>) -> gpui::AnyElement {
        if self.program.is_some()
            && matches!(
                self.tool.as_str(),
                "entropy" | "relocations" | "strings" | "data"
            )
        {
            self.request_pane_cache();
        }
        let close_btn = div()
            .id("tool-back")
            .flex()
            .items_center()
            .gap(px(4.))
            .h(px(28.))
            .px(px(10.))
            .rounded(px(crate::gpui_layout::DESKTOP_RADIUS))
            .bg(rgb(ink.surface))
            .border_1()
            .border_color(rgb(ink.outline_strong))
            .cursor(gpui::CursorStyle::PointingHand)
            .text_size(px(crate::gpui_layout::DESKTOP_MENU))
            .text_color(rgb(ink.on_surface))
            .hover(|style| style.bg(rgb(ink.hover)))
            .child(crate::gpui_icons::glyph_sized(
                crate::gpui_icons::Glyph::Close,
                14.,
                ink.variant,
            ))
            .child("Close")
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.tool.clear();
                    this.palette_open = false;
                    this.workspace = if this.program.is_some() {
                        Workspace::Reverse
                    } else {
                        Workspace::Project
                    };
                    this.note("Closed");
                    cx.notify();
                }),
            );
        let input_box = self.line_input_row(
            "tool-line-input",
            "Click here to type input (address, pattern, filter, command)…",
            ink,
            cx,
        );
        let header = div()
            .flex()
            .items_center()
            .justify_between()
            .min_h(px(crate::gpui_layout::DESKTOP_BAR_H))
            .px(px(12.))
            .gap(px(8.))
            .bg(rgb(ink.container))
            .border_b_1()
            .border_color(rgb(ink.outline))
            .child(close_btn)
            .child(div().flex_1().child(input_box))
            .into_any_element();

        let mut rows = Vec::new();
        if let Some(search) = self.search_job.as_ref() {
            let lbl = search.label;
            let secs = search.started_at.elapsed().as_secs_f32();
            rows.push(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .px(px(12.))
                    .py(px(6.))
                    .bg(rgb(ink.selected))
                    .border_b_1()
                    .border_color(rgb(ink.primary))
                    .child(
                        div()
                            .text_size(px(crate::gpui_layout::DESKTOP_LABEL))
                            .text_color(rgb(ink.on_selected))
                            .child(format!("Scanning… {lbl} ({secs:.1}s)")),
                    )
                    .child(frame::compact_action(
                        "tool-cancel-search",
                        "Cancel",
                        ink,
                        false,
                        cx.listener(|this, _: &MouseUpEvent, _, cx| {
                            this.act("search.cancel");
                            cx.notify();
                        }),
                    ))
                    .into_any_element(),
            );
        }
        let tool = self.tool.clone();
        match tool.as_str() {
            "providers" => self.append_providers_pane(&mut rows, ink, cx),
            "search" => self.append_search_pane(&mut rows, ink, cx),
            "decrypt" => self.append_decrypt_pane(&mut rows, ink, cx),
            "specialty" => self.append_specialty_pane(&mut rows, ink, cx),
            "program" => self.append_program_tree(&mut rows, ink, cx),
            "symbol" => self.append_symbol_tree_pane(&mut rows, ink, cx),
            "entropy" => self.append_entropy_pane(&mut rows, ink, cx),
            "relocations" => self.append_reloc_pane(&mut rows, ink, cx),
            "tags" => self.append_tag_pane(&mut rows, ink, cx),
            "strings" => self.append_string_panes(&mut rows, ink, cx, "strings"),
            "data" => self.append_string_panes(&mut rows, ink, cx, "data"),
            "bytes" => self.append_bytes_pane(&mut rows, ink, cx),
            "equates" => self.append_equate_pane(&mut rows, ink, cx),
            "comments" => self.append_comment_pane(&mut rows, ink, cx),
            "registers" => self.append_register_pane(&mut rows, ink, cx),
            "editor" => self.append_editor_pane(&mut rows, ink, cx),
            "python" => self.append_python_pane(&mut rows, ink, cx),
            "external" => self.append_external_pane(&mut rows, ink, cx),
            "preview" => self.append_preview_pane(&mut rows, ink, cx),
            "scripts" => self.append_scripts_pane(&mut rows, ink, cx),
            "il2cpp" => self.append_il2cpp_method_pane(&mut rows, ink, cx),
            "rename" => self.append_rename_pane(&mut rows, ink, cx),
            "overview" => self.append_overview(&mut rows, ink, cx),
            "types" => self.append_data_types(&mut rows, ink, cx),
            "bookmarks" => self.append_bookmarks(&mut rows, ink, cx),
            "memory" => self.append_memory_map(&mut rows, ink, cx),
            "symbols" => self.append_symbol_table(&mut rows, ink, cx),
            "graph" => self.append_reverse_tools(&mut rows, ink, cx),
            _ => self.append_clickable_hits(&mut rows, ink, cx, "No results"),
        }
        div()
            .flex()
            .flex_col()
            .flex_1()
            .size_full()
            .bg(rgb(ink.container))
            .child(header)
            .child(scroll("tool-scroll", rows))
            .into_any_element()
    }

    fn append_providers_pane(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        let groups: &[(&str, &[(&str, &str)])] = &[
            (
                "Program & Navigation",
                &[
                    ("overview.show", "Overview"),
                    ("chrome.nav.memory_map", "Memory Map"),
                    ("chrome.nav.symbol_table", "Symbol Table"),
                    ("chrome.nav.bookmarks", "Bookmarks"),
                    ("dtm.show", "Data Type Manager"),
                    ("pane.pane_dtpreview", "Data Type Preview"),
                    ("pane.pane_defined_strings", "Defined Strings"),
                    ("pane.pane_defined_data", "Defined Data"),
                    ("pane.pane_bytes", "Bytes"),
                    ("pane.pane_entropy", "Entropy"),
                    ("pane.pane_relocations", "Relocation Table"),
                    ("pane.pane_external_programs", "External Programs"),
                    ("pane.pane_comments", "Comments"),
                    ("pane.pane_equates", "Equates Table"),
                    ("pane.pane_fn_tags", "Function Tags"),
                    ("pane.pane_register_manager", "Register Manager"),
                    ("listing.ctx.rename", "Rename / Edit Signature"),
                ],
            ),
            (
                "Search, Crypto & Graphs",
                &[
                    ("search.memory", "Search Memory & Program Text"),
                    ("search.decrypt", "Decrypt & Crypto Recipe"),
                    ("graph.fn", "Function Graph"),
                    ("graph.call", "Call Graph"),
                    ("graph.trees", "Call Trees"),
                    ("graph.data", "Data References"),
                    ("tools.checksum", "Checksum Generator"),
                ],
            ),
            (
                "Scripts & Specialty",
                &[
                    ("pane.pane_text_editor", "Text Editor"),
                    ("pane.pane_python", "Python REPL"),
                    ("pane.pane_script_manager", "Script Manager"),
                    ("pane.pane_il2cpp_methods", "IL2CPP Methods"),
                    ("pane.pane_il2cpp_metadata", "IL2CPP / Unity / Install / Artifacts"),
                ],
            ),
        ];
        for (group, entries) in groups {
            rows.push(section_head(group, ink));
            let mut btns = Vec::new();
            for (action_id, label) in *entries {
                let id_str = action_id.to_string();
                btns.push(frame::compact_action(
                    SharedString::from(format!("prov-{action_id}")),
                    *label,
                    ink,
                    false,
                    cx.listener(move |_this, _: &MouseUpEvent, window, cx| {
                        let id_str = id_str.clone();
                        cx.defer_in(window, move |this, _, cx| {
                            this.run_menu(&id_str);
                            cx.notify();
                        });
                    }),
                ));
            }
            rows.push(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(px(8.))
                    .px(px(12.))
                    .py(px(8.))
                    .children(btns)
                    .into_any_element(),
            );
        }
    }

    fn append_search_pane(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        rows.push(section_head("Search Tools", ink));
        let last_lbl = match self.last_search {
            Some(LastSearch::Memory) => "memory",
            Some(LastSearch::Text) => "text",
            Some(LastSearch::Scalars) => "scalars",
            Some(LastSearch::Insn) => "instructions",
            None => "none",
        };
        rows.push(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(6.))
                .px(px(12.))
                .py(px(6.))
                .child(frame::compact_action(
                    "search-case",
                    if self.search_case {
                        "Case: insensitive"
                    } else {
                        "Case: sensitive"
                    },
                    ink,
                    self.search_case,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("search-case");
                        cx.notify();
                    }),
                ))
                .child(
                    div()
                        .text_size(px(crate::gpui_layout::DESKTOP_LABEL))
                        .text_color(rgb(ink.variant))
                        .child(format!(
                            "Last: {last_lbl} · Hex bytes for Memory, text for Program text, `min max` for Scalars"
                        )),
                )
                .into_any_element(),
        );
        let commands: &[(&str, &str)] = &[
            ("search-memory", "Search memory"),
            ("search-text", "Search program text"),
            ("search-strings", "For Strings"),
            ("search-crypt", "Crypto Constants"),
            ("search-recovered", "Recovered Strings"),
            ("search-caps", "Crypto Capabilities"),
            ("search-decrypt", "Decrypt…"),
            ("search-scalars", "For Scalars"),
            ("search-tables", "Address Tables"),
            ("search-insn", "Instruction Patterns"),
            ("search-xrefs", "Direct References"),
            ("search-match", "Matching Instructions"),
            ("search-repeat", "Repeat Search"),
        ];
        let mut btns = Vec::new();
        for (id, label) in commands {
            let id = *id;
            btns.push(frame::compact_action(
                id,
                *label,
                ink,
                false,
                cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.act(id);
                    cx.notify();
                }),
            ));
        }
        rows.push(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(6.))
                .px(px(12.))
                .py(px(6.))
                .children(btns)
                .into_any_element(),
        );
        rows.push(section_head(
            &format!("Results ({})", self.hits.len()),
            ink,
        ));
        self.append_clickable_hits(rows, ink, cx, "No search results - type a query above and click a search button.");
    }

    fn append_decrypt_pane(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        self.append_recipe(rows, ink, cx);
        rows.push(section_head("Decrypt Output", ink));
        self.append_clickable_hits(rows, ink, cx, "Run a cipher preset or Bake a recipe above.");
    }

    fn append_specialty_pane(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        rows.push(section_head("IL2CPP, Unity & Inventory", ink));
        rows.push(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(6.))
                .px(px(12.))
                .py(px(8.))
                .child(frame::compact_action(
                    "il2cpp-stubs",
                    "IL2CPP stubs",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("il2cpp-stubs");
                        cx.notify();
                    }),
                ))
                .child(frame::compact_action(
                    "il2cpp-icalls",
                    "IL2CPP icalls",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("il2cpp-icalls");
                        cx.notify();
                    }),
                ))
                .child(frame::compact_action(
                    "il2cpp-touch",
                    "IL2CPP touch map…",
                    ink,
                    false,
                    cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                        cx.defer_in(window, |this, _, cx| {
                            this.run_touch_map();
                            cx.notify();
                        });
                    }),
                ))
                .child(frame::compact_action(
                    "unity-inv",
                    "Unity inventory…",
                    ink,
                    false,
                    cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                        cx.defer_in(window, |this, _, cx| {
                            this.run_unity_inventory();
                            cx.notify();
                        });
                    }),
                ))
                .child(frame::compact_action(
                    "install-scan",
                    "Scan install tree…",
                    ink,
                    false,
                    cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                        cx.defer_in(window, |this, _, cx| {
                            this.run_install_scan(false);
                            cx.notify();
                        });
                    }),
                ))
                .child(frame::compact_action(
                    "fs-list",
                    "List folder…",
                    ink,
                    false,
                    cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                        cx.defer_in(window, |this, _, cx| {
                            this.run_install_scan(true);
                            cx.notify();
                        });
                    }),
                ))
                .child(frame::compact_action(
                    "artifacts",
                    "Artifacts",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("artifacts");
                        cx.notify();
                    }),
                ))
                .child(frame::compact_action(
                    "checksum",
                    "Checksum",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("checksum");
                        cx.notify();
                    }),
                ))
                .into_any_element(),
        );
        self.append_specialty_more(rows, ink, cx);
        rows.push(section_head("Output", ink));
        self.append_clickable_hits(rows, ink, cx, "No specialty results");
    }

    fn append_scripts_pane(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        rows.push(section_head("Script Manager", ink));
        push_act(rows, "script.run", "Run script name from line", ink, cx);
        for entry in crate::scripts::builtin_catalog().into_iter().take(40) {
            let name = entry.name.clone();
            let label = format!("Run {} · {}", entry.category, entry.name);
            rows.push(button(
                SharedString::from(format!("script-cat-{name}")),
                label,
                ink,
                false,
                cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.act(&format!("script-{name}"));
                    cx.notify();
                }),
            ));
        }
        if !self.hits.is_empty() {
            rows.push(section_head("Script Output", ink));
            push_lines(rows, ink, &self.hits, "");
        }
    }

    fn append_clickable_hits(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
        empty: &str,
    ) {
        if self.hits.is_empty() {
            rows.push(support(empty.to_string(), ink));
            return;
        }
        for (i, hit) in self.hits.iter().take(100).cloned().enumerate() {
            if let Some(va) = parse_leading_va(&hit) {
                rows.push(button(
                    SharedString::from(format!("hit-{i}")),
                    hit,
                    ink,
                    self.listing_va == Some(va),
                    cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                        this.focus_listing(va, format!("Go to {va:#x}"));
                        this.tool.clear();
                        this.workspace = Workspace::Reverse;
                        this.capture_line = false;
                        cx.notify();
                    }),
                ));
            } else {
                rows.push(text_line(hit, ink));
            }
        }
    }

    pub(super) fn listing_insns(&self, prog: &Program, va: u64) -> Vec<ghidrust_core::Instruction> {
        let opts = self.decode.to_engine_opts();
        let n = self.decode.max_insns.clamp(8, 512);
        let mode = match self.decode.walk_mode {
            WalkMode::Bounded => DisasmMode::Bounded,
            WalkMode::Flow => DisasmMode::Flow,
            WalkMode::Linear => DisasmMode::Linear,
        };
        disassemble_range_ex_opts(prog, va, n, self.decode.skip_bad, mode, None, Some(&opts))
            .map(|res| res.insns)
            .unwrap_or_default()
    }

    pub(super) fn show_about(&mut self) {
        self.act("help-about");
    }

    pub(super) fn run_touch_map(&mut self) {
        self.begin_dialog("il2cpp-touch", false, || {
            rfd::FileDialog::new().pick_file().into_iter().collect()
        });
    }

    pub(super) fn run_unity_inventory(&mut self) {
        self.begin_dialog("unity-inv", false, || {
            rfd::FileDialog::new().pick_folder().into_iter().collect()
        });
    }

    pub(super) fn run_install_scan(&mut self, file_system: bool) {
        let id = if file_system { "fs-list" } else { "install-scan" };
        if self.line.trim().is_empty() {
            self.begin_dialog(id, false, || {
                rfd::FileDialog::new().pick_folder().into_iter().collect()
            });
        } else {
            self.act(id);
        }
    }

    fn cached_overview_lines(&mut self) -> Vec<String> {
        let Some(key) = self.program.as_ref().map(|prog| {
            crate::gpui_jobs::pane_cache_key(prog)
        }) else {
            return Vec::new();
        };
        if self.overview_key.as_ref() == Some(&key) {
            return self.overview_lines.clone();
        }
        // Trigger background scan instead of running `scan_ascii_strings` during `render()`.
        self.ensure_reverse_cache();
        self.program
            .as_ref()
            .map(|prog| crate::gpui_click::overview_lines_with_strings(prog, 0))
            .unwrap_or_default()
    }

    pub(super) fn append_overview(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        rows.push(section_head("Overview", ink));
        if self.program.is_none() {
            rows.push(button(
                "overview-show",
                "Show overview",
                ink,
                false,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.act("overview.show");
                    cx.notify();
                }),
            ));
            return;
        }
        for line in self.cached_overview_lines() {
            rows.push(text_line(line, ink));
        }
    }

    pub(super) fn append_data_types(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        rows.push(section_head("Data Type Manager", ink));
        let selected = self.selected_type.clone();
        rows.push(text_line(
            if selected.is_empty() {
                "Selected: (none)".into()
            } else {
                format!("Selected: {selected}")
            },
            ink,
        ));
        if self.program.is_none() {
            rows.push(button(
                "dtm-show",
                "Show data types",
                ink,
                false,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.act("dtm.show");
                    cx.notify();
                }),
            ));
            return;
        }
        rows.push(
            div()
                .px(px(12.))
                .py(px(6.))
                .child(frame::filled_compact(
                    "dtm-apply",
                    "Apply at cursor",
                    ink,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("dtm.apply");
                        cx.notify();
                    }),
                ))
                .into_any_element(),
        );
        let names = crate::gpui_click::data_type_names(self.program.as_ref().unwrap());
        for (i, name) in names.into_iter().enumerate() {
            let hot = selected == name;
            rows.push(button(
                SharedString::from(format!("dtm-sel-{i}")),
                name,
                ink,
                hot,
                cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.act(&format!("dtm-sel-{i}"));
                    cx.notify();
                }),
            ));
        }
    }

    pub(super) fn append_bookmarks(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        rows.push(section_head("Bookmarks", ink));
        if self.program.is_none() {
            rows.push(button(
                "bookmarks-show",
                "Show bookmarks",
                ink,
                false,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.act("chrome.nav.bookmarks");
                    cx.notify();
                }),
            ));
            return;
        }
        rows.push(
            div()
                .flex()
                .items_center()
                .gap(px(8.))
                .px(px(12.))
                .py(px(6.))
                .child(frame::filled_compact(
                    "bookmarks-add",
                    "Add at cursor",
                    ink,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("bookmarks.add");
                        cx.notify();
                    }),
                ))
                .child(frame::compact_action(
                    "bookmarks-open-dlg",
                    "Bookmark dialog…",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("open-bookmark");
                        cx.notify();
                    }),
                ))
                .into_any_element(),
        );
        let marks: Vec<(u64, usize, &'static str, String)> = self
            .program
            .as_ref()
            .map(|prog| {
                let mut list: Vec<(u64, usize, &'static str, String)> = prog
                    .edits
                    .comments
                    .iter()
                    .map(|((va, kind), text)| {
                        (
                            *va,
                            crate::gpui_panes::comment_kind_index(*kind),
                            kind.label(),
                            text.clone(),
                        )
                    })
                    .collect();
                list.sort_by_key(|(va, idx, _, _)| (*va, *idx));
                list
            })
            .unwrap_or_default();
        if marks.is_empty() {
            rows.push(support("No bookmarks - click Add at cursor.", ink));
            return;
        }
        for (i, (va, kind_idx, kind, text)) in marks.into_iter().take(80).enumerate() {
            let hot = self.listing_va == Some(va);
            rows.push(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .px(px(8.))
                    .child(
                        div()
                            .flex_1()
                            .child(button(
                                SharedString::from(format!("bm-go-{i}-{va:x}")),
                                format!("{va:#x}  [{kind}]  {text}"),
                                ink,
                                hot,
                                cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                                    this.act(&format!("bm-go-{va:x}"));
                                    cx.notify();
                                }),
                            )),
                    )
                    .child(frame::compact_action(
                        SharedString::from(format!("bm-del-{va:x}-{kind_idx}")),
                        "Delete",
                        ink,
                        false,
                        cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                            this.act(&format!("bm-del-{va:x}-{kind_idx}"));
                            cx.notify();
                        }),
                    ))
                    .into_any_element(),
            );
        }
    }

    pub(super) fn append_memory_map(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        rows.push(section_head("Memory Map", ink));
        rows.push(support("Add block line: `name va size [R] [W] [X]` (e.g. `scratch 0x405000 0x100 RW`)", ink));
        rows.push(
            div()
                .px(px(12.))
                .py(px(6.))
                .child(frame::filled_compact(
                    "memmap-add",
                    "Add block",
                    ink,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("memmap.add");
                        cx.notify();
                    }),
                ))
                .into_any_element(),
        );
        let blocks: Vec<(usize, String, u64, u64, bool, bool, bool)> = self
            .program
            .as_ref()
            .map(|prog| {
                prog.blocks
                    .iter()
                    .take(40)
                    .enumerate()
                    .map(|(i, block)| {
                        (
                            i,
                            block.name.clone(),
                            block.va,
                            block.size,
                            block.readable,
                            block.writable,
                            block.executable,
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        if self.program.is_none() {
            rows.push(button(
                "memmap-open",
                "Show memory map",
                ink,
                false,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.act("chrome.nav.memory_map");
                    cx.notify();
                }),
            ));
            return;
        }
        if blocks.is_empty() {
            rows.push(support("No blocks", ink));
        }
        for (i, name, va, size, r, w, x) in blocks {
            let end = va.saturating_add(size);
            rows.push(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(px(6.))
                    .px(px(12.))
                    .py(px(6.))
                    .border_b_1()
                    .border_color(rgb(ink.outline))
                    .child(
                        div()
                            .flex_1()
                            .font_family("Consolas")
                            .text_size(px(crate::gpui_layout::DESKTOP_LABEL))
                            .text_color(rgb(ink.on_surface))
                            .child(format!(
                                "{name}  {va:#x}–{end:#x}  len {size:#x}  {}{}{}",
                                if r { "R" } else { "-" },
                                if w { "W" } else { "-" },
                                if x { "X" } else { "-" },
                            )),
                    )
                    .child(frame::compact_action(
                        SharedString::from(format!("memmap-go-{i}")),
                        format!("Go {va:#x}"),
                        ink,
                        self.listing_va == Some(va),
                        cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                            this.act(&format!("memmap-go-{i}"));
                            cx.notify();
                        }),
                    ))
                    .child(frame::compact_action(
                        SharedString::from(format!("memmap-r-{i}")),
                        "R",
                        ink,
                        r,
                        cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                            this.act(&format!("memmap-r-{i}"));
                            cx.notify();
                        }),
                    ))
                    .child(frame::compact_action(
                        SharedString::from(format!("memmap-w-{i}")),
                        "W",
                        ink,
                        w,
                        cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                            this.act(&format!("memmap-w-{i}"));
                            cx.notify();
                        }),
                    ))
                    .child(frame::compact_action(
                        SharedString::from(format!("memmap-x-{i}")),
                        "X",
                        ink,
                        x,
                        cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                            this.act(&format!("memmap-x-{i}"));
                            cx.notify();
                        }),
                    ))
                    .child(frame::compact_action(
                        SharedString::from(format!("memmap-del-{i}")),
                        "Delete",
                        ink,
                        false,
                        cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                            this.act(&format!("memmap-del-{i}"));
                            cx.notify();
                        }),
                    ))
                    .into_any_element(),
            );
        }
    }

    pub(super) fn append_symbol_table(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        rows.push(section_head("Symbol Table", ink));
        let filter = self.line.clone();
        rows.push(
            div()
                .flex()
                .items_center()
                .gap(px(8.))
                .px(px(12.))
                .py(px(6.))
                .child(frame::compact_action(
                    "sym-filter",
                    "Apply filter",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("sym-filter");
                        cx.notify();
                    }),
                ))
                .child(
                    div()
                        .text_size(px(crate::gpui_layout::DESKTOP_LABEL))
                        .text_color(rgb(ink.variant))
                        .child(if filter.trim().is_empty() {
                            "Showing all symbols".to_string()
                        } else {
                            format!("Filter: {filter}")
                        }),
                )
                .into_any_element(),
        );
        let symbols = self
            .program
            .as_ref()
            .map(|prog| crate::gpui_click::symbol_rows(prog, &filter))
            .unwrap_or_default();
        if self.program.is_none() {
            rows.push(button(
                "sym-open",
                "Show symbol table",
                ink,
                false,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.act("chrome.nav.symbol_table");
                    cx.notify();
                }),
            ));
            return;
        }
        if symbols.is_empty() {
            rows.push(support("No symbols", ink));
        }
        for (i, (va, name, kind)) in symbols.into_iter().take(80).enumerate() {
            rows.push(button(
                SharedString::from(format!("sym-go-{va:x}-{i}")),
                format!("{va:#x}  {name}  ({kind})"),
                ink,
                self.listing_va == Some(va),
                cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.act(&format!("sym-go-{va:x}-{i}"));
                    cx.notify();
                }),
            ));
        }
    }

    pub(super) fn append_reverse_tools(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        rows.push(section_head("Graphs", ink));
        rows.push(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(6.))
                .px(px(12.))
                .py(px(6.))
                .child(frame::compact_action(
                    "graph-fn",
                    "Function graph",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("graph-fn");
                        cx.notify();
                    }),
                ))
                .child(frame::compact_action(
                    "graph-call",
                    "Call graph",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("graph-call");
                        cx.notify();
                    }),
                ))
                .child(frame::compact_action(
                    "graph-in",
                    "Incoming calls",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("graph-in");
                        cx.notify();
                    }),
                ))
                .child(frame::compact_action(
                    "graph-out",
                    "Outgoing calls",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("graph-out");
                        cx.notify();
                    }),
                ))
                .child(frame::compact_action(
                    "graph-data",
                    "Data references",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("graph-data");
                        cx.notify();
                    }),
                ))
                .into_any_element(),
        );
        self.append_graph_canvas(rows, ink, cx);
        self.append_clickable_hits(rows, ink, cx, "");
    }

    pub(super) fn fill_extra_dialog(
        &mut self,
        dialog: Dialog,
        pinned: &mut Vec<gpui::AnyElement>,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        let placeholder = match dialog {
            Dialog::Bookmark => "Optional bookmark note…",
            Dialog::Equate => "Equate: `name value` (e.g. FLAG_OK 0x1)…",
            Dialog::ApplyType => "Type name (e.g. uint32_t, char*, HANDLE)…",
            _ => "Type parameter…",
        };
        if matches!(dialog, Dialog::Bookmark | Dialog::Equate | Dialog::ApplyType) {
            rows.push(self.line_input_row("dlg-line", placeholder, ink, cx));
        }
        match dialog {
            Dialog::Bookmark => self.bookmark_rows(rows, ink, cx),
            Dialog::Equate => self.equate_rows(rows, ink, cx),
            Dialog::Processor => self.processor_rows(rows, ink),
            Dialog::Decode => self.decode_rows(rows, ink, cx),
            Dialog::Gpu => self.gpu_rows(pinned, rows, ink, cx),
            Dialog::ApplyType => self.apply_type_rows(rows, ink, cx),
            _ => {}
        }
    }

    fn bookmark_rows(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        for (id, label, _kind) in [
            ("bm-note", "Note", CommentKind::Plate),
            ("bm-info", "Info", CommentKind::Pre),
            ("bm-analysis", "Analysis", CommentKind::Post),
            ("bm-error", "Error", CommentKind::Eol),
            ("bm-warning", "Warning", CommentKind::Repeatable),
        ] {
            rows.push(button(
                id,
                label,
                ink,
                false,
                cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.act(id);
                    cx.notify();
                }),
            ));
        }
    }

    fn equate_rows(&mut self, rows: &mut Vec<gpui::AnyElement>, ink: Ink, cx: &mut Context<Self>) {
        rows.push(support("Format: `name value`", ink));
        rows.push(button(
            "equate-apply",
            "Apply",
            ink,
            false,
            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                this.act("equate-apply");
                cx.notify();
            }),
        ));
    }

    fn processor_rows(&mut self, rows: &mut Vec<gpui::AnyElement>, ink: Ink) {
        if self.program.is_none() {
            rows.push(support("No program open", ink));
            return;
        }
        let info = processor_info(self.program.as_ref().unwrap());
        rows.push(text_line(info.language, ink));
        rows.push(text_line(info.compiler, ink));
        rows.push(text_line(
            format!(
                "{} base {:#x} entry {:?} {} ptr {}",
                info.format, info.image_base, info.entry, info.endian, info.pointer_size
            ),
            ink,
        ));
        rows.push(text_line(info.notes, ink));
    }

    fn decode_rows(&mut self, rows: &mut Vec<gpui::AnyElement>, ink: Ink, cx: &mut Context<Self>) {
        rows.push(text_line(
            format!(
                "skip_bad {} · detail_real {} · unsigned {} · offset branch {} · max {}",
                self.decode.skip_bad,
                self.decode.detail_real,
                self.decode.unsigned_imm,
                self.decode.only_offset_branch,
                self.decode.max_insns
            ),
            ink,
        ));
        rows.push(button(
            "dec-skip",
            "Skip bad bytes",
            ink,
            self.decode.skip_bad,
            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                this.act("dec-skip");
                cx.notify();
            }),
        ));
        rows.push(button(
            "dec-detail",
            "Detail real",
            ink,
            self.decode.detail_real,
            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                this.act("dec-detail");
                cx.notify();
            }),
        ));
        rows.push(button(
            "dec-unsigned",
            "Unsigned immediates",
            ink,
            self.decode.unsigned_imm,
            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                this.act("dec-unsigned");
                cx.notify();
            }),
        ));
        rows.push(button(
            "dec-branch",
            "Only offset branch targets",
            ink,
            self.decode.only_offset_branch,
            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                this.act("dec-branch");
                cx.notify();
            }),
        ));
        rows.push(button(
            "dec-lit-clear",
            "Clear litbase",
            ink,
            false,
            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                this.act("dec-lit-clear");
                cx.notify();
            }),
        ));
        for mode in WalkMode::ALL {
            let lbl = mode.label();
            rows.push(button(
                lbl,
                lbl,
                ink,
                self.decode.walk_mode == mode,
                cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.act(lbl);
                    cx.notify();
                }),
            ));
        }
        rows.push(button(
            "dec-apply",
            "Apply",
            ink,
            false,
            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                this.act("dec-apply");
                cx.notify();
            }),
        ));
    }

    fn gpu_rows(
        &mut self,
        pinned: &mut Vec<gpui::AnyElement>,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        use crate::gpui_layout::{DESKTOP_BODY, DESKTOP_LABEL, DESKTOP_RADIUS};
        use gpui::FontWeight;

        let backend = self.ensure_gpu_backend();
        let device_line = if backend.hardware_gpu {
            format!("GPU: {} ({})", backend.adapter, backend.api)
        } else {
            "CPU fallback: no hardware GPU adapter detected (runs identical parallel pipeline on CPU)"
                .to_string()
        };
        let device_short = if backend.hardware_gpu {
            format!("{} ({})", backend.adapter, backend.api)
        } else {
            "multi-threaded CPU fallback".to_string()
        };
        let target_info = self.program.as_deref().map(|prog| {
            let queued = ghidrust_decomp::discover_gpu_batch_targets(prog, None).len();
            let cached = self
                .decompiled_cache
                .values()
                .filter(|r| r.engine == crate::gpui_panes::DecompEngine::Gpu)
                .count();
            (prog.name.clone(), queued, cached)
        });
        let loading_info = self.load_job.as_ref().map(|j| {
            (
                j.label.clone(),
                j.started_at.elapsed().as_secs_f32(),
                j.post_action,
            )
        });
        let active_analysis = self.analysis_job.as_ref().map(|j| {
            (
                j.snapshot.stage_label(),
                j.snapshot.fraction(),
                j.snapshot.cancelling,
                j.snapshot.gpu_batch_after,
            )
        });
        let active_batch = self.gpu_batch_job.as_ref().map(|j| {
            (
                j.snapshot.progress_label(),
                j.snapshot.fraction(),
                j.snapshot.last_function_name.clone(),
                j.snapshot.cancelling,
            )
        });
        let project_files: Vec<(String, String, String, bool, bool)> = self
            .project
            .as_ref()
            .map(|project| {
                project
                    .tree_rows()
                    .files
                    .into_iter()
                    .map(|row| {
                        let full = project.root.join(&row.imported_rel);
                        let is_current = self.program.is_some()
                            && (row.active || self.binary_path.as_ref() == Some(&full));
                        (
                            row.id,
                            row.display_name,
                            row.imported_rel,
                            row.has_saved_analysis,
                            is_current,
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let has_project_binaries = !project_files.is_empty();
        let is_analyzed = self.analyzed;
        let analyze_first = self.gpu_analyze_first;
        let scope_all = self.gpu_scope_all;
        let batch_cap = self.gpu_batch_cap;

        // 1. Live loading banner whenever a binary load job is in flight (pinned)
        if let Some((load_label, load_secs, post_action)) = loading_info {
            let sub = if post_action == crate::gpui_jobs::PostLoadAction::GpuBatchDecompile {
                "GPU Batch Decompile will start automatically as soon as loading completes."
            } else {
                "GPU Decompile will unlock automatically once loading completes."
            };
            pinned.push(
                div()
                    .id("gpu-loading-banner")
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(10.))
                    .w_full()
                    .min_w_0()
                    .p(px(10.))
                    .rounded(px(DESKTOP_RADIUS))
                    .bg(rgb(ink.selected))
                    .border_1()
                    .border_color(rgb(ink.primary))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_w_0()
                            .gap(px(2.))
                            .overflow_hidden()
                            .child(
                                div()
                                    .w_full()
                                    .min_w_0()
                                    .text_size(px(DESKTOP_BODY))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(ink.on_selected))
                                    .child(format!("Loading {load_label}… ({load_secs:.1}s)")),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .min_w_0()
                                    .text_size(px(DESKTOP_LABEL))
                                    .text_color(rgb(ink.on_selected))
                                    .child(sub),
                            ),
                    )
                    .child(frame::compact_action(
                        "gpu-cancel-load",
                        "Cancel Load",
                        ink,
                        false,
                        cx.listener(|this, _: &MouseUpEvent, _, cx| {
                            if let Some(job) = this.load_job.take() {
                                job.request_cancel();
                                this.note("Load cancelled");
                            }
                            cx.notify();
                        }),
                    ))
                    .into_any_element(),
            );
        }

        // 2. Live hardware / backend probe + target card (pinned)
        let badge = if backend.hardware_gpu {
            frame::status_badge("Hardware GPU", ink.ok_bg, ink.ok, true)
        } else {
            frame::status_badge("CPU fallback", ink.selected, ink.on_selected, false)
        };
        let mut probe_card = div()
            .id("gpu-probe-card")
            .flex()
            .flex_col()
            .gap(px(6.))
            .w_full()
            .min_w_0()
            .overflow_hidden()
            .p(px(12.))
            .rounded(px(DESKTOP_RADIUS))
            .bg(rgb(ink.low))
            .border_1()
            .border_color(rgb(ink.outline))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .w_full()
                    .min_w_0()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(DESKTOP_LABEL))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(ink.variant))
                            .child("DETECTED BACKEND"),
                    )
                    .child(badge),
            )
            .child(
                div()
                    .w_full()
                    .min_w_0()
                    .text_size(px(DESKTOP_BODY))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(rgb(ink.on_surface))
                    .child(device_line),
            );
        if let Some(reason) = &backend.fallback_reason {
            probe_card = probe_card.child(
                div()
                    .w_full()
                    .min_w_0()
                    .text_size(px(11.))
                    .text_color(rgb(ink.variant))
                    .child(format!("Detail: {reason}")),
            );
        }
        probe_card = probe_card.child(match &target_info {
            Some((name, queued, cached)) => {
                let target_note = if !is_analyzed {
                    format!(
                        "Target: {name} · {queued} entry/code target(s) queued · {cached} GPU-cached"
                    )
                } else {
                    format!(
                        "Target: {name} · {queued} discovered function(s) · {cached} GPU-cached"
                    )
                };
                div()
                    .w_full()
                    .min_w_0()
                    .font_family("Consolas")
                    .text_size(px(DESKTOP_LABEL))
                    .text_color(rgb(ink.on_surface))
                    .child(target_note)
            }
            None if has_project_binaries => div()
                .w_full()
                .min_w_0()
                .text_size(px(DESKTOP_LABEL))
                .text_color(rgb(ink.on_surface))
                .child("Pick a project binary below to load and run GPU Decompile."),
            None => div()
                .w_full()
                .min_w_0()
                .text_size(px(DESKTOP_LABEL))
                .text_color(rgb(ink.warn))
                .child("No binary open: click Open Binary… below to load a binary."),
        });
        pinned.push(probe_card.into_any_element());

        // 3. Live Auto Analysis progress strip when analyzing inside Dialog::Gpu (pinned)
        if let Some((stage_label, frac, cancelling, batch_after)) = active_analysis {
            let mut analysis_card = div()
                .id("gpu-analysis-progress")
                .flex()
                .flex_col()
                .gap(px(6.))
                .w_full()
                .min_w_0()
                .overflow_hidden()
                .p(px(12.))
                .rounded(px(DESKTOP_RADIUS))
                .bg(rgb(if cancelling { ink.warn_bg } else { ink.selected }))
                .border_1()
                .border_color(rgb(if cancelling { ink.warn } else { ink.primary }))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.))
                        .w_full()
                        .min_w_0()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_size(px(DESKTOP_BODY))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(if cancelling {
                                    ink.warn
                                } else {
                                    ink.on_selected
                                }))
                                .child(format!("Auto Analysis: {stage_label}")),
                        )
                        .child(frame::compact_action(
                            "gpu-analysis-cancel",
                            if cancelling { "Cancelling…" } else { "Cancel Analysis" },
                            ink,
                            cancelling,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("analysis.cancel");
                                cx.notify();
                            }),
                        )),
                )
                .child(
                    div()
                        .w_full()
                        .h(px(7.))
                        .rounded_full()
                        .bg(rgb(ink.outline))
                        .overflow_hidden()
                        .child(
                            div()
                                .w(gpui::relative(frac.clamp(0.03, 1.0)))
                                .h(px(7.))
                                .rounded_full()
                                .bg(rgb(if cancelling { ink.warn } else { ink.primary })),
                        ),
                );
            if batch_after {
                analysis_card = analysis_card.child(
                    div()
                        .w_full()
                        .min_w_0()
                        .text_size(px(11.))
                        .text_color(rgb(if cancelling {
                            ink.on_surface
                        } else {
                            ink.on_selected
                        }))
                        .child("GPU Batch Decompile will start automatically as soon as Auto Analysis completes."),
                );
            }
            pinned.push(analysis_card.into_any_element());
        }

        // 4. Live off-thread GPU Batch progress strip while batch runs (pinned)
        if let Some((label, frac, last_fn, cancelling)) = active_batch {
            let mut progress_card = div()
                .id("gpu-batch-progress")
                .flex()
                .flex_col()
                .gap(px(6.))
                .w_full()
                .min_w_0()
                .overflow_hidden()
                .p(px(12.))
                .rounded(px(DESKTOP_RADIUS))
                .bg(rgb(if cancelling { ink.warn_bg } else { ink.selected }))
                .border_1()
                .border_color(rgb(if cancelling { ink.warn } else { ink.primary }))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.))
                        .w_full()
                        .min_w_0()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_size(px(DESKTOP_BODY))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(if cancelling {
                                    ink.warn
                                } else {
                                    ink.on_selected
                                }))
                                .child(label),
                        )
                        .child(frame::compact_action(
                            "gpu-batch-cancel",
                            if cancelling { "Cancelling…" } else { "Cancel" },
                            ink,
                            cancelling,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("gpu.batch.cancel");
                                cx.notify();
                            }),
                        )),
                )
                .child(
                    div()
                        .w_full()
                        .h(px(7.))
                        .rounded_full()
                        .bg(rgb(ink.outline))
                        .overflow_hidden()
                        .child(
                            div()
                                .w(gpui::relative(frac.clamp(0.03, 1.0)))
                                .h(px(7.))
                                .rounded_full()
                                .bg(rgb(if cancelling { ink.warn } else { ink.primary })),
                        ),
                );
            if !last_fn.is_empty() {
                progress_card = progress_card.child(
                    div()
                        .w_full()
                        .min_w_0()
                        .font_family("Consolas")
                        .text_size(px(11.))
                        .text_color(rgb(if cancelling {
                            ink.on_surface
                        } else {
                            ink.on_selected
                        }))
                        .child(format!("Last function: {last_fn} · Decompiler cache updates live.")),
                );
            }
            pinned.push(progress_card.into_any_element());
        }

        // 5. Auto-Analysis-style Options & Scope section (pinned when a binary is open)
        if let Some((_, queued, _)) = &target_info {
            let queued = *queued;
            let mut options_card = div()
                .id("gpu-options-card")
                .flex()
                .flex_col()
                .gap(px(8.))
                .w_full()
                .min_w_0()
                .overflow_hidden()
                .p(px(12.))
                .rounded(px(DESKTOP_RADIUS))
                .bg(rgb(ink.low))
                .border_1()
                .border_color(rgb(ink.outline))
                .child(
                    div()
                        .w_full()
                        .min_w_0()
                        .text_size(px(DESKTOP_LABEL))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(ink.variant))
                        .child("DECOMPILE SCOPE & PRE-STEP"),
                );

            // Unanalyzed binary callout: vertical stack so text and button NEVER overflow
            if !is_analyzed {
                options_card = options_card.child(
                    div()
                        .id("gpu-unanalyzed-hint")
                        .flex()
                        .flex_col()
                        .gap(px(8.))
                        .w_full()
                        .min_w_0()
                        .overflow_hidden()
                        .p(px(10.))
                        .rounded(px(DESKTOP_RADIUS))
                        .bg(rgb(ink.warn_bg))
                        .border_1()
                        .border_color(rgb(ink.warn))
                        .child(
                            div()
                                .w_full()
                                .min_w_0()
                                .text_size(px(DESKTOP_LABEL))
                                .text_color(rgb(ink.on_surface))
                                .child(format!(
                                    "Not analyzed yet: {queued} entry/code target(s) queued right now. \
                                     Run Auto Analysis first to discover all functions in this binary."
                                )),
                        )
                        .child(
                            div()
                                .id("gpu-dlg-analyze-first")
                                .flex()
                                .items_center()
                                .w_full()
                                .min_w_0()
                                .px(px(10.))
                                .py(px(6.))
                                .rounded(px(DESKTOP_RADIUS))
                                .cursor(gpui::CursorStyle::PointingHand)
                                .bg(rgb(if analyze_first {
                                    ink.selected
                                } else {
                                    ink.surface
                                }))
                                .border_1()
                                .border_color(rgb(if analyze_first {
                                    ink.primary
                                } else {
                                    ink.outline_strong
                                }))
                                .text_size(px(DESKTOP_LABEL))
                                .font_weight(if analyze_first {
                                    FontWeight::MEDIUM
                                } else {
                                    FontWeight::NORMAL
                                })
                                .text_color(rgb(if analyze_first {
                                    ink.on_selected
                                } else {
                                    ink.on_surface
                                }))
                                .child(format!(
                                    "{}  Run Auto Analysis first to discover all functions",
                                    if analyze_first { "[x]" } else { "[ ]" }
                                ))
                                .on_mouse_up(
                                    MouseButton::Left,
                                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                        this.act("gpu.dlg.analyze_first");
                                        cx.notify();
                                    }),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .gap(px(8.))
                                .w_full()
                                .min_w_0()
                                .child(frame::compact_action(
                                    "gpu-choose-analyzers",
                                    "Choose Analyzers…",
                                    ink,
                                    false,
                                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                        this.act("analysis.auto");
                                        cx.notify();
                                    }),
                                )),
                        ),
                );
            }

            // Scope chips (All discovered functions vs Current function only)
            options_card = options_card.child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(px(6.))
                    .w_full()
                    .min_w_0()
                    .child(
                        div()
                            .text_size(px(DESKTOP_LABEL))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(rgb(ink.variant))
                            .child("Scope:"),
                    )
                    .child(frame::compact_action(
                        "gpu-scope-all",
                        if !is_analyzed && analyze_first {
                            "All functions (after analysis)".to_string()
                        } else {
                            format!("All discovered functions ({queued})")
                        },
                        ink,
                        scope_all,
                        cx.listener(|this, _: &MouseUpEvent, _, cx| {
                            this.act("gpu.dlg.scope.all");
                            cx.notify();
                        }),
                    ))
                    .child(frame::compact_action(
                        "gpu-scope-current",
                        "Current function only",
                        ink,
                        !scope_all,
                        cx.listener(|this, _: &MouseUpEvent, _, cx| {
                            this.act("gpu.dlg.scope.current");
                            cx.notify();
                        }),
                    )),
            );

            // Optional batch cap selector when many functions are queued (or a cap is set)
            if scope_all && (queued > 100 || batch_cap.is_some()) {
                options_card = options_card.child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(6.))
                        .w_full()
                        .min_w_0()
                        .child(
                            div()
                                .text_size(px(DESKTOP_LABEL))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(rgb(ink.variant))
                                .child("Limit:"),
                        )
                        .child(frame::compact_action(
                            "gpu-cap-all",
                            format!("All ({queued})"),
                            ink,
                            batch_cap.is_none(),
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("gpu.dlg.cap.all");
                                cx.notify();
                            }),
                        ))
                        .child(frame::compact_action(
                            "gpu-cap-100",
                            "First 100",
                            ink,
                            batch_cap == Some(100),
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("gpu.dlg.cap.100");
                                cx.notify();
                            }),
                        ))
                        .child(frame::compact_action(
                            "gpu-cap-500",
                            "First 500",
                            ink,
                            batch_cap == Some(500),
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("gpu.dlg.cap.500");
                                cx.notify();
                            }),
                        )),
                );
            }

            pinned.push(options_card.into_any_element());
        }

        // 6. Pinned primary & secondary action bar (NEVER pushed below the fold by #dialog-scroll)
        let is_running_batch = self.gpu_batch_job.is_some();
        let is_running_analysis = self.analysis_job.is_some();
        if let Some((_, queued, _)) = &target_info {
            let effective_count = batch_cap.map(|c| c.min(*queued)).unwrap_or(*queued);
            let primary_btn = if is_running_batch {
                frame::compact_action(
                    "gpu-batch-stop-btn",
                    "Cancel Batch",
                    ink,
                    true,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("gpu.batch.cancel");
                        cx.notify();
                    }),
                )
            } else if is_running_analysis {
                frame::compact_action(
                    "gpu-analysis-stop-btn",
                    "Cancel Analysis",
                    ink,
                    true,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("analysis.cancel");
                        cx.notify();
                    }),
                )
            } else {
                let cta_label = if !scope_all {
                    "GPU Decompile Current Function".to_string()
                } else if !is_analyzed && analyze_first {
                    "Analyze & GPU Decompile".to_string()
                } else {
                    format!(
                        "Run GPU Decompile ({effective_count} function{})",
                        if effective_count == 1 { "" } else { "s" }
                    )
                };
                frame::filled_compact(
                    "gpu-batch-run",
                    cta_label,
                    ink,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("gpu.dlg.run");
                        cx.notify();
                    }),
                )
            };
            pinned.push(
                div()
                    .id("gpu-action-bar")
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(px(8.))
                    .w_full()
                    .min_w_0()
                    .child(primary_btn)
                    .child(frame::compact_action(
                        "gpu-export-btn",
                        "Export .gdecomp…",
                        ink,
                        false,
                        cx.listener(|this, _: &MouseUpEvent, _, cx| {
                            this.export_gpu_gdecomp();
                            cx.notify();
                        }),
                    ))
                    .child(frame::compact_action(
                        "gpu-probe-btn",
                        "Re-probe GPU",
                        ink,
                        false,
                        cx.listener(|this, _: &MouseUpEvent, _, cx| {
                            this.act("gpu.probe");
                            cx.notify();
                        }),
                    ))
                    .into_any_element(),
            );
        } else {
            let open_btn = if has_project_binaries {
                frame::compact_action(
                    "gpu-open-binary",
                    "Open Binary…",
                    ink,
                    false,
                    cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                        cx.defer_in(window, |this, _, cx| {
                            this.run_menu("file.open");
                            cx.notify();
                        });
                    }),
                )
            } else {
                frame::filled_compact(
                    "gpu-open-binary",
                    "Open Binary…",
                    ink,
                    cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                        cx.defer_in(window, |this, _, cx| {
                            this.run_menu("file.open");
                            cx.notify();
                        });
                    }),
                )
            };
            pinned.push(
                div()
                    .id("gpu-action-bar")
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(px(8.))
                    .w_full()
                    .min_w_0()
                    .child(open_btn)
                    .child(frame::compact_action(
                        "gpu-probe-btn",
                        "Re-probe GPU",
                        ink,
                        false,
                        cx.listener(|this, _: &MouseUpEvent, _, cx| {
                            this.act("gpu.probe");
                            cx.notify();
                        }),
                    ))
                    .into_any_element(),
            );
        }

        // Helper closure: plain-English capability transparency card
        let capability_card = || {
            div()
                .id("gpu-capability-card")
                .flex()
                .flex_col()
                .gap(px(6.))
                .w_full()
                .min_w_0()
                .overflow_hidden()
                .p(px(12.))
                .rounded(px(DESKTOP_RADIUS))
                .bg(rgb(ink.low))
                .border_1()
                .border_color(rgb(ink.outline))
                .child(
                    div()
                        .w_full()
                        .min_w_0()
                        .text_size(px(DESKTOP_LABEL))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(ink.variant))
                        .child(format!("WHAT GPU DECOMPILE CAN DO ({device_short})")),
                )
                .child(
                    div()
                        .w_full()
                        .min_w_0()
                        .text_size(px(DESKTOP_LABEL))
                        .text_color(rgb(ink.on_surface))
                        .child("• Parallel IR Lift & C Structuring: decompiles discovered functions via GPU VRAM multipass shaders, with automatic CPU fallback when no hardware GPU is present."),
                )
                .child(
                    div()
                        .w_full()
                        .min_w_0()
                        .text_size(px(DESKTOP_LABEL))
                        .text_color(rgb(ink.on_surface))
                        .child("• Interactive Decompiler Cache: populates the Reverse Decompiler so clicking any function opens pseudo-C immediately."),
                )
                .child(
                    div()
                        .w_full()
                        .min_w_0()
                        .text_size(px(DESKTOP_LABEL))
                        .text_color(rgb(ink.on_surface))
                        .child("• Archive Export: optionally saves all decompiled C functions into a greppable .gdecomp archive."),
                )
                .child(
                    div()
                        .w_full()
                        .min_w_0()
                        .pt(px(4.))
                        .border_t_1()
                        .border_color(rgb(ink.outline))
                        .text_size(px(11.))
                        .text_color(rgb(ink.variant))
                        .child(
                            "Auto Analysis vs GPU Decompile: Auto Analysis scans the binary to discover \
                             functions, strings, and cross-references. GPU Decompile converts those \
                             discovered functions into readable C code in parallel.",
                        ),
                )
                .into_any_element()
        };

        // 7. Scrollable section when no binary is open: capability card + project binaries
        if target_info.is_none() {
            rows.push(capability_card());
            if has_project_binaries {
                rows.push(section_head(
                    &format!("Project Binaries ({})", project_files.len()),
                    ink,
                ));
                for (i, (file_id, display_name, rel_path, has_saved, _)) in
                    project_files.into_iter().enumerate()
                {
                    let id_batch = file_id.clone();
                    let id_load = file_id;
                    let status_text = if has_saved {
                        "Analyzed"
                    } else {
                        "Pending analysis"
                    };
                    rows.push(
                        div()
                            .id(SharedString::from(format!("gpu-proj-bin-{i}")))
                            .flex()
                            .flex_col()
                            .gap(px(8.))
                            .w_full()
                            .min_w_0()
                            .overflow_hidden()
                            .p(px(10.))
                            .rounded(px(DESKTOP_RADIUS))
                            .bg(rgb(ink.low))
                            .border_1()
                            .border_color(rgb(ink.outline))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(8.))
                                    .w_full()
                                    .min_w_0()
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .flex_1()
                                            .min_w_0()
                                            .gap(px(2.))
                                            .overflow_hidden()
                                            .child(
                                                div()
                                                    .w_full()
                                                    .min_w_0()
                                                    .text_size(px(DESKTOP_BODY))
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(rgb(ink.on_surface))
                                                    .child(display_name),
                                            )
                                            .child(
                                                div()
                                                    .w_full()
                                                    .min_w_0()
                                                    .font_family("Consolas")
                                                    .text_size(px(11.))
                                                    .text_color(rgb(ink.variant))
                                                    .child(rel_path),
                                            ),
                                    )
                                    .child(frame::status_badge(
                                        status_text,
                                        if has_saved { ink.ok_bg } else { ink.warn_bg },
                                        if has_saved { ink.ok } else { ink.warn },
                                        has_saved,
                                    )),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(px(8.))
                                    .w_full()
                                    .min_w_0()
                                    .child(frame::filled_compact(
                                        SharedString::from(format!("gpu-load-batch-{i}")),
                                        "Load & GPU Batch Decompile",
                                        ink,
                                        cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                                            this.act_line("gpu.load_and_batch", id_batch.clone());
                                            cx.notify();
                                        }),
                                    ))
                                    .child(frame::compact_action(
                                        SharedString::from(format!("gpu-load-only-{i}")),
                                        "Load Binary",
                                        ink,
                                        false,
                                        cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                                            this.act_line("reverse.open_file", id_load.clone());
                                            cx.notify();
                                        }),
                                    )),
                            )
                            .into_any_element(),
                    );
                }
            }
            return;
        }

        // 8. Completed result summary & scrollable clickable function list (shown first when present)
        if let Some(report) = self.gpu_batch_report.clone() {
            let status_pill = if report.cancelled {
                frame::status_badge("Cancelled", ink.warn_bg, ink.warn, false)
            } else {
                frame::status_badge("Cached in Decompiler", ink.ok_bg, ink.ok, true)
            };
            let scope_tag = if report.scope == "single_function" {
                "Single function".to_string()
            } else {
                format!(
                    "Batch: {}/{} functions",
                    report.functions_decompiled, report.total_functions
                )
            };
            let timing = crate::gpui_click::format_gpu_timing(
                report.functions_decompiled,
                report.elapsed_ms,
                report.functions_per_sec,
            );
            let mut summary = div()
                .id("gpu-batch-summary")
                .flex()
                .flex_col()
                .gap(px(6.))
                .w_full()
                .min_w_0()
                .overflow_hidden()
                .p(px(12.))
                .rounded(px(DESKTOP_RADIUS))
                .bg(rgb(ink.low))
                .border_1()
                .border_color(rgb(ink.outline))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.))
                        .w_full()
                        .min_w_0()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_size(px(DESKTOP_LABEL))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(ink.on_surface))
                                .child(format!(
                                    "{scope_tag} · {timing} · {:.0}% avg lift",
                                    (report.avg_lift_ratio * 100.0).clamp(0.0, 100.0)
                                )),
                        )
                        .child(status_pill),
                );
            if let Some(out) = &report.out_path {
                summary = summary.child(
                    div()
                        .w_full()
                        .min_w_0()
                        .font_family("Consolas")
                        .text_size(px(11.))
                        .text_color(rgb(ink.variant))
                        .child(format!("Exported: {out}")),
                );
            }
            summary = summary.child(
                div()
                    .w_full()
                    .min_w_0()
                    .text_size(px(11.))
                    .text_color(rgb(ink.variant))
                    .child("Click any function below to open its cached C output in the Decompiler:"),
            );
            rows.push(summary.into_any_element());

            for (idx, func) in report.functions.iter().take(60).enumerate() {
                let va = func.entry;
                let fn_name = func.name.clone();
                let meta = format!(
                    "{} · {} IR · {} blk · {:.0}% lift",
                    func.entry_hex,
                    func.ir_count,
                    func.block_count,
                    (func.lift_ratio * 100.0).clamp(0.0, 100.0)
                );
                rows.push(
                    div()
                        .id(SharedString::from(format!("gpu-res-{idx}-{va:x}")))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.))
                        .w_full()
                        .min_w_0()
                        .h(px(32.))
                        .px(px(10.))
                        .rounded(px(6.))
                        .bg(rgb(ink.container))
                        .border_1()
                        .border_color(rgb(ink.outline))
                        .cursor(gpui::CursorStyle::PointingHand)
                        .hover(|s| s.bg(rgb(ink.hover)))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_size(px(DESKTOP_LABEL))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(rgb(ink.on_surface))
                                .child(fn_name),
                        )
                        .child(
                            div()
                                .flex_none()
                                .font_family("Consolas")
                                .text_size(px(11.))
                                .text_color(rgb(ink.variant))
                                .whitespace_nowrap()
                                .child(meta),
                        )
                        .on_mouse_up(
                            MouseButton::Left,
                            cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                                this.act(&format!("gpu-jump-{va:x}"));
                                cx.notify();
                            }),
                        )
                        .into_any_element(),
                );
            }
        }

        // 9. Plain-English Capability Card ("What GPU Decompile Can Do")
        rows.push(capability_card());

        // 10. Compact "Other project binaries" switcher when another imported binary exists
        let other_files: Vec<(String, String, bool)> = project_files
            .into_iter()
            .filter(|(_, _, _, _, is_current)| !*is_current)
            .map(|(id, name, _, has_saved, _)| (id, name, has_saved))
            .collect();
        if !other_files.is_empty() {
            rows.push(section_head("Other project binaries", ink));
            for (i, (file_id, display_name, has_saved)) in other_files.into_iter().enumerate() {
                let id_switch = file_id;
                let status_text = if has_saved {
                    "Analyzed"
                } else {
                    "Pending analysis"
                };
                rows.push(
                    div()
                        .id(SharedString::from(format!("gpu-other-bin-{i}")))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.))
                        .w_full()
                        .min_w_0()
                        .overflow_hidden()
                        .px(px(10.))
                        .py(px(6.))
                        .rounded(px(6.))
                        .bg(rgb(ink.low))
                        .border_1()
                        .border_color(rgb(ink.outline))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .flex_1()
                                .min_w_0()
                                .gap(px(8.))
                                .overflow_hidden()
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .overflow_hidden()
                                        .text_size(px(DESKTOP_LABEL))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(rgb(ink.on_surface))
                                        .whitespace_nowrap()
                                        .child(display_name),
                                )
                                .child(frame::status_badge(
                                    status_text,
                                    if has_saved { ink.ok_bg } else { ink.warn_bg },
                                    if has_saved { ink.ok } else { ink.warn },
                                    has_saved,
                                )),
                        )
                        .child(frame::compact_action(
                            SharedString::from(format!("gpu-switch-batch-{i}")),
                            "Switch & GPU Decompile",
                            ink,
                            false,
                            cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                                this.act_line("gpu.load_and_batch", id_switch.clone());
                                cx.notify();
                            }),
                        ))
                        .into_any_element(),
                );
            }
        }
    }

    fn apply_type_rows(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        rows.push(support("Enter type name above and click Apply.", ink));
        rows.push(button(
            "type-apply",
            "Apply",
            ink,
            false,
            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                this.act("type-apply");
                cx.notify();
            }),
        ));
    }

    fn pane_cache_scanning(&self) -> bool {
        let Some(prog) = self.program.as_ref() else {
            return false;
        };
        let key = crate::gpui_jobs::pane_cache_key(prog);
        self.pane_cache_key.as_ref() != Some(&key)
            && self
                .cache_job
                .as_ref()
                .map(|j| j.want_pane)
                .unwrap_or(false)
    }

    pub(super) fn open_text_file(&mut self) {
        self.begin_dialog("text.open", false, || {
            rfd::FileDialog::new()
                .add_filter("Scripts", &["py", "rs", "txt", "md", "json", "toml"])
                .pick_file()
                .into_iter()
                .collect()
        });
    }

    pub(super) fn save_text_as(&mut self) {
        self.begin_dialog("text.save_as", false, || {
            rfd::FileDialog::new().save_file().into_iter().collect()
        });
    }

    fn append_program_tree(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        rows.push(section_head("Program Trees", ink));
        let Some(lines) = self.program.as_deref().map(crate::gpui_panes::program_tree_lines) else {
            push_act(rows, "pane.pane_program_tree_win", "Show program tree", ink, cx);
            return;
        };
        push_pane_lines(rows, &lines, "ptree-go", ink, self.listing_va, cx);
    }

    fn append_symbol_tree_pane(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        rows.push(section_head("Symbol Tree", ink));
        let Some(lines) = self.program.as_deref().map(crate::gpui_panes::symbol_tree_lines) else {
            push_act(rows, "pane.pane_symbol_tree_win", "Show symbol tree", ink, cx);
            return;
        };
        push_pane_lines(rows, &lines, "symtree-go", ink, self.listing_va, cx);
    }

    fn append_entropy_pane(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        rows.push(section_head("Entropy", ink));
        if self.program.is_none() {
            push_act(rows, "pane.pane_entropy", "Show entropy", ink, cx);
            return;
        }
        if self.pane_cache_scanning() {
            let secs = self
                .cache_job
                .as_ref()
                .map(|j| j.started_at.elapsed().as_secs_f32())
                .unwrap_or(0.0);
            rows.push(support(
                format!("Scanning entropy windows in background… ({secs:.1}s)"),
                ink,
            ));
            return;
        }
        let lines = self.cached_entropy.clone();
        push_pane_lines(rows, &lines, "entropy-go", ink, self.listing_va, cx);
    }

    fn append_reloc_pane(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        rows.push(section_head("Relocation Table", ink));
        if self.program.is_none() {
            push_act(rows, "pane.pane_relocations", "Show relocations", ink, cx);
            return;
        }
        if self.pane_cache_scanning() {
            let secs = self
                .cache_job
                .as_ref()
                .map(|j| j.started_at.elapsed().as_secs_f32())
                .unwrap_or(0.0);
            rows.push(support(
                format!("Parsing relocations in background… ({secs:.1}s)"),
                ink,
            ));
            return;
        }
        let lines = self.cached_relocs.clone();
        push_pane_lines(rows, &lines, "reloc-go", ink, self.listing_va, cx);
    }

    fn append_tag_pane(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        rows.push(section_head("Function Tags", ink));
        let Some(view) = self
            .program
            .as_ref()
            .map(|prog| crate::gpui_panes::tag_view(prog, self.listing_va))
        else {
            push_act(rows, "pane.pane_fn_tags", "Show function tags", ink, cx);
            return;
        };
        let at = view.entry.map(|va| format!(" {va:#x}")).unwrap_or_default();
        rows.push(text_line(format!("Function: {}{at}", view.label), ink));
        if view.assigned.is_empty() {
            rows.push(support("No tags on this function", ink));
        }
        for (i, tag) in view.assigned.iter().take(24).enumerate() {
            rows.push(text_line(tag.clone(), ink));
            push_act(rows, format!("tag-rm-{i}"), format!("Remove {tag}"), ink, cx);
        }
        push_act(rows, "tags.add", "Add tag from line", ink, cx);
        if view.all.is_empty() {
            rows.push(support("No tags", ink));
        }
        for (i, (tag, n)) in view.all.iter().take(24).enumerate() {
            rows.push(text_line(format!("{tag} · {n}"), ink));
            push_act(rows, format!("tag-use-{i}"), format!("Add {tag}"), ink, cx);
            push_act(rows, format!("tag-del-{i}"), format!("Delete {tag}"), ink, cx);
        }
    }

    fn append_string_panes(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
        section: &str,
    ) {
        if section == "strings" || section == "both" {
            rows.push(section_head("Defined Strings", ink));
            if self.program.is_none() {
                push_act(rows, "pane.pane_defined_strings", "Show defined strings", ink, cx);
            } else if self.pane_cache_scanning() {
                let secs = self
                    .cache_job
                    .as_ref()
                    .map(|j| j.started_at.elapsed().as_secs_f32())
                    .unwrap_or(0.0);
                rows.push(support(
                    format!("Scanning strings in background… ({secs:.1}s)"),
                    ink,
                ));
            } else {
                let strings = self.cached_strings.clone();
                push_pane_lines(rows, &strings, "dstr-go", ink, self.listing_va, cx);
            }
        }
        if section == "data" || section == "both" {
            rows.push(section_head("Defined Data", ink));
            if self.program.is_none() {
                push_act(rows, "pane.pane_defined_data", "Show defined data", ink, cx);
            } else if self.pane_cache_scanning() {
                let secs = self
                    .cache_job
                    .as_ref()
                    .map(|j| j.started_at.elapsed().as_secs_f32())
                    .unwrap_or(0.0);
                rows.push(support(
                    format!("Scanning defined data in background… ({secs:.1}s)"),
                    ink,
                ));
            } else {
                let data = self.cached_data.clone();
                push_pane_lines(rows, &data, "ddata-go", ink, self.listing_va, cx);
            }
        }
    }

    fn append_bytes_pane(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        rows.push(section_head("Bytes", ink));
        if self.program.is_none() {
            push_act(rows, "pane.pane_bytes", "Show bytes", ink, cx);
            return;
        }
        let follow = self.bytes_follow;
        rows.push(
            div()
                .flex()
                .items_center()
                .gap(px(8.))
                .px(px(12.))
                .py(px(6.))
                .child(frame::compact_action(
                    "bytes.follow",
                    if follow { "Follow cursor: on" } else { "Follow cursor: off" },
                    ink,
                    follow,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("bytes.follow");
                        cx.notify();
                    }),
                ))
                .into_any_element(),
        );
        let va = if follow {
            self.listing_va
        } else {
            self.bytes_anchor.or(self.listing_va)
        };
        let Some(va) = va else {
            rows.push(support("No cursor", ink));
            return;
        };
        let lines = self
            .program
            .as_ref()
            .map(|prog| crate::gpui_panes::byte_lines(prog, va))
            .unwrap_or_default();
        if lines.is_empty() {
            rows.push(support(format!("No bytes at {va:#x}"), ink));
            return;
        }
        for line in lines {
            rows.push(text_line(line, ink));
        }
        push_act(rows, format!("bytes-go-0-{va:x}"), format!("Go to {va:#x}"), ink, cx);
    }

    fn append_equate_pane(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        rows.push(section_head("Equates Table", ink));
        let Some(table) = self.program.as_deref().map(crate::gpui_panes::equate_rows) else {
            push_act(rows, "pane.pane_equates", "Show equates", ink, cx);
            return;
        };
        push_act(rows, "equates.add_cursor", "Add equate at cursor", ink, cx);
        if table.is_empty() {
            rows.push(support("No equates", ink));
            return;
        }
        for (i, row) in table.into_iter().enumerate() {
            rows.push(text_line(
                format!("{} {:#x} {} refs", row.name, row.value, row.count),
                ink,
            ));
            if let Some(va) = row.va {
                push_act(rows, format!("eq-go-{i}-{va:x}"), format!("Go {va:#x}"), ink, cx);
                push_act(rows, format!("eq-del-{va:x}-{}", row.op), "Delete equate", ink, cx);
            }
        }
    }

    fn append_external_pane(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        rows.push(section_head("External Programs", ink));
        let Some(lines) = self.program.as_deref().map(crate::gpui_panes::external_lines) else {
            push_act(rows, "pane.pane_external_programs", "Show external programs", ink, cx);
            return;
        };
        push_pane_lines(rows, &lines, "ext-go", ink, self.listing_va, cx);
    }

    fn append_preview_pane(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        rows.push(section_head("Data Type Preview", ink));
        if self.program.is_none() {
            push_act(rows, "pane.pane_dtpreview", "Show data type preview", ink, cx);
            return;
        }
        let Some(va) = self.listing_va else {
            rows.push(support("No cursor", ink));
            push_act(rows, "pane.pane_dtpreview", "Show data type preview", ink, cx);
            return;
        };
        let lines = self
            .program
            .as_ref()
            .map(|prog| crate::gpui_panes::preview_lines(prog, va))
            .unwrap_or_default();
        for line in lines {
            rows.push(text_line(line, ink));
        }
    }

    fn append_comment_pane(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        rows.push(section_head("Comments", ink));
        let Some(prog_rows) = self.program.as_ref().map(|prog| {
            let mut list: Vec<(u64, usize, String)> = prog
                .edits
                .comments
                .iter()
                .map(|((va, kind), text)| {
                    (
                        *va,
                        crate::gpui_panes::comment_kind_index(*kind),
                        format!("{va:#x} {} {text}", kind.label()),
                    )
                })
                .collect();
            list.sort_by_key(|(va, index, _)| (*va, *index));
            list.truncate(24);
            list
        }) else {
            push_act(rows, "pane.pane_comments", "Show comments", ink, cx);
            return;
        };
        if prog_rows.is_empty() {
            rows.push(support("No comments", ink));
            return;
        }
        for (i, (va, index, text)) in prog_rows.into_iter().enumerate() {
            push_act(rows, format!("cmt-go-{i}-{va:x}"), text, ink, cx);
            push_act(rows, format!("cmt-del-{va:x}-{index}"), "Delete comment", ink, cx);
        }
    }

    fn append_register_pane(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        rows.push(section_head("Register Manager", ink));
        if self.program.is_none() {
            push_act(rows, "pane.pane_register_manager", "Show registers", ink, cx);
            return;
        }
        if self.debugger.session.is_some() {
            rows.push(support(
                "Live debug session - register values are not written",
                ink,
            ));
        }
        rows.push(support("Line format: `name value` (e.g. `rax 0x10`)", ink));
        rows.push(
            div()
                .flex()
                .items_center()
                .gap(px(8.))
                .px(px(12.))
                .py(px(6.))
                .child(frame::compact_action(
                    "reg.set_value",
                    "Set value",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("reg.set_value");
                        cx.notify();
                    }),
                ))
                .child(frame::compact_action(
                    "reg.clear",
                    "Clear value",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("reg.clear");
                        cx.notify();
                    }),
                ))
                .into_any_element(),
        );
        for name in crate::gpui_panes::register_lattice() {
            rows.push(text_line(name, ink));
        }
        let values: Vec<String> = self
            .program
            .as_ref()
            .map(|prog| {
                prog.edits
                    .register_values
                    .iter()
                    .map(|(name, value)| format!("{name} = {value}"))
                    .collect()
            })
            .unwrap_or_default();
        for value in values {
            rows.push(text_line(value, ink));
        }
    }

    fn append_editor_pane(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        rows.push(section_head("Text Editor", ink));
        rows.push(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(6.))
                .px(px(12.))
                .py(px(6.))
                .child(frame::compact_action(
                    "text.new",
                    "New",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("text.new");
                        cx.notify();
                    }),
                ))
                .child(frame::compact_action(
                    "text-open",
                    "Open…",
                    ink,
                    false,
                    cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                        cx.defer_in(window, |this, _, cx| {
                            this.open_text_file();
                            cx.notify();
                        });
                    }),
                ))
                .child(frame::compact_action(
                    "text.save",
                    "Save",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("text.save");
                        cx.notify();
                    }),
                ))
                .child(frame::compact_action(
                    "text-save-as",
                    "Save As…",
                    ink,
                    false,
                    cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                        cx.defer_in(window, |this, _, cx| {
                            this.save_text_as();
                            cx.notify();
                        });
                    }),
                ))
                .child(frame::compact_action(
                    "text.close",
                    "Close Tab",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("text.close");
                        cx.notify();
                    }),
                ))
                .child(frame::compact_action(
                    "text.body",
                    "Use line as body",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("text.body");
                        cx.notify();
                    }),
                ))
                .into_any_element(),
        );
        if self.editor.tabs.is_empty() {
            rows.push(support("No files open", ink));
        } else {
            let active = self.editor.active.min(self.editor.tabs.len() - 1);
            for (i, tab) in self.editor.tabs.iter().enumerate() {
                let mark = if tab.dirty { "*" } else { "" };
                let prefix = if i == active { "active · " } else { "" };
                rows.push(text_line(format!("{prefix}{}{mark}", tab.title), ink));
            }
            let body: Vec<String> = self.editor.tabs[active]
                .body
                .lines()
                .take(16)
                .map(|line| line.to_string())
                .collect();
            if body.is_empty() {
                rows.push(support("(empty buffer)", ink));
            }
            for line in body {
                rows.push(text_line(line, ink));
            }
        }
    }

    fn append_python_pane(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        rows.push(section_head("Python REPL", ink));
        rows.push(support(
            "Line format: `tool_name` or `tool_name {json}`. Press Enter or click Run.",
            ink,
        ));
        rows.push(
            div()
                .px(px(12.))
                .py(px(6.))
                .child(frame::filled_compact(
                    "repl.run",
                    "Run",
                    ink,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("repl.run");
                        cx.notify();
                    }),
                ))
                .into_any_element(),
        );
        let transcript: Vec<String> = self
            .repl
            .transcript
            .iter()
            .rev()
            .take(24)
            .map(|line| {
                if line.prompt {
                    format!(">>> {}", line.text)
                } else {
                    line.text.clone()
                }
            })
            .collect();
        if transcript.is_empty() {
            rows.push(support("Python REPL idle", ink));
        }
        for line in transcript.into_iter().rev() {
            rows.push(text_line(line, ink));
        }
    }

    fn append_il2cpp_method_pane(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        rows.push(section_head("IL2CPP Methods", ink));
        rows.push(
            div()
                .px(px(12.))
                .py(px(6.))
                .child(frame::compact_action(
                    "il2cpp-load-meta",
                    "Load global-metadata.dat…",
                    ink,
                    false,
                    cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                        cx.defer_in(window, |this, _, cx| {
                            this.browse_metadata();
                            cx.notify();
                        });
                    }),
                ))
                .into_any_element(),
        );
        if self.il2cpp_methods.is_empty() {
            rows.push(support("IL2CPP metadata not loaded", ink));
            return;
        }
        let methods = self.il2cpp_methods.clone();
        rows.push(text_line(format!("{} methods", methods.len()), ink));
        for line in methods.into_iter().take(60) {
            rows.push(text_line(line, ink));
        }
    }

    fn append_rename_pane(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        rows.push(section_head("Rename & Function Signature", ink));
        rows.push(support(
            "Enter the new symbol name or function signature in the line input above.",
            ink,
        ));
        rows.push(
            div()
                .flex()
                .items_center()
                .gap(px(8.))
                .px(px(12.))
                .py(px(6.))
                .child(frame::filled_compact(
                    "listing.ctx.rename",
                    "Rename symbol at cursor",
                    ink,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("listing.ctx.rename");
                        cx.notify();
                    }),
                ))
                .child(frame::compact_action(
                    "listing.ctx.signature",
                    "Set function signature",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("listing.ctx.signature");
                        cx.notify();
                    }),
                ))
                .into_any_element(),
        );
    }
}

fn push_act(
    rows: &mut Vec<gpui::AnyElement>,
    id: impl Into<String>,
    label: impl Into<String>,
    ink: Ink,
    cx: &mut Context<Shell>,
) {
    let id = id.into();
    let label: String = label.into();
    let act_id = id.clone();
    rows.push(button(
        SharedString::from(id),
        label,
        ink,
        false,
        cx.listener(move |this, _: &MouseUpEvent, _, cx| {
            this.act(&act_id);
            cx.notify();
        }),
    ));
}

fn push_pane_lines(
    rows: &mut Vec<gpui::AnyElement>,
    lines: &[crate::gpui_panes::PaneLine],
    id_prefix: &str,
    ink: Ink,
    hot_va: Option<u64>,
    cx: &mut Context<Shell>,
) {
    for (i, line) in lines.iter().enumerate() {
        match line {
            crate::gpui_panes::PaneLine::Head(text) => {
                rows.push(section_head(text, ink));
            }
            crate::gpui_panes::PaneLine::Note(text) => {
                rows.push(text_line(text.clone(), ink));
            }
            crate::gpui_panes::PaneLine::Jump { va, text } => {
                let id = format!("{id_prefix}-{i}-{va:x}");
                let act_id = id.clone();
                let va = *va;
                rows.push(button(
                    SharedString::from(id),
                    text.clone(),
                    ink,
                    hot_va == Some(va),
                    cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                        this.act(&act_id);
                        this.tool.clear();
                        cx.notify();
                    }),
                ));
            }
        }
    }
}

fn parse_va_any(text: &str) -> Option<u64> {
    let text = text.trim();
    let text = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    if text.is_empty() {
        return None;
    }
    u64::from_str_radix(text, 16).ok()
}

fn parse_leading_va(text: &str) -> Option<u64> {
    let token = text.split_whitespace().next()?;
    if token.starts_with("0x") || token.starts_with("0X") {
        parse_va_any(token)
    } else {
        None
    }
}
