//! Command palette, 12-menu dropdown bar, File / Edit / Select / Tools dispatch,
//! interactive Function Graph canvas, Decrypt recipe, IL2CPP / Unity / Scripts pickers,
//! and terminal selection/copy helpers.

use super::{button, scroll, support, text_line, Ink, Shell, Workspace};
use crate::gpui_layout::{DESKTOP_MENU, DESKTOP_MENU_ROW_H, DESKTOP_RADIUS};
use crate::scripts::{builtin_catalog, run_catalog_tool};
use gpui::{div, prelude::*, px, rgb, Context, MouseButton, MouseUpEvent, SharedString};

pub(super) const COMMANDS: &[(&str, &str, &str)] = &[
    ("file.save", "Save", "File"),
    ("file.save_as", "Save as", "File"),
    ("file.export", "Export listing", "File"),
    ("file.print", "Print", "File"),
    ("file.load_pdb", "Load PDB", "File"),
    ("file.parse_c", "Parse C", "File"),
    ("file.close", "Close program", "File"),
    ("file.exit", "Exit", "File"),
    ("file.new_project", "New project", "File"),
    ("file.open_project", "Open project", "File"),
    ("file.import", "Import file", "File"),
    ("file.load", "Open binary", "File"),
    ("file.add_to_program", "Add to program", "File"),
    ("file.batch_import", "Batch import", "File"),
    ("edit.undo", "Undo", "Edit"),
    ("edit.redo", "Redo", "Edit"),
    ("edit.clear_selection", "Clear selection", "Edit"),
    ("select.all", "Select all", "Select"),
    ("select.all_in_view", "Select all in view", "Select"),
    ("select.clear", "Clear selection", "Select"),
    ("select.complement", "Complement", "Select"),
    ("select.bytes", "Select bytes", "Select"),
    ("select.instructions", "Select instructions", "Select"),
    ("select.data", "Select data", "Select"),
    ("select.undefined", "Select undefined", "Select"),
    ("select.function", "Select function", "Select"),
    ("select.subroutine", "Select subroutine", "Select"),
    ("select.fwd_refs", "Forward refs", "Select"),
    ("select.back_refs", "Backward refs", "Select"),
    ("select.table", "Create table", "Select"),
    ("search.memory", "Search memory", "Search"),
    ("search.text", "Search program text", "Search"),
    ("search.strings", "For strings", "Search"),
    ("search.crypto_constants", "Crypto constants", "Search"),
    ("search.recovered_strings", "Recovered strings", "Search"),
    ("search.crypto_caps", "Crypto capabilities", "Search"),
    ("search.decrypt", "Decrypt", "Search"),
    ("search.scalars", "Scalars", "Search"),
    ("search.addr_tables", "Address tables", "Search"),
    ("search.insn_patterns", "Instruction patterns", "Search"),
    ("search.direct_refs", "Direct references", "Search"),
    ("search.match_insn", "Matching instructions", "Search"),
    ("search.repeat", "Repeat search", "Search"),
    ("search.results", "Search results", "Search"),
    ("tools.create_fn", "Create function", "Tools"),
    ("tools.vtable", "VTable probe", "Tools"),
    ("tools.diff", "Program differences", "Tools"),
    ("tools.checksum", "Checksum", "Tools"),
    ("tools.processor", "Processor", "Tools"),
    ("tools.compare", "Compare program", "Tools"),
    ("tools.insn_table", "Instruction table", "Tools"),
    ("tools.benchmarks", "Benchmarks", "Tools"),
    ("tools.decode", "Decode options", "Tools"),
    ("graph.fn", "Function graph", "Graph"),
    ("graph.call", "Call graph", "Graph"),
    ("graph.trees", "Call trees", "Graph"),
    ("graph.data", "Data references", "Graph"),
    ("nav.address", "Go to", "Navigation"),
    ("chrome.nav.memory_map", "Memory Map", "Navigation"),
    ("window.providers", "Providers (all panes)", "Window"),
    ("window.dock.project", "Project Tree", "Window"),
    ("window.dock.program", "Program Tree", "Window"),
    ("window.dock.symbol", "Symbol Tree", "Window"),
    ("window.dock.console", "Console", "Window"),
    ("window.center.listing", "Listing", "Window"),
    ("window.center.decompiler", "Decompiler", "Window"),
    ("pane.pane_entropy", "Entropy", "Window"),
    ("pane.pane_defined_strings", "Strings", "Window"),
    ("pane.pane_bytes", "Bytes", "Window"),
    ("pane.pane_fn_tags", "Function tags", "Window"),
    ("pane.pane_equates", "Equates", "Window"),
    ("pane.pane_comments", "Comments", "Window"),
    ("pane.pane_register_manager", "Registers", "Window"),
    ("pane.pane_text_editor", "Text editor", "Window"),
    ("pane.pane_python", "Python REPL", "Window"),
    ("pane.pane_script_manager", "Script Manager", "Window"),
    ("pane.pane_external_programs", "External Programs", "Window"),
    ("pane.pane_dtpreview", "Data Type Preview", "Window"),
    ("pane.pane_il2cpp_methods", "IL2CPP Methods", "Window"),
    ("pane.pane_il2cpp_metadata", "IL2CPP / Unity Specialty", "Window"),
    ("pane.pane_relocations", "Relocations", "Window"),
    ("pane.pane_defined_data", "Defined data", "Window"),
    ("listing.ctx.rename", "Rename symbol", "Reverse"),
    ("listing.ctx.signature", "Edit function signature", "Reverse"),
    ("chrome.nav.symbol_table", "Symbol Table", "Navigation"),
    ("overview.show", "Overview", "Navigation"),
    ("dtm.show", "Data Type Manager", "Navigation"),
    ("chrome.nav.bookmarks", "Bookmarks", "Navigation"),
    ("nav.entry", "Go to entry", "Navigation"),
    ("nav.next_fn", "Next function", "Navigation"),
    ("nav.prev_fn", "Previous function", "Navigation"),
    ("nav.next_data", "Next data", "Navigation"),
    ("nav.next_undef", "Next undefined", "Navigation"),
    ("nav.next_bookmark", "Next bookmark", "Navigation"),
    ("nav.prev_bookmark", "Previous bookmark", "Navigation"),
    ("nav.back", "Back", "Navigation"),
    ("nav.forward", "Forward", "Navigation"),
    ("analysis.auto", "Analyze (configure options)", "Analysis"),
    ("reverse.auto_analyze", "Auto Analyze (run defaults now)", "Analysis"),
    ("decompile.full", "Full Decompile (Stage-1 C)", "Reverse"),
    ("decompile.quick", "Quick Decompile (Stage-0 preview)", "Reverse"),
    ("reverse.decomp.gpu", "GPU Decompile current function", "Reverse"),
    ("analysis.gpu_decompile", "GPU Decompile…", "Analysis"),
    ("gpu.batch", "Batch GPU Decompile all functions", "Analysis"),
    ("dbg.launch", "Launch", "Debug"),
    ("dbg.attach", "Attach", "Debug"),
    ("dbg.resume", "Resume", "Debug"),
    ("dbg.wait_stop", "Wait stop", "Debug"),
    ("dbg.refresh_debug", "Refresh debug", "Debug"),
    ("dbg.follow_pc", "Follow PC", "Debug"),
    ("net.refresh_connections", "Refresh connections", "Defend"),
    ("net.show_connections", "Show connections", "Defend"),
    ("net.show_capture", "Show capture & interfaces", "Defend"),
    ("net.show_alerts", "Show alerts", "Defend"),
    ("net.show_rules", "Show rules", "Defend"),
    ("net.show_dig", "Show dig", "Defend"),
    ("net.conn.decompile", "Decompile selected connection", "Defend"),
    ("help.about", "About", "Help"),
    ("help.log", "Show log", "Help"),
    ("help.contents", "Help", "Help"),
    ("chrome.gear.preferences", "Preferences", "Settings"),
    ("window.layouts", "Layouts", "Settings"),
    ("window.plugins", "Plugins", "Settings"),
];

impl Shell {
    pub(super) fn menu_titles(&mut self, ink: Ink, cx: &mut Context<Self>) -> Vec<gpui::AnyElement> {
        let open = self.menu_open.clone();
        let mut titles = Vec::new();
        for menu in crate::gpui_layout::MENUS {
            let name = menu.name;
            let on = open == name;
            let anchors = self.anchors.clone();
            titles.push(menu_title(
                name,
                on,
                ink,
                anchors,
                cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.conn_ctx_menu = None;
                    this.reverse_ctx_menu = None;
                    if this.menu_open == name {
                        this.menu_open.clear();
                    } else {
                        this.menu_open = name.to_string();
                    }
                    this.palette_open = false;
                    this.gear_open = false;
                    this.capture_line = false;
                    cx.notify();
                }),
            ));
        }
        titles
    }

    pub(super) fn menu_float(&mut self, ink: Ink, cx: &mut Context<Self>) -> Option<gpui::AnyElement> {
        let name = self.menu_open.clone();
        let menu = crate::gpui_layout::menu_named(&name)?;
        let drop = self.menu_dropdown(menu, ink, cx);
        self.float_at(&name, drop)
    }

    fn menu_dropdown(
        &mut self,
        menu: &'static crate::gpui_layout::Menu,
        ink: Ink,
        cx: &mut Context<Self>,
    ) -> gpui::AnyElement {
        let mut rows = Vec::new();
        for item in menu.items {
            if crate::gpui_layout::menu_separator_before(menu.name, item.id) {
                rows.push(
                    div()
                        .w_full()
                        .h(px(1.))
                        .my(px(4.))
                        .bg(rgb(ink.outline))
                        .into_any_element(),
                );
            }
            let (label, hint) = crate::gpui_layout::menu_label_parts(item.label);
            let id = item.id;
            rows.push(menu_row(
                id,
                label.to_string(),
                hint.map(str::to_string),
                ink,
                cx.listener(move |_this, _: &MouseUpEvent, window, cx| {
                    let id = id.to_string();
                    cx.defer_in(window, move |this, _, cx| {
                        this.menu_open.clear();
                        this.palette_open = false;
                        this.conn_ctx_menu = None;
                        this.run_menu(&id);
                        if this.quit_requested {
                            cx.quit();
                            return;
                        }
                        cx.notify();
                    });
                }),
            ));
        }
        div()
            .id("menu-drop")
            .flex()
            .flex_col()
            .w(px(280.))
            .max_h(px(520.))
            .py(px(4.))
            .overflow_y_scroll()
            .rounded(px(DESKTOP_RADIUS))
            .bg(rgb(ink.container))
            .border_1()
            .border_color(rgb(ink.outline))
            .shadow_md()
            .children(rows)
            .into_any_element()
    }

    pub(super) fn palette_view(&mut self, ink: Ink, cx: &mut Context<Self>) -> gpui::AnyElement {
        let mut rows = Vec::new();
        rows.push(self.line_input_row("palette-line", "Type to filter commands (Enter runs top match)…", ink, cx));
        let q = self.line.trim().to_ascii_lowercase();
        let mut matched = false;
        for (id, label, group) in COMMANDS {
            if !q.is_empty()
                && !label.to_ascii_lowercase().contains(&q)
                && !group.to_ascii_lowercase().contains(&q)
                && !id.to_ascii_lowercase().contains(&q)
            {
                continue;
            }
            matched = true;
            let id = *id;
            rows.push(button(
                SharedString::from(format!("cmd-{id}")),
                format!("{group} · {label}"),
                ink,
                false,
                cx.listener(move |_this, _: &MouseUpEvent, window, cx| {
                    let id = id.to_string();
                    cx.defer_in(window, move |this, _, cx| {
                        this.run_menu(&id);
                        if this.quit_requested {
                            cx.quit();
                            return;
                        }
                        cx.notify();
                    });
                }),
            ));
        }
        if !matched {
            rows.push(support("No matching commands.", ink));
        }
        scroll("palette-scroll", rows)
    }

    pub(super) fn run_first_palette_command(&mut self) {
        let q = self.line.trim().to_ascii_lowercase();
        if let Some((id, _, _)) = COMMANDS.iter().find(|(id, label, group)| {
            q.is_empty()
                || label.to_ascii_lowercase().contains(&q)
                || group.to_ascii_lowercase().contains(&q)
                || id.to_ascii_lowercase().contains(&q)
        }) {
            self.run_menu(id);
        }
    }

    pub(super) fn run_menu(&mut self, id: &str) {
        self.palette_open = false;
        self.conn_ctx_menu = None;
        self.reverse_ctx_menu = None;
        match id {
            "file.save_as" => self.save_analysis_as(),
            "file.export" => self.export_listing(),
            "file.print" => self.print_listing(),
            "file.load_pdb" => self.load_pdb(),
            "file.parse_c" => self.parse_c(),
            "file.new_project" => {
                self.new_project();
                self.workspace = Workspace::Project;
            }
            "file.open_project" => {
                self.open_project();
                self.workspace = Workspace::Project;
            }
            "file.import" => {
                self.import_file();
                self.workspace = Workspace::Project;
            }
            "file.load" | "file.open" => self.open_binary(),
            "file.add_to_program" => self.import_more(false),
            "file.batch_import" => self.import_more(true),
            "tools.diff" | "tools.compare" => self.diff_program(),
            "il2cpp-meta" => self.browse_metadata(),
            "unity-grid" | "unity-inv" | "pane.pane_unity_inventory" => self.unity_field_grid(),
            "il2cpp-touch" | "pane.pane_il2cpp_touch_map" => self.run_touch_map(),
            "install-scan" | "pane.pane_install_inventory" => self.run_install_scan(false),
            "fs-list" | "pane.pane_fs_browser" => self.run_install_scan(true),
            "listing.ctx.rename" | "listing.ctx.signature" => {
                if self.line.trim().is_empty() && self.program.is_some() {
                    self.tool = "rename".into();
                    self.workspace = Workspace::Search;
                    self.capture_line = true;
                    self.note("Enter new name or signature in the line box");
                } else {
                    self.act(id);
                }
            }
            other => self.act(other),
        }
    }

    fn save_analysis_as(&mut self) {
        self.begin_dialog("file.save_as", false, || {
            rfd::FileDialog::new().pick_folder().into_iter().collect()
        });
    }

    fn export_listing(&mut self) {
        self.begin_dialog("file.export", false, || {
            rfd::FileDialog::new()
                .set_title("Export listing")
                .set_file_name("ghidrust-listing.txt")
                .save_file()
                .into_iter()
                .collect()
        });
    }

    fn print_listing(&mut self) {
        self.act("file.print");
    }

    fn load_pdb(&mut self) {
        self.begin_dialog("file.load_pdb", false, || {
            rfd::FileDialog::new()
                .add_filter("PDB", &["pdb"])
                .pick_file()
                .into_iter()
                .collect()
        });
    }

    fn parse_c(&mut self) {
        self.begin_dialog("file.parse_c", false, || {
            rfd::FileDialog::new()
                .add_filter("C source", &["c", "h"])
                .pick_file()
                .into_iter()
                .collect()
        });
    }

    fn diff_program(&mut self) {
        self.begin_dialog("tools.diff", false, || {
            rfd::FileDialog::new().pick_file().into_iter().collect()
        });
    }

    pub(super) fn append_graph_canvas(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        if self.graph_boxes.is_empty() {
            return;
        }
        rows.push(super::section_head("Function graph canvas (click any block to jump)", ink));
        let edge_segments: Vec<((f32, f32), (f32, f32), u32)> = self
            .graph_edges
            .iter()
            .filter_map(|(from, to, kind)| {
                let (fx, fy, fw, fh, _) = self.graph_boxes.get(*from)?;
                let (tx, ty, tw, _, _) = self.graph_boxes.get(*to)?;
                let color = if kind.contains("true") || kind.contains("branch") {
                    ink.primary
                } else {
                    ink.variant
                };
                Some(((fx + fw * 0.5, fy + fh), (tx + tw * 0.5, *ty), color))
            })
            .collect();
        let edge_layer = gpui::canvas(
            |_, _, _| {},
            move |bounds, _, window, _| {
                let ox = f32::from(bounds.origin.x);
                let oy = f32::from(bounds.origin.y);
                for ((x1, y1), (x2, y2), color) in &edge_segments {
                    let p1 = gpui::point(px(ox + x1), px(oy + y1));
                    let p2 = gpui::point(px(ox + x2), px(oy + y2));
                    let mut line = gpui::PathBuilder::stroke(px(1.5));
                    line.move_to(p1);
                    line.line_to(p2);
                    if let Ok(path) = line.build() {
                        window.paint_path(path, rgb(*color));
                    }
                    let dx = x2 - x1;
                    let dy = y2 - y1;
                    let len = (dx * dx + dy * dy).sqrt().max(1.0);
                    let ux = dx / len;
                    let uy = dy / len;
                    let head = 6.0;
                    let wing = 3.5;
                    let ax = x2 - ux * head - uy * wing;
                    let ay = y2 - uy * head + ux * wing;
                    let bx = x2 - ux * head + uy * wing;
                    let by = y2 - uy * head - ux * wing;
                    let mut arrow = gpui::PathBuilder::stroke(px(1.5));
                    arrow.move_to(gpui::point(px(ox + ax), px(oy + ay)));
                    arrow.line_to(p2);
                    arrow.line_to(gpui::point(px(ox + bx), px(oy + by)));
                    if let Ok(path) = arrow.build() {
                        window.paint_path(path, rgb(*color));
                    }
                }
            },
        )
        .absolute()
        .inset_0()
        .into_any_element();
        let mut blocks = vec![edge_layer];
        for (i, (x, y, w, h, label)) in self.graph_boxes.clone().into_iter().enumerate() {
            let block_va = label
                .split_whitespace()
                .next()
                .and_then(crate::gpui_click::parse_va_any);
            blocks.push(
                gpui::div()
                    .id(SharedString::from(format!("gblock-{i}")))
                    .absolute()
                    .left(px(x))
                    .top(px(y))
                    .w(px(w))
                    .h(px(h))
                    .p(px(6.))
                    .rounded(px(DESKTOP_RADIUS))
                    .bg(gpui::rgb(ink.selected))
                    .hover(|s| s.bg(gpui::rgb(ink.primary)))
                    .text_color(gpui::rgb(ink.on_selected))
                    .text_size(px(11.))
                    .border_1()
                    .border_color(gpui::rgb(ink.outline_strong))
                    .cursor(gpui::CursorStyle::PointingHand)
                    .child(label)
                    .on_mouse_up(
                        MouseButton::Left,
                        cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                            if let Some(va) = block_va {
                                this.focus_listing(va, format!("Go to block {va:#x}"));
                                this.tool.clear();
                                this.workspace = Workspace::Reverse;
                                cx.notify();
                            }
                        }),
                    )
                    .into_any_element(),
            );
        }
        rows.push(
            gpui::div()
                .id("graph-canvas")
                .relative()
                .w(px(1000.))
                .h(px(640.))
                .overflow_scroll()
                .bg(gpui::rgb(ink.code))
                .border_b_1()
                .border_color(gpui::rgb(ink.outline))
                .children(blocks)
                .into_any_element(),
        );
        rows.push(super::section_head("Edges", ink));
        if self.graph_edges.is_empty() {
            rows.push(text_line("No edges", ink));
        }
        for (from, to, kind) in &self.graph_edges {
            rows.push(text_line(format!("{from} → {to} {kind}"), ink));
        }
    }

    pub(super) fn append_recipe(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        rows.push(super::section_head("Decrypt & Recipe", ink));
        rows.push(text_line(
            format!(
                "Key: {}  ·  IV: {}  ·  Nonce: {}  ·  Mode: {}",
                if self.decrypt.key_hex.is_empty() { "—" } else { &self.decrypt.key_hex },
                if self.decrypt.iv_hex.is_empty() { "—" } else { &self.decrypt.iv_hex },
                if self.decrypt.nonce_hex.is_empty() { "—" } else { &self.decrypt.nonce_hex },
                self.decrypt.mode
            ),
            ink,
        ));
        rows.push(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(6.))
                .px(px(12.))
                .py(px(6.))
                .child(super::frame::compact_action(
                    "dec-key",
                    "Set key",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("dec-key");
                        cx.notify();
                    }),
                ))
                .child(super::frame::compact_action(
                    "dec-iv",
                    "Set IV",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("dec-iv");
                        cx.notify();
                    }),
                ))
                .child(super::frame::compact_action(
                    "dec-nonce",
                    "Set nonce",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("dec-nonce");
                        cx.notify();
                    }),
                ))
                .child(super::frame::compact_action(
                    "dec-mode",
                    format!("Mode: {}", self.decrypt.mode),
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("dec-mode");
                        cx.notify();
                    }),
                ))
                .into_any_element(),
        );
        let mut presets = Vec::new();
        for preset in ["xor_key", "rc4", "aes_cbc", "des", "chacha"] {
            presets.push(super::frame::compact_action(
                SharedString::from(format!("preset-{preset}")),
                preset,
                ink,
                false,
                cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.bake_cipher(preset);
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
                .py(px(4.))
                .children(presets)
                .into_any_element(),
        );
        rows.push(text_line(
            format!(
                "Recipe: {}",
                if self.recipe.is_empty() {
                    "(empty)".into()
                } else {
                    self.recipe.join(" → ")
                }
            ),
            ink,
        ));
        let mut ops = Vec::new();
        for op in ["reverse", "gunzip", "inflate", "utf16le"] {
            ops.push(super::frame::compact_action(
                SharedString::from(format!("op-{op}")),
                format!("+{op}"),
                ink,
                false,
                cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.act(&format!("op-{op}"));
                    cx.notify();
                }),
            ));
        }
        ops.push(super::frame::compact_action(
            "recipe-line",
            "Add line as op",
            ink,
            false,
            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                this.act("recipe-line");
                cx.notify();
            }),
        ));
        ops.push(super::frame::compact_action(
            "recipe-clear",
            "Clear recipe",
            ink,
            false,
            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                this.act("recipe-clear");
                cx.notify();
            }),
        ));
        ops.push(super::frame::filled_compact(
            "recipe-bake",
            "Bake",
            ink,
            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                this.bake_recipe();
                cx.notify();
            }),
        ));
        rows.push(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(6.))
                .px(px(12.))
                .py(px(6.))
                .children(ops)
                .into_any_element(),
        );
    }

    fn bake_cipher(&mut self, preset: &str) {
        self.act(&format!("preset-{preset}"));
    }

    fn bake_recipe(&mut self) {
        self.act("recipe-bake");
    }

    pub(super) fn append_specialty_more(
        &mut self,
        rows: &mut Vec<gpui::AnyElement>,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        rows.push(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(6.))
                .px(px(12.))
                .py(px(6.))
                .child(super::frame::compact_action(
                    "il2cpp-meta",
                    "IL2CPP metadata…",
                    ink,
                    false,
                    cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                        cx.defer_in(window, |this, _, cx| {
                            this.browse_metadata();
                            cx.notify();
                        });
                    }),
                ))
                .child(super::frame::compact_action(
                    "unity-grid",
                    "Unity fields…",
                    ink,
                    false,
                    cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                        cx.defer_in(window, |this, _, cx| {
                            this.unity_field_grid();
                            cx.notify();
                        });
                    }),
                ))
                .into_any_element(),
        );
        rows.push(super::section_head("Built-in Scripts", ink));
        let q = self.line.to_ascii_lowercase();
        for script in builtin_catalog() {
            if !q.is_empty()
                && !script.name.to_ascii_lowercase().contains(&q)
                && !script.category.to_ascii_lowercase().contains(&q)
            {
                continue;
            }
            let name = script.name.clone();
            rows.push(button(
                SharedString::from(format!("script-{name}")),
                format!("Run {} ({})", script.name, script.category),
                ink,
                false,
                cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    let out = run_catalog_tool(&name);
                    this.hits = out.lines().take(40).map(|l| l.to_string()).collect();
                    this.note(format!("Script {name}"));
                    cx.notify();
                }),
            ));
        }
    }

    pub(super) fn browse_metadata(&mut self) {
        self.begin_dialog("il2cpp-meta", false, || {
            rfd::FileDialog::new().pick_file().into_iter().collect()
        });
    }

    pub(super) fn unity_field_grid(&mut self) {
        self.begin_dialog("unity-grid", false, || {
            rfd::FileDialog::new().pick_folder().into_iter().collect()
        });
    }

    pub(super) fn select_term_row(&mut self, row: usize) {
        let status = crate::gpui_click::select_terminal_row(self.grok.as_mut(), row);
        self.note(status);
    }

    pub(super) fn copy_terminal(&mut self, cx: &mut Context<Self>) {
        let text = self.grok.as_ref().and_then(|s| s.selection_text());
        let status = crate::gpui_click::terminal_copy_text(text.as_deref());
        if let Some(text) = text {
            cx.write_to_clipboard(gpui::ClipboardItem::new_string(text));
            if let Some(session) = &mut self.grok {
                session.clear_selection();
            }
        }
        self.note(status);
    }
}

fn menu_title(
    name: &'static str,
    on: bool,
    ink: Ink,
    anchors: std::rc::Rc<std::cell::RefCell<std::collections::HashMap<String, f32>>>,
    on_up: impl Fn(&MouseUpEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> gpui::AnyElement {
    let fg = if on { ink.on_selected } else { ink.on_surface };
    let mut item = div()
        .id(SharedString::from(format!("menutitle-{name}")))
        .relative()
        .flex()
        .flex_none()
        .items_center()
        .h(px(28.))
        .px(px(8.))
        .rounded(px(6.))
        .cursor(gpui::CursorStyle::PointingHand)
        .text_color(rgb(fg))
        .text_size(px(DESKTOP_MENU))
        .whitespace_nowrap()
        .child(name)
        .child(super::anchor_probe(name, &anchors))
        .on_mouse_up(MouseButton::Left, on_up);
    if on {
        item = item.bg(rgb(ink.selected));
    } else {
        item = item.hover(|style| style.bg(rgb(ink.hover)));
    }
    item.into_any_element()
}

fn menu_row(
    id: &'static str,
    label: String,
    hint: Option<String>,
    ink: Ink,
    on_up: impl Fn(&MouseUpEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> gpui::AnyElement {
    let mut row = div()
        .id(SharedString::from(format!("menuitem-{id}")))
        .flex()
        .items_center()
        .justify_between()
        .h(px(DESKTOP_MENU_ROW_H))
        .w_full()
        .px(px(12.))
        .cursor(gpui::CursorStyle::PointingHand)
        .text_size(px(crate::gpui_layout::DESKTOP_BODY))
        .text_color(rgb(ink.on_surface))
        .hover(|style| style.bg(rgb(ink.hover)))
        .child(label);
    if let Some(hint) = hint {
        row = row.child(
            div()
                .text_size(px(12.))
                .text_color(rgb(ink.status_ink))
                .child(hint),
        );
    }
    row.on_mouse_up(MouseButton::Left, on_up).into_any_element()
}
