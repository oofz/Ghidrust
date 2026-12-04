//! CodeBrowser frame: start card, project tree, listing | decompiler, docks.
//!
//! Each click calls the same `act` / dialog path the rest of the shell uses.
//! File dialogs stay on `begin_dialog`, off the GPUI click stack.

use super::{
    button, mono_line, scroll, section_head, support, text_line, tracked_label, Ink,
    ReverseContextMenu, Shell,
};
use crate::debugger::DebuggerPane;
use crate::decomp_tokens::{self, TokenKind};
use crate::gpui_icons::{self as marks, Glyph};
use crate::gpui_layout::{
    self, Body, DESKTOP_BAR_H, DESKTOP_BODY, DESKTOP_CARD_RADIUS, DESKTOP_CODE, DESKTOP_DIALOG_W,
    DESKTOP_INSET, DESKTOP_LABEL, DESKTOP_MENU, DESKTOP_MENU_ROW_H, DESKTOP_RADIUS, DESKTOP_SPACE,
    DESKTOP_TWO_LINE,
};
use crate::gpui_panes::{
    active_function_info, format_byte_size, function_nav_rows, section_nav_rows, DecompEngine,
};
use crate::network::{self, NetworkPane};
use crate::tray::{self, flyout_actions};
use gpui::{
    div, prelude::*, px, rgb, AnyElement, Context, FontWeight, KeyDownEvent, MouseButton,
    MouseUpEvent, SharedString, Window,
};

impl Shell {
    pub(super) fn paint_body(
        &mut self,
        kind: Body,
        ink: Ink,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        match kind {
            Body::Start => self.start_card(ink, cx),
            Body::ProjectFiles => self.project_browser(ink, cx),
            Body::CodeBrowser => self.codebrowser(ink, window, cx),
            Body::Defend => self.defend_host(ink, cx),
            Body::Debug => self.debug_host(ink, cx),
            Body::Agent => self.bottom_dock(ink, true, window, cx),
            Body::Settings => self.settings_page(ink, cx),
            Body::Palette => self.palette_view(ink, cx),
            Body::Tool => {
                let frame = gpui_layout::frame(kind, self.program.is_some(), self.bottom_focus);
                self.dock_frame(frame, ink, window, cx)
            }
        }
    }

    fn start_card(&mut self, ink: Ink, cx: &mut Context<Self>) -> AnyElement {
        let mut rows = Vec::new();
        let theme_label = if self.dark { "Light" } else { "Dark" };
        let header = div()
            .flex()
            .items_center()
            .justify_between()
            .gap(px(12.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(12.))
                    .child(
                        div()
                            .flex()
                            .flex_none()
                            .items_center()
                            .justify_center()
                            .w(px(40.))
                            .h(px(40.))
                            .rounded(px(10.))
                            .bg(rgb(ink.selected))
                            .child(marks::glyph_sized(Glyph::Hex, 22., ink.primary)),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .child(
                                div()
                                    .text_size(px(20.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(ink.on_surface))
                                    .child("Ghidrust"),
                            )
                            .child(
                                div()
                                    .text_size(px(DESKTOP_BODY))
                                    .text_color(rgb(ink.variant))
                                    .child("Open a project to reverse engineer."),
                            ),
                    ),
            )
            .child(outlined_pill(
                "start-appearance",
                theme_label,
                ink,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.act("start-appearance");
                    cx.notify();
                }),
            ))
            .into_any_element();
        rows.push(header);
        rows.push(
            div()
                .flex()
                .items_center()
                .gap(px(12.))
                .pt(px(4.))
                .child(filled_pill(
                    "start-open",
                    "Open project",
                    ink,
                    cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                        cx.defer_in(window, |this, _, cx| {
                            this.open_project();
                            cx.notify();
                        });
                    }),
                ))
                .child(outlined_pill(
                    "start-create",
                    "Create project",
                    ink,
                    cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                        cx.defer_in(window, |this, _, cx| {
                            this.new_project();
                            cx.notify();
                        });
                    }),
                ))
                .into_any_element(),
        );
        rows.push(
            div()
                .flex()
                .flex_col()
                .pt(px(8.))
                .gap(px(4.))
                .child(section_head("Recent", ink))
                .children(if self.recent.is_empty() {
                    vec![support("No recent projects.", ink)]
                } else {
                    let recent = self.recent.clone();
                    recent
                        .into_iter()
                        .enumerate()
                        .map(|(i, path)| {
                            let (name, full) = gpui_layout::recent_row(&path);
                            let open = path.clone();
                            list_row(
                                SharedString::from(format!("recent-{i}")),
                                name,
                                full,
                                ink,
                                cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                                    this.open_project_at(std::path::PathBuf::from(open.clone()));
                                    cx.notify();
                                }),
                            )
                        })
                        .collect()
                })
                .into_any_element(),
        );
        div()
            .flex()
            .flex_1()
            .size_full()
            .items_center()
            .justify_center()
            .bg(rgb(ink.surface))
            .p(px(DESKTOP_INSET))
            .child(
                div()
                    .id("start-card")
                    .flex()
                    .flex_col()
                    .w(px(DESKTOP_DIALOG_W))
                    .max_h(px(640.))
                    .p(px(28.))
                    .gap(px(16.))
                    .rounded(px(DESKTOP_CARD_RADIUS))
                    .bg(rgb(ink.container))
                    .border_1()
                    .border_color(rgb(ink.outline))
                    .shadow_md()
                    .overflow_y_scroll()
                    .children(rows),
            )
            .into_any_element()
    }

    fn project_browser(&mut self, ink: Ink, cx: &mut Context<Self>) -> AnyElement {
        let files: Vec<(String, String, String, String, bool, bool)> = self
            .project
            .as_ref()
            .map(|project| {
                project
                    .tree_rows()
                    .files
                    .into_iter()
                    .map(|row| {
                        let full_path = project.root.join(&row.imported_rel);
                        let size_str = std::fs::metadata(&full_path)
                            .map(|m| format_byte_size(m.len()))
                            .unwrap_or_else(|_| "binary".into());
                        (
                            row.id.clone(),
                            row.display_name.clone(),
                            row.status_label().to_string(),
                            format!("{} · {size_str}", row.imported_rel),
                            row.active,
                            row.has_saved_analysis,
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut dock = vec![section_head("Project", ink)];
        if let Some(project) = &self.project {
            dock.push(text_line(project.meta.name.clone(), ink));
        }
        dock.push(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(6.))
                .px(px(6.))
                .py(px(6.))
                .child(filled_compact(
                    "proj-import",
                    "Import binary…",
                    ink,
                    cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                        cx.defer_in(window, |this, _, cx| {
                            this.import_file();
                            cx.notify();
                        });
                    }),
                ))
                .child(compact_action(
                    "proj-open-bin",
                    "Open binary…",
                    ink,
                    false,
                    cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                        cx.defer_in(window, |this, _, cx| {
                            this.open_binary();
                            cx.notify();
                        });
                    }),
                ))
                .into_any_element(),
        );
        if files.is_empty() {
            dock.push(support("No files in this project.", ink));
        }
        for (id, name, status, _sub, active, _) in &files {
            let open_id = id.clone();
            dock.push(list_row_active(
                SharedString::from(format!("file-{id}")),
                name.clone(),
                status.clone(),
                *active,
                ink,
                cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.load_tree_file(open_id.clone());
                    cx.notify();
                }),
            ));
        }
        let has_prog = self.program.is_some();
        let center = if has_prog {
            format!(
                "Loaded {} ({}). Open Reverse to inspect disassembly & decompiler, or run Auto Analyze.",
                self.program
                    .as_ref()
                    .map(|p| p.name.as_str())
                    .unwrap_or("program"),
                if self.analyzed {
                    "Analyzed"
                } else {
                    "Not analyzed yet"
                }
            )
        } else if !files.is_empty() {
            "Select an imported binary below to open it in Reverse and run Auto Analysis.".into()
        } else {
            "Import a PE/ELF/Mach-O binary into this project or open a standalone binary.".into()
        };
        let mut center_actions = vec![
            filled_compact(
                "proj-center-import",
                "Import binary…",
                ink,
                cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                    cx.defer_in(window, |this, _, cx| {
                        this.import_file();
                        cx.notify();
                    });
                }),
            ),
            compact_action(
                "proj-center-open-proj",
                "Open project…",
                ink,
                false,
                cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                    cx.defer_in(window, |this, _, cx| {
                        this.open_project();
                        cx.notify();
                    });
                }),
            ),
            compact_action(
                "proj-center-new-proj",
                "New project…",
                ink,
                false,
                cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                    cx.defer_in(window, |this, _, cx| {
                        this.new_project();
                        cx.notify();
                    });
                }),
            ),
        ];
        if has_prog {
            center_actions.push(filled_compact(
                "proj-open-reverse",
                "Open in Reverse",
                ink,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.act("rail-Reverse");
                    cx.notify();
                }),
            ));
            center_actions.push(compact_action(
                "proj-analyze",
                "Auto Analyze",
                ink,
                false,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.act("reverse.auto_analyze");
                    cx.notify();
                }),
            ));
        }
        let mut center_cards: Vec<AnyElement> = Vec::new();
        if !files.is_empty() {
            center_cards.push(section_head(
                &format!("Imported Binaries ({})", files.len()),
                ink,
            ));
            for (i, (id, name, status, detail, _active, analyzed)) in files.into_iter().enumerate() {
                let id_a = id.clone();
                let id_b = id.clone();
                let id_c = id;
                center_cards.push(
                    div()
                        .id(SharedString::from(format!("proj-bin-card-{i}")))
                        .flex()
                        .flex_col()
                        .gap(px(10.))
                        .mx(px(12.))
                        .my(px(4.))
                        .p(px(12.))
                        .rounded(px(DESKTOP_RADIUS))
                        .bg(rgb(ink.surface))
                        .border_1()
                        .border_color(rgb(ink.outline))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap(px(8.))
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap(px(2.))
                                        .overflow_hidden()
                                        .child(
                                            div()
                                                .text_size(px(DESKTOP_BODY))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(rgb(ink.on_surface))
                                                .child(name),
                                        )
                                        .child(
                                            div()
                                                .font_family("Consolas")
                                                .text_size(px(DESKTOP_LABEL))
                                                .text_color(rgb(ink.variant))
                                                .child(detail),
                                        ),
                                )
                                .child(status_badge(
                                    status,
                                    if analyzed { ink.ok_bg } else { ink.warn_bg },
                                    if analyzed { ink.ok } else { ink.warn },
                                    analyzed,
                                )),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .gap(px(8.))
                                .child(filled_compact(
                                    SharedString::from(format!("proj-open-configure-{i}")),
                                    "Configure & Analyze…",
                                    ink,
                                    cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                                        this.act_line("reverse.open_and_configure", id_a.clone());
                                        cx.notify();
                                    }),
                                ))
                                .child(compact_action(
                                    SharedString::from(format!("proj-open-gpu-{i}")),
                                    "Open & GPU Decompile",
                                    ink,
                                    false,
                                    cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                                        this.act_line("reverse.open_and_gpu_decompile", id_b.clone());
                                        cx.notify();
                                    }),
                                ))
                                .child(compact_action(
                                    SharedString::from(format!("proj-open-rev-{i}")),
                                    "Open in Reverse",
                                    ink,
                                    false,
                                    cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                                        this.act_line("reverse.open_file", id_c.clone());
                                        cx.notify();
                                    }),
                                )),
                        )
                        .into_any_element(),
                );
            }
        }
        div()
            .flex()
            .flex_1()
            .size_full()
            .overflow_hidden()
            .child(dock_column("project-files", 280., dock, ink))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .h_full()
                    .bg(rgb(ink.container))
                    .child(section_head("Project Workspace", ink))
                    .child(support(center, ink))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap(px(8.))
                            .px(px(12.))
                            .py(px(8.))
                            .children(center_actions),
                    )
                    .child(scroll("project-binaries-scroll", center_cards)),
            )
            .into_any_element()
    }

    fn codebrowser(&mut self, ink: Ink, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        if self.program.is_none() {
            return self.reverse_empty_state(ink, cx);
        }
        self.ensure_reverse_cache();
        let header = self.reverse_status_header(ink, cx);
        let frame = gpui_layout::frame(Body::CodeBrowser, true, self.bottom_focus);
        let body = self.dock_frame(frame, ink, window, cx);
        div()
            .flex()
            .flex_col()
            .flex_1()
            .size_full()
            .overflow_hidden()
            .child(header)
            .child(body)
            .into_any_element()
    }

    fn reverse_empty_state(&mut self, ink: Ink, cx: &mut Context<Self>) -> AnyElement {
        let project_files: Vec<(String, String, String, bool)> = self
            .project
            .as_ref()
            .map(|project| {
                project
                    .tree_rows()
                    .files
                    .into_iter()
                    .map(|row| {
                        let full = project.root.join(&row.imported_rel);
                        let sz = std::fs::metadata(&full)
                            .map(|m| format_byte_size(m.len()))
                            .unwrap_or_else(|_| "file".into());
                        (
                            row.id,
                            row.display_name,
                            format!("{} · {sz}", row.imported_rel),
                            row.has_saved_analysis,
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let has_project = self.project.is_some();
        let project_name = self
            .project
            .as_ref()
            .map(|p| p.meta.name.clone())
            .unwrap_or_default();

        let mut rows: Vec<AnyElement> = Vec::new();
        if let Some(load) = self.load_job.as_ref() {
            let secs = load.started_at.elapsed().as_secs_f32();
            let lbl = load.label.clone();
            let mode_txt = match load.post_action {
                crate::gpui_jobs::PostLoadAction::AutoAnalyze => {
                    "Loading binary and preparing Auto Analysis in background…"
                }
                crate::gpui_jobs::PostLoadAction::OpenAnalyzeDialog => {
                    "Loading binary and opening analyzer configuration…"
                }
                crate::gpui_jobs::PostLoadAction::GpuBatchDecompile => {
                    "Loading binary and starting GPU Batch Decompile…"
                }
                crate::gpui_jobs::PostLoadAction::None => {
                    "Parsing headers, sections, and entry point in background…"
                }
            };
            rows.push(
                div()
                    .id("rev-loading-card")
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(12.))
                    .p(px(12.))
                    .rounded(px(DESKTOP_RADIUS))
                    .bg(rgb(ink.selected))
                    .border_1()
                    .border_color(rgb(ink.primary))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(3.))
                            .overflow_hidden()
                            .child(
                                div()
                                    .text_size(px(DESKTOP_BODY))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(ink.on_selected))
                                    .child(format!("Loading {lbl}… ({secs:.1}s)")),
                            )
                            .child(
                                div()
                                    .text_size(px(DESKTOP_LABEL))
                                    .text_color(rgb(ink.on_selected))
                                    .child(mode_txt),
                            ),
                    )
                    .child(compact_action(
                        "rev-cancel-load",
                        "Cancel",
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
        rows.push(
            div()
                .flex()
                .items_center()
                .gap(px(12.))
                .child(
                    div()
                        .flex()
                        .flex_none()
                        .items_center()
                        .justify_center()
                        .w(px(40.))
                        .h(px(40.))
                        .rounded(px(10.))
                        .bg(rgb(ink.selected))
                        .child(marks::glyph_sized(Glyph::Chip, 22., ink.primary)),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .child(
                            div()
                                .text_size(px(20.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(ink.on_surface))
                                .child("Reverse Workspace"),
                        )
                        .child(
                            div()
                                .text_size(px(DESKTOP_BODY))
                                .text_color(rgb(ink.variant))
                                .child(if !project_files.is_empty() {
                                    format!(
                                        "Choose an imported binary from project \"{project_name}\" to disassemble and decompile."
                                    )
                                } else {
                                    "Import or open a PE, ELF, or Mach-O binary to start disassembling and decompiling.".into()
                                }),
                        ),
                )
                .into_any_element(),
        );

        if !project_files.is_empty() {
            rows.push(section_head(
                &format!("Project Binaries ({})", project_files.len()),
                ink,
            ));
            for (i, (id, name, detail, analyzed)) in project_files.into_iter().enumerate() {
                let id_configure = id.clone();
                let id_gpu = id.clone();
                let id_open = id;
                rows.push(
                    div()
                        .id(SharedString::from(format!("rev-empty-bin-{i}")))
                        .flex()
                        .flex_col()
                        .gap(px(10.))
                        .p(px(12.))
                        .rounded(px(DESKTOP_RADIUS))
                        .bg(rgb(ink.surface))
                        .border_1()
                        .border_color(rgb(ink.outline))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap(px(8.))
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap(px(3.))
                                        .overflow_hidden()
                                        .child(
                                            div()
                                                .text_size(px(DESKTOP_BODY))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(rgb(ink.on_surface))
                                                .child(name),
                                        )
                                        .child(
                                            div()
                                                .font_family("Consolas")
                                                .text_size(px(DESKTOP_LABEL))
                                                .text_color(rgb(ink.variant))
                                                .child(detail),
                                        ),
                                )
                                .child(status_badge(
                                    if analyzed { "Analyzed" } else { "Not analyzed" },
                                    if analyzed { ink.ok_bg } else { ink.warn_bg },
                                    if analyzed { ink.ok } else { ink.warn },
                                    analyzed,
                                )),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .gap(px(8.))
                                .child(filled_compact(
                                    SharedString::from(format!("rev-open-configure-{i}")),
                                    "Configure & Analyze…",
                                    ink,
                                    cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                                        this.act_line(
                                            "reverse.open_and_configure",
                                            id_configure.clone(),
                                        );
                                        cx.notify();
                                    }),
                                ))
                                .child(compact_action(
                                    SharedString::from(format!("rev-open-gpu-{i}")),
                                    "Open & GPU Decompile",
                                    ink,
                                    false,
                                    cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                                        this.act_line(
                                            "reverse.open_and_gpu_decompile",
                                            id_gpu.clone(),
                                        );
                                        cx.notify();
                                    }),
                                ))
                                .child(compact_action(
                                    SharedString::from(format!("rev-open-only-{i}")),
                                    "Open in Reverse",
                                    ink,
                                    false,
                                    cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                                        this.act_line("reverse.open_file", id_open.clone());
                                        cx.notify();
                                    }),
                                )),
                        )
                        .into_any_element(),
                );
            }
            rows.push(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(px(10.))
                    .pt(px(6.))
                    .child(compact_action(
                        "rev-empty-import",
                        "Import binary…",
                        ink,
                        false,
                        cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                            cx.defer_in(window, |this, _, cx| {
                                this.import_file();
                                cx.notify();
                            });
                        }),
                    ))
                    .child(compact_action(
                        "rev-empty-open-bin",
                        "Open binary…",
                        ink,
                        false,
                        cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                            cx.defer_in(window, |this, _, cx| {
                                this.open_binary();
                                cx.notify();
                            });
                        }),
                    ))
                    .into_any_element(),
            );
        } else if has_project {
            rows.push(support(
                format!("Project \"{project_name}\" has no imported binaries yet."),
                ink,
            ));
            rows.push(
                div()
                    .flex()
                    .items_center()
                    .gap(px(12.))
                    .pt(px(4.))
                    .child(filled_pill(
                        "rev-empty-import-primary",
                        "Import binary…",
                        ink,
                        cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                            cx.defer_in(window, |this, _, cx| {
                                this.import_file();
                                cx.notify();
                            });
                        }),
                    ))
                    .child(outlined_pill(
                        "rev-empty-open-bin-sec",
                        "Open binary…",
                        ink,
                        cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                            cx.defer_in(window, |this, _, cx| {
                                this.open_binary();
                                cx.notify();
                            });
                        }),
                    ))
                    .into_any_element(),
            );
        } else {
            rows.push(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(px(12.))
                    .pt(px(4.))
                    .child(filled_pill(
                        "rev-empty-open-bin-primary",
                        "Open binary…",
                        ink,
                        cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                            cx.defer_in(window, |this, _, cx| {
                                this.open_binary();
                                cx.notify();
                            });
                        }),
                    ))
                    .child(outlined_pill(
                        "rev-empty-open-proj",
                        "Open project…",
                        ink,
                        cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                            cx.defer_in(window, |this, _, cx| {
                                this.open_project();
                                cx.notify();
                            });
                        }),
                    ))
                    .child(outlined_pill(
                        "rev-empty-create-proj",
                        "Create project…",
                        ink,
                        cx.listener(|_this, _: &MouseUpEvent, window, cx| {
                            cx.defer_in(window, |this, _, cx| {
                                this.new_project();
                                cx.notify();
                            });
                        }),
                    ))
                    .into_any_element(),
            );
        }

        div()
            .flex()
            .flex_1()
            .size_full()
            .items_center()
            .justify_center()
            .bg(rgb(ink.surface))
            .p(px(DESKTOP_INSET))
            .child(
                div()
                    .id("reverse-empty-card")
                    .flex()
                    .flex_col()
                    .w(px(640.))
                    .max_h(px(620.))
                    .p(px(28.))
                    .gap(px(12.))
                    .rounded(px(DESKTOP_CARD_RADIUS))
                    .bg(rgb(ink.container))
                    .border_1()
                    .border_color(rgb(ink.outline))
                    .shadow_md()
                    .overflow_y_scroll()
                    .children(rows),
            )
            .into_any_element()
    }

    fn reverse_status_header(&mut self, ink: Ink, cx: &mut Context<Self>) -> AnyElement {
        let Some(prog) = self.program.as_ref() else {
            return div().into_any_element();
        };
        let prog_name = prog.name.clone();
        let entry_va = prog.entry.unwrap_or(prog.image_base);
        let active_va = self.listing_va.or(prog.entry).unwrap_or(prog.image_base);
        let (_, active_fn_name, active_sec) = active_function_info(prog, active_va);
        let stats = self
            .cached_reverse_stats
            .clone()
            .unwrap_or_else(|| crate::gpui_panes::quick_reverse_stats(prog, 0));
        let loading = self
            .load_job
            .as_ref()
            .map(|j| (j.label.clone(), j.started_at.elapsed().as_secs_f32()));
        let analyzing = self.analysis_fraction();
        let gpu_batch = self.gpu_batch_job.as_ref().map(|j| {
            (
                j.snapshot.progress_label(),
                j.snapshot.fraction(),
                j.snapshot.cancelling,
            )
        });
        let is_analyzed = self.analyzed;
        let can_back = self.nav.can_back();
        let can_fwd = self.nav.can_forward();

        // Row 1: Program Identity + Explicit Analysis State + Primary CTA
        let mut status_row = div()
            .flex()
            .items_center()
            .w_full()
            .min_h(px(44.))
            .px(px(12.))
            .py(px(6.))
            .gap(px(10.))
            .bg(rgb(ink.container))
            .border_b_1()
            .border_color(rgb(ink.outline))
            .child(
                div()
                    .flex()
                    .flex_none()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        div()
                            .text_size(px(DESKTOP_BODY))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(ink.on_surface))
                            .whitespace_nowrap()
                            .child(prog_name),
                    )
                    .child(
                        div()
                            .px(px(7.))
                            .py(px(2.))
                            .rounded(px(5.))
                            .bg(rgb(ink.high))
                            .border_1()
                            .border_color(rgb(ink.outline))
                            .text_size(px(11.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(rgb(ink.variant))
                            .whitespace_nowrap()
                            .child(stats.arch_chip.clone()),
                    )
                    .child(
                        div()
                            .font_family("Consolas")
                            .text_size(px(DESKTOP_LABEL))
                            .text_color(rgb(ink.variant))
                            .whitespace_nowrap()
                            .child(format!(
                                "Entry {entry_va:#x} · {} sec · {}",
                                stats.section_count,
                                format_byte_size(stats.total_bytes)
                            )),
                    ),
            )
            .child(div().w(px(1.)).h(px(20.)).flex_none().bg(rgb(ink.outline)));

        if let Some((load_label, load_secs)) = loading {
            status_row = status_row
                .child(status_badge("Loading…", ink.selected, ink.on_selected, false))
                .child(
                    div()
                        .flex_1()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_size(px(DESKTOP_LABEL))
                        .text_color(rgb(ink.on_surface))
                        .child(format!(
                            "Loading {load_label} in background… · {load_secs:.1}s"
                        )),
                )
                .child(compact_action(
                    "rev-hdr-cancel-load",
                    "Cancel",
                    ink,
                    false,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        if let Some(job) = this.load_job.take() {
                            job.request_cancel();
                            this.note("Load cancelled");
                        }
                        cx.notify();
                    }),
                ));
        } else if let Some((stage_label, frac, cancelling)) = analyzing {
            let fill_w = (frac.clamp(0.0, 1.0) * 140.0).max(10.0);
            let badge_bg = if cancelling { ink.warn_bg } else { ink.selected };
            let badge_fg = if cancelling { ink.warn } else { ink.on_selected };
            let badge_txt = if cancelling {
                "Cancelling…"
            } else {
                "Analyzing…"
            };
            status_row = status_row
                .child(status_badge(badge_txt, badge_bg, badge_fg, false))
                .child(
                    div()
                        .flex_1()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_size(px(DESKTOP_LABEL))
                        .text_color(rgb(ink.on_surface))
                        .child(stage_label),
                )
                .child(
                    div()
                        .flex()
                        .flex_none()
                        .items_center()
                        .gap(px(8.))
                        .child(
                            div()
                                .w(px(140.))
                                .h(px(7.))
                                .rounded_full()
                                .bg(rgb(ink.outline))
                                .overflow_hidden()
                                .child(
                                    div()
                                        .w(px(fill_w))
                                        .h(px(7.))
                                        .rounded_full()
                                        .bg(rgb(if cancelling { ink.warn } else { ink.primary })),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(DESKTOP_LABEL))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(rgb(if cancelling { ink.warn } else { ink.primary }))
                                .child(format!("{:.0}%", frac * 100.0)),
                        )
                        .child(compact_action(
                            "rev-cancel-analysis",
                            if cancelling { "Cancelling…" } else { "Cancel" },
                            ink,
                            cancelling,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("reverse.cancel_analysis");
                                cx.notify();
                            }),
                        )),
                );
        } else if let Some((batch_label, frac, cancelling)) = gpu_batch {
            let fill_w = (frac.clamp(0.0, 1.0) * 140.0).max(10.0);
            let badge_bg = if cancelling { ink.warn_bg } else { ink.selected };
            let badge_fg = if cancelling { ink.warn } else { ink.on_selected };
            let badge_txt = if cancelling {
                "Cancelling…"
            } else {
                "GPU Batch…"
            };
            status_row = status_row
                .child(status_badge(badge_txt, badge_bg, badge_fg, false))
                .child(
                    div()
                        .flex_1()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_size(px(DESKTOP_LABEL))
                        .text_color(rgb(ink.on_surface))
                        .child(batch_label),
                )
                .child(
                    div()
                        .flex()
                        .flex_none()
                        .items_center()
                        .gap(px(8.))
                        .child(
                            div()
                                .w(px(140.))
                                .h(px(7.))
                                .rounded_full()
                                .bg(rgb(ink.outline))
                                .overflow_hidden()
                                .child(
                                    div()
                                        .w(px(fill_w))
                                        .h(px(7.))
                                        .rounded_full()
                                        .bg(rgb(if cancelling { ink.warn } else { ink.primary })),
                                ),
                        )
                        .child(compact_action(
                            "rev-open-gpu-panel",
                            "View",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("analysis.gpu_decompile");
                                cx.notify();
                            }),
                        ))
                        .child(compact_action(
                            "rev-cancel-gpu-batch",
                            if cancelling { "Cancelling…" } else { "Cancel" },
                            ink,
                            cancelling,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("gpu.batch.cancel");
                                cx.notify();
                            }),
                        )),
                );
        } else if is_analyzed {
            status_row = status_row
                .child(status_badge("Analyzed", ink.ok_bg, ink.ok, true))
                .child(
                    div()
                        .flex_1()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_size(px(DESKTOP_LABEL))
                        .text_color(rgb(ink.on_surface))
                        .child(stats.counts_summary()),
                )
                .child(
                    div()
                        .flex()
                        .flex_none()
                        .items_center()
                        .gap(px(6.))
                        .child(compact_action(
                            "rev-reanalyze",
                            "Re-analyze",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("reverse.reanalyze");
                                cx.notify();
                            }),
                        ))
                        .child(compact_action(
                            "rev-analyze-opts",
                            "Options…",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("analysis.auto");
                                cx.notify();
                            }),
                        )),
                );
        } else {
            status_row = status_row
                .child(status_badge("Not analyzed", ink.warn_bg, ink.warn, false))
                .child(
                    div()
                        .flex_1()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_size(px(DESKTOP_LABEL))
                        .text_color(rgb(ink.variant))
                        .child("Choose analyzers & GPU options, run Quick Auto Analyze, or open GPU Decompile."),
                )
                .child(
                    div()
                        .flex()
                        .flex_none()
                        .items_center()
                        .gap(px(6.))
                        .child(
                            div()
                                .id("rev-choose-analyzers")
                                .flex()
                                .flex_none()
                                .items_center()
                                .justify_center()
                                .gap(px(6.))
                                .h(px(28.))
                                .px(px(14.))
                                .rounded_full()
                                .cursor(gpui::CursorStyle::PointingHand)
                                .bg(rgb(ink.primary))
                                .hover(|s| s.bg(rgb(ink.primary_hover)))
                                .text_color(rgb(ink.on_primary))
                                .text_size(px(DESKTOP_MENU))
                                .font_weight(FontWeight::MEDIUM)
                                .whitespace_nowrap()
                                .child(marks::glyph_sized(Glyph::Play, 13., ink.on_primary))
                                .child("Choose Analyzers…")
                                .on_mouse_up(
                                    MouseButton::Left,
                                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                        this.act("analysis.auto");
                                        cx.notify();
                                    }),
                                ),
                        )
                        .child(compact_action(
                            "rev-auto-analyze",
                            "Quick Auto Analyze",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("reverse.auto_analyze");
                                cx.notify();
                            }),
                        ))
                        .child(compact_action(
                            "rev-gpu-decompile",
                            "GPU Decompile…",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("analysis.gpu_decompile");
                                cx.notify();
                            }),
                        )),
                );
        }

        // Row 2: Compact Quick Action Toolbar
        let cursor_ctx = match active_sec {
            Some(sec) => format!("{active_fn_name} · {sec} · {active_va:#x}"),
            None => format!("{active_fn_name} · {active_va:#x}"),
        };
        let toolbar_row = div()
            .flex()
            .items_center()
            .w_full()
            .h(px(36.))
            .px(px(12.))
            .gap(px(6.))
            .bg(rgb(ink.low))
            .border_b_1()
            .border_color(rgb(ink.outline))
            .child(toolbar_btn(
                "tb-back",
                "Back",
                can_back,
                ink,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.act("nav.back");
                    cx.notify();
                }),
            ))
            .child(toolbar_btn(
                "tb-fwd",
                "Forward",
                can_fwd,
                ink,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.act("nav.forward");
                    cx.notify();
                }),
            ))
            .child(toolbar_btn(
                "tb-entry",
                "Entry",
                true,
                ink,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.act("nav.entry");
                    cx.notify();
                }),
            ))
            .child(toolbar_btn(
                "tb-goto",
                "Go to… (G)",
                true,
                ink,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.act("nav.address");
                    cx.notify();
                }),
            ))
            .child(div().w(px(1.)).h(px(18.)).mx(px(2.)).bg(rgb(ink.outline)))
            .child(toolbar_btn(
                "tb-graph",
                "Graph",
                true,
                ink,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.act("graph.fn");
                    cx.notify();
                }),
            ))
            .child(toolbar_btn(
                "tb-xrefs",
                "Xrefs",
                true,
                ink,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.act("search.direct_refs");
                    cx.notify();
                }),
            ))
            .child(toolbar_btn(
                "tb-rename",
                "Rename (L)",
                true,
                ink,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.run_menu("listing.ctx.rename");
                    cx.notify();
                }),
            ))
            .child(toolbar_btn(
                "tb-bookmark",
                "Bookmark",
                true,
                ink,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.act("chrome.nav.bookmark");
                    cx.notify();
                }),
            ))
            .child(div().flex_1())
            .child(
                div()
                    .font_family("Consolas")
                    .text_size(px(11.))
                    .text_color(rgb(ink.variant))
                    .whitespace_nowrap()
                    .child(cursor_ctx),
            );

        div()
            .flex()
            .flex_col()
            .flex_none()
            .w_full()
            .child(status_row)
            .child(toolbar_row)
            .into_any_element()
    }

    fn dock_frame(
        &mut self,
        frame: gpui_layout::Frame,
        ink: Ink,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let mut top = Vec::new();
        if frame.trees {
            top.push(self.tree_dock(ink, cx));
        }
        if frame.listing_split {
            top.push(self.listing_split(ink, cx));
        } else if frame.inspector {
            top.push(self.tool_view(ink, cx));
        }
        let top_row = div()
            .flex()
            .flex_1()
            .w_full()
            .min_h(px(0.))
            .overflow_hidden()
            .children(top);
        if !frame.bottom {
            return div()
                .flex()
                .flex_col()
                .flex_1()
                .size_full()
                .overflow_hidden()
                .child(top_row)
                .into_any_element();
        }
        let dock = self.bottom_dock(ink, frame.bottom_expanded, window, cx);
        if frame.bottom_expanded && !frame.listing_split && !frame.inspector && !frame.trees {
            return dock;
        }
        div()
            .flex()
            .flex_col()
            .flex_1()
            .size_full()
            .overflow_hidden()
            .child(top_row)
            .child(dock)
            .into_any_element()
    }

    fn tree_dock(&mut self, ink: Ink, cx: &mut Context<Self>) -> AnyElement {
        self.ensure_reverse_cache();
        let tab = match self.left_tab.as_str() {
            "strings" => "strings",
            "imports" => "imports",
            "sections" | "program" => "sections",
            _ => "functions",
        };
        let tabs = div()
            .flex()
            .items_center()
            .h(px(DESKTOP_BAR_H))
            .px(px(6.))
            .gap(px(3.))
            .bg(rgb(ink.container))
            .border_b_1()
            .border_color(rgb(ink.outline))
            .child(self.nav_tab("nav-tab-fn", "Functions", tab == "functions", "functions", ink, cx))
            .child(self.nav_tab("nav-tab-str", "Strings", tab == "strings", "strings", ink, cx))
            .child(self.nav_tab("nav-tab-imp", "Imports", tab == "imports", "imports", ink, cx))
            .child(self.nav_tab("nav-tab-sec", "Sections", tab == "sections", "sections", ink, cx));

        let placeholder = match tab {
            "strings" => "Filter strings…",
            "imports" => "Filter imports…",
            "sections" => "Filter sections…",
            _ => "Filter functions…",
        };
        let filter_val = self.nav_filter.clone();
        let filter_focused = self.capture_line
            && self.workspace == super::Workspace::Reverse
            && self.tool.is_empty()
            && !self.palette_open
            && self.dialog.is_none();
        let filter_shown = if filter_val.is_empty() {
            if filter_focused {
                format!("{placeholder}|")
            } else {
                placeholder.to_string()
            }
        } else if filter_focused {
            format!("{filter_val}|")
        } else {
            filter_val.clone()
        };
        let mut filter_bar = div()
            .flex()
            .items_center()
            .gap(px(4.))
            .px(px(8.))
            .py(px(6.))
            .bg(rgb(ink.low))
            .border_b_1()
            .border_color(rgb(ink.outline))
            .child(
                div()
                    .id("rev-nav-filter")
                    .flex()
                    .flex_1()
                    .items_center()
                    .gap(px(6.))
                    .h(px(28.))
                    .px(px(8.))
                    .rounded(px(6.))
                    .bg(rgb(ink.surface))
                    .border_1()
                    .border_color(rgb(if filter_focused { ink.primary } else { ink.outline_strong }))
                    .cursor(gpui::CursorStyle::IBeam)
                    .overflow_hidden()
                    .child(marks::glyph_sized(Glyph::Search, 13., ink.variant))
                    .child(
                        div()
                            .flex_1()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_size(px(DESKTOP_LABEL))
                            .text_color(rgb(if filter_val.is_empty() {
                                ink.variant
                            } else {
                                ink.on_surface
                            }))
                            .child(filter_shown),
                    )
                    .on_mouse_up(
                        MouseButton::Left,
                        cx.listener(|this, _: &MouseUpEvent, window, cx| {
                            this.capture_line = true;
                            this.line = this.nav_filter.clone();
                            this.focus.focus(window);
                            cx.notify();
                        }),
                    ),
            );
        if !filter_val.is_empty() {
            filter_bar = filter_bar.child(
                div()
                    .id("rev-nav-filter-clear")
                    .flex()
                    .flex_none()
                    .items_center()
                    .justify_center()
                    .w(px(24.))
                    .h(px(24.))
                    .rounded(px(6.))
                    .cursor(gpui::CursorStyle::PointingHand)
                    .hover(|s| s.bg(rgb(ink.hover)))
                    .child(marks::glyph_sized(Glyph::Close, 13., ink.variant))
                    .on_mouse_up(
                        MouseButton::Left,
                        cx.listener(|this, _: &MouseUpEvent, _, cx| {
                            this.act("reverse.nav_filter_clear");
                            cx.notify();
                        }),
                    ),
            );
        }

        let mut rows = Vec::new();
        if self.program.is_some() {
            match tab {
                "functions" => self.push_function_nav_rows(&mut rows, &filter_val, ink, cx),
                "strings" => self.push_string_nav_rows(&mut rows, &filter_val, ink, cx),
                "imports" => self.push_import_nav_rows(&mut rows, &filter_val, ink, cx),
                _ => self.push_section_nav_rows(&mut rows, &filter_val, ink, cx),
            }
        } else {
            rows.push(support("No program open.", ink));
        }

        div()
            .flex()
            .flex_col()
            .flex_none()
            .w(px(284.))
            .h_full()
            .overflow_hidden()
            .border_r_1()
            .border_color(rgb(ink.outline))
            .bg(rgb(ink.container))
            .child(tabs)
            .child(filter_bar)
            .child(scroll(
                match tab {
                    "strings" => "nav-strings-scroll",
                    "imports" => "nav-imports-scroll",
                    "sections" => "nav-sections-scroll",
                    _ => "nav-functions-scroll",
                },
                rows,
            ))
            .into_any_element()
    }

    fn nav_tab(
        &mut self,
        id: &'static str,
        label: &'static str,
        on: bool,
        which: &'static str,
        ink: Ink,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let act_id = match which {
            "strings" => "reverse.tab.strings",
            "imports" => "reverse.tab.imports",
            "sections" => "reverse.tab.sections",
            _ => "reverse.tab.functions",
        };
        let mut item = div()
            .id(id)
            .flex()
            .flex_1()
            .items_center()
            .justify_center()
            .h(px(28.))
            .px(px(4.))
            .rounded(px(6.))
            .cursor(gpui::CursorStyle::PointingHand)
            .text_size(px(DESKTOP_LABEL))
            .font_weight(if on { FontWeight::SEMIBOLD } else { FontWeight::NORMAL })
            .text_color(rgb(if on { ink.on_selected } else { ink.variant }))
            .whitespace_nowrap()
            .child(label)
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.act(act_id);
                    cx.notify();
                }),
            );
        if on {
            item = item.bg(rgb(ink.selected));
        } else {
            item = item.hover(|style| style.bg(rgb(ink.hover)));
        }
        item.into_any_element()
    }

    fn push_function_nav_rows(
        &mut self,
        rows: &mut Vec<AnyElement>,
        filter: &str,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        let Some(prog) = self.program.as_ref() else {
            return;
        };
        let active_entry = self
            .listing_va
            .or(prog.entry)
            .map(|va| crate::menu_actions::decompile_entry_for_va(prog, va));
        let funcs = function_nav_rows(prog, &self.decompiled_cache, filter);
        rows.push(section_head(&format!("Functions ({})", funcs.len()), ink));
        if funcs.is_empty() {
            rows.push(support(
                if filter.is_empty() {
                    "No functions discovered yet."
                } else {
                    "No matching functions."
                },
                ink,
            ));
        }
        for (i, func) in funcs.into_iter().take(200).enumerate() {
            let va = func.va;
            let fn_name = func.name.clone();
            let hot = active_entry == Some(va) || self.listing_va == Some(va);
            let fg = if hot { ink.on_selected } else { ink.on_surface };
            let sub_fg = if hot { ink.on_selected } else { ink.variant };
            let meta = if func.size > 0 {
                format!("{va:#x} · {}", format_byte_size(func.size))
            } else if func.is_entry {
                format!("{va:#x} · entry point")
            } else {
                format!("{va:#x}")
            };
            let mut badges = div().flex().flex_none().items_center().gap(px(4.));
            if func.is_entry {
                badges = badges.child(micro_badge(
                    "ENTRY",
                    if hot { ink.surface } else { ink.selected },
                    if hot { ink.primary } else { ink.on_selected },
                    false,
                ));
            }
            if func.is_decompiled {
                let tag = func.engine.unwrap_or(DecompEngine::Stage1).short_tag();
                badges = badges.child(micro_badge(
                    tag,
                    if hot { ink.surface } else { ink.ok_bg },
                    ink.ok,
                    true,
                ));
            }
            let ctx_name = fn_name.clone();
            let mut row = div()
                .id(SharedString::from(format!("fn-row-{i}-{va:x}")))
                .flex()
                .flex_col()
                .justify_center()
                .w_full()
                .h(px(42.))
                .px(px(10.))
                .border_b_1()
                .border_color(rgb(ink.outline))
                .cursor(gpui::CursorStyle::PointingHand)
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(6.))
                        .child(
                            div()
                                .flex_1()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_size(px(DESKTOP_MENU))
                                .font_weight(if hot {
                                    FontWeight::SEMIBOLD
                                } else {
                                    FontWeight::MEDIUM
                                })
                                .text_color(rgb(fg))
                                .child(fn_name),
                        )
                        .child(badges),
                )
                .child(
                    div()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .font_family("Consolas")
                        .text_size(px(11.))
                        .text_color(rgb(sub_fg))
                        .child(meta),
                )
                .on_mouse_up(
                    MouseButton::Left,
                    cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                        this.reverse_ctx_menu = None;
                        this.act(&format!("fn-go-{i}-{va:x}"));
                        this.tool.clear();
                        cx.notify();
                    }),
                )
                .on_mouse_down(
                    MouseButton::Right,
                    cx.listener(move |this, ev: &gpui::MouseDownEvent, _, cx| {
                        cx.stop_propagation();
                        this.menu_open.clear();
                        this.gear_open = false;
                        this.conn_ctx_menu = None;
                        this.reverse_ctx_menu = Some(ReverseContextMenu {
                            x: f32::from(ev.position.x),
                            y: f32::from(ev.position.y),
                            va,
                            fn_entry: va,
                            fn_name: ctx_name.clone(),
                            insn_text: None,
                        });
                        cx.notify();
                    }),
                );
            if hot {
                row = row.bg(rgb(ink.selected));
            } else {
                row = row.hover(|s| s.bg(rgb(ink.hover)));
            }
            rows.push(row.into_any_element());
        }

        if let Some(job) = self.analysis_job.as_ref() {
            let snap = &job.snapshot;
            let step = (snap.current_stage_index + 1).min(snap.total_stages.max(1));
            let total = snap.total_stages.max(1);
            let cur = snap.current_analyzer.clone();
            let secs = snap.elapsed_secs();
            let cancelling = snap.cancelling;
            rows.push(
                div()
                    .id("nav-fn-analyzing-hint")
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .m(px(10.))
                    .p(px(10.))
                    .rounded(px(DESKTOP_RADIUS))
                    .bg(rgb(if cancelling { ink.warn_bg } else { ink.selected }))
                    .border_1()
                    .border_color(rgb(if cancelling { ink.warn } else { ink.primary }))
                    .child(
                        div()
                            .text_size(px(DESKTOP_LABEL))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(if cancelling {
                                ink.warn
                            } else {
                                ink.on_selected
                            }))
                            .child(if cancelling {
                                format!("Cancelling analysis… ({secs:.1}s)")
                            } else {
                                format!("Analyzing in background ({step}/{total} · {secs:.1}s)")
                            }),
                    )
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(rgb(if cancelling {
                                ink.on_surface
                            } else {
                                ink.on_selected
                            }))
                            .child(format!(
                                "{cur} — Listing & tabs remain interactive."
                            )),
                    )
                    .child(compact_action(
                        "nav-hint-cancel",
                        if cancelling { "Cancelling…" } else { "Cancel analysis" },
                        ink,
                        cancelling,
                        cx.listener(|this, _: &MouseUpEvent, _, cx| {
                            this.act("reverse.cancel_analysis");
                            cx.notify();
                        }),
                    ))
                    .into_any_element(),
            );
        } else if !self.analyzed {
            rows.push(
                div()
                    .id("nav-fn-unanalyzed-hint")
                    .flex()
                    .flex_col()
                    .gap(px(8.))
                    .m(px(10.))
                    .p(px(10.))
                    .rounded(px(DESKTOP_RADIUS))
                    .bg(rgb(ink.warn_bg))
                    .border_1()
                    .border_color(rgb(ink.warn))
                    .child(
                        div()
                            .text_size(px(DESKTOP_LABEL))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(rgb(ink.on_surface))
                            .child("Not analyzed yet — only the entry point is listed."),
                    )
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(rgb(ink.variant))
                            .child("Click Auto Analyze above to discover all functions, strings, and xrefs."),
                    )
                    .child(filled_compact(
                        "nav-hint-analyze",
                        "Auto Analyze",
                        ink,
                        cx.listener(|this, _: &MouseUpEvent, _, cx| {
                            this.act("reverse.auto_analyze");
                            cx.notify();
                        }),
                    ))
                    .into_any_element(),
            );
        }
    }

    fn push_string_nav_rows(
        &mut self,
        rows: &mut Vec<AnyElement>,
        filter: &str,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        let q = filter.trim().to_ascii_lowercase();
        let filtered: Vec<crate::gpui_panes::StringNavRow> = self
            .cached_nav_strings
            .iter()
            .filter(|s| {
                q.is_empty()
                    || s.value.to_ascii_lowercase().contains(&q)
                    || format!("{:#x}", s.va).contains(&q)
            })
            .cloned()
            .collect();
        rows.push(section_head(&format!("Strings ({})", filtered.len()), ink));
        if filtered.is_empty() {
            let scanning_strings = self
                .cache_job
                .as_ref()
                .map(|j| j.want_reverse)
                .unwrap_or(false);
            rows.push(support(
                if scanning_strings && q.is_empty() {
                    "Scanning strings in background…"
                } else if q.is_empty() {
                    "No printable strings found."
                } else {
                    "No strings match filter."
                },
                ink,
            ));
            if q.is_empty() && !self.analyzed {
                rows.push(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap(px(6.))
                        .px(px(10.))
                        .py(px(6.))
                        .child(filled_compact(
                            "nav-str-extract",
                            "Extract Strings",
                            ink,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("reverse.extract_strings");
                                cx.notify();
                            }),
                        ))
                        .child(compact_action(
                            "nav-str-analyze",
                            "Auto Analyze",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("reverse.auto_analyze");
                                cx.notify();
                            }),
                        ))
                        .into_any_element(),
                );
            }
            return;
        }
        for (i, item) in filtered.into_iter().take(180).enumerate() {
            let va = item.va;
            let hot = self.listing_va == Some(va);
            let fg = if hot { ink.on_selected } else { ink.on_surface };
            let sub_fg = if hot { ink.on_selected } else { ink.variant };
            let mut row = div()
                .id(SharedString::from(format!("str-row-{i}-{va:x}")))
                .flex()
                .flex_col()
                .justify_center()
                .w_full()
                .h(px(40.))
                .px(px(10.))
                .border_b_1()
                .border_color(rgb(ink.outline))
                .cursor(gpui::CursorStyle::PointingHand)
                .child(
                    div()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_size(px(DESKTOP_LABEL))
                        .text_color(rgb(fg))
                        .child(format!("\"{}\"", item.value)),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.))
                        .font_family("Consolas")
                        .text_size(px(11.))
                        .text_color(rgb(sub_fg))
                        .child(format!("{va:#x} · {}", item.encoding)),
                )
                .on_mouse_up(
                    MouseButton::Left,
                    cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                        this.act(&format!("str-go-{i}-{va:x}"));
                        this.tool.clear();
                        cx.notify();
                    }),
                );
            if hot {
                row = row.bg(rgb(ink.selected));
            } else {
                row = row.hover(|s| s.bg(rgb(ink.hover)));
            }
            rows.push(row.into_any_element());
        }
    }

    fn push_import_nav_rows(
        &mut self,
        rows: &mut Vec<AnyElement>,
        filter: &str,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        let q = filter.trim().to_ascii_lowercase();
        let filtered: Vec<crate::gpui_panes::ImportNavRow> = self
            .cached_nav_imports
            .iter()
            .filter(|item| {
                q.is_empty()
                    || item.symbol.to_ascii_lowercase().contains(&q)
                    || item.library.to_ascii_lowercase().contains(&q)
                    || format!("{:#x}", item.va).contains(&q)
            })
            .cloned()
            .collect();
        rows.push(section_head(&format!("Imports ({})", filtered.len()), ink));
        if filtered.is_empty() {
            rows.push(support(
                if q.is_empty() {
                    "No imported APIs in this binary."
                } else {
                    "No imports match filter."
                },
                ink,
            ));
            if q.is_empty() && !self.analyzed {
                rows.push(
                    div()
                        .px(px(10.))
                        .py(px(6.))
                        .child(filled_compact(
                            "nav-imp-analyze",
                            "Auto Analyze",
                            ink,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("reverse.auto_analyze");
                                cx.notify();
                            }),
                        ))
                        .into_any_element(),
                );
            }
            return;
        }
        for (i, item) in filtered.into_iter().take(180).enumerate() {
            let va = item.va;
            let hot = self.listing_va == Some(va);
            let fg = if hot { ink.on_selected } else { ink.on_surface };
            let sub_fg = if hot { ink.on_selected } else { ink.variant };
            let subtitle = if item.library.is_empty() {
                format!("{va:#x}")
            } else {
                format!("{} · {va:#x}", item.library)
            };
            let mut row = div()
                .id(SharedString::from(format!("imp-row-{i}-{va:x}")))
                .flex()
                .flex_col()
                .justify_center()
                .w_full()
                .h(px(40.))
                .px(px(10.))
                .border_b_1()
                .border_color(rgb(ink.outline))
                .cursor(gpui::CursorStyle::PointingHand)
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(6.))
                        .child(
                            div()
                                .flex_1()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_size(px(DESKTOP_MENU))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(rgb(fg))
                                .child(item.symbol),
                        )
                        .when(item.is_export, |el| {
                            el.child(micro_badge("EXP", ink.selected, ink.on_selected, false))
                        }),
                )
                .child(
                    div()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .font_family("Consolas")
                        .text_size(px(11.))
                        .text_color(rgb(sub_fg))
                        .child(subtitle),
                )
                .on_mouse_up(
                    MouseButton::Left,
                    cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                        this.act(&format!("imp-go-{i}-{va:x}"));
                        this.tool.clear();
                        cx.notify();
                    }),
                );
            if hot {
                row = row.bg(rgb(ink.selected));
            } else {
                row = row.hover(|s| s.bg(rgb(ink.hover)));
            }
            rows.push(row.into_any_element());
        }
    }

    fn push_section_nav_rows(
        &mut self,
        rows: &mut Vec<AnyElement>,
        filter: &str,
        ink: Ink,
        cx: &mut Context<Self>,
    ) {
        let Some(prog) = self.program.as_ref() else {
            return;
        };
        let sections = section_nav_rows(prog, filter);
        rows.push(section_head(&format!("Sections ({})", sections.len()), ink));
        if sections.is_empty() {
            rows.push(support(
                if filter.is_empty() {
                    "No mapped sections."
                } else {
                    "No sections match filter."
                },
                ink,
            ));
            return;
        }
        for (i, sec) in sections.into_iter().enumerate() {
            let va = sec.va;
            let hot = self
                .listing_va
                .map(|cur| cur >= sec.va && cur < sec.va.saturating_add(sec.size))
                .unwrap_or(false);
            let fg = if hot { ink.on_selected } else { ink.on_surface };
            let sub_fg = if hot { ink.on_selected } else { ink.variant };
            let perm_bg = if hot {
                ink.surface
            } else if sec.perms.contains('x') {
                ink.selected
            } else {
                ink.high
            };
            let perm_fg = if sec.perms.contains('x') {
                ink.primary
            } else {
                ink.variant
            };
            let mut row = div()
                .id(SharedString::from(format!("sec-row-{i}-{va:x}")))
                .flex()
                .flex_col()
                .justify_center()
                .w_full()
                .h(px(46.))
                .px(px(10.))
                .border_b_1()
                .border_color(rgb(ink.outline))
                .cursor(gpui::CursorStyle::PointingHand)
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(6.))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(6.))
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .child(
                                    div()
                                        .font_family("Consolas")
                                        .text_size(px(DESKTOP_MENU))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgb(fg))
                                        .child(sec.name),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(rgb(sub_fg))
                                        .child(sec.role),
                                ),
                        )
                        .child(micro_badge(&sec.perms, perm_bg, perm_fg, false)),
                )
                .child(
                    div()
                        .font_family("Consolas")
                        .text_size(px(11.))
                        .text_color(rgb(sub_fg))
                        .child(format!("{va:#x} · {}", sec.size_label)),
                )
                .on_mouse_up(
                    MouseButton::Left,
                    cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                        this.act(&format!("sec-go-{i}-{va:x}"));
                        this.tool.clear();
                        cx.notify();
                    }),
                );
            if hot {
                row = row.bg(rgb(ink.selected));
            } else {
                row = row.hover(|s| s.bg(rgb(ink.hover)));
            }
            rows.push(row.into_any_element());
        }
    }

    fn listing_split(&mut self, ink: Ink, cx: &mut Context<Self>) -> AnyElement {
        let snapshot = self.program.as_ref().map(|prog| {
            let va = self.listing_va.or(prog.entry).unwrap_or(prog.image_base);
            let (fn_entry, fn_name, sec_name) = active_function_info(prog, va);
            let listing = self.listing_insns(prog, va);
            let xref_n = ghidrust_core::xrefs_to(prog, fn_entry, Some(&listing)).len();
            (prog.name.clone(), va, fn_entry, fn_name, sec_name, xref_n, listing)
        });
        let mut listing_rows = vec![div()
            .flex()
            .items_center()
            .h(px(DESKTOP_BAR_H))
            .px(px(12.))
            .gap(px(8.))
            .bg(rgb(ink.container))
            .border_b_1()
            .border_color(rgb(ink.outline))
            .child(head_cell("Address", 92., ink))
            .child(head_cell("Bytes", 124., ink))
            .child(head_cell("Mnemonic", 76., ink))
            .child(head_cell("Operands", 0., ink))
            .into_any_element()];

        let active_va_for_sync = snapshot.as_ref().map(|s| s.1);
        let active_fn_header = snapshot
            .as_ref()
            .map(|(_, _, fn_entry, fn_name, _, _, _)| (fn_name.clone(), *fn_entry));

        if let Some((_prog_name, va, fn_entry, fn_name, sec_name, xref_n, listing)) = snapshot {
            let sub_label = match sec_name {
                Some(sec) => format!("{fn_name} · {sec} · {va:#x}"),
                None => format!("{fn_name} · {va:#x}"),
            };
            listing_rows.push(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .h(px(30.))
                    .px(px(12.))
                    .bg(rgb(ink.low))
                    .border_b_1()
                    .border_color(rgb(ink.outline))
                    .child(
                        div()
                            .font_family("Consolas")
                            .text_size(px(DESKTOP_LABEL))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(rgb(ink.on_surface))
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .child(sub_label),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_none()
                            .items_center()
                            .gap(px(6.))
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(rgb(ink.variant))
                                    .child(format!(
                                        "{xref_n} xref{}",
                                        if xref_n == 1 { "" } else { "s" }
                                    )),
                            ),
                    )
                    .into_any_element(),
            );
            if listing.is_empty() {
                listing_rows.push(support("No instructions at this address.", ink));
            }
            for (i, insn) in listing.into_iter().enumerate() {
                let addr = insn.address;
                let hot = self.listing_va == Some(addr) || self.selection.contains(i);
                let bytes = insn
                    .bytes
                    .iter()
                    .take(6)
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                let insn_copy = insn.text();
                let ctx_fn = fn_name.clone();
                let mut line = div()
                    .id(SharedString::from(format!("l{i}")))
                    .flex()
                    .items_center()
                    .h(px(28.))
                    .w_full()
                    .px(px(12.))
                    .gap(px(8.))
                    .cursor(gpui::CursorStyle::PointingHand)
                    .text_color(rgb(if hot { ink.on_selected } else { ink.on_surface }))
                    .font_family("Consolas")
                    .text_size(px(DESKTOP_CODE))
                    .child(col(format!("{addr:08x}"), 92., ink, false))
                    .child(col(bytes, 124., ink, false))
                    .child(col(insn.mnemonic.clone(), 76., ink, false))
                    .child(col(insn.operands.clone(), 0., ink, false))
                    .on_mouse_up(
                        MouseButton::Left,
                        cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                            this.reverse_ctx_menu = None;
                            this.act(&format!("ptree-go-{i}-{addr:x}"));
                            this.tool.clear();
                            cx.notify();
                        }),
                    )
                    .on_mouse_down(
                        MouseButton::Right,
                        cx.listener(move |this, ev: &gpui::MouseDownEvent, _, cx| {
                            cx.stop_propagation();
                            this.menu_open.clear();
                            this.gear_open = false;
                            this.conn_ctx_menu = None;
                            this.listing_va = Some(addr);
                            this.reverse_ctx_menu = Some(ReverseContextMenu {
                                x: f32::from(ev.position.x),
                                y: f32::from(ev.position.y),
                                va: addr,
                                fn_entry,
                                fn_name: ctx_fn.clone(),
                                insn_text: Some(insn_copy.clone()),
                            });
                            cx.notify();
                        }),
                    );
                if hot {
                    line = line.bg(rgb(ink.selected));
                } else {
                    line = line.hover(|style| style.bg(rgb(ink.hover)));
                }
                listing_rows.push(line.into_any_element());
            }
        } else {
            listing_rows.push(support("No program open.", ink));
        }

        // Decompiler pane with explicit status badge, engine selector, metrics & syntax tinting
        let rec = self.decomp_record.clone();
        let decomp_busy = self.decomp_job.as_ref().map(|j| {
            (
                j.fn_name.clone(),
                j.entry_va,
                j.engine,
                j.started_at.elapsed().as_secs_f32(),
            )
        });
        let decomp_src = rec
            .as_ref()
            .map(|r| r.pseudo_c.clone())
            .or_else(|| self.decomp.clone());
        let active_engine = decomp_busy
            .as_ref()
            .map(|(_, _, eng, _)| *eng)
            .or_else(|| rec.as_ref().map(|r| r.engine))
            .unwrap_or(self.decomp_engine);

        let fn_title = match (&decomp_busy, &rec, &active_fn_header) {
            (Some((name, entry, _, _)), _, _) => format!("{name} ({entry:#x})"),
            (None, Some(r), _) => format!("{} ({:#x})", r.fn_name, r.entry_va),
            (None, None, Some((name, entry))) => format!("{name} ({entry:#x})"),
            (None, None, None) => String::new(),
        };
        let badge_el = if let Some((_, _, eng, _)) = &decomp_busy {
            let lbl = match eng {
                DecompEngine::Stage1 => "Decompiling · Full C…",
                DecompEngine::Stage0 => "Decompiling · Quick…",
                DecompEngine::Gpu => "Decompiling · GPU…",
            };
            status_badge(lbl, ink.selected, ink.on_selected, false)
        } else {
            match rec.as_ref() {
                Some(r) if r.engine == DecompEngine::Stage1 => {
                    status_badge(r.badge_label(), ink.ok_bg, ink.ok, true)
                }
                Some(r) if r.engine == DecompEngine::Gpu => {
                    status_badge(r.badge_label(), ink.ok_bg, ink.ok, true)
                }
                Some(r) if r.engine == DecompEngine::Stage0 => {
                    status_badge(r.badge_label(), ink.selected, ink.on_selected, false)
                }
                _ => status_badge("Not decompiled", ink.high, ink.variant, false),
            }
        };
        let metrics_text = if let Some((name, entry, _, secs)) = &decomp_busy {
            format!("Decompiling {name} ({entry:#x}) in background… · {secs:.1}s")
        } else {
            rec.as_ref()
                .map(|r| r.metrics_summary())
                .unwrap_or_else(|| "Run Decompile to generate structured C.".into())
        };

        let primary_cta = match rec.as_ref().map(|r| r.engine) {
            None => filled_compact(
                "decomp-primary",
                "Decompile function",
                ink,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.act("decompile.full");
                    cx.notify();
                }),
            ),
            Some(DecompEngine::Stage0) => filled_compact(
                "decomp-upgrade-full",
                "Full Decompile",
                ink,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.act("decompile.full");
                    cx.notify();
                }),
            ),
            Some(DecompEngine::Stage1 | DecompEngine::Gpu) => compact_action(
                "decompile",
                "Re-decompile",
                ink,
                false,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.act("decompile.refresh");
                    cx.notify();
                }),
            ),
        };

        let mut right = vec![
            // Top bar: Decompiler · fn_name (0x...) + Explicit Decompile Status Badge
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.))
                .h(px(DESKTOP_BAR_H))
                .px(px(12.))
                .bg(rgb(ink.container))
                .border_b_1()
                .border_color(rgb(ink.outline))
                .child(
                    div()
                        .flex()
                        .flex_1()
                        .items_center()
                        .gap(px(8.))
                        .overflow_hidden()
                        .child(tracked_label("Decompiler", ink))
                        .when(!fn_title.is_empty(), |el| {
                            el.child(
                                div()
                                    .font_family("Consolas")
                                    .text_size(px(DESKTOP_LABEL))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(rgb(ink.on_surface))
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .child(fn_title),
                            )
                        }),
                )
                .child(badge_el)
                .into_any_element(),
            // Sub-bar: metrics + stage selector (Full C | Quick | GPU) + CTA
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.))
                .h(px(30.))
                .px(px(12.))
                .bg(rgb(ink.low))
                .border_b_1()
                .border_color(rgb(ink.outline))
                .child(
                    div()
                        .flex_1()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_size(px(11.))
                        .text_color(rgb(ink.variant))
                        .child(metrics_text),
                )
                .child(
                    div()
                        .flex()
                        .flex_none()
                        .items_center()
                        .gap(px(4.))
                        .child(stage_chip(
                            "stage-full",
                            "Full C",
                            rec.is_some() && active_engine == DecompEngine::Stage1,
                            ink,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("decompile.full");
                                cx.notify();
                            }),
                        ))
                        .child(stage_chip(
                            "stage-quick",
                            "Quick",
                            rec.is_some() && active_engine == DecompEngine::Stage0,
                            ink,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("decompile.quick");
                                cx.notify();
                            }),
                        ))
                        .child(stage_chip(
                            "stage-gpu",
                            "GPU",
                            rec.is_some() && active_engine == DecompEngine::Gpu,
                            ink,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("reverse.decomp.gpu");
                                cx.notify();
                            }),
                        ))
                        .child(compact_action(
                            "stage-gpu-batch",
                            "Batch all functions (GPU)",
                            ink,
                            self.gpu_batch_job.is_some(),
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("analysis.gpu_decompile");
                                cx.notify();
                            }),
                        ))
                        .child(div().w(px(4.)))
                        .child(primary_cta),
                )
                .into_any_element(),
        ];

        if let Some(src) = decomp_src {
            let trimmed = src.trim_end_matches('\n');
            let tokenized = decomp_tokens::tokenize(trimmed);
            let sync_line = active_va_for_sync.and_then(|va| decomp_tokens::line_for_va(&tokenized, va));
            for line in tokenized.iter().take(400) {
                let hot = sync_line == Some(line.line);
                right.push(decomp_line(line, hot, ink));
            }
        } else {
            right.push(
                div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap(px(10.))
                    .p(px(28.))
                    .child(
                        div()
                            .text_size(px(DESKTOP_BODY))
                            .text_color(rgb(ink.variant))
                            .child("This function has not been decompiled yet."),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .justify_center()
                            .gap(px(8.))
                            .child(filled_compact(
                                "decomp-empty-cta",
                                "Decompile function",
                                ink,
                                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                    this.act("decompile.full");
                                    cx.notify();
                                }),
                            ))
                            .child(compact_action(
                                "decomp-empty-gpu",
                                "GPU Decompile",
                                ink,
                                false,
                                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                    this.act("reverse.decomp.gpu");
                                    cx.notify();
                                }),
                            )),
                    )
                    .into_any_element(),
            );
        }
        div()
            .flex()
            .flex_1()
            .h_full()
            .min_w(px(0.))
            .overflow_hidden()
            .child(
                div()
                    .id("listing")
                    .flex()
                    .flex_col()
                    .flex_1()
                    .h_full()
                    .min_w(px(0.))
                    .overflow_y_scroll()
                    .bg(rgb(ink.code))
                    .border_r_1()
                    .border_color(rgb(ink.outline))
                    .children(listing_rows),
            )
            .child(
                div()
                    .id("decompiler")
                    .flex()
                    .flex_col()
                    .flex_1()
                    .h_full()
                    .min_w(px(0.))
                    .overflow_y_scroll()
                    .bg(rgb(ink.code))
                    .children(right),
            )
            .into_any_element()
    }

    fn defend_host(&mut self, ink: Ink, cx: &mut Context<Self>) -> AnyElement {
        self.ensure_defend();
        let ips_on = self.network.ips_enabled;
        let aq_on = self.network.auto_quarantine;
        let aq_confirm = self.network.aq_confirm_open;
        let mut head = Vec::new();
        head.push(
            div()
                .flex()
                .items_center()
                .w_full()
                .text_size(px(DESKTOP_BODY))
                .text_color(rgb(ink.on_surface))
                .child(format!(
                    "IPS {}. {}",
                    if ips_on { "on" } else { "off" },
                    network::ips_toggle_reason(self.network.ips_elevated)
                ))
                .into_any_element(),
        );
        if let Some(err) = &self.network.last_error {
            if !err.is_empty() {
                head.push(
                    div()
                        .w_full()
                        .text_size(px(DESKTOP_LABEL))
                        .text_color(rgb(ink.error))
                        .child(err.clone())
                        .into_any_element(),
                );
            }
        }
        let mut actions = Vec::new();
        if ips_on {
            actions.push(filled_compact(
                "ips-off",
                "Disable IPS",
                ink,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.set_ips(false);
                    cx.notify();
                }),
            ));
        } else {
            actions.push(compact_action(
                "ips-on",
                "Enable IPS",
                ink,
                false,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.set_ips(true);
                    cx.notify();
                }),
            ));
        }
        let pending: Vec<String> = self
            .network
            .pending_decisions
            .iter()
            .filter(|p| p.is_unresolved() && p.offer_quarantine)
            .map(|p| p.id.clone())
            .collect();
        if pending.is_empty() {
            actions.push(compact_action(
                "quarantine-none",
                "Quarantine",
                ink,
                false,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.act("quarantine-none");
                    cx.notify();
                }),
            ));
        } else {
            for id in pending {
                let label = format!("Quarantine {id}");
                actions.push(compact_action(
                    SharedString::from(format!("q-{id}")),
                    label,
                    ink,
                    false,
                    cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                        this.quarantine(id.clone());
                        cx.notify();
                    }),
                ));
            }
        }
        actions.push(compact_action(
            "aq-toggle",
            if aq_on {
                "Auto-quarantine: on"
            } else {
                "Auto-quarantine: off"
            },
            ink,
            aq_on,
            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                this.act("aq-toggle");
                cx.notify();
            }),
        ));
        head.push(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(8.))
                .w_full()
                .children(actions)
                .into_any_element(),
        );
        if aq_confirm {
            head.push(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .w_full()
                    .p(px(10.))
                    .gap(px(12.))
                    .rounded(px(DESKTOP_RADIUS))
                    .bg(rgb(ink.surface))
                    .border_1()
                    .border_color(rgb(ink.outline_strong))
                    .child(
                        div()
                            .flex_1()
                            .text_size(px(DESKTOP_MENU))
                            .text_color(rgb(ink.on_surface))
                            .child("Future drop hits with a known image will be moved to the GRNQ vault."),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .child(filled_compact(
                                "aq-confirm",
                                "Confirm",
                                ink,
                                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                    this.act("aq-confirm");
                                    cx.notify();
                                }),
                            ))
                            .child(compact_action(
                                "aq-cancel",
                                "Cancel",
                                ink,
                                false,
                                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                    this.act("aq-cancel");
                                    cx.notify();
                                }),
                            )),
                    )
                    .into_any_element(),
            );
        }
        let tab = self.network.active_tab;
        let mut tabs = Vec::new();
        for pane in NetworkPane::TAB_ORDER {
            let pane = *pane;
            tabs.push(tab_pill(
                pane.short_title(),
                pane.short_title(),
                ink,
                tab == pane,
                cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.network.focus_tab(pane);
                    cx.notify();
                }),
            ));
        }
        let mut rows = Vec::new();
        match tab {
            NetworkPane::Connections => self.connection_rows(&mut rows, ink, cx),
            NetworkPane::Capture => self.capture_rows(&mut rows, ink, cx),
            NetworkPane::Alerts => {
                self.decision_controls(&mut rows, ink, cx);
                self.alert_rows(&mut rows, ink, cx);
                self.vault_rows(&mut rows, ink, cx);
            }
            NetworkPane::Rules => self.rules_rows(&mut rows, ink, cx),
            NetworkPane::Dig => self.dig_rows(&mut rows, ink, cx),
        }
        column_host(head, tabs, rows, "defend-body", ink)
    }

    fn decision_controls(&mut self, rows: &mut Vec<AnyElement>, ink: Ink, cx: &mut Context<Self>) {
        let mut btns = Vec::new();
        for label in flyout_actions() {
            let act_id = if label == tray::ALLOW_ONCE {
                "tray-allow"
            } else if label == tray::ALWAYS_ALLOW {
                "tray-always"
            } else {
                "tray-quarantine"
            };
            btns.push(compact_action(
                act_id,
                label,
                ink,
                false,
                cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.act(act_id);
                    cx.notify();
                }),
            ));
        }
        rows.push(section_head("Decision actions", ink));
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

    fn vault_rows(&mut self, rows: &mut Vec<AnyElement>, ink: Ink, cx: &mut Context<Self>) {
        let vault: Vec<(String, String)> = self
            .network
            .vault_items
            .iter()
            .map(|item| (item.id.clone(), item.payload.clone()))
            .collect();
        if vault.is_empty() {
            return;
        }
        rows.push(section_head("Quarantine vault", ink));
        for (id, payload) in vault {
            rows.push(text_line(format!("{id} · {payload}"), ink));
            rows.push(button(
                SharedString::from(format!("restore-{id}")),
                format!("Restore {id}"),
                ink,
                false,
                cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    match this.network.click_restore(&id) {
                        Ok(report) => this.note(format!("restore {}", report.restored_to)),
                        Err(e) => this.note(e),
                    }
                    cx.notify();
                }),
            ));
        }
    }

    fn debug_host(&mut self, ink: Ink, cx: &mut Context<Self>) -> AnyElement {
        let mut head = vec![div()
            .flex()
            .items_center()
            .gap(px(10.))
            .child(
                div()
                    .text_size(px(DESKTOP_BODY))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(rgb(ink.on_surface))
                    .child(self.debugger.status_line()),
            )
            .child(
                div()
                    .id("dbg-mode-pill")
                    .px(px(8.))
                    .py(px(2.))
                    .rounded_full()
                    .bg(rgb(ink.high))
                    .hover(|s| s.bg(rgb(ink.selected)))
                    .border_1()
                    .border_color(rgb(ink.outline))
                    .cursor(gpui::CursorStyle::PointingHand)
                    .text_size(px(DESKTOP_LABEL))
                    .text_color(rgb(ink.on_surface))
                    .child(format!("mode: {} (click to switch)", self.debugger.attach_mode.as_str()))
                    .on_mouse_up(
                        MouseButton::Left,
                        cx.listener(|this, _: &MouseUpEvent, _, cx| {
                            this.act("dbg-mode");
                            cx.notify();
                        }),
                    ),
            )
            .into_any_element()];
        if let Some(err) = &self.debugger.live_error {
            head.push(
                div()
                    .text_size(px(DESKTOP_LABEL))
                    .text_color(rgb(ink.error))
                    .child(err.clone())
                    .into_any_element(),
            );
        }
        let transport = vec![
            div()
                .id("dbg-launch")
                .flex()
                .items_center()
                .gap(px(6.))
                .h(px(28.))
                .px(px(12.))
                .rounded_full()
                .cursor(gpui::CursorStyle::PointingHand)
                .bg(rgb(ink.primary))
                .hover(|style| style.bg(rgb(ink.primary_hover)))
                .text_color(rgb(ink.on_primary))
                .text_size(px(DESKTOP_MENU))
                .font_weight(FontWeight::MEDIUM)
                .child(marks::glyph_sized(Glyph::Play, 14., ink.on_primary))
                .child("Launch")
                .on_mouse_up(
                    MouseButton::Left,
                    cx.listener(|this, _: &MouseUpEvent, _, cx| {
                        this.act("dbg.launch");
                        cx.notify();
                    }),
                )
                .into_any_element(),
            compact_action(
                "dbg-refresh",
                "Attach",
                ink,
                false,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.act("dbg-refresh");
                    this.debugger.focus_tab(DebuggerPane::Targets);
                    cx.notify();
                }),
            ),
            compact_action(
                "dbg-continue",
                "Continue",
                ink,
                false,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.act("dbg-continue");
                    cx.notify();
                }),
            ),
            compact_action(
                "dbg-pause",
                "Pause",
                ink,
                false,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.act("dbg-pause");
                    cx.notify();
                }),
            ),
            compact_action(
                "dbg-detach",
                "Stop",
                ink,
                false,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.act("dbg-detach");
                    cx.notify();
                }),
            ),
            compact_action(
                "dbg-into",
                "Step into",
                ink,
                false,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.act("dbg-into");
                    cx.notify();
                }),
            ),
            compact_action(
                "dbg-over",
                "Step over",
                ink,
                false,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.act("dbg-over");
                    cx.notify();
                }),
            ),
            compact_action(
                "dbg-out",
                "Step out",
                ink,
                false,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.act("dbg-out");
                    cx.notify();
                }),
            ),
        ];
        let tab = self.debugger.active_tab;
        let mut tabs = Vec::new();
        for pane in DebuggerPane::TAB_ORDER {
            let pane = *pane;
            tabs.push(tab_pill(
                pane.short_title(),
                pane.short_title(),
                ink,
                tab == pane,
                cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.debugger.focus_tab(pane);
                    cx.notify();
                }),
            ));
        }
        let mut rows = Vec::new();
        match tab {
            DebuggerPane::Targets => {
                rows.push(self.line_input_row("dbg-pid-line", "PID to attach (or click a process below)…", ink, cx));
                rows.push(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .px(px(12.))
                        .py(px(6.))
                        .child(compact_action(
                            "dbg-attach-pid-btn",
                            "Attach PID",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("dbg-attach");
                                cx.notify();
                            }),
                        ))
                        .child(compact_action(
                            "dbg-targets-ref",
                            "Refresh process list",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("dbg.targets.refresh");
                                cx.notify();
                            }),
                        ))
                        .into_any_element(),
                );
                self.debug_targets(&mut rows, ink, cx);
            }
            DebuggerPane::Modules => {
                rows.push(
                    div()
                        .px(px(12.))
                        .py(px(6.))
                        .child(compact_action(
                            "dbg-mod-ref",
                            "Refresh modules",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("dbg.modules.refresh");
                                cx.notify();
                            }),
                        ))
                        .into_any_element(),
                );
                let lines: Vec<String> = self
                    .debugger
                    .modules_cache
                    .iter()
                    .take(80)
                    .map(|m| format!("{:#x} {} {}", m.base, m.size, m.name))
                    .collect();
                push_debug_lines(&mut rows, ink, &lines, "No modules");
            }
            DebuggerPane::MemoryBytes => {
                rows.push(self.line_input_row("dbg-mem-line", "Hex address to read (e.g. 0x7ff600001000)…", ink, cx));
                rows.push(
                    div()
                        .px(px(12.))
                        .py(px(6.))
                        .child(compact_action(
                            "dbg-read",
                            "Read memory",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("dbg-read");
                                cx.notify();
                            }),
                        ))
                        .into_any_element(),
                );
                let line = self
                    .debugger
                    .mem_bytes_last
                    .as_ref()
                    .map(|read| format!("{:#x} ({} bytes): {}", read.va, read.bytes_read, read.hex))
                    .unwrap_or_else(|| "No memory read".into());
                rows.push(mono_line("mem-read", line, ink, false));
            }
            DebuggerPane::Regions => {
                rows.push(
                    div()
                        .px(px(12.))
                        .py(px(6.))
                        .child(compact_action(
                            "dbg-reg-ref",
                            "Refresh regions",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("dbg.regions.refresh");
                                cx.notify();
                            }),
                        ))
                        .into_any_element(),
                );
                let lines: Vec<String> = self
                    .debugger
                    .regions_cache
                    .iter()
                    .take(80)
                    .map(|r| format!("{:#x} {} {} {}", r.base, r.size, r.protect, r.state))
                    .collect();
                push_debug_lines(&mut rows, ink, &lines, "No regions");
            }
            DebuggerPane::Breakpoints => {
                rows.push(self.line_input_row("dbg-bp-line", "Breakpoint hex VA (or leave empty for cursor VA)…", ink, cx));
                rows.push(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .px(px(12.))
                        .py(px(6.))
                        .child(compact_action(
                            "dbg-bp",
                            "Toggle breakpoint",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("dbg-bp");
                                cx.notify();
                            }),
                        ))
                        .child(compact_action(
                            "dbg-bp-ref",
                            "Refresh",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("dbg.bp.refresh");
                                cx.notify();
                            }),
                        ))
                        .into_any_element(),
                );
                let lines: Vec<String> = if self.debugger.live_breakpoints.is_empty() {
                    self.debugger
                        .breakpoints
                        .iter()
                        .map(|va| format!("local {va:#x}"))
                        .collect()
                } else {
                    self.debugger
                        .live_breakpoints
                        .iter()
                        .map(|bp| format!("{} {:#x} enabled {}", bp.id, bp.addr, bp.enabled))
                        .collect()
                };
                push_debug_lines(&mut rows, ink, &lines, "No breakpoints");
            }
            DebuggerPane::Watches => {
                rows.push(self.line_input_row("dbg-watch-line", "Watch expression (e.g. rsp+0x10)…", ink, cx));
                rows.push(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .px(px(12.))
                        .py(px(6.))
                        .child(compact_action(
                            "dbg-watch",
                            "Add watch",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("dbg-watch");
                                cx.notify();
                            }),
                        ))
                        .child(compact_action(
                            "dbg-watch-ref",
                            "Refresh all",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("dbg.watch.refresh_all");
                                cx.notify();
                            }),
                        ))
                        .into_any_element(),
                );
                let lines: Vec<String> = self
                    .debugger
                    .watch_results
                    .iter()
                    .map(|w| {
                        format!(
                            "{} {}",
                            w.expr,
                            w.final_va.map(|va| format!("{va:#x}")).unwrap_or_default()
                        )
                    })
                    .collect();
                push_debug_lines(&mut rows, ink, &lines, "No watches");
            }
            DebuggerPane::Threads => {
                rows.push(
                    div()
                        .px(px(12.))
                        .py(px(6.))
                        .child(compact_action(
                            "dbg-thr-ref",
                            "Refresh threads",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("dbg.threads.refresh");
                                cx.notify();
                            }),
                        ))
                        .into_any_element(),
                );
                let lines: Vec<String> = self
                    .debugger
                    .threads_cache
                    .iter()
                    .map(|t| format!("{} {}", t.thread_id, t.name.as_deref().unwrap_or("")))
                    .collect();
                push_debug_lines(&mut rows, ink, &lines, "No threads");
            }
            DebuggerPane::Registers => {
                rows.push(self.line_input_row("dbg-reg-line", "Register edit: `name hex_value` (e.g. rax 0x1)…", ink, cx));
                rows.push(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .px(px(12.))
                        .py(px(6.))
                        .child(compact_action(
                            "dbg-reg",
                            "Apply register",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("dbg-reg");
                                cx.notify();
                            }),
                        ))
                        .child(compact_action(
                            "dbg-regs-ref",
                            "Refresh",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("dbg.registers.refresh");
                                cx.notify();
                            }),
                        ))
                        .into_any_element(),
                );
                let line = self
                    .debugger
                    .registers_cache
                    .as_ref()
                    .map(|regs| format!("rip {:#x} rsp {:#x} rax {:#x}", regs.rip, regs.rsp, regs.rax))
                    .unwrap_or_else(|| "No registers".into());
                rows.push(mono_line("regs", line, ink, false));
            }
            DebuggerPane::Stack => {
                rows.push(
                    div()
                        .px(px(12.))
                        .py(px(6.))
                        .child(compact_action(
                            "dbg-stk-ref",
                            "Refresh stack",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("dbg.stack.refresh");
                                cx.notify();
                            }),
                        ))
                        .into_any_element(),
                );
                let lines: Vec<String> = self
                    .debugger
                    .stack_cache
                    .iter()
                    .take(40)
                    .map(|frame| {
                        format!(
                            "#{} sp {:#x} rip {:#x} {}",
                            frame.level,
                            frame.sp,
                            frame.rip,
                            frame.symbol.as_deref().unwrap_or("")
                        )
                    })
                    .collect();
                push_debug_lines(&mut rows, ink, &lines, "No stack");
            }
            DebuggerPane::DebuggerConsole => {
                rows.push(self.line_input_row("dbg-con-line", "Debugger command (e.g. regs, bt, c, si)…", ink, cx));
                rows.push(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .px(px(12.))
                        .py(px(6.))
                        .child(compact_action(
                            "dbg-console",
                            "Run",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("dbg-console");
                                cx.notify();
                            }),
                        ))
                        .child(compact_action(
                            "dbg-con-clear",
                            "Clear log",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("dbg.console.clear");
                                cx.notify();
                            }),
                        ))
                        .into_any_element(),
                );
                let lines = self
                    .debugger
                    .console_log
                    .iter()
                    .rev()
                    .take(40)
                    .cloned()
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect::<Vec<_>>();
                push_debug_lines(&mut rows, ink, &lines, "Console empty");
            }
        }
        div()
            .flex()
            .flex_col()
            .flex_1()
            .size_full()
            .overflow_hidden()
            .bg(rgb(ink.surface))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.))
                    .px(px(12.))
                    .py(px(8.))
                    .bg(rgb(ink.container))
                    .border_b_1()
                    .border_color(rgb(ink.outline))
                    .children(head),
            )
            .child(tab_strip("debug-transport", transport, ink))
            .child(tab_strip("debug-tabs", tabs, ink))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h(px(0.))
                    .bg(rgb(ink.code))
                    .child(scroll("debug-body", rows)),
            )
            .into_any_element()
    }

    fn debug_targets(&mut self, rows: &mut Vec<AnyElement>, ink: Ink, cx: &mut Context<Self>) {
        let procs: Vec<(u32, String)> = self
            .debugger
            .process_list_cache
            .iter()
            .take(80)
            .map(|proc| (proc.pid, format!("{} {}", proc.pid, proc.name)))
            .collect();
        if procs.is_empty() {
            rows.push(support("Attach refreshes the process list.", ink));
        }
        for (pid, label) in procs {
            rows.push(button(
                SharedString::from(format!("pid-{pid}")),
                label,
                ink,
                false,
                cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                    this.debugger.attach_and_populate(pid);
                    this.note(
                        this.debugger
                            .live_error
                            .clone()
                            .unwrap_or_else(|| format!("attach {pid}")),
                    );
                    cx.notify();
                }),
            ));
        }
    }

    fn grok_status_summary(&self) -> String {
        if !self.grok_note.is_empty() {
            return self.grok_note.clone();
        }
        let found = ghidrust_agent::grok_binary_path();
        if self.grok.is_some() {
            match found {
                Some(p) => format!("Grok running · {}", p.display()),
                None => "Grok running".into(),
            }
        } else {
            match found {
                Some(_) => "Grok ready".into(),
                None => "Grok not found".into(),
            }
        }
    }

    fn bottom_dock(
        &mut self,
        ink: Ink,
        expanded: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let _ = window;
        let bar = self.grok_bar(ink, cx);
        let status_summary = self.grok_status_summary();
        let grok = self.grok_term(ink, cx);
        let console = self.console_pane(ink, cx);
        let body = if expanded {
            div()
                .flex()
                .flex_1()
                .w_full()
                .min_h(px(0.))
                .overflow_hidden()
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_w(px(0.))
                        .h_full()
                        .border_r_1()
                        .border_color(rgb(ink.outline))
                        .child(grok),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .w(px(340.))
                        .h_full()
                        .bg(rgb(ink.container))
                        .child(section_head("Console", ink))
                        .child(console),
                )
                .into_any_element()
        } else if self.bottom_tab == "console" {
            console
        } else {
            grok
        };
        let mut dock = div()
            .id("bottom-dock")
            .flex()
            .flex_col()
            .w_full()
            .overflow_hidden()
            .border_t_1()
            .border_color(rgb(ink.outline))
            .bg(rgb(ink.container))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(DESKTOP_SPACE))
                    .px(px(10.))
                    .h(px(DESKTOP_BAR_H))
                    .bg(rgb(ink.container))
                    .border_b_1()
                    .border_color(rgb(ink.outline))
                    .child(self.bottom_tab_button("dock-grok", "Grok", "grok", ink, cx))
                    .child(self.bottom_tab_button("dock-console", "Console", "console", ink, cx))
                    .child(div().w(px(1.)).h(px(18.)).bg(rgb(ink.outline)))
                    .child(
                        div()
                            .text_size(px(DESKTOP_LABEL))
                            .text_color(rgb(ink.variant))
                            .whitespace_nowrap()
                            .child(status_summary),
                    )
                    .child(div().flex_1())
                    .children(bar),
            )
            .child(body);
        if expanded {
            dock = dock.flex_1().min_h(px(0.));
        } else {
            dock = dock.h(px(136.));
        }
        dock.into_any_element()
    }

    fn bottom_tab_button(
        &mut self,
        id: &'static str,
        label: &'static str,
        which: &'static str,
        ink: Ink,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let on = self.bottom_tab == which;
        tab_pill(
            id,
            label,
            ink,
            on,
            cx.listener(move |this, _: &MouseUpEvent, window, cx| {
                if this.bottom_tab == which {
                    this.bottom_focus = !this.bottom_focus;
                } else {
                    this.bottom_tab = which.to_string();
                }
                if this.bottom_tab == "grok" && this.grok_accepts_keys() {
                    this.capture_line = false;
                    this.grok_focus.focus(window);
                } else if this.bottom_tab == "console" {
                    this.focus.focus(window);
                }
                cx.notify();
            }),
        )
    }

    fn grok_bar(&mut self, ink: Ink, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let running = self.grok.is_some();
        let mut bar = Vec::new();
        if running {
            bar.push(filled_compact(
                "grok-stop",
                "Stop",
                ink,
                cx.listener(|this, _: &MouseUpEvent, window, cx| {
                    this.stop_grok();
                    this.focus.focus(window);
                    cx.notify();
                }),
            ));
            bar.push(compact_action(
                "grok-restart",
                "Restart",
                ink,
                false,
                cx.listener(|this, _: &MouseUpEvent, window, cx| {
                    this.stop_grok();
                    this.start_grok(window);
                    cx.notify();
                }),
            ));
            bar.push(compact_action(
                "grok-copy",
                "Copy",
                ink,
                false,
                cx.listener(|this, _: &MouseUpEvent, window, cx| {
                    this.copy_terminal(cx);
                    if this.grok_accepts_keys() {
                        this.grok_focus.focus(window);
                    }
                    cx.notify();
                }),
            ));
            bar.push(compact_action(
                "grok-paste",
                "Paste",
                ink,
                false,
                cx.listener(|this, _: &MouseUpEvent, window, cx| {
                    if !this.paste_grok(cx) {
                        this.note("Clipboard is empty");
                    }
                    if this.grok_accepts_keys() {
                        this.grok_focus.focus(window);
                    }
                    cx.notify();
                }),
            ));
        } else {
            bar.push(filled_compact(
                "grok-start",
                "Start Grok",
                ink,
                cx.listener(|this, _: &MouseUpEvent, window, cx| {
                    this.start_grok(window);
                    cx.notify();
                }),
            ));
            bar.push(compact_action(
                "grok-setup",
                "Setup",
                ink,
                self.setup_open,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.setup_open = !this.setup_open;
                    cx.notify();
                }),
            ));
        }
        if !running && self.setup_open {
            bar.push(compact_action(
                "grok-install",
                "Install",
                ink,
                false,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    let status = crate::agent_pane::spawn_install_grok();
                    this.grok_note = status.clone();
                    this.note(status);
                    cx.notify();
                }),
            ));
            bar.push(compact_action(
                "grok-rescan",
                "Re-scan",
                ink,
                false,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    let msg = match ghidrust_agent::grok_binary_path() {
                        Some(path) => format!("Found grok at {}", path.display()),
                        None => "grok not found on PATH — install first".into(),
                    };
                    this.grok_note = msg.clone();
                    this.note(msg);
                    cx.notify();
                }),
            ));
            bar.push(compact_action(
                "grok-probe",
                "Probe",
                ink,
                false,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.act("grok-probe");
                    cx.notify();
                }),
            ));
        }
        bar
    }

    fn grok_term(&mut self, ink: Ink, cx: &mut Context<Self>) -> AnyElement {
        let status = self.grok_status_summary();
        let screen = self.grok.as_ref().map(super::terminal_screen);
        div()
            .id("grok-term")
            .track_focus(&self.grok_focus)
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.))
            .min_w(px(0.))
            .overflow_y_scroll()
            .p(px(10.))
            .gap(px(2.))
            .bg(rgb(ink.code))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _: &gpui::MouseDownEvent, window, cx| {
                    this.capture_line = false;
                    this.menu_open.clear();
                    this.gear_open = false;
                    this.conn_ctx_menu = None;
                    this.reverse_ctx_menu = None;
                    this.grok_focus.focus(window);
                    cx.notify();
                }),
            )
            .on_key_down(cx.listener(|this, ev: &KeyDownEvent, _, cx| {
                if this.handle_grok_key(&ev.keystroke, cx) {
                    cx.stop_propagation();
                    cx.notify();
                }
            }))
            .children(match screen {
                Some(lines) => lines
                    .into_iter()
                    .enumerate()
                    .map(|(i, (text, hot))| {
                        code_row(
                            SharedString::from(format!("t{i}")),
                            text,
                            ink,
                            hot,
                            cx.listener(move |this, _: &MouseUpEvent, window, cx| {
                                this.capture_line = false;
                                this.grok_focus.focus(window);
                                this.select_term_row(i);
                                cx.notify();
                            }),
                        )
                    })
                    .collect::<Vec<_>>(),
                None => vec![
                    div()
                        .px(px(4.))
                        .text_size(px(DESKTOP_CODE))
                        .font_family("Consolas")
                        .text_color(rgb(ink.on_surface))
                        .child(status)
                        .into_any_element(),
                    div()
                        .px(px(4.))
                        .text_size(px(DESKTOP_LABEL))
                        .text_color(rgb(ink.variant))
                        .child("Start Grok opens the embedded terminal.")
                        .into_any_element(),
                ],
            })
            .into_any_element()
    }

    fn console_pane(&mut self, ink: Ink, cx: &mut Context<Self>) -> AnyElement {
        let console_lines: Vec<String> = self.console.iter().rev().take(80).cloned().collect();
        let mut rows = vec![div()
            .flex()
            .items_center()
            .px(px(8.))
            .py(px(4.))
            .child(compact_action(
                "console-clear",
                "Clear",
                ink,
                false,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.console.clear();
                    this.note("Console cleared");
                    cx.notify();
                }),
            ))
            .into_any_element()];
        if console_lines.is_empty() {
            rows.push(support("Console is empty.", ink));
        } else {
            for (i, line) in console_lines.into_iter().rev().enumerate() {
                rows.push(mono_line(
                    SharedString::from(format!("con-{i}")),
                    line,
                    ink,
                    false,
                ));
            }
        }
        div()
            .id("agent-console")
            .flex()
            .flex_col()
            .flex_1()
            .h_full()
            .min_w(px(0.))
            .overflow_y_scroll()
            .bg(rgb(ink.code))
            .p(px(6.))
            .gap(px(2.))
            .children(rows)
            .into_any_element()
    }

    pub(super) fn settings_page(&mut self, ink: Ink, cx: &mut Context<Self>) -> AnyElement {
        let page = self.settings_page.clone();
        let nav_tabs: Vec<AnyElement> = ["Appearance", "Plugins", "Layouts", "Preferences", "Help", "About"]
            .into_iter()
            .map(|p| {
                tab_pill(
                    SharedString::from(format!("set-tab-{p}")),
                    p,
                    ink,
                    page == p,
                    cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                        this.settings_page = p.to_string();
                        if p == "About" {
                            this.show_about();
                        } else if p == "Layouts" {
                            this.capture_line = true;
                        }
                        cx.notify();
                    }),
                )
            })
            .collect();
        let mut rows = vec![section_head(&page, ink)];
        match page.as_str() {
            "Plugins" => {
                for plugin in crate::layouts::PLUGIN_CATALOG {
                    rows.push(text_line(
                        format!(
                            "{} · {} · {} · {}",
                            plugin.name, plugin.kind, plugin.state, plugin.description
                        ),
                        ink,
                    ));
                }
            }
            "Layouts" => {
                rows.push(self.line_input_row("layout-name-line", "Layout name (e.g. default)…", ink, cx));
                rows.push(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .px(px(12.))
                        .py(px(8.))
                        .child(filled_compact(
                            "layout-save",
                            "Save current layout",
                            ink,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("layout-save");
                                cx.notify();
                            }),
                        ))
                        .child(compact_action(
                            "layout-delete",
                            "Delete",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("layout-delete");
                                cx.notify();
                            }),
                        ))
                        .into_any_element(),
                );
                for name in crate::layouts::list_layouts() {
                    let label = name.clone();
                    rows.push(button(
                        SharedString::from(format!("layout-{name}")),
                        format!("Restore {label}"),
                        ink,
                        false,
                        cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                            this.act_line("layout-restore", name.clone());
                            cx.notify();
                        }),
                    ));
                }
            }
            "Preferences" => {
                rows.push(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(10.))
                        .px(px(12.))
                        .py(px(8.))
                        .child(
                            div()
                                .text_size(px(DESKTOP_BODY))
                                .text_color(rgb(ink.on_surface))
                                .child(format!(
                                    "Theme mode · {}",
                                    if self.dark { "Dark" } else { "Light" }
                                )),
                        )
                        .child(compact_action(
                            "prefs-toggle-theme",
                            if self.dark { "Switch to Light" } else { "Switch to Dark" },
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("chrome.theme_toggle");
                                cx.notify();
                            }),
                        ))
                        .into_any_element(),
                );
                rows.push(text_line(
                    "F5 Continue · F7 Step Into · F8 Step Over · Shift+F8 Step Out",
                    ink,
                ));
                rows.push(text_line("Ctrl+K Search · Escape closes Search / Popups", ink));
            }
            "Help" => {
                rows.push(text_line(
                    format!("Ghidrust {}", env!("CARGO_PKG_VERSION")),
                    ink,
                ));
                rows.push(text_line(
                    "Search reaches every command. Settings holds appearance, plugins, layouts, and preferences.",
                    ink,
                ));
                for hit in self.hits.iter().take(24).cloned() {
                    rows.push(text_line(hit, ink));
                }
                rows.push(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .px(px(12.))
                        .py(px(6.))
                        .child(compact_action(
                            "help-log",
                            "Show log",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("help.log");
                                cx.notify();
                            }),
                        ))
                        .child(compact_action(
                            "help-roadmap",
                            "Roadmap",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.act("help.roadmap");
                                cx.notify();
                            }),
                        ))
                        .into_any_element(),
                );
            }
            "About" => {
                rows.push(
                    div()
                        .px(px(12.))
                        .py(px(6.))
                        .child(compact_action(
                            "help-about",
                            "About Ghidrust",
                            ink,
                            false,
                            cx.listener(|this, _: &MouseUpEvent, _, cx| {
                                this.show_about();
                                cx.notify();
                            }),
                        ))
                        .into_any_element(),
                );
                if !self.status.is_empty() {
                    rows.push(text_line(self.status.clone(), ink));
                }
            }
            _ => {
                let family = self.appearance;
                let dark = self.dark;
                let mode = if family == ghidrust_core::AppearanceTheme::FutureConsole {
                    if dark { "Neon" } else { "Amber" }
                } else if dark {
                    "Dark"
                } else {
                    "Light"
                };
                rows.push(text_line(
                    format!("Current · {} · {mode}", family.display_name()),
                    ink,
                ));
                rows.push(section_head("Quiet", ink));
                rows.push(mode_row(
                    "quiet-light",
                    "Light",
                    family == ghidrust_core::AppearanceTheme::Quiet && !dark,
                    "quiet",
                    "set-light",
                    ink,
                    cx,
                ));
                rows.push(mode_row(
                    "quiet-dark",
                    "Dark",
                    family == ghidrust_core::AppearanceTheme::Quiet && dark,
                    "quiet",
                    "set-dark",
                    ink,
                    cx,
                ));
                rows.push(section_head("Classic Ghidrust", ink));
                rows.push(mode_row(
                    "classic-light",
                    "Light",
                    family == ghidrust_core::AppearanceTheme::ClassicGhidrust && !dark,
                    "classic_ghidrust",
                    "set-light",
                    ink,
                    cx,
                ));
                rows.push(mode_row(
                    "classic-dark",
                    "Dark",
                    family == ghidrust_core::AppearanceTheme::ClassicGhidrust && dark,
                    "classic_ghidrust",
                    "set-dark",
                    ink,
                    cx,
                ));
                rows.push(section_head("Modern", ink));
                rows.push(mode_row(
                    "modern-light",
                    "Light",
                    family == ghidrust_core::AppearanceTheme::Modern && !dark,
                    "modern",
                    "set-light",
                    ink,
                    cx,
                ));
                rows.push(mode_row(
                    "modern-dark",
                    "Dark",
                    family == ghidrust_core::AppearanceTheme::Modern && dark,
                    "modern",
                    "set-dark",
                    ink,
                    cx,
                ));
                rows.push(section_head("Future Console", ink));
                rows.push(mode_row(
                    "future-neon",
                    "Neon",
                    family == ghidrust_core::AppearanceTheme::FutureConsole && dark,
                    "future_console",
                    "set-neon",
                    ink,
                    cx,
                ));
                rows.push(mode_row(
                    "future-amber",
                    "Amber",
                    family == ghidrust_core::AppearanceTheme::FutureConsole && !dark,
                    "future_console",
                    "set-amber",
                    ink,
                    cx,
                ));
            }
        }
        div()
            .flex()
            .flex_col()
            .flex_1()
            .size_full()
            .bg(rgb(ink.surface))
            .child(tab_strip("settings-tabs", nav_tabs, ink))
            .child(scroll("settings-scroll", rows))
            .into_any_element()
    }
}

fn decomp_line(line: &decomp_tokens::DecompLine, hot: bool, ink: Ink) -> AnyElement {
    let index = line.line;
    let spans: Vec<AnyElement> = if line.tokens.is_empty() {
        vec![div().child(" ").into_any_element()]
    } else {
        line.tokens
            .iter()
            .map(|tok| {
                let col = if hot {
                    ink.on_selected
                } else {
                    match tok.kind {
                        TokenKind::Keyword => ink.syntax_keyword,
                        TokenKind::Function => ink.syntax_function,
                        TokenKind::Label => ink.syntax_label,
                        TokenKind::Address => ink.syntax_address,
                        TokenKind::Constant => ink.syntax_constant,
                        TokenKind::Comment => ink.syntax_comment,
                        TokenKind::Variable | TokenKind::Syntax | TokenKind::Whitespace => {
                            ink.on_surface
                        }
                    }
                };
                div()
                    .text_color(rgb(col))
                    .whitespace_nowrap()
                    .child(tok.text.clone())
                    .into_any_element()
            })
            .collect()
    };
    let mut row = div()
        .id(SharedString::from(format!("c{index}")))
        .flex()
        .items_center()
        .h(px(22.))
        .w_full()
        .px(px(12.))
        .gap(px(12.))
        .font_family("Consolas")
        .whitespace_nowrap()
        .text_size(px(DESKTOP_CODE))
        .child(
            div()
                .w(px(28.))
                .flex_none()
                .text_size(px(DESKTOP_LABEL))
                .text_color(rgb(if hot { ink.on_selected } else { ink.variant }))
                .child(format!("{:>3}", index + 1)),
        )
        .child(div().flex().flex_1().items_center().children(spans));
    if hot {
        row = row.bg(rgb(ink.selected));
    }
    row.into_any_element()
}

pub(super) fn status_badge(label: impl Into<SharedString>, bg: u32, fg: u32, with_check: bool) -> AnyElement {
    div()
        .flex()
        .flex_none()
        .items_center()
        .gap(px(4.))
        .h(px(24.))
        .px(px(9.))
        .rounded_full()
        .bg(rgb(bg))
        .border_1()
        .border_color(rgb(fg))
        .text_size(px(11.))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(rgb(fg))
        .whitespace_nowrap()
        .when(with_check, |el| el.child(marks::glyph_sized(Glyph::Check, 12., fg)))
        .child(label.into())
        .into_any_element()
}

fn micro_badge(label: &str, bg: u32, fg: u32, with_check: bool) -> AnyElement {
    div()
        .flex()
        .flex_none()
        .items_center()
        .gap(px(2.))
        .h(px(18.))
        .px(px(5.))
        .rounded(px(4.))
        .bg(rgb(bg))
        .text_size(px(10.))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(rgb(fg))
        .whitespace_nowrap()
        .when(with_check, |el| el.child(marks::glyph_sized(Glyph::Check, 10., fg)))
        .child(label.to_string())
        .into_any_element()
}

fn toolbar_btn(
    id: &'static str,
    label: &'static str,
    enabled: bool,
    ink: Ink,
    on_up: impl Fn(&MouseUpEvent, &mut Window, &mut gpui::App) + 'static,
) -> AnyElement {
    let mut btn = div()
        .id(id)
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .h(px(24.))
        .px(px(9.))
        .rounded(px(6.))
        .border_1()
        .border_color(rgb(if enabled { ink.outline } else { ink.low }))
        .text_size(px(DESKTOP_LABEL))
        .text_color(rgb(if enabled { ink.on_surface } else { ink.variant }))
        .whitespace_nowrap()
        .child(label);
    if enabled {
        btn = btn
            .bg(rgb(ink.surface))
            .cursor(gpui::CursorStyle::PointingHand)
            .hover(|s| s.bg(rgb(ink.hover)))
            .on_mouse_up(MouseButton::Left, on_up);
    } else {
        btn = btn.bg(rgb(ink.low));
    }
    btn.into_any_element()
}

fn stage_chip(
    id: &'static str,
    label: &'static str,
    active: bool,
    ink: Ink,
    on_up: impl Fn(&MouseUpEvent, &mut Window, &mut gpui::App) + 'static,
) -> AnyElement {
    let mut chip = div()
        .id(id)
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .h(px(22.))
        .px(px(8.))
        .rounded(px(5.))
        .border_1()
        .border_color(rgb(if active { ink.primary } else { ink.outline }))
        .cursor(gpui::CursorStyle::PointingHand)
        .text_size(px(11.))
        .font_weight(if active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL })
        .text_color(rgb(if active { ink.on_selected } else { ink.variant }))
        .whitespace_nowrap()
        .child(label)
        .on_mouse_up(MouseButton::Left, on_up);
    if active {
        chip = chip.bg(rgb(ink.selected));
    } else {
        chip = chip.bg(rgb(ink.surface)).hover(|s| s.bg(rgb(ink.hover)));
    }
    chip.into_any_element()
}

fn column_host(
    head: Vec<AnyElement>,
    tabs: Vec<AnyElement>,
    rows: Vec<AnyElement>,
    body_id: &'static str,
    ink: Ink,
) -> AnyElement {
    div()
        .flex()
        .flex_col()
        .flex_1()
        .size_full()
        .overflow_hidden()
        .bg(rgb(ink.surface))
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(8.))
                .px(px(12.))
                .py(px(10.))
                .bg(rgb(ink.container))
                .border_b_1()
                .border_color(rgb(ink.outline))
                .children(head),
        )
        .child(tab_strip("host-tabs", tabs, ink))
        .child(scroll(body_id, rows))
        .into_any_element()
}

fn tab_strip(id: &'static str, tabs: Vec<AnyElement>, ink: Ink) -> AnyElement {
    div()
        .id(id)
        .flex()
        .items_center()
        .gap(px(6.))
        .h(px(DESKTOP_BAR_H))
        .px(px(12.))
        .bg(rgb(ink.container))
        .border_b_1()
        .border_color(rgb(ink.outline))
        .overflow_x_scroll()
        .children(tabs)
        .into_any_element()
}

fn tab_pill(
    id: impl Into<gpui::ElementId>,
    label: &'static str,
    ink: Ink,
    on: bool,
    on_up: impl Fn(&MouseUpEvent, &mut Window, &mut gpui::App) + 'static,
) -> AnyElement {
    let mut item = div()
        .id(id)
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .h(px(28.))
        .px(px(12.))
        .rounded(px(6.))
        .cursor(gpui::CursorStyle::PointingHand)
        .text_size(px(DESKTOP_MENU))
        .font_weight(if on { FontWeight::MEDIUM } else { FontWeight::NORMAL })
        .text_color(rgb(if on { ink.on_selected } else { ink.variant }))
        .whitespace_nowrap()
        .child(label)
        .on_mouse_up(MouseButton::Left, on_up);
    if on {
        item = item.bg(rgb(ink.selected));
    } else {
        item = item.hover(|style| style.bg(rgb(ink.hover)));
    }
    item.into_any_element()
}

fn dock_column(id: &'static str, width: f32, rows: Vec<AnyElement>, ink: Ink) -> AnyElement {
    div()
        .id(id)
        .flex()
        .flex_col()
        .w(px(width))
        .h_full()
        .overflow_y_scroll()
        .p(px(8.))
        .gap_1()
        .border_r_1()
        .border_color(rgb(ink.outline))
        .bg(rgb(ink.container))
        .children(rows)
        .into_any_element()
}

fn mode_row(
    id: &'static str,
    label: &'static str,
    on: bool,
    family: &'static str,
    mode: &'static str,
    ink: Ink,
    cx: &mut Context<Shell>,
) -> AnyElement {
    let fg = if on { ink.on_selected } else { ink.on_surface };
    let leading = if on {
        marks::glyph_sized(Glyph::Check, 18., ink.on_selected)
    } else {
        div().w(px(18.)).h(px(18.)).flex_none().into_any_element()
    };
    let mut row = div()
        .id(id)
        .flex()
        .items_center()
        .gap(px(10.))
        .h(px(DESKTOP_MENU_ROW_H))
        .w_full()
        .px(px(12.))
        .rounded(px(DESKTOP_RADIUS))
        .cursor(gpui::CursorStyle::PointingHand)
        .text_size(px(DESKTOP_BODY))
        .font_weight(if on { FontWeight::MEDIUM } else { FontWeight::NORMAL })
        .text_color(rgb(fg))
        .child(leading)
        .child(label)
        .on_mouse_up(
            MouseButton::Left,
            cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                this.act(family);
                this.act(mode);
                cx.notify();
            }),
        );
    if on {
        row = row.bg(rgb(ink.selected));
    } else {
        row = row.hover(|style| style.bg(rgb(ink.hover)));
    }
    div()
        .pl(px(28.))
        .pr(px(12.))
        .py(px(1.))
        .w_full()
        .child(row)
        .into_any_element()
}

fn filled_pill(
    id: &'static str,
    label: &'static str,
    ink: Ink,
    on_up: impl Fn(&MouseUpEvent, &mut Window, &mut gpui::App) + 'static,
) -> AnyElement {
    div()
        .id(id)
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .h(px(36.))
        .px(px(20.))
        .rounded_full()
        .cursor(gpui::CursorStyle::PointingHand)
        .bg(rgb(ink.primary))
        .hover(|style| style.bg(rgb(ink.primary_hover)))
        .text_color(rgb(ink.on_primary))
        .text_size(px(DESKTOP_BODY))
        .font_weight(FontWeight::MEDIUM)
        .child(label)
        .on_mouse_up(MouseButton::Left, on_up)
        .into_any_element()
}

fn outlined_pill(
    id: &'static str,
    label: &'static str,
    ink: Ink,
    on_up: impl Fn(&MouseUpEvent, &mut Window, &mut gpui::App) + 'static,
) -> AnyElement {
    div()
        .id(id)
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .h(px(36.))
        .px(px(20.))
        .rounded_full()
        .cursor(gpui::CursorStyle::PointingHand)
        .bg(rgb(ink.surface))
        .border_1()
        .border_color(rgb(ink.outline_strong))
        .hover(|style| style.bg(rgb(ink.hover)))
        .text_color(rgb(ink.on_surface))
        .text_size(px(DESKTOP_BODY))
        .font_weight(FontWeight::MEDIUM)
        .child(label)
        .on_mouse_up(MouseButton::Left, on_up)
        .into_any_element()
}

pub(super) fn filled_compact(
    id: impl Into<gpui::ElementId>,
    label: impl Into<SharedString>,
    ink: Ink,
    on_up: impl Fn(&MouseUpEvent, &mut Window, &mut gpui::App) + 'static,
) -> AnyElement {
    div()
        .id(id)
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .h(px(28.))
        .px(px(14.))
        .rounded_full()
        .cursor(gpui::CursorStyle::PointingHand)
        .bg(rgb(ink.primary))
        .hover(|style| style.bg(rgb(ink.primary_hover)))
        .text_color(rgb(ink.on_primary))
        .text_size(px(DESKTOP_MENU))
        .font_weight(FontWeight::MEDIUM)
        .whitespace_nowrap()
        .child(label.into())
        .on_mouse_up(MouseButton::Left, on_up)
        .into_any_element()
}

pub(super) fn compact_action(
    id: impl Into<gpui::ElementId>,
    label: impl Into<SharedString>,
    ink: Ink,
    active: bool,
    on_up: impl Fn(&MouseUpEvent, &mut Window, &mut gpui::App) + 'static,
) -> AnyElement {
    let mut btn = div()
        .id(id)
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .h(px(28.))
        .px(px(12.))
        .rounded(px(DESKTOP_RADIUS))
        .border_1()
        .border_color(rgb(if active { ink.primary } else { ink.outline_strong }))
        .cursor(gpui::CursorStyle::PointingHand)
        .text_size(px(DESKTOP_MENU))
        .font_weight(if active { FontWeight::MEDIUM } else { FontWeight::NORMAL })
        .text_color(rgb(if active { ink.on_selected } else { ink.on_surface }))
        .whitespace_nowrap()
        .child(label.into())
        .on_mouse_up(MouseButton::Left, on_up);
    if active {
        btn = btn.bg(rgb(ink.selected));
    } else {
        btn = btn
            .bg(rgb(ink.surface))
            .hover(|style| style.bg(rgb(ink.hover)));
    }
    btn.into_any_element()
}

fn list_row(
    id: impl Into<gpui::ElementId>,
    title: String,
    subtitle: String,
    ink: Ink,
    on_up: impl Fn(&MouseUpEvent, &mut Window, &mut gpui::App) + 'static,
) -> AnyElement {
    list_row_active(id, title, subtitle, false, ink, on_up)
}

fn list_row_active(
    id: impl Into<gpui::ElementId>,
    title: String,
    subtitle: String,
    active: bool,
    ink: Ink,
    on_up: impl Fn(&MouseUpEvent, &mut Window, &mut gpui::App) + 'static,
) -> AnyElement {
    let fg = if active { ink.on_selected } else { ink.on_surface };
    let sub = if active { ink.on_selected } else { ink.variant };
    let mut row = div()
        .id(id)
        .flex()
        .items_center()
        .justify_between()
        .h(px(DESKTOP_TWO_LINE + 4.))
        .w_full()
        .px(px(12.))
        .rounded(px(DESKTOP_RADIUS))
        .cursor(gpui::CursorStyle::PointingHand)
        .child(
            div()
                .flex()
                .flex_col()
                .justify_center()
                .overflow_hidden()
                .child(
                    div()
                        .text_size(px(DESKTOP_BODY))
                        .font_weight(if active { FontWeight::MEDIUM } else { FontWeight::NORMAL })
                        .text_color(rgb(fg))
                        .child(title),
                )
                .child(
                    div()
                        .text_size(px(DESKTOP_LABEL))
                        .text_color(rgb(sub))
                        .child(subtitle),
                ),
        )
        .child(marks::glyph_sized(Glyph::ChevronRight, 16., sub))
        .on_mouse_up(MouseButton::Left, on_up);
    if active {
        row = row.bg(rgb(ink.selected));
    } else {
        row = row.hover(|style| style.bg(rgb(ink.hover)));
    }
    row.into_any_element()
}

fn code_row(
    id: impl Into<gpui::ElementId>,
    label: String,
    ink: Ink,
    hot: bool,
    on_up: impl Fn(&MouseUpEvent, &mut Window, &mut gpui::App) + 'static,
) -> AnyElement {
    let fg = if hot { ink.on_selected } else { ink.on_surface };
    let mut row = div()
        .id(id)
        .flex()
        .items_center()
        .h(px(20.))
        .w_full()
        .px(px(8.))
        .font_family("Consolas")
        .text_size(px(DESKTOP_CODE))
        .text_color(rgb(fg))
        .whitespace_nowrap()
        .cursor(gpui::CursorStyle::PointingHand)
        .child(label);
    if hot {
        row = row.bg(rgb(ink.selected));
    }
    row.on_mouse_up(MouseButton::Left, on_up).into_any_element()
}

fn head_cell(text: &str, width: f32, ink: Ink) -> AnyElement {
    let mut cell = div().child(tracked_label(text, ink));
    if width > 0. {
        cell = cell.w(px(width)).flex_none();
    } else {
        cell = cell.flex_1();
    }
    cell.into_any_element()
}

fn col(text: impl Into<SharedString>, width: f32, _ink: Ink, _header: bool) -> AnyElement {
    let mut cell = div()
        .text_size(px(DESKTOP_CODE))
        .font_family("Consolas")
        .whitespace_nowrap()
        .overflow_hidden()
        .child(text.into());
    if width > 0. {
        cell = cell.w(px(width)).flex_none();
    } else {
        cell = cell.flex_1();
    }
    cell.into_any_element()
}

fn push_debug_lines(rows: &mut Vec<AnyElement>, ink: Ink, lines: &[String], empty: &str) {
    if lines.is_empty() {
        rows.push(support(empty.to_string(), ink));
        return;
    }
    for line in lines {
        rows.push(mono_line(
            SharedString::from(format!("d-{}", rows.len())),
            line.clone(),
            ink,
            false,
        ));
    }
}
