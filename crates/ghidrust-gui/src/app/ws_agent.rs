//! Agent workspace. The embedded Grok PTY is the session.
//!
//! [`GhidrustApp::draw_agent_workspace`] paints the live Grok terminal and the
//! console. Call it instead of the listing central panel, and do not paint the
//! PTY again in the same pass (the bottom dock also paints it).

#![allow(dead_code)]

use super::GhidrustApp;
use crate::agent_pane::BottomTab;
use crate::layout_tokens::card_frame;
use crate::panes::PaneKind;
use eframe::egui::{self, Color32};

fn token_rgb(c: [u8; 3]) -> Color32 {
    Color32::from_rgb(c[0], c[1], c[2])
}

impl GhidrustApp {
    /// Grok session and Console side by side. `keyboard_captured` stays with the terminal.
    ///
    /// Opens one central panel. Script, text editor, and Python panes render here
    /// when `pane_open` says they are open.
    pub(crate) fn draw_agent_workspace(&mut self, ctx: &egui::Context) {
        self.grok_pane.poll();

        let t = self.tokens();
        let d = self.theme_spec().density;
        let surface = token_rgb(t.surface);
        let container = token_rgb(t.surface_container);
        let scripts = self.script_panes_open();

        egui::CentralPanel::default()
            .frame(egui::Frame::central_panel(&ctx.style()).fill(surface))
            .show(ctx, |ui| {
                let outline = ui.visuals().widgets.inactive.bg_stroke;

                let rest = ui.available_height();
                let y_gap = ui.spacing().item_spacing.y;
                let script_h = if scripts {
                    d.console_min.min(rest * 0.40)
                } else {
                    0.0
                };
                let split_h = if scripts {
                    (rest - script_h - y_gap).max(0.0)
                } else {
                    rest
                };
                let gap = ui.spacing().item_spacing.x;
                let full = ui.available_width();
                let max_w = (full - gap - d.field_compact).max(d.field_narrow);
                let grok_w = ((full - gap) * 0.58).clamp(d.field_std.min(max_w), max_w);

                ui.allocate_ui_with_layout(
                    egui::vec2(full, split_h),
                    egui::Layout::left_to_right(egui::Align::Min),
                    |ui| {
                        ui.spacing_mut().item_spacing.x = gap;
                        ui.allocate_ui_with_layout(
                            egui::vec2(grok_w, split_h),
                            egui::Layout::top_down(egui::Align::Min),
                            |ui| {
                                card_frame(ui, &d)
                                    .fill(container)
                                    .stroke(outline)
                                    .show(ui, |ui| {
                                        ui.set_min_size(ui.available_size());
                                        self.agent_grok_column(ui);
                                    });
                            },
                        );
                        let rest_w = ui.available_width();
                        ui.allocate_ui_with_layout(
                            egui::vec2(rest_w, split_h),
                            egui::Layout::top_down(egui::Align::Min),
                            |ui| {
                                card_frame(ui, &d)
                                    .fill(container)
                                    .stroke(outline)
                                    .show(ui, |ui| {
                                        ui.set_min_size(ui.available_size());
                                        self.agent_console_column(ui);
                                    });
                            },
                        );
                    },
                );

                if scripts {
                    ui.allocate_ui_with_layout(
                        egui::vec2(ui.available_width(), script_h),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            card_frame(ui, &d)
                                .fill(container)
                                .stroke(outline)
                                .show(ui, |ui| {
                                    ui.set_min_size(ui.available_size());
                                    self.draw_agent_script_panes(ui);
                                });
                        },
                    );
                }
            });
    }

    fn script_panes_open(&self) -> bool {
        self.is_pane_open(PaneKind::ScriptManager)
            || self.is_pane_open(PaneKind::TextEditor)
            || self.is_pane_open(PaneKind::Python)
    }

    fn agent_grok_column(&mut self, ui: &mut egui::Ui) {
        let selected = self.grok_pane.tab == BottomTab::Grok;
        if ui
            .selectable_label(
                selected,
                egui::RichText::new("Grok").size(crate::theme::TYPE_TITLE_MEDIUM),
            )
            .clicked()
        {
            self.grok_pane.tab = BottomTab::Grok;
        }
        ui.separator();
        // Same bar as the bottom dock: Start Grok, or Stop / Restart once the PTY is up.
        // Console staying visible must not clear keyboard_captured.
        self.render_grok_tab(ui);
    }

    fn agent_console_column(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let selected = self.grok_pane.tab == BottomTab::Console;
            if ui
                .selectable_label(
                    selected,
                    egui::RichText::new("Console").size(crate::theme::TYPE_TITLE_MEDIUM),
                )
                .clicked()
            {
                self.grok_pane.tab = BottomTab::Console;
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add(egui::Button::new("Clear").min_size(egui::vec2(
                        crate::theme::TOUCH_TARGET,
                        crate::theme::TOUCH_TARGET,
                    )))
                    .clicked()
                {
                    let ctx = ui.ctx().clone();
                    super::ws_shell::invoke(self, "console.clear", &ctx);
                }
            });
        });
        ui.separator();
        // Info / Warn / Error prefixes stay in render_console_tab.
        self.render_console_tab(ui);
    }

    fn draw_agent_script_panes(&mut self, ui: &mut egui::Ui) {
        let t = self.tokens();
        let primary = token_rgb(t.primary);
        let muted = token_rgb(t.on_surface_variant);
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let mut any = false;
                if self.is_pane_open(PaneKind::ScriptManager) {
                    self.ui_script_manager_pane(ui, muted, primary);
                    any = true;
                }
                if self.is_pane_open(PaneKind::TextEditor) {
                    if any {
                        ui.separator();
                    }
                    self.ui_text_editor_pane(ui, muted, primary);
                    any = true;
                }
                if self.is_pane_open(PaneKind::Python) {
                    if any {
                        ui.separator();
                    }
                    self.ui_mcp_repl_pane(ui, muted, primary);
                }
            });
    }
}
