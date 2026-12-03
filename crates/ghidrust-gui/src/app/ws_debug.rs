//! Debug workspace.
//!
//! Transport row plus the ten debugger tabs. The floating host
//! (`debugger::draw_host`) and the Launch dialog stay on their current call sites.
//!
//! The orchestrator calls [`GhidrustApp::draw_debug_workspace`]; until that
//! call lands, this module is unreachable from the frame loop.

#![allow(dead_code)]

use super::GhidrustApp;
use crate::debugger::{DebuggerAction, DebuggerPane};
use crate::layout_tokens::{card_frame, chip_frame};
use eframe::egui::{self, Color32};

impl GhidrustApp {
    /// Debugger workspace. Opens its own central panel; call it instead of the
    /// reverse dock when `workspace == Debug`.
    pub(crate) fn draw_debug_workspace(&mut self, ctx: &egui::Context) {
        self.take_debug_shortcuts(ctx);

        let t = self.tokens();
        let d = self.theme_spec().density;
        let muted = rgb(t.on_surface_variant);
        let surface = rgb(t.surface);
        let container = rgb(t.surface_container);
        let low = rgb(t.surface_container_low);

        egui::CentralPanel::default()
            .frame(egui::Frame::central_panel(&ctx.style()).fill(surface))
            .show(ctx, |ui| {
                let avail = ui.available_size();
                ui.set_min_size(avail);
                let outline = ui.visuals().widgets.inactive.bg_stroke;
                card_frame(ui, &d)
                    .fill(container)
                    .stroke(outline)
                    .show(ui, |ui| {
                        chip_frame(ui, &d).fill(low).stroke(outline).show(ui, |ui| {
                            self.draw_debug_transport(ui);
                        });
                        ui.add_space(d.space_sm);
                        crate::debugger::render_session_bar(&mut self.debugger, ui, muted);
                        if let Some(err) = self.debugger.live_error.clone() {
                            crate::debugger::err_row(ui, &err);
                        }
                        ui.separator();
                        chip_frame(ui, &d).fill(low).stroke(outline).show(ui, |ui| {
                            crate::debugger::render_tab_strip(
                                &mut self.debugger,
                                ui,
                                "dbg_ws_tab_strip",
                            );
                        });
                        ui.separator();
                        let pane = self.debugger.active_tab;
                        crate::debugger::render_pane_body(pane, &mut self.debugger, ui, muted);
                    });
            });
        crate::debugger::draw_launch_dialog(ctx, &mut self.debugger, muted);
    }

    fn draw_debug_transport(&mut self, ui: &mut egui::Ui) {
        let dbg = self.debugger.is_debug_mode();
        egui::ScrollArea::horizontal()
            .id_salt("dbg_ws_transport")
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    for act in DebuggerAction::ALL {
                        let enabled = transport_enabled(*act, dbg);
                        if ui
                            .add_enabled(enabled, egui::Button::new(act.label()))
                            .on_hover_text(transport_hover(*act, dbg))
                            .clicked()
                        {
                            self.run_debugger_action(*act);
                        }
                    }
                    ui.separator();
                    let mut tool = self.debugger.enabled;
                    if ui.checkbox(&mut tool, "Debugger tool mode").changed() {
                        if tool {
                            self.debugger.enable_tool();
                        } else {
                            self.debugger.enabled = false;
                            self.debugger.host_open = false;
                        }
                    }
                    ui.separator();
                    crate::debugger::render_debug_extras(&mut self.debugger, ui);
                });
            });
    }

    /// Same branches as the Debugger menu. Step keys use these handlers too.
    pub(crate) fn run_debugger_action(&mut self, act: DebuggerAction) {
        match act {
            DebuggerAction::Launch => {
                let prefill = {
                    let p = self.path_input.trim();
                    if !p.is_empty() && std::path::Path::new(p).is_file() {
                        Some(std::path::PathBuf::from(p))
                    } else {
                        None
                    }
                };
                self.debugger.open_launch_ui(prefill.as_deref());
            }
            DebuggerAction::Attach => self.debugger.open_attach_ui(),
            DebuggerAction::Disconnect => self.debugger.detach_session(),
            DebuggerAction::ShowWatches => {
                self.debugger.focus_tab(DebuggerPane::Watches);
            }
            DebuggerAction::ToggleBreakpoint => self.toggle_listing_breakpoint(),
            DebuggerAction::Continue => self.debugger.debug_continue(),
            DebuggerAction::Interrupt => self.debugger.debug_pause(),
            DebuggerAction::StepInto => self.debugger.debug_step(false),
            DebuggerAction::StepOver => self.debugger.debug_step(true),
            DebuggerAction::StepOut => self.debugger.debug_step_out(),
        }
    }

    fn toggle_listing_breakpoint(&mut self) {
        if let Some(va) = self.listing_focus_va {
            self.debugger.toggle_breakpoint_live(va);
            self.debugger.focus_tab(DebuggerPane::Breakpoints);
        } else {
            self.status = "Select a listing address before toggling a breakpoint".into();
            self.log_warn(self.status.clone());
        }
    }

    /// F5 / F7 / F8 / Shift+F8 / F3 call the existing debug handlers.
    /// Step keys stay inert in observe mode, matching the disabled transport buttons.
    fn take_debug_shortcuts(&mut self, ctx: &egui::Context) {
        if self.grok_pane.keyboard_captured || ctx.wants_keyboard_input() {
            return;
        }
        let dbg = self.debugger.is_debug_mode();
        let (step_out, cont, step_into, step_over, brk) = ctx.input_mut(|i| {
            (
                dbg && i.consume_key(egui::Modifiers::SHIFT, egui::Key::F8),
                dbg && i.consume_key(egui::Modifiers::NONE, egui::Key::F5),
                dbg && i.consume_key(egui::Modifiers::NONE, egui::Key::F7),
                dbg && i.consume_key(egui::Modifiers::NONE, egui::Key::F8),
                i.consume_key(egui::Modifiers::NONE, egui::Key::F3),
            )
        });
        if cont {
            self.debugger.debug_continue();
        }
        if step_into {
            self.debugger.debug_step(false);
        }
        if step_over {
            self.debugger.debug_step(true);
        }
        if step_out {
            self.debugger.debug_step_out();
        }
        if brk {
            self.toggle_listing_breakpoint();
        }
    }
}

fn transport_enabled(act: DebuggerAction, dbg: bool) -> bool {
    match act {
        DebuggerAction::Continue
        | DebuggerAction::Interrupt
        | DebuggerAction::StepInto
        | DebuggerAction::StepOver
        | DebuggerAction::StepOut => dbg,
        DebuggerAction::Launch
        | DebuggerAction::Attach
        | DebuggerAction::Disconnect
        | DebuggerAction::ToggleBreakpoint
        | DebuggerAction::ShowWatches => true,
    }
}

fn transport_hover(act: DebuggerAction, dbg: bool) -> &'static str {
    if !transport_enabled(act, dbg) {
        return "Requires mode=debug";
    }
    match act {
        DebuggerAction::Launch => {
            "CreateProcess CREATE_SUSPENDED + read-only session, then Resume (not a debug break-at-entry)"
        }
        DebuggerAction::Attach => "Open Debugger on Targets and refresh the process list",
        DebuggerAction::Disconnect => "Detach the live process session (read-only bridge)",
        DebuggerAction::ShowWatches => "Open Debugger → Watches tab",
        DebuggerAction::ToggleBreakpoint => "Toggle a session-only breakpoint at the listing VA",
        DebuggerAction::Continue => "Continue the attached debug session",
        DebuggerAction::Interrupt => "Pause the attached debug session",
        DebuggerAction::StepInto => "Step into on the active thread",
        DebuggerAction::StepOver => "Step over on the active thread",
        DebuggerAction::StepOut => "Step out on the active thread",
    }
}

fn rgb(c: [u8; 3]) -> Color32 {
    Color32::from_rgb(c[0], c[1], c[2])
}
