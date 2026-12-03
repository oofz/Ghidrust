//! Defend workspace.
//!
//! Network host in the center. The bell focuses Alerts once through
//! `NetworkState::focus_tab`; this draw does not assign `active_tab`.
//!
//! The orchestrator calls [`GhidrustApp::draw_defend_workspace`]; until that
//! call lands, this module is unreachable from the frame loop.

#![allow(dead_code)]

use super::GhidrustApp;
use crate::layout_tokens::card_frame;
use eframe::egui::{self, Color32};

impl GhidrustApp {
    /// Network workspace. Opens its own central panel; call it instead of the
    /// reverse dock when `workspace == Defend`.
    pub(crate) fn draw_defend_workspace(&mut self, ctx: &egui::Context) {
        // The Grok PTY is not on this page. Drop a sticky capture from another workspace
        // so listing hotkeys work on this frame.
        self.grok_pane.keyboard_captured = false;
        crate::network::tick_host(ctx, &mut self.network);

        let t = self.tokens();
        let d = self.theme_spec().density;
        let muted = rgb(t.on_surface_variant);
        let surface = rgb(t.surface);
        let container = rgb(t.surface_container);

        egui::CentralPanel::default()
            .frame(egui::Frame::central_panel(&ctx.style()).fill(surface))
            .show(ctx, |ui| {
                let outline = ui.visuals().widgets.inactive.bg_stroke;
                card_frame(ui, &d)
                    .fill(container)
                    .stroke(outline)
                    .show(ui, |ui| {
                        ui.set_min_size(ui.available_size());
                        crate::network::render_host_body(&mut self.network, ui, muted);
                    });
            });

        if let Some((va, id)) = self.network.take_pending_open_reverse() {
            self.open_in_reverse(va, Some(id));
        }
    }
}

fn rgb(c: [u8; 3]) -> Color32 {
    Color32::from_rgb(c[0], c[1], c[2])
}
