//! Shell commands.
//!
//! The menu bar is gone. Every former menu action is an arm in
//! [`super::ws_shell::invoke`], reached from the palette, gear, rail, or shortcut.

use super::GhidrustApp;
use eframe::egui;

impl GhidrustApp {
    /// Kept so the frame loop has one call site. The bar itself is not drawn.
    pub(crate) fn draw_menubar(&mut self, _ctx: &egui::Context) {}
}
