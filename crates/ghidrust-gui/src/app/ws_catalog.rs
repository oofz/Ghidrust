//! Catalog workspace: program tables, graphs, entropy, registers, and scripts.
//!
//! Pane bodies stay on their current methods. This opener does not clear
//! `pane_open` and does not paint a second copy of a window.

use super::GhidrustApp;
use eframe::egui;

impl GhidrustApp {
    /// Show every provider window that is already open, including catalog panes.
    ///
    /// Does not hide a pane. `draw_provider_panes` is the painter; call this
    /// instead of that function, not in addition to it.
    pub(crate) fn draw_catalog_workspace(&mut self, ctx: &egui::Context) {
        self.draw_provider_panes(ctx);
    }
}
