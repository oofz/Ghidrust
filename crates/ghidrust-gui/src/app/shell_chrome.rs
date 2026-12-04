//! Shell chrome - left rail, top bar, and status line.
//!
//! Back, Forward, Go To, Bookmark, and the window shortcuts live in the command palette.
//!
//! Extracted per demonolith Wave 3. Nested under `app` for private field access.

use super::GhidrustApp;
use crate::icons::m3_linear_progress;
use eframe::egui::{self, Color32};

impl GhidrustApp {
    /// Draw nav toolbar and status bar panels.
    pub(crate) fn draw_shell_chrome(&mut self, ctx: &egui::Context) {
        let mut shell = super::ws_shell::ShellUi::load(ctx);
        super::ws_shell::take_palette_shortcut(ctx, &mut shell);
        self.draw_shell_rail(ctx);
        self.draw_shell_top_bar(ctx, &mut shell);

        let status_tokens = self.tokens();
        let status_frame = egui::Frame::side_top_panel(&ctx.style())
            .fill(Color32::from_rgb(
                status_tokens.surface[0],
                status_tokens.surface[1],
                status_tokens.surface[2],
            ))
            .stroke(egui::Stroke::new(
                status_tokens.stroke_width,
                Color32::from_rgb(
                    status_tokens.outline_variant[0],
                    status_tokens.outline_variant[1],
                    status_tokens.outline_variant[2],
                ),
            ));
        egui::TopBottomPanel::bottom("status")
            .frame(status_frame)
            .show(ctx, |ui| {
                if let Some(frac) = self.analysis_progress_fraction() {
                    let t = self.tokens();
                    let on_surface =
                        Color32::from_rgb(t.on_surface[0], t.on_surface[1], t.on_surface[2]);
                    let primary = Color32::from_rgb(t.primary[0], t.primary[1], t.primary[2]);
                    let track = Color32::from_rgb(
                        t.surface_container[0],
                        t.surface_container[1],
                        t.surface_container[2],
                    )
                    .gamma_multiply(1.4);
                    let (label, pct) = self
                        .analysis_job
                        .as_ref()
                        .map(|j| {
                            let n = j.names.len().max(1);
                            let cur = j
                                .names
                                .get(j.index)
                                .cloned()
                                .unwrap_or_else(|| "finishing…".into());
                            (
                                format!(
                                    "Analyzing {} - {}/{} {cur}{}",
                                    j.file_label,
                                    (j.index + 1).min(n),
                                    n,
                                    if j.use_gpu {
                                        " · GPU experimental"
                                    } else {
                                        ""
                                    }
                                ),
                                (frac * 100.0) as u32,
                            )
                        })
                        .unwrap_or_else(|| ("Analyzing…".into(), 0));
                    ui.label(crate::theme::body_medium(label, on_surface));
                    m3_linear_progress(ui, frac, primary, track);
                    ui.label(crate::theme::label_medium(format!("{pct}%"), on_surface));
                } else {
                    self.draw_idle_status(ui);
                }
            });

        self.draw_command_palette(ctx, &mut shell);
        shell.store(ctx);
    }
}
