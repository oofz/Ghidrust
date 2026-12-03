//! Google Material Design / Material 3 icon SVGs (24×24 viewBox), painted with egui.
//! Source paths: https://github.com/google/material-design-icons (Apache-2.0).
//! No emoji. No extra icon crates — paths are inlined and stroked/filled via Painter.

use eframe::egui::{self, Color32, Pos2, Rect, Sense, Stroke, Ui, Vec2};
use ghidrust_core::FibScale;

/// Material Icons 24dp viewBox.
const VB: f32 = 24.0;

#[derive(Clone, Copy)]
pub enum M3Icon {
    /// material: folder
    Folder,
    /// material: check_circle (filled check for "analyzed")
    CheckCircle,
    /// material: radio_button_unchecked (hollow for "not analyzed")
    RadioUnchecked,
    /// material: play_arrow (active / current file)
    PlayArrow,
    /// Chip / integrated circuit (Reverse).
    Chip,
    /// Shield (Defend).
    Shield,
    /// Four-point spark (Agent).
    Spark,
    /// Magnifying glass.
    Search,
    /// Notification bell.
    Bell,
    /// Settings gear.
    Gear,
    /// Hexagon mark.
    Hex,
}

/// Paint a Material 3 icon at the cursor; advances UI by `size`.
pub fn m3_icon(ui: &mut Ui, icon: M3Icon, size: f32, color: Color32) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    if ui.is_rect_visible(rect) {
        paint_icon(ui.painter(), rect, icon, color);
    }
    response
}

/// Paint an icon inside an existing rect (no extra allocation).
pub fn m3_icon_in(painter: &egui::Painter, rect: Rect, icon: M3Icon, color: Color32) {
    paint_icon(painter, rect, icon, color);
}

/// M3 icon button: 48dp target, circular state layer from [`crate::theme::apply_spec`].
pub fn m3_icon_button(ui: &mut Ui, icon: M3Icon, tint: Color32) -> egui::Response {
    let (rect, resp) =
        ui.allocate_exact_size(Vec2::splat(crate::theme::TOUCH_TARGET), Sense::click());
    if let Some(fill) = crate::theme::state_fill(ui, &resp) {
        let layer = Rect::from_center_size(rect.center(), Vec2::splat(crate::theme::STATE_LAYER));
        let radius = egui::CornerRadius::same(crate::theme::pill_radius(crate::theme::STATE_LAYER));
        ui.painter().rect_filled(layer, radius, fill);
    }
    let icon_rect = Rect::from_center_size(rect.center(), Vec2::splat(crate::theme::ICON_SIZE));
    m3_icon_in(ui.painter(), icon_rect, icon, tint);
    resp
}

fn paint_icon(painter: &egui::Painter, rect: Rect, icon: M3Icon, color: Color32) {
    let s = rect.width().min(rect.height());
    let origin = rect.center() - Vec2::splat(s * 0.5);
    let map = |x: f32, y: f32| -> Pos2 { Pos2::new(origin.x + x / VB * s, origin.y + y / VB * s) };
    let stroke = Stroke::new((s / VB) * 1.75, color);

    match icon {
        M3Icon::Folder => {
            // Path: M10 4H4c-1.1 0-2 .9-2 2v12c0 1.1.9 2 2 2h16c1.1 0 2-.9 2-2V8c0-1.1-.9-2-2-2h-8l-2-2z
            let pts = [
                map(10.0, 4.0),
                map(4.0, 4.0),
                map(2.0, 6.0),
                map(2.0, 18.0),
                map(4.0, 20.0),
                map(20.0, 20.0),
                map(22.0, 18.0),
                map(22.0, 8.0),
                map(20.0, 6.0),
                map(12.0, 6.0),
                map(10.0, 4.0),
            ];
            painter.add(egui::Shape::convex_polygon(
                pts.to_vec(),
                color.gamma_multiply(0.35),
                stroke,
            ));
        }
        M3Icon::CheckCircle => {
            // Outer circle fill + check mark
            let c = map(12.0, 12.0);
            let r = (s / VB) * 9.0;
            painter.circle_filled(c, r, color);
            // check: (9,12) -> (11,14) -> (16,9)  — white on colored circle
            let ink = if color.r() as u16 + color.g() as u16 + color.b() as u16 > 400 {
                Color32::from_rgb(0x1C, 0x1B, 0x1F)
            } else {
                Color32::from_rgb(0xFF, 0xFB, 0xFE)
            };
            let check_stroke = Stroke::new((s / VB) * 2.0, ink);
            painter.line_segment([map(9.0, 12.0), map(11.0, 14.5)], check_stroke);
            painter.line_segment([map(11.0, 14.5), map(16.0, 9.0)], check_stroke);
        }
        M3Icon::RadioUnchecked => {
            let c = map(12.0, 12.0);
            let r = (s / VB) * 8.5;
            painter.circle_stroke(c, r, stroke);
        }
        M3Icon::PlayArrow => {
            // Triangle pointing right: (8,5) (8,19) (19,12)
            let pts = [map(8.0, 5.0), map(8.0, 19.0), map(19.0, 12.0)];
            painter.add(egui::Shape::convex_polygon(
                pts.to_vec(),
                color,
                Stroke::NONE,
            ));
        }
        M3Icon::Chip => {
            let body = [
                map(7.0, 7.0),
                map(17.0, 7.0),
                map(17.0, 17.0),
                map(7.0, 17.0),
            ];
            painter.add(egui::Shape::convex_polygon(
                body.to_vec(),
                color.gamma_multiply(0.28),
                stroke,
            ));
            let die = [
                map(10.0, 10.0),
                map(14.0, 10.0),
                map(14.0, 14.0),
                map(10.0, 14.0),
            ];
            painter.add(egui::Shape::convex_polygon(
                die.to_vec(),
                Color32::TRANSPARENT,
                stroke,
            ));
            let pins = [
                (4.0, 9.0, 7.0, 9.0),
                (4.0, 12.0, 7.0, 12.0),
                (4.0, 15.0, 7.0, 15.0),
                (17.0, 9.0, 20.0, 9.0),
                (17.0, 12.0, 20.0, 12.0),
                (17.0, 15.0, 20.0, 15.0),
                (9.0, 4.0, 9.0, 7.0),
                (12.0, 4.0, 12.0, 7.0),
                (15.0, 4.0, 15.0, 7.0),
                (9.0, 17.0, 9.0, 20.0),
                (12.0, 17.0, 12.0, 20.0),
                (15.0, 17.0, 15.0, 20.0),
            ];
            for (x1, y1, x2, y2) in pins {
                painter.line_segment([map(x1, y1), map(x2, y2)], stroke);
            }
        }
        M3Icon::Shield => {
            let pts = [
                map(12.0, 2.5),
                map(5.0, 5.5),
                map(5.0, 11.0),
                map(12.0, 21.0),
                map(19.0, 11.0),
                map(19.0, 5.5),
            ];
            painter.add(egui::Shape::convex_polygon(
                pts.to_vec(),
                color.gamma_multiply(0.35),
                stroke,
            ));
        }
        M3Icon::Spark => {
            let vertical = [
                map(12.0, 2.5),
                map(14.2, 12.0),
                map(12.0, 21.5),
                map(9.8, 12.0),
            ];
            let horizontal = [
                map(2.5, 12.0),
                map(12.0, 14.2),
                map(21.5, 12.0),
                map(12.0, 9.8),
            ];
            painter.add(egui::Shape::convex_polygon(
                vertical.to_vec(),
                color,
                Stroke::NONE,
            ));
            painter.add(egui::Shape::convex_polygon(
                horizontal.to_vec(),
                color,
                Stroke::NONE,
            ));
        }
        M3Icon::Search => {
            let c = map(10.5, 10.5);
            let r = (s / VB) * 6.0;
            painter.circle_stroke(c, r, stroke);
            painter.line_segment([map(15.0, 15.0), map(20.5, 20.5)], stroke);
        }
        M3Icon::Bell => {
            let pts = [
                map(12.0, 3.5),
                map(8.0, 8.5),
                map(7.0, 15.0),
                map(4.5, 17.5),
                map(19.5, 17.5),
                map(17.0, 15.0),
                map(16.0, 8.5),
            ];
            painter.add(egui::Shape::convex_polygon(
                pts.to_vec(),
                color.gamma_multiply(0.35),
                stroke,
            ));
            painter.circle_filled(map(12.0, 20.0), (s / VB) * 1.6, color);
        }
        M3Icon::Gear => {
            let c = map(12.0, 12.0);
            let unit = s / VB;
            painter.circle_stroke(c, unit * 3.0, stroke);
            painter.circle_stroke(c, unit * 6.2, stroke);
            for i in 0..8 {
                let a = i as f32 * std::f32::consts::FRAC_PI_4;
                let (sa, ca) = a.sin_cos();
                painter.line_segment(
                    [
                        map(12.0 + 5.2 * ca, 12.0 + 5.2 * sa),
                        map(12.0 + 9.4 * ca, 12.0 + 9.4 * sa),
                    ],
                    stroke,
                );
            }
        }
        M3Icon::Hex => {
            let pts = [
                map(12.0, 3.2),
                map(19.6, 7.6),
                map(19.6, 16.4),
                map(12.0, 20.8),
                map(4.4, 16.4),
                map(4.4, 7.6),
            ];
            painter.add(egui::Shape::convex_polygon(
                pts.to_vec(),
                color.gamma_multiply(0.22),
                stroke,
            ));
        }
    }
}

/// Material 3 linear progress indicator (4dp track + primary fill).
pub fn m3_linear_progress(ui: &mut Ui, fraction: f32, primary: Color32, track: Color32) {
    let height = FibScale::SM;
    let width = ui.available_width().max(FibScale::XL3);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    ui.painter()
        .rect_filled(rect, egui::CornerRadius::same(FibScale::XXS as u8), track);
    let f = fraction.clamp(0.0, 1.0);
    if f > 0.0 {
        let mut fill = rect;
        fill.set_width((rect.width() * f).max(if f > 0.0 { FibScale::XXS } else { 0.0 }));
        ui.painter()
            .rect_filled(fill, egui::CornerRadius::same(FibScale::XXS as u8), primary);
    }
}

/// Status row: Material check_circle or radio_button_unchecked + label text (no emoji).
pub fn status_badge(ui: &mut Ui, analyzed: bool, analyzed_color: Color32, muted: Color32) {
    use ghidrust_core::FibScale;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = FibScale::SM;
        if analyzed {
            m3_icon(ui, M3Icon::CheckCircle, FibScale::LG, analyzed_color);
            ui.label(
                egui::RichText::new("Analyzed")
                    .small()
                    .color(analyzed_color),
            );
        } else {
            m3_icon(ui, M3Icon::RadioUnchecked, FibScale::LG, muted);
            ui.label(egui::RichText::new("Not analyzed").small().color(muted));
        }
    });
}
