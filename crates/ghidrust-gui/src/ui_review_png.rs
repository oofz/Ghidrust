//! Off-screen verification pictures of the GPUI shell.
//! Uses the exact layout constants (`gpui_layout`), M3 tokens (`ghidrust_core`),
//! 24×24 SVG icon geometry (`gpui_icons`), and real binary disassembly/decompile
//! (`gpui_click::perform("file.load", ...)`) so the PNGs match the GPUI shell 1:1.

use crate::debugger::DebuggerPane;
use crate::gpui_click::{perform, ClickState};
use crate::decomp_tokens::{self, TokenKind};
use crate::gpui_icons::{icon_shapes, Glyph, IconShape};
use crate::gpui_layout::{
    menu_label_parts, menu_popup_origin, menu_separator_before, Menu, MENUS, DESKTOP_BAR_H,
    DESKTOP_BODY, DESKTOP_CARD_RADIUS, DESKTOP_CODE, DESKTOP_DIALOG_W, DESKTOP_HIT, DESKTOP_ICON,
    DESKTOP_LABEL, DESKTOP_MENU, DESKTOP_MENU_ROW_H, DESKTOP_RADIUS, DESKTOP_RAIL_W, DESKTOP_SPACE,
};
use crate::gpui_panes::{
    active_function_info, format_byte_size, function_nav_rows, program_reverse_stats,
    section_nav_rows, DecompEngine,
};
use crate::network::{
    self, correlate_interfaces, enrich_connections, EnrichedConnection, IfaceSummary,
    InterfaceUsage, NetworkPane,
};
use ghidrust_core::{
    disassemble_range_ex_opts, theme_spec, AppearanceTheme, DisasmMode, ThemeMode, ThemeSpec,
};
use ghidrust_net_schema::{Confidence, ConnectionView};
use std::collections::HashMap;
use std::path::PathBuf;

const W: i32 = 1280;
const H: i32 = 800;

struct Canvas {
    px: Vec<u8>,
}

impl Canvas {
    fn new(tokens: &ghidrust_core::M3Tokens) -> Self {
        let mut c = Self {
            px: vec![0; (W * H * 4) as usize],
        };
        c.fill(0, 0, W, H, tokens.surface);
        c
    }

    #[inline]
    fn blend_px(&mut self, x: i32, y: i32, color: [u8; 3], alpha: f32) {
        if x < 0 || y < 0 || x >= W || y >= H || alpha <= 0.001 {
            return;
        }
        let a = alpha.clamp(0.0, 1.0);
        let i = ((y * W + x) * 4) as usize;
        if a >= 0.999 {
            self.px[i] = color[2];
            self.px[i + 1] = color[1];
            self.px[i + 2] = color[0];
            self.px[i + 3] = 255;
            return;
        }
        let inv = 1.0 - a;
        self.px[i] = (color[2] as f32 * a + self.px[i] as f32 * inv).round() as u8;
        self.px[i + 1] = (color[1] as f32 * a + self.px[i + 1] as f32 * inv).round() as u8;
        self.px[i + 2] = (color[0] as f32 * a + self.px[i + 2] as f32 * inv).round() as u8;
        self.px[i + 3] = 255;
    }

    fn fill(&mut self, x: i32, y: i32, w: i32, h: i32, color: [u8; 3]) {
        for yy in y.max(0)..(y + h).min(H) {
            for xx in x.max(0)..(x + w).min(W) {
                let i = ((yy * W + xx) * 4) as usize;
                self.px[i] = color[2];
                self.px[i + 1] = color[1];
                self.px[i + 2] = color[0];
                self.px[i + 3] = 255;
            }
        }
    }

    fn fill_rounded(&mut self, x: f32, y: f32, w: f32, h: f32, r: f32, color: [u8; 3]) {
        let r = r.min(w * 0.5).min(h * 0.5).max(0.0);
        let cx = x + w * 0.5;
        let cy = y + h * 0.5;
        let bx = w * 0.5 - r;
        let by = h * 0.5 - r;
        let x0 = (x.floor() as i32 - 1).max(0);
        let y0 = (y.floor() as i32 - 1).max(0);
        let x1 = ((x + w).ceil() as i32 + 1).min(W);
        let y1 = ((y + h).ceil() as i32 + 1).min(H);
        for py in y0..y1 {
            let dy = (py as f32 + 0.5 - cy).abs() - by;
            for px in x0..x1 {
                let dx = (px as f32 + 0.5 - cx).abs() - bx;
                let d = (dx.max(0.0).hypot(dy.max(0.0)) + dx.max(dy).min(0.0)) - r;
                let cov = (0.5 - d).clamp(0.0, 1.0);
                if cov > 0.001 {
                    self.blend_px(px, py, color, cov);
                }
            }
        }
    }

    fn stroke_rounded(&mut self, x: f32, y: f32, w: f32, h: f32, r: f32, color: [u8; 3]) {
        let r = r.min(w * 0.5).min(h * 0.5).max(0.0);
        let cx = x + w * 0.5;
        let cy = y + h * 0.5;
        let bx = w * 0.5 - r;
        let by = h * 0.5 - r;
        let x0 = (x.floor() as i32 - 1).max(0);
        let y0 = (y.floor() as i32 - 1).max(0);
        let x1 = ((x + w).ceil() as i32 + 1).min(W);
        let y1 = ((y + h).ceil() as i32 + 1).min(H);
        for py in y0..y1 {
            let dy = (py as f32 + 0.5 - cy).abs() - by;
            for px in x0..x1 {
                let dx = (px as f32 + 0.5 - cx).abs() - bx;
                let d = (dx.max(0.0).hypot(dy.max(0.0)) + dx.max(dy).min(0.0)) - r;
                // 1px stroke centered inside edge at d = -0.5
                let dist = (d + 0.5).abs();
                let cov = (0.55 - dist).clamp(0.0, 1.0);
                if cov > 0.001 {
                    self.blend_px(px, py, color, cov);
                }
            }
        }
    }

    fn shadow_rounded(&mut self, x: f32, y: f32, w: f32, h: f32, r: f32, spread: f32, dark: bool) {
        let r = r.min(w * 0.5).min(h * 0.5).max(0.0);
        let cx = x + w * 0.5;
        let cy = y + 3.0 + h * 0.5;
        let bx = w * 0.5 - r;
        let by = h * 0.5 - r;
        let pad = spread.ceil() as i32 + 2;
        let x0 = (x.floor() as i32 - pad).max(0);
        let y0 = ((y + 3.0).floor() as i32 - pad).max(0);
        let x1 = ((x + w).ceil() as i32 + pad).min(W);
        let y1 = ((y + 3.0 + h).ceil() as i32 + pad).min(H);
        let shadow_col = [0x0A, 0x0C, 0x12];
        let peak = if dark { 0.42 } else { 0.14 };
        for py in y0..y1 {
            let dy = (py as f32 + 0.5 - cy).abs() - by;
            for px in x0..x1 {
                let dx = (px as f32 + 0.5 - cx).abs() - bx;
                let d = (dx.max(0.0).hypot(dy.max(0.0)) + dx.max(dy).min(0.0)) - r;
                if d >= 0.0 && d < spread {
                    let t = 1.0 - d / spread;
                    self.blend_px(px, py, shadow_col, peak * t * t);
                }
            }
        }
    }

    fn draw_segment(&mut self, x1: f32, y1: f32, x2: f32, y2: f32, stroke_w: f32, color: [u8; 3]) {
        let half = stroke_w * 0.5;
        let pad = half + 1.5;
        let x0 = (x1.min(x2) - pad).floor() as i32;
        let y0 = (y1.min(y2) - pad).floor() as i32;
        let xm = (x1.max(x2) + pad).ceil() as i32;
        let ym = (y1.max(y2) + pad).ceil() as i32;
        let vx = x2 - x1;
        let vy = y2 - y1;
        let len2 = (vx * vx + vy * vy).max(1e-6);
        for py in y0.max(0)..ym.min(H) {
            let fy = py as f32 + 0.5;
            for px in x0.max(0)..xm.min(W) {
                let fx = px as f32 + 0.5;
                let t = (((fx - x1) * vx + (fy - y1) * vy) / len2).clamp(0.0, 1.0);
                let dist = (fx - (x1 + vx * t)).hypot(fy - (y1 + vy * t));
                let cov = (half + 0.5 - dist).clamp(0.0, 1.0);
                if cov > 0.001 {
                    self.blend_px(px, py, color, cov);
                }
            }
        }
    }

    fn draw_circle_stroke(&mut self, cx: f32, cy: f32, r: f32, stroke_w: f32, color: [u8; 3]) {
        let half = stroke_w * 0.5;
        let pad = r + half + 1.5;
        let x0 = (cx - pad).floor() as i32;
        let y0 = (cy - pad).floor() as i32;
        let x1 = (cx + pad).ceil() as i32;
        let y1 = (cy + pad).ceil() as i32;
        for py in y0.max(0)..y1.min(H) {
            let fy = py as f32 + 0.5;
            for px in x0.max(0)..x1.min(W) {
                let fx = px as f32 + 0.5;
                let dist = ((fx - cx).hypot(fy - cy) - r).abs();
                let cov = (half + 0.5 - dist).clamp(0.0, 1.0);
                if cov > 0.001 {
                    self.blend_px(px, py, color, cov);
                }
            }
        }
    }

    fn draw_rrect_stroke(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        r: f32,
        stroke_w: f32,
        color: [u8; 3],
    ) {
        let r = r.min(w * 0.5).min(h * 0.5).max(0.0);
        let half = stroke_w * 0.5;
        let cx = x + w * 0.5;
        let cy = y + h * 0.5;
        let bx = w * 0.5 - r;
        let by = h * 0.5 - r;
        let pad = half + 1.5;
        let x0 = (x - pad).floor() as i32;
        let y0 = (y - pad).floor() as i32;
        let x1 = (x + w + pad).ceil() as i32;
        let y1 = (y + h + pad).ceil() as i32;
        for py in y0.max(0)..y1.min(H) {
            let dy = (py as f32 + 0.5 - cy).abs() - by;
            for px in x0.max(0)..x1.min(W) {
                let dx = (px as f32 + 0.5 - cx).abs() - bx;
                let d = (dx.max(0.0).hypot(dy.max(0.0)) + dx.max(dy).min(0.0)) - r;
                let dist = d.abs();
                let cov = (half + 0.5 - dist).clamp(0.0, 1.0);
                if cov > 0.001 {
                    self.blend_px(px, py, color, cov);
                }
            }
        }
    }

    fn draw_icon(&mut self, x: f32, y: f32, size: f32, kind: Glyph, color: [u8; 3]) {
        let s = size / 24.0;
        let stroke_w = (s * 1.75).max(1.25);
        for shape in icon_shapes(kind) {
            match shape {
                IconShape::Polyline(pts, close) => {
                    for win in pts.windows(2) {
                        self.draw_segment(
                            x + win[0].0 * s,
                            y + win[0].1 * s,
                            x + win[1].0 * s,
                            y + win[1].1 * s,
                            stroke_w,
                            color,
                        );
                    }
                    if close && pts.len() >= 2 {
                        let a = pts[pts.len() - 1];
                        let b = pts[0];
                        self.draw_segment(
                            x + a.0 * s,
                            y + a.1 * s,
                            x + b.0 * s,
                            y + b.1 * s,
                            stroke_w,
                            color,
                        );
                    }
                }
                IconShape::Circle { cx, cy, r } => {
                    self.draw_circle_stroke(x + cx * s, y + cy * s, r * s, stroke_w, color);
                }
                IconShape::RoundedRect {
                    x: rx,
                    y: ry,
                    w: rw,
                    h: rh,
                    r: rr,
                } => {
                    self.draw_rrect_stroke(
                        x + rx * s,
                        y + ry * s,
                        rw * s,
                        rh * s,
                        rr * s,
                        stroke_w,
                        color,
                    );
                }
            }
        }
    }
}

struct TextCmd {
    x: i32,
    y: i32,
    text: String,
    size: i32,
    weight: i32,
    color: [u8; 3],
    tracking: i32,
    mono: bool,
}

struct Pen {
    hdc: isize,
    fonts: Vec<(i32, i32, bool, isize)>,
    later: Vec<TextCmd>,
}

impl Pen {
    fn new(hdc: isize) -> Self {
        Self {
            hdc,
            fonts: Vec::new(),
            later: Vec::new(),
        }
    }

    fn font(&mut self, size: i32, weight: i32, mono: bool) -> isize {
        if let Some((_, _, _, h)) = self
            .fonts
            .iter()
            .find(|(s, w, m, _)| *s == size && *w == weight && *m == mono)
        {
            return *h;
        }
        let family = if mono { "Consolas\0" } else { "Segoe UI\0" };
        let face: Vec<u16> = family.encode_utf16().collect();
        let h = unsafe {
            CreateFontW(
                -size,
                0,
                0,
                0,
                weight,
                0,
                0,
                0,
                1,
                0,
                0,
                5,
                0,
                face.as_ptr(),
            )
        };
        assert!(h != 0, "CreateFontW");
        self.fonts.push((size, weight, mono, h));
        h
    }

    fn width(&mut self, text: &str, size: i32, weight: i32, tracking: i32) -> i32 {
        self.width_ex(text, size, weight, tracking, false)
    }

    fn width_ex(&mut self, text: &str, size: i32, weight: i32, tracking: i32, mono: bool) -> i32 {
        let font = self.font(size, weight, mono);
        let words = wide(text);
        unsafe {
            let old = SelectObject(self.hdc, font);
            SetTextCharacterExtra(self.hdc, tracking);
            let mut sz = Size { cx: 0, cy: 0 };
            GetTextExtentPoint32W(self.hdc, words.as_ptr(), words.len() as i32, &mut sz);
            SetTextCharacterExtra(self.hdc, 0);
            SelectObject(self.hdc, old);
            sz.cx
        }
    }

    fn text(
        &mut self,
        x: i32,
        y: i32,
        text: &str,
        size: i32,
        weight: i32,
        color: [u8; 3],
        tracking: i32,
    ) {
        self.later.push(TextCmd {
            x,
            y,
            text: text.to_string(),
            size,
            weight,
            color,
            tracking,
            mono: false,
        });
    }

    fn mono(&mut self, x: i32, y: i32, text: &str, size: i32, weight: i32, color: [u8; 3]) {
        self.later.push(TextCmd {
            x,
            y,
            text: text.to_string(),
            size,
            weight,
            color,
            tracking: 0,
            mono: true,
        });
    }

    fn flush(&mut self) {
        let cmds: Vec<TextCmd> = self.later.drain(..).collect();
        for cmd in cmds {
            let font = self.font(cmd.size, cmd.weight, cmd.mono);
            let words = wide(&cmd.text);
            unsafe {
                let old = SelectObject(self.hdc, font);
                SetTextColor(self.hdc, cref(cmd.color));
                SetBkMode(self.hdc, 1);
                SetTextCharacterExtra(self.hdc, cmd.tracking);
                TextOutW(self.hdc, cmd.x, cmd.y, words.as_ptr(), words.len() as i32);
                SetTextCharacterExtra(self.hdc, 0);
                SelectObject(self.hdc, old);
            }
        }
    }
}

impl Drop for Pen {
    fn drop(&mut self) {
        for (_, _, _, h) in self.fonts.drain(..) {
            unsafe {
                DeleteObject(h);
            }
        }
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

fn cref(c: [u8; 3]) -> u32 {
    (c[2] as u32) << 16 | (c[1] as u32) << 8 | (c[0] as u32)
}

fn code_bg(tokens: &ghidrust_core::M3Tokens) -> [u8; 3] {
    if tokens.mode == ThemeMode::Dark {
        tokens.surface_container_lowest
    } else {
        tokens.surface_container_high
    }
}

struct Label {
    name: &'static str,
    x: i32,
    w: i32,
}

fn menu_labels(pen: &mut Pen) -> Vec<Label> {
    let mut x = DESKTOP_SPACE as i32;
    // Brand: px(6) + 18px hex + 6px gap + "Ghidrust" + px(6) + 4px bar gap
    let brand_w = 6 + 18 + 6 + pen.width("Ghidrust", DESKTOP_BODY as i32, 600, 0) + 6;
    x += brand_w + 8;
    let mut out = Vec::new();
    for menu in MENUS {
        let w = pen.width(menu.name, DESKTOP_MENU as i32, 400, 0) + 16;
        out.push(Label {
            name: menu.name,
            x,
            w,
        });
        x += w + 2;
    }
    out
}

fn paint_bar(
    cv: &mut Canvas,
    pen: &mut Pen,
    tokens: &ghidrust_core::M3Tokens,
    labels: &[Label],
    open_menu: Option<&str>,
    gear_active: bool,
    alerts_active: bool,
) {
    let bar_h = DESKTOP_BAR_H as i32;
    cv.fill(0, 0, W, bar_h, tokens.surface);
    cv.fill(0, bar_h - 1, W, 1, tokens.outline_variant);

    // Brand: Hex SVG mark + "Ghidrust"
    cv.draw_icon(14.0, 11.0, 18.0, Glyph::Hex, tokens.primary);
    pen.text(
        38,
        12,
        "Ghidrust",
        DESKTOP_BODY as i32,
        600,
        tokens.on_surface,
        0,
    );

    // 12 Menus
    for label in labels {
        let on = open_menu == Some(label.name);
        if on {
            cv.fill_rounded(
                label.x as f32,
                6.0,
                label.w as f32,
                28.0,
                6.0,
                tokens.primary_container,
            );
        }
        let tw = pen.width(label.name, DESKTOP_MENU as i32, 400, 0);
        let tx = label.x + (label.w - tw) / 2;
        let fg = if on {
            tokens.on_primary_container
        } else {
            tokens.on_surface
        };
        pen.text(tx, 13, label.name, DESKTOP_MENU as i32, 400, fg, 0);
    }

    // Far right icon buttons: Gear & Bell (32x32 circular)
    let gear_x = W - DESKTOP_SPACE as i32 - DESKTOP_HIT as i32;
    let bell_x = gear_x - 6 - DESKTOP_HIT as i32;
    let search_w = 228;
    let search_x = bell_x - 8 - search_w;

    // M3 Search pill
    cv.fill_rounded(
        search_x as f32,
        5.0,
        search_w as f32,
        30.0,
        15.0,
        tokens.surface_container_high,
    );
    cv.stroke_rounded(
        search_x as f32,
        5.0,
        search_w as f32,
        30.0,
        15.0,
        tokens.outline_variant,
    );
    cv.draw_icon(
        (search_x + 10) as f32,
        12.0,
        16.0,
        Glyph::Search,
        tokens.on_surface_variant,
    );
    pen.text(
        search_x + 32,
        13,
        "Search",
        DESKTOP_MENU as i32,
        400,
        tokens.on_surface_variant,
        0,
    );
    let hint_w = pen.width("Ctrl+K", 11, 400, 0);
    pen.text(
        search_x + search_w - 12 - hint_w,
        14,
        "Ctrl+K",
        11,
        400,
        tokens.on_surface_variant,
        0,
    );

    // Bell button
    if alerts_active {
        cv.fill_rounded(bell_x as f32, 4.0, 32.0, 32.0, 16.0, tokens.primary_container);
    }
    cv.draw_icon(
        (bell_x + 6) as f32,
        10.0,
        DESKTOP_ICON,
        Glyph::Bell,
        if alerts_active {
            tokens.on_primary_container
        } else {
            tokens.on_surface_variant
        },
    );

    // Gear button
    if gear_active {
        cv.fill_rounded(gear_x as f32, 4.0, 32.0, 32.0, 16.0, tokens.primary_container);
    }
    cv.draw_icon(
        (gear_x + 6) as f32,
        10.0,
        DESKTOP_ICON,
        Glyph::Gear,
        if gear_active {
            tokens.on_primary_container
        } else {
            tokens.on_surface_variant
        },
    );
}

fn paint_menu(
    cv: &mut Canvas,
    pen: &mut Pen,
    tokens: &ghidrust_core::M3Tokens,
    menu: &Menu,
    left: i32,
) {
    let (x, y) = menu_popup_origin(left as f32, DESKTOP_BAR_H);
    let x = x as i32;
    let y = y as i32;
    assert!(y >= DESKTOP_BAR_H as i32, "{}", menu.name);
    assert_eq!(x, left, "{}", menu.name);
    let row_h = DESKTOP_MENU_ROW_H as i32;
    let sep_count = menu
        .items
        .iter()
        .filter(|it| menu_separator_before(menu.name, it.id))
        .count() as i32;
    let mw = 280;
    let mh = 8 + menu.items.len() as i32 * row_h + sep_count * 9;
    let dark = tokens.mode == ThemeMode::Dark;
    cv.shadow_rounded(x as f32, y as f32, mw as f32, mh as f32, DESKTOP_RADIUS, 10.0, dark);
    cv.fill_rounded(
        x as f32,
        y as f32,
        mw as f32,
        mh as f32,
        DESKTOP_RADIUS,
        tokens.surface_container,
    );
    cv.stroke_rounded(
        x as f32,
        y as f32,
        mw as f32,
        mh as f32,
        DESKTOP_RADIUS,
        tokens.outline_variant,
    );
    let mut cy = y + 4;
    for item in menu.items {
        if menu_separator_before(menu.name, item.id) {
            cv.fill(x + 1, cy + 4, mw - 2, 1, tokens.outline_variant);
            cy += 9;
        }
        let (name, hint) = menu_label_parts(item.label);
        let ty = cy + (row_h - DESKTOP_BODY as i32) / 2;
        pen.text(
            x + 12,
            ty,
            name,
            DESKTOP_BODY as i32,
            400,
            tokens.on_surface,
            0,
        );
        if let Some(hint) = hint {
            let hw = pen.width(hint, DESKTOP_LABEL as i32, 400, 0);
            pen.text(
                x + mw - 12 - hw,
                ty + 1,
                hint,
                DESKTOP_LABEL as i32,
                400,
                tokens.on_surface_variant,
                0,
            );
        }
        cy += row_h;
    }
}

fn paint_gear_menu(cv: &mut Canvas, pen: &mut Pen, tokens: &ghidrust_core::M3Tokens) {
    let mw = 220;
    let x = W - DESKTOP_SPACE as i32 - mw;
    let y = DESKTOP_BAR_H as i32;
    let row_h = DESKTOP_MENU_ROW_H as i32;
    let items = [
        "Appearance",
        "Plugins",
        "Layouts",
        "Preferences",
        "Help",
        "About",
        "Exit",
    ];
    let mh = 8 + items.len() as i32 * row_h + 9;
    let dark = tokens.mode == ThemeMode::Dark;
    cv.shadow_rounded(x as f32, y as f32, mw as f32, mh as f32, DESKTOP_RADIUS, 10.0, dark);
    cv.fill_rounded(
        x as f32,
        y as f32,
        mw as f32,
        mh as f32,
        DESKTOP_RADIUS,
        tokens.surface_container,
    );
    cv.stroke_rounded(
        x as f32,
        y as f32,
        mw as f32,
        mh as f32,
        DESKTOP_RADIUS,
        tokens.outline_variant,
    );
    let mut cy = y + 4;
    for (i, label) in items.iter().enumerate() {
        if *label == "Exit" {
            cv.fill(x + 1, cy + 4, mw - 2, 1, tokens.outline_variant);
            cy += 9;
        }
        if i == 0 {
            cv.fill_rounded(
                (x + 4) as f32,
                cy as f32,
                (mw - 8) as f32,
                row_h as f32,
                6.0,
                tokens.primary_container,
            );
        }
        let ty = cy + (row_h - DESKTOP_BODY as i32) / 2;
        pen.text(
            x + 12,
            ty,
            label,
            DESKTOP_BODY as i32,
            if i == 0 { 500 } else { 400 },
            if i == 0 {
                tokens.on_primary_container
            } else {
                tokens.on_surface
            },
            0,
        );
        cy += row_h;
    }
}

fn paint_status(cv: &mut Canvas, pen: &mut Pen, tokens: &ghidrust_core::M3Tokens, text: &str) {
    let y = H - 28;
    cv.fill(0, y, W, 28, tokens.surface_container_high);
    cv.fill(0, y, W, 1, tokens.outline_variant);
    pen.text(
        12,
        y + 7,
        text,
        DESKTOP_LABEL as i32,
        400,
        tokens.on_surface_variant,
        0,
    );
}

fn section(
    cv: &mut Canvas,
    pen: &mut Pen,
    tokens: &ghidrust_core::M3Tokens,
    x: i32,
    y: i32,
    w: i32,
    title: &str,
) {
    let h = DESKTOP_MENU_ROW_H as i32;
    cv.fill(x, y, w, h, tokens.surface_container);
    cv.fill(x, y + h - 1, w, 1, tokens.outline_variant);
    if !title.is_empty() {
        pen.text(
            x + 12,
            y + 10,
            title,
            DESKTOP_LABEL as i32,
            500,
            tokens.on_surface_variant,
            1,
        );
    }
}

fn paint_filled_pill(
    cv: &mut Canvas,
    pen: &mut Pen,
    tokens: &ghidrust_core::M3Tokens,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    label: &str,
    size: i32,
    leading_icon: Option<Glyph>,
) {
    let r = h as f32 * 0.5;
    cv.fill_rounded(x as f32, y as f32, w as f32, h as f32, r, tokens.primary);
    let tw = pen.width(label, size, 500, 0);
    if let Some(icon) = leading_icon {
        let total = 14 + 6 + tw;
        let sx = x + (w - total) / 2;
        cv.draw_icon(sx as f32, (y + (h - 14) / 2) as f32, 14.0, icon, tokens.on_primary);
        pen.text(sx + 20, y + (h - size) / 2 - 1, label, size, 500, tokens.on_primary, 0);
    } else {
        let tx = x + (w - tw) / 2;
        pen.text(tx, y + (h - size) / 2 - 1, label, size, 500, tokens.on_primary, 0);
    }
}

fn paint_outlined_btn(
    cv: &mut Canvas,
    pen: &mut Pen,
    tokens: &ghidrust_core::M3Tokens,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    r: f32,
    label: &str,
    size: i32,
) {
    cv.fill_rounded(x as f32, y as f32, w as f32, h as f32, r, tokens.surface);
    cv.stroke_rounded(x as f32, y as f32, w as f32, h as f32, r, tokens.outline);
    let tw = pen.width(label, size, 500, 0);
    let tx = x + (w - tw) / 2;
    pen.text(tx, y + (h - size) / 2 - 1, label, size, 500, tokens.on_surface, 0);
}

fn paint_tab_pill(
    cv: &mut Canvas,
    pen: &mut Pen,
    tokens: &ghidrust_core::M3Tokens,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    label: &str,
    active: bool,
) {
    if active {
        cv.fill_rounded(
            x as f32,
            y as f32,
            w as f32,
            h as f32,
            6.0,
            tokens.primary_container,
        );
    }
    let weight = if active { 500 } else { 400 };
    let color = if active {
        tokens.on_primary_container
    } else {
        tokens.on_surface_variant
    };
    let tw = pen.width(label, DESKTOP_MENU as i32, weight, 0);
    let tx = x + (w - tw) / 2;
    pen.text(tx, y + (h - DESKTOP_MENU as i32) / 2 - 1, label, DESKTOP_MENU as i32, weight, color, 0);
}

fn paint_rail(cv: &mut Canvas, pen: &mut Pen, tokens: &ghidrust_core::M3Tokens, active: &str) {
    let top = DESKTOP_BAR_H as i32;
    let rail_w = DESKTOP_RAIL_W as i32;
    cv.fill(0, top, rail_w, H - top - 28, tokens.surface);
    cv.fill(rail_w - 1, top, 1, H - top - 28, tokens.outline_variant);
    let mut y = top + 12;
    for (name, glyph) in [
        ("Reverse", Glyph::Chip),
        ("Defend", Glyph::Shield),
        ("Debug", Glyph::Play),
        ("Project", Glyph::Folder),
    ] {
        paint_rail_item(cv, pen, tokens, y, name, glyph, name == active);
        y += 62;
    }
    paint_rail_item(
        cv,
        pen,
        tokens,
        H - 28 - 64,
        "Agent",
        Glyph::Spark,
        active == "Agent",
    );
}

fn paint_rail_item(
    cv: &mut Canvas,
    pen: &mut Pen,
    tokens: &ghidrust_core::M3Tokens,
    y: i32,
    name: &str,
    glyph: Glyph,
    on: bool,
) {
    let rail_w = DESKTOP_RAIL_W as i32;
    let pill_w = 56;
    let pill_h = DESKTOP_HIT as i32;
    let px = (rail_w - pill_w) / 2;
    if on {
        cv.fill_rounded(
            px as f32,
            y as f32,
            pill_w as f32,
            pill_h as f32,
            16.0,
            tokens.primary_container,
        );
    }
    let icon_col = if on {
        tokens.on_primary_container
    } else {
        tokens.on_surface_variant
    };
    cv.draw_icon(
        (rail_w as f32 - DESKTOP_ICON) * 0.5,
        y as f32 + (pill_h as f32 - DESKTOP_ICON) * 0.5,
        DESKTOP_ICON,
        glyph,
        icon_col,
    );
    let weight = if on { 500 } else { 400 };
    let label_col = if on {
        tokens.on_surface
    } else {
        tokens.on_surface_variant
    };
    let tw = pen.width(name, DESKTOP_LABEL as i32, weight, 0);
    pen.text(
        (rail_w - tw) / 2,
        y + pill_h + 4,
        name,
        DESKTOP_LABEL as i32,
        weight,
        label_col,
        0,
    );
}

fn paint_start_body(cv: &mut Canvas, pen: &mut Pen, t: &ghidrust_core::M3Tokens) {
    let card_w = DESKTOP_DIALOG_W as i32;
    let card_h = 264;
    let x = (W - card_w) / 2;
    let y = 195;
    let dark = t.mode == ThemeMode::Dark;
    cv.shadow_rounded(
        x as f32,
        y as f32,
        card_w as f32,
        card_h as f32,
        DESKTOP_CARD_RADIUS,
        14.0,
        dark,
    );
    cv.fill_rounded(
        x as f32,
        y as f32,
        card_w as f32,
        card_h as f32,
        DESKTOP_CARD_RADIUS,
        t.surface_container,
    );
    cv.stroke_rounded(
        x as f32,
        y as f32,
        card_w as f32,
        card_h as f32,
        DESKTOP_CARD_RADIUS,
        t.outline_variant,
    );

    // Hex icon badge + Title + Subtitle
    cv.fill_rounded((x + 28) as f32, (y + 28) as f32, 40.0, 40.0, 10.0, t.primary_container);
    cv.draw_icon((x + 37) as f32, (y + 37) as f32, 22.0, Glyph::Hex, t.primary);
    pen.text(x + 80, y + 26, "Ghidrust", 20, 600, t.on_surface, 0);
    pen.text(
        x + 80,
        y + 52,
        "Open a project to reverse engineer.",
        DESKTOP_BODY as i32,
        400,
        t.on_surface_variant,
        0,
    );

    // Quiet theme switch button top-right
    let mode_lbl = if dark { "Light" } else { "Dark" };
    paint_outlined_btn(cv, pen, t, x + card_w - 28 - 72, y + 32, 72, 32, 16.0, mode_lbl, 13);

    // Primary filled pill + Outlined secondary pill
    paint_filled_pill(cv, pen, t, x + 28, y + 92, 144, 36, "Open project", DESKTOP_BODY as i32, None);
    paint_outlined_btn(
        cv,
        pen,
        t,
        x + 184,
        y + 92,
        152,
        36,
        18.0,
        "Create project",
        DESKTOP_BODY as i32,
    );

    // Recent section with tracked header + hairline
    section(cv, pen, t, x + 28, y + 154, card_w - 56, "Recent");
    pen.text(
        x + 40,
        y + 202,
        "No recent projects.",
        DESKTOP_BODY as i32,
        400,
        t.on_surface_variant,
        0,
    );
}

fn mix_col(base: [u8; 3], tint: [u8; 3], t: f32) -> [u8; 3] {
    let ch = |i: usize| (base[i] as f32 + (tint[i] as f32 - base[i] as f32) * t).round() as u8;
    [ch(0), ch(1), ch(2)]
}

fn load_tiny_fixture(analyzed: bool) -> ClickState {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/tiny_x64.pe");
    let mut st = ClickState::default();
    st.picked = Some(path);
    perform("file.load", &mut st);
    assert!(st.program.is_some(), "fixture load failed: {}", st.status);
    assert!(
        st.decomp.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false),
        "auto-decompile must populate decomp on load"
    );
    if analyzed {
        perform("reverse.auto_analyze", &mut st);
        assert!(st.analyzed, "auto analyze failed: {}", st.status);
    }
    st
}

fn paint_status_pill(
    cv: &mut Canvas,
    pen: &mut Pen,
    x: i32,
    y: i32,
    h: i32,
    label: &str,
    bg: [u8; 3],
    fg: [u8; 3],
    with_check: bool,
) -> i32 {
    let tw = pen.width(label, 11, 600, 0);
    let icon_extra = if with_check { 16 } else { 0 };
    let w = 18 + icon_extra + tw;
    cv.fill_rounded(x as f32, y as f32, w as f32, h as f32, h as f32 * 0.5, bg);
    cv.stroke_rounded(x as f32, y as f32, w as f32, h as f32, h as f32 * 0.5, fg);
    let mut tx = x + 9;
    if with_check {
        cv.draw_icon(tx as f32, (y + (h - 12) / 2) as f32, 12.0, Glyph::Check, fg);
        tx += 16;
    }
    pen.text(tx, y + (h - 11) / 2 - 1, label, 11, 600, fg, 0);
    w
}

fn paint_micro_pill(
    cv: &mut Canvas,
    pen: &mut Pen,
    x: i32,
    y: i32,
    label: &str,
    bg: [u8; 3],
    fg: [u8; 3],
    with_check: bool,
) -> i32 {
    let tw = pen.width(label, 10, 600, 0);
    let icon_extra = if with_check { 12 } else { 0 };
    let w = 10 + icon_extra + tw;
    let h = 18;
    cv.fill_rounded(x as f32, y as f32, w as f32, h as f32, 4.0, bg);
    let mut tx = x + 5;
    if with_check {
        cv.draw_icon(tx as f32, (y + 4) as f32, 10.0, Glyph::Check, fg);
        tx += 12;
    }
    pen.text(tx, y + 3, label, 10, 600, fg, 0);
    w
}

fn paint_reverse_scene(
    cv: &mut Canvas,
    pen: &mut Pen,
    spec: &ThemeSpec,
    st: &ClickState,
    nav_tab: &str,
) {
    let t = &spec.colors;
    let sem = &spec.semantics;
    let dark = t.mode == ThemeMode::Dark;
    let badge_mix = if dark { 0.24 } else { 0.14 };
    let ok_bg = mix_col(t.surface_container, sem.ok, badge_mix);
    let warn_bg = mix_col(t.surface_container, sem.warn, badge_mix + 0.02);

    let bar_h = DESKTOP_BAR_H as i32;
    let status_bar_h = 44;
    let toolbar_h = 36;
    let hdr_total = status_bar_h + toolbar_h;
    let status_h = 28;
    let dock_h = 136;
    let body_top = bar_h + hdr_total;
    let top_h = H - body_top - status_h - dock_h;
    let rail_w = DESKTOP_RAIL_W as i32;
    let tree_w = 284;

    paint_rail(cv, pen, t, "Reverse");

    let prog = st.program.as_ref().unwrap();
    let active_va = st.listing_va.or(prog.entry).unwrap_or(prog.image_base);
    let entry_va = prog.entry.unwrap_or(prog.image_base);
    let (fn_entry, fn_name, sec_name) = active_function_info(prog, active_va);
    let stats = program_reverse_stats(prog);

    // === Row 1: Program & Analysis Status Bar ===
    let rx = rail_w;
    let rw = W - rx;
    cv.fill(rx, bar_h, rw, status_bar_h, t.surface_container);
    cv.fill(rx, bar_h + status_bar_h - 1, rw, 1, t.outline_variant);

    let mut hx = rx + 12;
    pen.text(hx, bar_h + 14, &prog.name, DESKTOP_BODY as i32, 600, t.on_surface, 0);
    hx += pen.width(&prog.name, DESKTOP_BODY as i32, 600, 0) + 10;

    let arch_w = pen.width(&stats.arch_chip, 11, 500, 0) + 14;
    cv.fill_rounded(hx as f32, (bar_h + 12) as f32, arch_w as f32, 20.0, 5.0, t.surface_container_high);
    cv.stroke_rounded(hx as f32, (bar_h + 12) as f32, arch_w as f32, 20.0, 5.0, t.outline_variant);
    pen.text(hx + 7, bar_h + 15, &stats.arch_chip, 11, 500, t.on_surface_variant, 0);
    hx += arch_w + 10;

    let meta_s = format!(
        "Entry {entry_va:#x} · {} sec · {}",
        stats.section_count,
        format_byte_size(stats.total_bytes)
    );
    pen.mono(hx, bar_h + 15, &meta_s, DESKTOP_LABEL as i32, 400, t.on_surface_variant);
    hx += pen.width_ex(&meta_s, DESKTOP_LABEL as i32, 400, 0, true) + 12;

    // Divider
    cv.fill(hx, bar_h + 12, 1, 20, t.outline_variant);
    hx += 12;

    let opts_w = pen.width("Options…", DESKTOP_MENU as i32, 500, 0) + 22;
    let opts_x = W - 12 - opts_w;
    if st.analysis_active {
        let total = st.analysis_names.len().max(1);
        let step = (st.analysis_index + 1).min(total);
        let frac = (st.analysis_finished as f32 / total as f32).clamp(0.0, 1.0);
        let cur = st
            .analysis_names
            .get(st.analysis_index)
            .map(String::as_str)
            .unwrap_or("Function Start Search");
        let badge_txt = if st.analysis_cancelling {
            "Cancelling…"
        } else {
            "Analyzing…"
        };
        let badge_bg = if st.analysis_cancelling {
            warn_bg
        } else {
            t.primary_container
        };
        let badge_fg = if st.analysis_cancelling {
            sem.warn
        } else {
            t.on_primary_container
        };
        let bw = paint_status_pill(cv, pen, hx, bar_h + 10, 24, badge_txt, badge_bg, badge_fg, false);
        hx += bw + 10;

        let cancel_lbl = if st.analysis_cancelling {
            "Cancelling…"
        } else {
            "Cancel"
        };
        let cancel_w = pen.width(cancel_lbl, DESKTOP_MENU as i32, 500, 0) + 22;
        let cancel_x = W - 12 - cancel_w;
        let pct_txt = format!("{:.0}%", frac * 100.0);
        let pct_w = pen.width(&pct_txt, DESKTOP_LABEL as i32, 600, 0);
        let pct_x = cancel_x - 10 - pct_w;
        let bar_w = 140;
        let bar_x = pct_x - 8 - bar_w;

        let mut stage_s = format!("{step}/{total} · {cur} · {:.1}s", st.analysis_elapsed_secs);
        if st.analysis_live_functions > 0
            || st.analysis_live_strings > 0
            || st.analysis_live_xrefs > 0
        {
            stage_s.push_str(&format!(
                " · {} fn · {} str · {} xref",
                st.analysis_live_functions, st.analysis_live_strings, st.analysis_live_xrefs
            ));
        }
        let max_px = (bar_x - hx - 10).max(60);
        let mut shown = stage_s;
        if pen.width(&shown, DESKTOP_LABEL as i32, 400, 0) > max_px {
            while shown.len() > 8
                && pen.width(&format!("{shown}…"), DESKTOP_LABEL as i32, 400, 0) > max_px
            {
                shown.pop();
            }
            shown.push('…');
        }
        pen.text(hx, bar_h + 15, &shown, DESKTOP_LABEL as i32, 400, t.on_surface, 0);

        let fill_w = (frac * bar_w as f32).max(10.0);
        cv.fill_rounded(bar_x as f32, (bar_h + 18) as f32, bar_w as f32, 7.0, 3.5, t.outline_variant);
        cv.fill_rounded(
            bar_x as f32,
            (bar_h + 18) as f32,
            fill_w,
            7.0,
            3.5,
            if st.analysis_cancelling { sem.warn } else { t.primary },
        );
        pen.text(
            pct_x,
            bar_h + 15,
            &pct_txt,
            DESKTOP_LABEL as i32,
            600,
            if st.analysis_cancelling { sem.warn } else { t.primary },
            0,
        );
        paint_outlined_btn(
            cv,
            pen,
            t,
            cancel_x,
            bar_h + 8,
            cancel_w,
            28,
            DESKTOP_RADIUS,
            cancel_lbl,
            DESKTOP_MENU as i32,
        );
    } else if st.analyzed {
        let bw = paint_status_pill(cv, pen, hx, bar_h + 10, 24, "Analyzed", ok_bg, sem.ok, true);
        hx += bw + 10;
        let counts = stats.counts_summary();
        pen.text(hx, bar_h + 15, &counts, DESKTOP_LABEL as i32, 400, t.on_surface, 0);

        let re_w = pen.width("Re-analyze", DESKTOP_MENU as i32, 500, 0) + 22;
        paint_outlined_btn(cv, pen, t, opts_x - 6 - re_w, bar_h + 8, re_w, 28, DESKTOP_RADIUS, "Re-analyze", DESKTOP_MENU as i32);
        paint_outlined_btn(cv, pen, t, opts_x, bar_h + 8, opts_w, 28, DESKTOP_RADIUS, "Options…", DESKTOP_MENU as i32);
    } else {
        let bw = paint_status_pill(cv, pen, hx, bar_h + 10, 24, "Not analyzed", warn_bg, sem.warn, false);
        hx += bw + 10;
        let auto_w = pen.width("Auto Analyze", DESKTOP_MENU as i32, 500, 0) + 42;
        let auto_x = opts_x - 6 - auto_w;
        let prompt = "Run Auto Analysis to discover functions, strings, and xrefs.";
        let max_px = (auto_x - hx - 10).max(60);
        let mut shown = prompt.to_string();
        while pen.width(&shown, DESKTOP_LABEL as i32, 400, 0) > max_px && shown.len() > 8 {
            shown.pop();
            if shown.len() > 3 && pen.width(&shown, DESKTOP_LABEL as i32, 400, 0) <= max_px {
                shown.pop();
                shown.push('…');
                break;
            }
        }
        pen.text(hx, bar_h + 15, &shown, DESKTOP_LABEL as i32, 400, t.on_surface_variant, 0);
        paint_filled_pill(cv, pen, t, auto_x, bar_h + 8, auto_w, 28, "Auto Analyze", DESKTOP_MENU as i32, Some(Glyph::Play));
        paint_outlined_btn(cv, pen, t, opts_x, bar_h + 8, opts_w, 28, DESKTOP_RADIUS, "Options…", DESKTOP_MENU as i32);
    }

    // === Row 2: Quick Action Toolbar ===
    let tb_y = bar_h + status_bar_h;
    cv.fill(rx, tb_y, rw, toolbar_h, t.surface_container_low);
    cv.fill(rx, tb_y + toolbar_h - 1, rw, 1, t.outline_variant);
    let mut bx = rx + 12;
    for (idx, (lbl, enabled)) in [
        ("Back", false),
        ("Forward", false),
        ("Entry", true),
        ("Go to… (G)", true),
        ("|", false),
        ("Graph", true),
        ("Xrefs", true),
        ("Rename (L)", true),
        ("Bookmark", true),
    ]
    .iter()
    .enumerate()
    {
        if *lbl == "|" {
            cv.fill(bx + 2, tb_y + 9, 1, 18, t.outline_variant);
            bx += 10;
            continue;
        }
        let w = pen.width(lbl, DESKTOP_LABEL as i32, 400, 0) + 18;
        if *enabled {
            cv.fill_rounded(bx as f32, (tb_y + 6) as f32, w as f32, 24.0, 6.0, t.surface);
            cv.stroke_rounded(bx as f32, (tb_y + 6) as f32, w as f32, 24.0, 6.0, t.outline_variant);
            pen.text(bx + 9, tb_y + 11, lbl, DESKTOP_LABEL as i32, 400, t.on_surface, 0);
        } else {
            pen.text(bx + 9, tb_y + 11, lbl, DESKTOP_LABEL as i32, 400, t.on_surface_variant, 0);
        }
        let _ = idx;
        bx += w + 6;
    }
    let cursor_ctx = match &sec_name {
        Some(sec) => format!("{fn_name} · {sec} · {active_va:#x}"),
        None => format!("{fn_name} · {active_va:#x}"),
    };
    let cw = pen.width_ex(&cursor_ctx, 11, 400, 0, true);
    pen.mono(W - 12 - cw, tb_y + 12, &cursor_ctx, 11, 400, t.on_surface_variant);

    // === Left Navigator Dock (284px, 4 crisp tabs: Functions | Strings | Imports | Sections) ===
    let tx = rail_w;
    cv.fill(tx, body_top, tree_w, top_h, t.surface_container);
    cv.fill(tx + tree_w - 1, body_top, 1, top_h, t.outline_variant);
    cv.fill(tx, body_top + bar_h - 1, tree_w, 1, t.outline_variant);
    let tab_labels = [
        ("Functions", "functions"),
        ("Strings", "strings"),
        ("Imports", "imports"),
        ("Sections", "sections"),
    ];
    let inner_w = tree_w - 12 - 9;
    let each_w = inner_w / 4;
    for (ti, (lbl, slug)) in tab_labels.iter().enumerate() {
        let on = *slug == nav_tab;
        let x0 = tx + 6 + ti as i32 * (each_w + 3);
        if on {
            cv.fill_rounded(x0 as f32, (body_top + 6) as f32, each_w as f32, 28.0, 6.0, t.primary_container);
        }
        let weight = if on { 600 } else { 400 };
        let tw = pen.width(lbl, DESKTOP_LABEL as i32, weight, 0);
        pen.text(
            x0 + (each_w - tw) / 2,
            body_top + 13,
            lbl,
            DESKTOP_LABEL as i32,
            weight,
            if on { t.on_primary_container } else { t.on_surface_variant },
            0,
        );
    }

    // Filter box inside Left Navigator
    let fy = body_top + bar_h;
    let fh = 40;
    cv.fill(tx, fy, tree_w - 1, fh, t.surface_container_low);
    cv.fill(tx, fy + fh - 1, tree_w - 1, 1, t.outline_variant);
    cv.fill_rounded((tx + 8) as f32, (fy + 6) as f32, (tree_w - 17) as f32, 28.0, 6.0, t.surface);
    cv.stroke_rounded((tx + 8) as f32, (fy + 6) as f32, (tree_w - 17) as f32, 28.0, 6.0, t.outline);
    cv.draw_icon((tx + 16) as f32, (fy + 13) as f32, 13.0, Glyph::Search, t.on_surface_variant);
    let ph = match nav_tab {
        "strings" => "Filter strings…",
        "imports" => "Filter imports…",
        "sections" => "Filter sections…",
        _ => "Filter functions…",
    };
    pen.text(tx + 34, fy + 13, ph, DESKTOP_LABEL as i32, 400, t.on_surface_variant, 0);

    let mut ny = fy + fh;
    if nav_tab == "sections" {
        let secs = section_nav_rows(prog, "");
        section(cv, pen, t, tx, ny, tree_w - 1, &format!("Sections ({})", secs.len()));
        ny += DESKTOP_MENU_ROW_H as i32;
        for sec in &secs {
            if ny + 46 > body_top + top_h {
                break;
            }
            let hot = active_va >= sec.va && active_va < sec.va.saturating_add(sec.size);
            if hot {
                cv.fill(tx, ny, tree_w - 1, 46, t.primary_container);
            }
            cv.fill(tx, ny + 45, tree_w - 1, 1, t.outline_variant);
            let fg = if hot { t.on_primary_container } else { t.on_surface };
            let sub = if hot { t.on_primary_container } else { t.on_surface_variant };
            pen.mono(tx + 10, ny + 6, &sec.name, DESKTOP_MENU as i32, 600, fg);
            let nw = pen.width_ex(&sec.name, DESKTOP_MENU as i32, 600, 0, true);
            pen.text(tx + 16 + nw, ny + 7, sec.role, 11, 400, sub, 0);
            let pw = pen.width(&sec.perms, 10, 600, 0) + 10;
            let pbg = if hot {
                t.surface
            } else if sec.perms.contains('x') {
                t.primary_container
            } else {
                t.surface_container_high
            };
            let pfg = if sec.perms.contains('x') {
                t.primary
            } else {
                t.on_surface_variant
            };
            paint_micro_pill(cv, pen, tx + tree_w - 12 - pw, ny + 6, &sec.perms, pbg, pfg, false);
            pen.mono(
                tx + 10,
                ny + 26,
                &format!("{:#x} · {}", sec.va, sec.size_label),
                11,
                400,
                sub,
            );
            ny += 46;
        }
    } else {
        let funcs = function_nav_rows(prog, &st.decompiled_cache, "");
        section(cv, pen, t, tx, ny, tree_w - 1, &format!("Functions ({})", funcs.len()));
        ny += DESKTOP_MENU_ROW_H as i32;
        for func in &funcs {
            if ny + 42 > body_top + top_h {
                break;
            }
            let hot = fn_entry == func.va;
            if hot {
                cv.fill(tx, ny, tree_w - 1, 42, t.primary_container);
            }
            cv.fill(tx, ny + 41, tree_w - 1, 1, t.outline_variant);
            let fg = if hot { t.on_primary_container } else { t.on_surface };
            let sub = if hot { t.on_primary_container } else { t.on_surface_variant };
            pen.text(tx + 10, ny + 5, &func.name, DESKTOP_MENU as i32, if hot { 600 } else { 500 }, fg, 0);

            let mut bx_right = tx + tree_w - 10;
            if func.is_decompiled {
                let tag = func.engine.unwrap_or(DecompEngine::Stage1).short_tag();
                let w = 10 + 12 + pen.width(tag, 10, 600, 0);
                bx_right -= w;
                paint_micro_pill(
                    cv,
                    pen,
                    bx_right,
                    ny + 5,
                    tag,
                    if hot { t.surface } else { ok_bg },
                    sem.ok,
                    true,
                );
                bx_right -= 4;
            }
            if func.is_entry {
                let w = 10 + pen.width("ENTRY", 10, 600, 0);
                bx_right -= w;
                paint_micro_pill(
                    cv,
                    pen,
                    bx_right,
                    ny + 5,
                    "ENTRY",
                    if hot { t.surface } else { t.primary_container },
                    if hot { t.primary } else { t.on_primary_container },
                    false,
                );
            }
            let meta = if func.size > 0 {
                format!("{:#x} · {}", func.va, format_byte_size(func.size))
            } else {
                format!("{:#x} · entry point", func.va)
            };
            pen.mono(tx + 10, ny + 24, &meta, 11, 400, sub);
            ny += 42;
        }
        if st.analysis_active && ny + 114 <= body_top + top_h {
            let total = st.analysis_names.len().max(1);
            let step = (st.analysis_index + 1).min(total);
            let cur = st
                .analysis_names
                .get(st.analysis_index)
                .map(String::as_str)
                .unwrap_or("Function Start Search");
            let cx_box = tx + 10;
            let cw_box = tree_w - 21;
            let ch_box = 104;
            ny += 10;
            cv.fill_rounded(cx_box as f32, ny as f32, cw_box as f32, ch_box as f32, DESKTOP_RADIUS, t.primary_container);
            cv.stroke_rounded(cx_box as f32, ny as f32, cw_box as f32, ch_box as f32, DESKTOP_RADIUS, t.primary);
            pen.text(
                cx_box + 10,
                ny + 10,
                &format!("Analyzing in background ({step}/{total} · {:.1}s)", st.analysis_elapsed_secs),
                DESKTOP_LABEL as i32,
                600,
                t.on_primary_container,
                0,
            );
            pen.text(cx_box + 10, ny + 30, cur, 11, 500, t.on_primary_container, 0);
            pen.text(
                cx_box + 10,
                ny + 45,
                "Listing & tabs remain interactive.",
                11,
                400,
                t.on_primary_container,
                0,
            );
            paint_outlined_btn(
                cv,
                pen,
                t,
                cx_box + 10,
                ny + 66,
                116,
                26,
                DESKTOP_RADIUS,
                "Cancel analysis",
                DESKTOP_LABEL as i32,
            );
        } else if !st.analyzed && ny + 114 <= body_top + top_h {
            let cx_box = tx + 10;
            let cw_box = tree_w - 21;
            let ch_box = 104;
            ny += 10;
            cv.fill_rounded(cx_box as f32, ny as f32, cw_box as f32, ch_box as f32, DESKTOP_RADIUS, warn_bg);
            cv.stroke_rounded(cx_box as f32, ny as f32, cw_box as f32, ch_box as f32, DESKTOP_RADIUS, sem.warn);
            pen.text(cx_box + 10, ny + 10, "Not analyzed yet — only entry listed.", DESKTOP_LABEL as i32, 600, t.on_surface, 0);
            pen.text(cx_box + 10, ny + 30, "Click Auto Analyze to discover all", 11, 400, t.on_surface_variant, 0);
            pen.text(cx_box + 10, ny + 45, "functions, strings, and xrefs.", 11, 400, t.on_surface_variant, 0);
            paint_filled_pill(cv, pen, t, cx_box + 10, ny + 66, 112, 26, "Auto Analyze", DESKTOP_LABEL as i32, None);
        }
    }

    // === Center Split: Listing (left) | Decompiler (right) ===
    let list_x = tx + tree_w;
    let split_w = W - list_x;
    let code_w = split_w / 2;
    let dec_x = list_x + code_w;
    let dec_w = W - dec_x;
    let code_surface = code_bg(t);

    // Listing pane
    cv.fill(list_x, body_top, code_w, top_h, code_surface);
    cv.fill(list_x + code_w - 1, body_top, 1, top_h, t.outline_variant);
    cv.fill(list_x, body_top, code_w - 1, bar_h, t.surface_container);
    cv.fill(list_x, body_top + bar_h - 1, code_w - 1, 1, t.outline_variant);
    pen.text(list_x + 12, body_top + 13, "Address", DESKTOP_LABEL as i32, 500, t.on_surface_variant, 1);
    pen.text(list_x + 110, body_top + 13, "Bytes", DESKTOP_LABEL as i32, 500, t.on_surface_variant, 1);
    pen.text(list_x + 240, body_top + 13, "Mnemonic", DESKTOP_LABEL as i32, 500, t.on_surface_variant, 1);
    pen.text(list_x + 324, body_top + 13, "Operands", DESKTOP_LABEL as i32, 500, t.on_surface_variant, 1);

    let sub_y = body_top + bar_h;
    cv.fill(list_x, sub_y, code_w - 1, 30, t.surface_container_low);
    cv.fill(list_x, sub_y + 29, code_w - 1, 1, t.outline_variant);
    let insns = disassemble_range_ex_opts(prog, active_va, 24, false, DisasmMode::Bounded, None, None)
        .map(|r| r.insns)
        .unwrap_or_default();
    let xref_n = ghidrust_core::xrefs_to(prog, fn_entry, Some(&insns)).len();
    let list_sub = match &sec_name {
        Some(sec) => format!("{fn_name} · {sec} · {active_va:#x}"),
        None => format!("{fn_name} · {active_va:#x}"),
    };
    pen.mono(list_x + 12, sub_y + 8, &list_sub, DESKTOP_LABEL as i32, 500, t.on_surface);
    let xlbl = format!("{xref_n} xref{}", if xref_n == 1 { "" } else { "s" });
    let xw = pen.width(&xlbl, 11, 400, 0);
    pen.text(list_x + code_w - 14 - xw, sub_y + 9, &xlbl, 11, 400, t.on_surface_variant, 0);

    let mut ly = sub_y + 30;
    for insn in insns {
        if ly + 28 > body_top + top_h {
            break;
        }
        let hot = insn.address == active_va;
        if hot {
            cv.fill(list_x, ly, code_w - 1, 28, t.primary_container);
        }
        let fg = if hot { t.on_primary_container } else { t.on_surface };
        let bytes = insn
            .bytes
            .iter()
            .take(6)
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        pen.mono(list_x + 12, ly + 7, &format!("{:08x}", insn.address), DESKTOP_CODE as i32, 400, fg);
        pen.mono(list_x + 110, ly + 7, &bytes, DESKTOP_CODE as i32, 400, fg);
        pen.mono(list_x + 240, ly + 7, &insn.mnemonic, DESKTOP_CODE as i32, 400, fg);
        let ops: String = insn.operands.chars().take(18).collect();
        pen.mono(list_x + 324, ly + 7, &ops, DESKTOP_CODE as i32, 400, fg);
        ly += 28;
    }

    // Decompiler pane
    cv.fill(dec_x, body_top, dec_w, top_h, code_surface);
    cv.fill(dec_x, body_top, dec_w, bar_h, t.surface_container);
    cv.fill(dec_x, body_top + bar_h - 1, dec_w, 1, t.outline_variant);
    pen.text(dec_x + 12, body_top + 13, "Decompiler", DESKTOP_LABEL as i32, 500, t.on_surface_variant, 1);

    let rec = st.decomp_record.as_ref();
    let fn_hdr = match rec {
        Some(r) => format!("{} ({:#x})", r.fn_name, r.entry_va),
        None => format!("{fn_name} ({fn_entry:#x})"),
    };

    // Explicit Decompile Status Badge (right-aligned)
    let (badge_lbl, badge_bg, badge_fg, badge_chk) = match rec.map(|r| r.engine) {
        Some(DecompEngine::Stage1) => ("Decompiled · Full C", ok_bg, sem.ok, true),
        Some(DecompEngine::Gpu) => ("Decompiled · GPU", ok_bg, sem.ok, true),
        Some(DecompEngine::Stage0) => ("Preview (Stage 0)", t.primary_container, t.on_primary_container, false),
        None => ("Not decompiled", t.surface_container_high, t.on_surface_variant, false),
    };
    let bw_est = 18 + if badge_chk { 16 } else { 0 } + pen.width(badge_lbl, 11, 600, 0);
    let badge_x = W - 12 - bw_est;
    paint_status_pill(cv, pen, badge_x, body_top + 8, 24, badge_lbl, badge_bg, badge_fg, badge_chk);

    let fn_hdr_x = dec_x + 96;
    let max_fn_hdr_w = (badge_x - fn_hdr_x - 10).max(40);
    let mut fn_hdr_shown = fn_hdr;
    if pen.width_ex(&fn_hdr_shown, DESKTOP_LABEL as i32, 500, 0, true) > max_fn_hdr_w {
        while fn_hdr_shown.len() > 6
            && pen.width_ex(&format!("{fn_hdr_shown}…"), DESKTOP_LABEL as i32, 500, 0, true) > max_fn_hdr_w
        {
            fn_hdr_shown.pop();
        }
        fn_hdr_shown.push('…');
    }
    pen.mono(fn_hdr_x, body_top + 13, &fn_hdr_shown, DESKTOP_LABEL as i32, 500, t.on_surface);

    // Sub-bar: metrics + stage chips (Full C | Quick | GPU) + Re-decompile
    cv.fill(dec_x, sub_y, dec_w, 30, t.surface_container_low);
    cv.fill(dec_x, sub_y + 29, dec_w, 1, t.outline_variant);
    let metrics = rec
        .map(|r| r.metrics_summary())
        .unwrap_or_else(|| "Run Decompile to generate structured C.".into());
    let cta_lbl = match rec.map(|r| r.engine) {
        Some(DecompEngine::Stage0) => "Full Decompile",
        None => "Decompile",
        _ => "Re-decompile",
    };
    let cta_w = pen.width(cta_lbl, 11, 500, 0) + 18;
    let cta_x = W - 10 - cta_w;
    let mut sx = cta_x - 8;
    let active_eng = rec.map(|r| r.engine).unwrap_or(st.decomp_engine);
    for (lbl, eng) in [
        ("GPU", DecompEngine::Gpu),
        ("Quick", DecompEngine::Stage0),
        ("Full C", DecompEngine::Stage1),
    ] {
        let on = rec.is_some() && active_eng == eng;
        let w = pen.width(lbl, 11, if on { 600 } else { 400 }, 0) + 14;
        sx -= w;
        cv.fill_rounded(
            sx as f32,
            (sub_y + 4) as f32,
            w as f32,
            22.0,
            5.0,
            if on { t.primary_container } else { t.surface },
        );
        cv.stroke_rounded(
            sx as f32,
            (sub_y + 4) as f32,
            w as f32,
            22.0,
            5.0,
            if on { t.primary } else { t.outline_variant },
        );
        pen.text(
            sx + 7,
            sub_y + 8,
            lbl,
            11,
            if on { 600 } else { 400 },
            if on { t.on_primary_container } else { t.on_surface_variant },
            0,
        );
        sx -= 4;
    }
    paint_outlined_btn(cv, pen, t, cta_x, sub_y + 4, cta_w, 22, 5.0, cta_lbl, 11);

    let max_m_w = (sx - (dec_x + 12) - 8).max(40);
    let mut m_shown = metrics;
    while pen.width(&m_shown, 11, 400, 0) > max_m_w && m_shown.len() > 6 {
        m_shown.pop();
    }
    pen.text(dec_x + 12, sub_y + 9, &m_shown, 11, 400, t.on_surface_variant, 0);

    // Syntax-tinted decompiler lines with synchronized active-VA highlight
    let decomp_src = st.decomp.as_deref().unwrap_or("").trim_end_matches('\n');
    let tokenized = decomp_tokens::tokenize(decomp_src);
    let sync_line = decomp_tokens::line_for_va(&tokenized, active_va);
    let mut dy = sub_y + 34;
    for line in &tokenized {
        if dy + 22 > body_top + top_h {
            break;
        }
        let hot = sync_line == Some(line.line);
        if hot {
            cv.fill(dec_x, dy, dec_w, 22, t.primary_container);
        }
        pen.mono(
            dec_x + 12,
            dy + 4,
            &format!("{:>3}", line.line + 1),
            DESKTOP_LABEL as i32,
            400,
            if hot { t.on_primary_container } else { t.on_surface_variant },
        );
        let mut cx_tok = dec_x + 48;
        let max_x = W - 12;
        for tok in &line.tokens {
            if cx_tok >= max_x {
                break;
            }
            let col = if hot {
                t.on_primary_container
            } else {
                match tok.kind {
                    TokenKind::Keyword => sem.syntax_keyword,
                    TokenKind::Function => sem.syntax_function,
                    TokenKind::Label => sem.syntax_label,
                    TokenKind::Address => sem.syntax_address,
                    TokenKind::Constant => sem.syntax_constant,
                    TokenKind::Comment => sem.syntax_comment,
                    TokenKind::Variable | TokenKind::Syntax | TokenKind::Whitespace => t.on_surface,
                }
            };
            let mut text = tok.text.clone();
            while !text.is_empty()
                && cx_tok + pen.width_ex(&text, DESKTOP_CODE as i32, 400, 0, true) > max_x
            {
                text.pop();
            }
            if !text.is_empty() {
                pen.mono(cx_tok, dy + 4, &text, DESKTOP_CODE as i32, 400, col);
                cx_tok += pen.width_ex(&text, DESKTOP_CODE as i32, 400, 0, true);
            }
        }
        dy += 22;
    }

    // Bottom compact Grok / Console dock
    let dock_y = body_top + top_h;
    cv.fill(tx, dock_y, W - tx, dock_h, code_surface);
    cv.fill(tx, dock_y, W - tx, bar_h, t.surface_container);
    cv.fill(tx, dock_y, W - tx, 1, t.outline_variant);
    cv.fill(tx, dock_y + bar_h - 1, W - tx, 1, t.outline_variant);

    paint_tab_pill(cv, pen, t, tx + 10, dock_y + 6, 62, 28, "Grok", true);
    paint_tab_pill(cv, pen, t, tx + 78, dock_y + 6, 76, 28, "Console", false);
    cv.fill(tx + 164, dock_y + 11, 1, 18, t.outline_variant);
    let grok_status = if ghidrust_agent::grok_binary_path().is_some() {
        "Grok ready"
    } else {
        "Grok not found"
    };
    pen.text(
        tx + 176,
        dock_y + 13,
        grok_status,
        DESKTOP_LABEL as i32,
        400,
        t.on_surface_variant,
        0,
    );
    paint_filled_pill(
        cv,
        pen,
        t,
        W - 12 - 70 - 8 - 96,
        dock_y + 6,
        96,
        28,
        "Start Grok",
        DESKTOP_MENU as i32,
        None,
    );
    paint_outlined_btn(
        cv,
        pen,
        t,
        W - 12 - 70,
        dock_y + 6,
        70,
        28,
        DESKTOP_RADIUS,
        "Setup",
        DESKTOP_MENU as i32,
    );

    pen.mono(tx + 16, dock_y + bar_h + 14, grok_status, DESKTOP_CODE as i32, 400, t.on_surface);
    pen.text(
        tx + 16,
        dock_y + bar_h + 38,
        "Start Grok opens the embedded terminal.",
        DESKTOP_LABEL as i32,
        400,
        t.on_surface_variant,
        0,
    );
}

fn paint_reverse_context_menu(
    cv: &mut Canvas,
    pen: &mut Pen,
    t: &ghidrust_core::M3Tokens,
    x: i32,
    y: i32,
    fn_name: &str,
    va: u64,
) {
    let entries: Vec<(String, bool, bool)> = vec![
        (format!("Decompile function ({fn_name})"), true, false),
        ("Full Decompile · Stage-1 C".into(), true, false),
        ("Open Function Graph".into(), false, false),
        ("Show Cross-References (Xrefs)".into(), false, false),
        (String::new(), false, true),
        ("Rename function / label (L)".into(), false, false),
        ("Add Bookmark / Comment".into(), false, false),
        (String::new(), false, true),
        (format!("Copy address ({va:#x})"), false, false),
        ("Copy instruction".into(), false, false),
    ];
    let row_h = 28;
    let mw = 336;
    let mh = 10 + entries.iter().map(|(_, _, sep)| if *sep { 9 } else { row_h }).sum::<i32>();
    let y = y.min(H - 36 - mh);
    cv.shadow_rounded(x as f32, y as f32, mw as f32, mh as f32, DESKTOP_RADIUS, 12.0, false);
    cv.fill_rounded(x as f32, y as f32, mw as f32, mh as f32, DESKTOP_RADIUS, t.surface_container);
    cv.stroke_rounded(x as f32, y as f32, mw as f32, mh as f32, DESKTOP_RADIUS, t.outline);

    let mut cy = y + 5;
    for (i, (label, primary, sep)) in entries.iter().enumerate() {
        if *sep {
            cv.fill(x + 1, cy + 4, mw - 2, 1, t.outline_variant);
            cy += 9;
            continue;
        }
        if i == 1 {
            cv.fill_rounded((x + 4) as f32, cy as f32, (mw - 8) as f32, row_h as f32, 6.0, t.primary_container);
        }
        let fg = if i == 1 {
            t.on_primary_container
        } else if *primary {
            t.primary
        } else {
            t.on_surface
        };
        let weight = if *primary { 600 } else { 400 };
        pen.text(x + 12, cy + 7, label, DESKTOP_MENU as i32, weight, fg, 0);
        cy += row_h;
    }
}

fn save(cv: &Canvas, name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/ui-review/live");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    write_png(&path, W, H, &cv.px);
    path
}

fn commit(dib: &Dib, cv: &mut Canvas, pen: &mut Pen) {
    unsafe {
        let n = (W * H * 4) as usize;
        std::ptr::copy_nonoverlapping(cv.px.as_ptr(), dib.bits, n);
    }
    pen.flush();
    unsafe {
        let n = (W * H * 4) as usize;
        cv.px
            .copy_from_slice(std::slice::from_raw_parts(dib.bits, n));
    }
}

struct Dib {
    hdc: isize,
    bmp: isize,
    old: isize,
    bits: *mut u8,
}

impl Dib {
    fn new(w: i32, h: i32) -> Self {
        unsafe {
            let hdc = CreateCompatibleDC(0);
            assert!(hdc != 0);
            let mut info = BitmapInfo {
                header: BitmapInfoHeader {
                    size: 40,
                    width: w,
                    height: -h,
                    planes: 1,
                    bit_count: 32,
                    compression: 0,
                    size_image: 0,
                    xppm: 0,
                    yppm: 0,
                    clr_used: 0,
                    clr_important: 0,
                },
            };
            let mut bits: *mut u8 = std::ptr::null_mut();
            let bmp = CreateDIBSection(hdc, &mut info, 0, &mut bits, 0, 0);
            assert!(bmp != 0 && !bits.is_null());
            let old = SelectObject(hdc, bmp);
            Self {
                hdc,
                bmp,
                old,
                bits,
            }
        }
    }
}

impl Drop for Dib {
    fn drop(&mut self) {
        unsafe {
            SelectObject(self.hdc, self.old);
            DeleteObject(self.bmp);
            DeleteDC(self.hdc);
        }
    }
}

#[repr(C)]
struct BitmapInfoHeader {
    size: u32,
    width: i32,
    height: i32,
    planes: u16,
    bit_count: u16,
    compression: u32,
    size_image: u32,
    xppm: i32,
    yppm: i32,
    clr_used: u32,
    clr_important: u32,
}

#[repr(C)]
struct BitmapInfo {
    header: BitmapInfoHeader,
}

#[repr(C)]
struct Size {
    cx: i32,
    cy: i32,
}

fn write_png(path: &std::path::Path, w: i32, h: i32, bgra: &[u8]) {
    let mut raw = Vec::with_capacity(((w * 4 + 1) * h) as usize);
    for y in 0..h {
        raw.push(0);
        for x in 0..w {
            let i = ((y * w + x) * 4) as usize;
            raw.push(bgra[i + 2]);
            raw.push(bgra[i + 1]);
            raw.push(bgra[i]);
        }
    }
    let mut png = Vec::new();
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut ihdr = Vec::new();
    ihdr.extend((w as u32).to_be_bytes());
    ihdr.extend((h as u32).to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    chunk(&mut png, b"IHDR", &ihdr);
    chunk(&mut png, b"IDAT", &zlib_store(&raw));
    chunk(&mut png, b"IEND", &[]);
    std::fs::write(path, png).unwrap();
}

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend((data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc = crc32(kind);
    crc = crc32_cont(crc, data);
    out.extend(crc.to_be_bytes());
}

fn crc32(data: &[u8]) -> u32 {
    crc32_cont(0, data)
}

fn crc32_cont(mut crc: u32, data: &[u8]) -> u32 {
    crc = !crc;
    for b in data {
        crc ^= *b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn zlib_store(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    let mut i = 0;
    while i < data.len() {
        let n = (data.len() - i).min(65535);
        let last = i + n == data.len();
        out.push(if last { 1 } else { 0 });
        out.extend((n as u16).to_le_bytes());
        out.extend((!n as u16).to_le_bytes());
        out.extend_from_slice(&data[i..i + n]);
        i += n;
    }
    out.extend(adler32(data).to_be_bytes());
    out
}

fn adler32(data: &[u8]) -> u32 {
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for byte in data {
        a = (a + *byte as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

#[link(name = "gdi32")]
extern "system" {
    fn CreateCompatibleDC(hdc: isize) -> isize;
    fn DeleteDC(hdc: isize) -> i32;
    fn CreateDIBSection(
        hdc: isize,
        info: *mut BitmapInfo,
        usage: u32,
        bits: *mut *mut u8,
        section: isize,
        offset: u32,
    ) -> isize;
    fn SelectObject(hdc: isize, obj: isize) -> isize;
    fn DeleteObject(obj: isize) -> i32;
    fn CreateFontW(
        h: i32,
        w: i32,
        esc: i32,
        ori: i32,
        weight: i32,
        italic: u32,
        ul: u32,
        strike: u32,
        charset: u32,
        out: u32,
        clip: u32,
        quality: u32,
        pitch: u32,
        face: *const u16,
    ) -> isize;
    fn SetTextColor(hdc: isize, color: u32) -> u32;
    fn SetBkMode(hdc: isize, mode: i32) -> i32;
    fn SetTextCharacterExtra(hdc: isize, extra: i32) -> i32;
    fn TextOutW(hdc: isize, x: i32, y: i32, s: *const u16, n: i32) -> i32;
    fn GetTextExtentPoint32W(hdc: isize, s: *const u16, n: i32, size: *mut Size) -> i32;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpui_review_pngs_use_menu_popup_origin() {
        let light_spec = theme_spec(AppearanceTheme::Quiet, ThemeMode::Light);
        let dark_spec = theme_spec(AppearanceTheme::Quiet, ThemeMode::Dark);
        let light = light_spec.colors;
        let dib = Dib::new(W, H);
        let mut pen = Pen::new(dib.hdc);
        let labels = menu_labels(&mut pen);
        let file = labels.iter().find(|l| l.name == "File").unwrap();
        let help = labels.iter().find(|l| l.name == "Help").unwrap();
        let (fx, fy) = menu_popup_origin(file.x as f32, DESKTOP_BAR_H);
        let (hx, hy) = menu_popup_origin(help.x as f32, DESKTOP_BAR_H);
        assert_ne!(fx, hx);
        assert!(fy >= DESKTOP_BAR_H && hy >= DESKTOP_BAR_H);
        assert_ne!(fx, 8.0);
        assert_ne!(hx, 8.0);

        for menu in MENUS {
            let label = labels.iter().find(|l| l.name == menu.name).unwrap();
            let mut cv = Canvas::new(&light);
            paint_bar(&mut cv, &mut pen, &light, &labels, Some(menu.name), false, false);
            paint_start_body(&mut cv, &mut pen, &light);
            paint_status(&mut cv, &mut pen, &light, &format!("{} · menu", menu.name));
            // Commit underlying scene text BEFORE painting the floating popup so popup occludes it cleanly.
            commit(&dib, &mut cv, &mut pen);
            paint_menu(&mut cv, &mut pen, &light, menu, label.x);
            commit(&dib, &mut cv, &mut pen);
            let slug = menu.name.to_ascii_lowercase();
            save(&cv, &format!("menu-{slug}.png"));
        }

        // Settings gear popup
        {
            let mut cv = Canvas::new(&light);
            paint_bar(&mut cv, &mut pen, &light, &labels, None, true, false);
            paint_start_body(&mut cv, &mut pen, &light);
            paint_status(&mut cv, &mut pen, &light, "Project · Settings");
            commit(&dib, &mut cv, &mut pen);
            paint_gear_menu(&mut cv, &mut pen, &light);
            commit(&dib, &mut cv, &mut pen);
            save(&cv, "menu-settings.png");
        }

        paint_pages(&dib, &mut pen, &light_spec, &dark_spec, &labels);
        drop(pen);
    }
}

fn paint_pages(
    dib: &Dib,
    pen: &mut Pen,
    light_spec: &ThemeSpec,
    dark_spec: &ThemeSpec,
    labels: &[Label],
) {
    let light = &light_spec.colors;
    let dark = &dark_spec.colors;
    let tiny_analyzed = load_tiny_fixture(true);
    let tiny_unanalyzed = load_tiny_fixture(false);

    // Appearance settings page
    scene(
        dib,
        pen,
        light,
        labels,
        "menu-appearance.png",
        "Settings · Appearance",
        true,
        false,
        |cv, pen, t| {
            paint_rail(cv, pen, t, "");
            let x = DESKTOP_RAIL_W as i32;
            let bar_h = DESKTOP_BAR_H as i32;
            cv.fill(x, bar_h, W - x, H - bar_h - 28, t.surface);
            section(cv, pen, t, x, bar_h, W - x, "Appearance");
            pen.text(
                x + 12,
                bar_h + 40,
                "Current · Quiet · Light",
                DESKTOP_BODY as i32,
                400,
                t.on_surface,
                0,
            );
            let mut y = bar_h + 76;
            for (header, modes) in [
                ("Quiet", &["Light", "Dark"][..]),
                ("Classic Ghidrust", &["Light", "Dark"][..]),
                ("Modern", &["Light", "Dark"][..]),
                ("Future Console", &["Neon", "Amber"][..]),
            ] {
                section(cv, pen, t, x, y, W - x, header);
                y += DESKTOP_MENU_ROW_H as i32 + 2;
                for mode in modes {
                    let on = header == "Quiet" && *mode == "Light";
                    if on {
                        cv.fill_rounded(
                            (x + 28) as f32,
                            y as f32,
                            (W - x - 40) as f32,
                            DESKTOP_MENU_ROW_H,
                            DESKTOP_RADIUS,
                            t.primary_container,
                        );
                        cv.draw_icon(
                            (x + 40) as f32,
                            (y + 7) as f32,
                            18.0,
                            Glyph::Check,
                            t.on_primary_container,
                        );
                    }
                    pen.text(
                        x + 68,
                        y + 8,
                        mode,
                        DESKTOP_BODY as i32,
                        if on { 500 } else { 400 },
                        if on { t.on_primary_container } else { t.on_surface },
                        0,
                    );
                    y += DESKTOP_MENU_ROW_H as i32 + 2;
                }
            }
        },
    );

    // Start screen
    scene(
        dib,
        pen,
        light,
        labels,
        "start.png",
        "Project · Open a project to start",
        false,
        false,
        |cv, pen, t| {
            paint_start_body(cv, pen, t);
        },
    );

    // Reverse workspace (Light, Analyzed tiny_x64.pe — Functions tab active with ENTRY + ✓ C badges)
    scene(
        dib,
        pen,
        light,
        labels,
        "reverse.png",
        &format!("Reverse · {}", tiny_analyzed.status),
        false,
        false,
        |cv, pen, _t| {
            paint_reverse_scene(cv, pen, light_spec, &tiny_analyzed, "functions");
        },
    );

    // Reverse workspace (Light, Unanalyzed freshly imported/loaded tiny_x64.pe)
    scene(
        dib,
        pen,
        light,
        labels,
        "reverse-unanalyzed.png",
        &format!("Reverse · {}", tiny_unanalyzed.status),
        false,
        false,
        |cv, pen, _t| {
            paint_reverse_scene(cv, pen, light_spec, &tiny_unanalyzed, "functions");
        },
    );

    // Reverse workspace (Light, live mid-analysis state with progress bar, elapsed time, Cancel)
    {
        let mut mid = load_tiny_fixture(false);
        let defaults: Vec<String> = ghidrust_core::analyzer_catalog()
            .into_iter()
            .filter(|a| a.default_enabled)
            .map(|a| a.name)
            .collect();
        let fn_idx = defaults
            .iter()
            .position(|n| n == "Function Start Search")
            .unwrap_or(3);
        let cur_name = defaults
            .get(fn_idx)
            .map(String::as_str)
            .unwrap_or("Function Start Search");
        let total = defaults.len().max(1);
        mid.analysis_active = true;
        mid.analysis_names = defaults.clone();
        mid.analysis_index = fn_idx;
        mid.analysis_finished = fn_idx;
        mid.analysis_elapsed_secs = 1.2;
        mid.analysis_live_functions = 6;
        mid.analysis_live_strings = 42;
        mid.analysis_live_xrefs = 18;
        let pct = (mid.analysis_finished as f32 / total as f32) * 100.0;
        mid.status = format!(
            "Analyzing · {}/{total} · {cur_name} · 1.2s · 6 fn · 42 str · 18 xref · {pct:.0}%",
            fn_idx + 1
        );
        scene(
            dib,
            pen,
            light,
            labels,
            "reverse-analyzing.png",
            &format!("Reverse · {}", mid.status),
            false,
            false,
            |cv, pen, _t| {
                paint_reverse_scene(cv, pen, light_spec, &mid, "functions");
            },
        );
    }

    // Reverse workspace: Right-click context menu over Listing + clean Sections navigator
    {
        let mut cv = Canvas::new(light);
        paint_bar(&mut cv, pen, light, labels, None, false, false);
        paint_reverse_scene(&mut cv, pen, light_spec, &tiny_analyzed, "sections");
        paint_status(
            &mut cv,
            pen,
            light,
            "Reverse · Right-click menu · Sections navigator (.text / .rdata)",
        );
        commit(dib, &mut cv, pen);
        let prog = tiny_analyzed.program.as_ref().unwrap();
        let va = tiny_analyzed.listing_va.or(prog.entry).unwrap_or(prog.image_base);
        let (_, fn_name, _) = active_function_info(prog, va);
        paint_reverse_context_menu(&mut cv, pen, light, 520, 224, &fn_name, va);
        commit(dib, &mut cv, pen);
        save(&cv, "reverse-context-menu.png");
    }

    // Reverse workspace (Quiet Dark mode, Analyzed tiny_x64.pe)
    scene(
        dib,
        pen,
        dark,
        labels,
        "dark.png",
        &format!("Reverse · {} · Quiet Dark", tiny_analyzed.status),
        false,
        false,
        |cv, pen, _t| {
            paint_reverse_scene(cv, pen, dark_spec, &tiny_analyzed, "functions");
        },
    );

    // Defend workspace: Connections with friendly interfaces, peer correlation, detail card
    let (sample_ifaces, sample_enriched, sample_usages) = sample_defend_data();
    scene(
        dib,
        pen,
        light,
        labels,
        "defend.png",
        "Defend · 7 connections · IPS off",
        false,
        true,
        |cv, pen, t| {
            paint_defend_connections_scene(cv, pen, t, &sample_enriched, &sample_usages);
        },
    );

    // Defend workspace: Right-click context menu open over connection row
    {
        let mut cv = Canvas::new(light);
        paint_bar(&mut cv, pen, light, labels, None, false, true);
        paint_defend_connections_scene(&mut cv, pen, light, &sample_enriched, &sample_usages);
        paint_status(
            &mut cv,
            pen,
            light,
            "Defend · Right-click menu · client.exe (PID 4120) → server.exe (PID 5280)",
        );
        commit(dib, &mut cv, pen);
        paint_defend_context_menu(&mut cv, pen, light, 520, 392);
        commit(dib, &mut cv, pen);
        save(&cv, "defend-context-menu.png");
    }

    // Defend workspace: Capture / Network Interfaces view with friendly names & active binaries
    scene(
        dib,
        pen,
        light,
        labels,
        "defend-interfaces.png",
        "Defend · Network Interfaces · 5 interfaces",
        false,
        true,
        |cv, pen, t| {
            paint_defend_interfaces_scene(cv, pen, t, &sample_usages, &sample_ifaces);
        },
    );

    // Debug workspace
    scene(
        dib,
        pen,
        light,
        labels,
        "debug.png",
        "Debug · No debug session",
        false,
        false,
        |cv, pen, t| {
            paint_rail(cv, pen, t, "Debug");
            let x = DESKTOP_RAIL_W as i32;
            let bar_h = DESKTOP_BAR_H as i32;
            // Status header
            cv.fill(x, bar_h, W - x, 40, t.surface_container);
            cv.fill(x, bar_h + 39, W - x, 1, t.outline_variant);
            pen.text(x + 12, bar_h + 12, "No debug session", DESKTOP_BODY as i32, 500, t.on_surface, 0);
            cv.fill_rounded((x + 146) as f32, (bar_h + 9) as f32, 102.0, 22.0, 11.0, t.surface_container_high);
            cv.stroke_rounded((x + 146) as f32, (bar_h + 9) as f32, 102.0, 22.0, 11.0, t.outline_variant);
            pen.text(x + 158, bar_h + 13, "mode: observe", DESKTOP_LABEL as i32, 400, t.on_surface_variant, 0);

            // Transport bar
            let tr_y = bar_h + 40;
            cv.fill(x, tr_y, W - x, bar_h, t.surface_container);
            cv.fill(x, tr_y + bar_h - 1, W - x, 1, t.outline_variant);
            paint_filled_pill(cv, pen, t, x + 12, tr_y + 6, 92, 28, "Launch", DESKTOP_MENU as i32, Some(Glyph::Play));
            let mut bx = x + 112;
            for label in ["Attach", "Stop", "Step into", "Step over", "Step out"] {
                let w = pen.width(label, DESKTOP_MENU as i32, 500, 0) + 22;
                paint_outlined_btn(cv, pen, t, bx, tr_y + 6, w, 28, DESKTOP_RADIUS, label, DESKTOP_MENU as i32);
                bx += w + 6;
            }

            // 10-tab strip
            let tab_y = tr_y + bar_h;
            cv.fill(x, tab_y, W - x, bar_h, t.surface_container);
            cv.fill(x, tab_y + bar_h - 1, W - x, 1, t.outline_variant);
            let mut tx = x + 12;
            for pane in DebuggerPane::TAB_ORDER {
                let lbl = pane.short_title();
                let w = pen.width(lbl, DESKTOP_MENU as i32, 500, 0) + 20;
                paint_tab_pill(cv, pen, t, tx, tab_y + 6, w, 28, lbl, *pane == DebuggerPane::Targets);
                tx += w + 4;
            }

            // Code body
            let body_y = tab_y + bar_h;
            cv.fill(x, body_y, W - x, H - body_y - 28, code_bg(t));
            pen.text(
                x + 16,
                body_y + 16,
                "Attach refreshes the process list.",
                DESKTOP_BODY as i32,
                400,
                t.on_surface_variant,
                0,
            );
        },
    );

    // Agent workspace
    scene(
        dib,
        pen,
        light,
        labels,
        "agent.png",
        "Agent · Grok ready",
        false,
        false,
        |cv, pen, t| {
            paint_rail(cv, pen, t, "Agent");
            let x = DESKTOP_RAIL_W as i32;
            let bar_h = DESKTOP_BAR_H as i32;
            let grok_status = if ghidrust_agent::grok_binary_path().is_some() {
                "Grok ready"
            } else {
                "Grok not found"
            };
            // Top dock bar
            cv.fill(x, bar_h, W - x, bar_h, t.surface_container);
            cv.fill(x, bar_h + bar_h - 1, W - x, 1, t.outline_variant);
            paint_tab_pill(cv, pen, t, x + 10, bar_h + 6, 62, 28, "Grok", true);
            paint_tab_pill(cv, pen, t, x + 78, bar_h + 6, 76, 28, "Console", false);
            cv.fill(x + 164, bar_h + 11, 1, 18, t.outline_variant);
            pen.text(x + 176, bar_h + 13, grok_status, DESKTOP_LABEL as i32, 400, t.on_surface_variant, 0);
            paint_filled_pill(
                cv,
                pen,
                t,
                W - 12 - 70 - 8 - 96,
                bar_h + 6,
                96,
                28,
                "Start Grok",
                DESKTOP_MENU as i32,
                None,
            );
            paint_outlined_btn(
                cv,
                pen,
                t,
                W - 12 - 70,
                bar_h + 6,
                70,
                28,
                DESKTOP_RADIUS,
                "Setup",
                DESKTOP_MENU as i32,
            );

            // Split: Grok PTY (left) | Console (right, 340px)
            let body_y = bar_h + bar_h;
            let body_h = H - body_y - 28;
            let console_w = 340;
            let grok_w = W - x - console_w;
            let console_x = x + grok_w;

            cv.fill(x, body_y, grok_w, body_h, code_bg(t));
            cv.fill(console_x - 1, body_y, 1, body_h, t.outline_variant);
            pen.mono(x + 16, body_y + 18, grok_status, DESKTOP_CODE as i32, 400, t.on_surface);
            pen.text(
                x + 16,
                body_y + 44,
                "Start Grok opens the embedded terminal.",
                DESKTOP_BODY as i32,
                400,
                t.on_surface_variant,
                0,
            );

            cv.fill(console_x, body_y, console_w, body_h, code_bg(t));
            section(cv, pen, t, console_x, body_y, console_w, "Console");
            paint_outlined_btn(cv, pen, t, console_x + 12, body_y + 42, 64, 26, DESKTOP_RADIUS, "Clear", DESKTOP_LABEL as i32);
            pen.mono(console_x + 12, body_y + 82, "Loaded tiny_x64.pe", DESKTOP_CODE as i32, 400, t.on_surface);
            pen.mono(console_x + 12, body_y + 106, "Agent · Grok ready", DESKTOP_CODE as i32, 400, t.on_surface_variant);
        },
    );
}

#[allow(clippy::too_many_arguments)]
fn scene(
    dib: &Dib,
    pen: &mut Pen,
    tokens: &ghidrust_core::M3Tokens,
    labels: &[Label],
    file: &str,
    status: &str,
    gear_active: bool,
    alerts_active: bool,
    paint: impl FnOnce(&mut Canvas, &mut Pen, &ghidrust_core::M3Tokens),
) {
    let mut cv = Canvas::new(tokens);
    paint_bar(&mut cv, pen, tokens, labels, None, gear_active, alerts_active);
    paint(&mut cv, pen, tokens);
    paint_status(&mut cv, pen, tokens, status);
    commit(dib, &mut cv, pen);
    save(&cv, file);
}

fn sample_defend_data() -> (Vec<IfaceSummary>, Vec<EnrichedConnection>, Vec<InterfaceUsage>) {
    let ifaces = vec![
        IfaceSummary {
            name: "Wi-Fi".into(),
            description: "Intel(R) Wi-Fi 6E AX211 160MHz".into(),
            ipv4: Some("192.168.1.42".into()),
            ips: vec!["192.168.1.42".into(), "fe80::a1b2:c3d4:e5f6:1234".into()],
            guid: Some("{A4C91E08-9B41-4F2C-9E3A-1D02F8C11042}".into()),
            up: true,
            loopback: false,
            kind: "os".into(),
        },
        IfaceSummary {
            name: "Loopback Pseudo-Interface 1".into(),
            description: "Software Loopback Interface 1".into(),
            ipv4: Some("127.0.0.1".into()),
            ips: vec!["127.0.0.1".into(), "::1".into()],
            guid: None,
            up: true,
            loopback: true,
            kind: "loopback".into(),
        },
        IfaceSummary {
            name: "vEthernet (WSL)".into(),
            description: "Hyper-V Virtual Ethernet Adapter".into(),
            ipv4: Some("172.24.16.1".into()),
            ips: vec!["172.24.16.1".into()],
            guid: Some("{5E82C90A-14B0-4A01-8C11-9F44B019C820}".into()),
            up: true,
            loopback: false,
            kind: "os".into(),
        },
        IfaceSummary {
            name: "Ethernet".into(),
            description: "Intel(R) Ethernet Controller I225-V".into(),
            ipv4: None,
            ips: Vec::new(),
            guid: Some("{7B11D410-3C9E-4982-A210-3E00124F8891}".into()),
            up: false,
            loopback: false,
            kind: "os".into(),
        },
        IfaceSummary {
            name: "replay".into(),
            description: "Fixture replay backend".into(),
            ipv4: None,
            ips: Vec::new(),
            guid: None,
            up: true,
            loopback: false,
            kind: "replay".into(),
        },
    ];
    let mut proc_names = HashMap::new();
    proc_names.insert(4, "System".into());
    proc_names.insert(912, "svchost.exe".into());

    let conns = vec![
        ConnectionView {
            proto: "tcp".into(),
            local: "192.168.1.42:51234".into(),
            remote: "142.250.80.46:443".into(),
            state: "established".into(),
            pid: 2840,
            pid_confidence: Confidence::Exact,
            image_path: Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".into()),
            image_confidence: Confidence::Exact,
        },
        ConnectionView {
            proto: "tcp".into(),
            local: "127.0.0.1:54321".into(),
            remote: "127.0.0.1:8080".into(),
            state: "established".into(),
            pid: 4120,
            pid_confidence: Confidence::Exact,
            image_path: Some(r"C:\Tools\client.exe".into()),
            image_confidence: Confidence::Exact,
        },
        ConnectionView {
            proto: "tcp".into(),
            local: "127.0.0.1:8080".into(),
            remote: "0.0.0.0:0".into(),
            state: "listen".into(),
            pid: 5280,
            pid_confidence: Confidence::Exact,
            image_path: Some(r"C:\Tools\server.exe".into()),
            image_confidence: Confidence::Exact,
        },
        ConnectionView {
            proto: "tcp".into(),
            local: "192.168.1.42:51880".into(),
            remote: "192.168.1.10:445".into(),
            state: "established".into(),
            pid: 6044,
            pid_confidence: Confidence::Exact,
            image_path: Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into()),
            image_confidence: Confidence::Exact,
        },
        ConnectionView {
            proto: "tcp".into(),
            local: "172.24.16.1:49210".into(),
            remote: "172.24.16.101:22".into(),
            state: "established".into(),
            pid: 7102,
            pid_confidence: Confidence::Exact,
            image_path: Some(r"C:\Program Files\Microsoft VS Code\Code.exe".into()),
            image_confidence: Confidence::Exact,
        },
        ConnectionView {
            proto: "udp".into(),
            local: "192.168.1.42:5353".into(),
            remote: "*:*".into(),
            state: "udp".into(),
            pid: 912,
            pid_confidence: Confidence::Exact,
            image_path: None,
            image_confidence: Confidence::Unknown,
        },
        ConnectionView {
            proto: "tcp".into(),
            local: "0.0.0.0:445".into(),
            remote: "0.0.0.0:0".into(),
            state: "listen".into(),
            pid: 4,
            pid_confidence: Confidence::Exact,
            image_path: None,
            image_confidence: Confidence::Unknown,
        },
    ];
    let enriched = enrich_connections(&conns, &ifaces, &proc_names);
    let usages = correlate_interfaces(&ifaces, &enriched);
    (ifaces, enriched, usages)
}

fn paint_defend_header(
    cv: &mut Canvas,
    pen: &mut Pen,
    t: &ghidrust_core::M3Tokens,
    active: NetworkPane,
) -> i32 {
    paint_rail(cv, pen, t, "Defend");
    let x = DESKTOP_RAIL_W as i32;
    let bar_h = DESKTOP_BAR_H as i32;
    cv.fill(x, bar_h, W - x, H - bar_h - 28, t.surface);
    // Header panel
    cv.fill(x, bar_h, W - x, 80, t.surface_container);
    cv.fill(x, bar_h + 79, W - x, 1, t.outline_variant);
    pen.text(
        x + 12,
        bar_h + 10,
        &format!("IPS off. {}", network::ips_toggle_reason(false)),
        DESKTOP_BODY as i32,
        400,
        t.on_surface,
        0,
    );
    paint_outlined_btn(cv, pen, t, x + 12, bar_h + 42, 96, 28, DESKTOP_RADIUS, "Enable IPS", DESKTOP_MENU as i32);
    paint_outlined_btn(cv, pen, t, x + 116, bar_h + 42, 96, 28, DESKTOP_RADIUS, "Quarantine", DESKTOP_MENU as i32);
    paint_outlined_btn(cv, pen, t, x + 220, bar_h + 42, 152, 28, DESKTOP_RADIUS, "Auto-quarantine: off", DESKTOP_MENU as i32);

    // Tab strip
    let tab_y = bar_h + 80;
    cv.fill(x, tab_y, W - x, bar_h, t.surface_container);
    cv.fill(x, tab_y + bar_h - 1, W - x, 1, t.outline_variant);
    let mut tx = x + 12;
    for pane in NetworkPane::TAB_ORDER {
        let lbl = pane.short_title();
        let w = pen.width(lbl, DESKTOP_MENU as i32, 500, 0) + 24;
        paint_tab_pill(cv, pen, t, tx, tab_y + 6, w, 28, lbl, *pane == active);
        tx += w + 6;
    }
    tab_y + bar_h
}

fn paint_defend_connections_scene(
    cv: &mut Canvas,
    pen: &mut Pen,
    t: &ghidrust_core::M3Tokens,
    enriched: &[EnrichedConnection],
    usages: &[InterfaceUsage],
) {
    let x = DESKTOP_RAIL_W as i32;
    let body_y = paint_defend_header(cv, pen, t, NetworkPane::Connections);
    let bw = W - x;

    // 1. Filter bar
    cv.fill(x, body_y, bw, 44, t.surface_container_low);
    cv.fill(x, body_y + 43, bw, 1, t.outline_variant);
    cv.fill_rounded((x + 12) as f32, (body_y + 7) as f32, 300.0, 30.0, DESKTOP_RADIUS, t.surface);
    cv.stroke_rounded((x + 12) as f32, (body_y + 7) as f32, 300.0, 30.0, DESKTOP_RADIUS, t.outline);
    cv.draw_icon((x + 22) as f32, (body_y + 15) as f32, 14.0, Glyph::Search, t.on_surface_variant);
    pen.text(x + 42, body_y + 14, "Filter binary, path, PID, IP, interface…", DESKTOP_MENU as i32, 400, t.on_surface_variant, 0);
    paint_outlined_btn(cv, pen, t, x + 322, body_y + 8, 108, 28, DESKTOP_RADIUS, "Listening only", DESKTOP_MENU as i32);
    paint_outlined_btn(cv, pen, t, x + 438, body_y + 8, 76, 28, DESKTOP_RADIUS, "Refresh", DESKTOP_MENU as i32);
    let hint = "7 of 7 connections · Right-click any row to decompile or trace";
    let hw = pen.width(hint, DESKTOP_LABEL as i32, 400, 0);
    pen.text(W - 14 - hw, body_y + 15, hint, DESKTOP_LABEL as i32, 400, t.on_surface_variant, 0);

    // 2. Interfaces strip
    let strip_y = body_y + 44;
    cv.fill(x, strip_y, bw, 40, t.surface);
    cv.fill(x, strip_y + 39, bw, 1, t.outline_variant);
    pen.text(x + 12, strip_y + 13, "Interfaces", DESKTOP_LABEL as i32, 500, t.on_surface_variant, 1);
    let mut cx_chip = x + 94;
    // All (7) active chip
    let all_w = pen.width("All (7)", DESKTOP_MENU as i32, 500, 0) + 20;
    cv.fill_rounded(cx_chip as f32, (strip_y + 6) as f32, all_w as f32, 28.0, DESKTOP_RADIUS, t.primary_container);
    cv.stroke_rounded(cx_chip as f32, (strip_y + 6) as f32, all_w as f32, 28.0, DESKTOP_RADIUS, t.primary);
    pen.text(cx_chip + 10, strip_y + 12, "All (7)", DESKTOP_MENU as i32, 500, t.on_primary_container, 0);
    cx_chip += all_w + 6;
    for u in usages.iter().filter(|u| u.iface.kind != "replay").take(3) {
        let ip = u.iface.ipv4.as_deref().unwrap_or("down");
        let bins: String = u.binaries.iter().take(2).map(|b| b.name.as_str()).collect::<Vec<_>>().join(", ");
        let short_name = if u.iface.name.starts_with("Loopback") { "Loopback" } else { &u.iface.name };
        let lbl = if bins.is_empty() {
            format!("{short_name} · {ip} ({})", u.conn_count)
        } else {
            format!("{short_name} · {ip} ({}) · {bins}", u.conn_count)
        };
        let w = pen.width(&lbl, DESKTOP_LABEL as i32, 400, 0) + 20;
        if cx_chip + w > W - 12 {
            break;
        }
        paint_outlined_btn(cv, pen, t, cx_chip, strip_y + 6, w, 28, DESKTOP_RADIUS, &lbl, DESKTOP_LABEL as i32);
        cx_chip += w + 6;
    }

    // 3. Selected Connection Detail Card (row 1: client.exe -> server.exe)
    let card_y = strip_y + 48;
    let card_h = 114;
    cv.fill_rounded((x + 12) as f32, card_y as f32, (bw - 24) as f32, card_h as f32, DESKTOP_RADIUS, t.surface_container);
    cv.stroke_rounded((x + 12) as f32, card_y as f32, (bw - 24) as f32, card_h as f32, DESKTOP_RADIUS, t.outline);
    pen.text(x + 24, card_y + 10, "Source: client.exe (PID 4120)", DESKTOP_BODY as i32, 600, t.on_surface, 0);
    cv.fill_rounded((x + 230) as f32, (card_y + 10) as f32, 68.0, 20.0, 4.0, t.primary_container);
    pen.text(x + 238, card_y + 13, "Loopback", DESKTOP_LABEL as i32, 500, t.on_primary_container, 0);
    pen.text(x + 310, card_y + 12, "Interface: Loopback Pseudo-Interface 1 (127.0.0.1)", DESKTOP_LABEL as i32, 400, t.on_surface_variant, 0);
    pen.mono(
        x + 24,
        card_y + 34,
        r"Path: C:\Tools\client.exe   ·   Endpoint: 127.0.0.1:54321 -> 127.0.0.1:8080 (TCP ESTABLISHED)",
        DESKTOP_LABEL as i32,
        400,
        t.on_surface_variant,
    );
    pen.mono(
        x + 24,
        card_y + 54,
        r"Peer target: server.exe (PID 5280) · C:\Tools\server.exe",
        DESKTOP_LABEL as i32,
        500,
        t.primary,
    );
    let ay = card_y + 78;
    let mut ax = x + 24;
    paint_filled_pill(cv, pen, t, ax, ay, 148, 28, "Decompile client.exe", DESKTOP_MENU as i32, None);
    ax += 156;
    paint_filled_pill(cv, pen, t, ax, ay, 182, 28, "Decompile peer (server.exe)", DESKTOP_MENU as i32, None);
    ax += 190;
    for lbl in ["Attach Debug (PID 4120)", "Dig remote", "Allow once", "Always allow", "Quarantine", "Block peer"] {
        let w = pen.width(lbl, DESKTOP_LABEL as i32, 500, 0) + 18;
        paint_outlined_btn(cv, pen, t, ax, ay, w, 28, DESKTOP_RADIUS, lbl, DESKTOP_LABEL as i32);
        ax += w + 6;
    }

    // 4. Aligned Connections table header
    let hdr_y = card_y + card_h + 10;
    cv.fill(x, hdr_y, bw, 32, t.surface_container);
    cv.fill(x, hdr_y, bw, 1, t.outline_variant);
    cv.fill(x, hdr_y + 31, bw, 1, t.outline_variant);
    let c_bin = x + 12;
    let c_orig = c_bin + 238;
    let c_loc = c_orig + 172;
    let c_rem = c_loc + 152;
    let c_st = W - 12 - 96 - 122;
    let c_act = W - 12 - 96;
    pen.text(c_bin, hdr_y + 10, "Binary / Process", DESKTOP_LABEL as i32, 500, t.on_surface_variant, 1);
    pen.text(c_orig, hdr_y + 10, "Origin / Interface", DESKTOP_LABEL as i32, 500, t.on_surface_variant, 1);
    pen.text(c_loc, hdr_y + 10, "Local", DESKTOP_LABEL as i32, 500, t.on_surface_variant, 1);
    pen.text(c_rem, hdr_y + 10, "Remote / Target", DESKTOP_LABEL as i32, 500, t.on_surface_variant, 1);
    pen.text(c_st, hdr_y + 10, "Proto / State", DESKTOP_LABEL as i32, 500, t.on_surface_variant, 1);
    pen.text(c_act, hdr_y + 10, "Action", DESKTOP_LABEL as i32, 500, t.on_surface_variant, 1);

    let mut ry = hdr_y + 32;
    for (i, row) in enriched.iter().enumerate() {
        if ry + 44 > H - 28 {
            break;
        }
        let hot = i == 1;
        if hot {
            cv.fill(x, ry, bw, 44, t.primary_container);
        }
        cv.fill(x, ry + 43, bw, 1, t.outline_variant);
        let fg = if hot { t.on_primary_container } else { t.on_surface };
        let sub = if hot { t.on_primary_container } else { t.on_surface_variant };

        // Binary / Process
        let title = format!("{}  PID {}", row.binary_name, row.pid);
        pen.text(c_bin, ry + 6, &title, DESKTOP_MENU as i32, 500, fg, 0);
        let dir_trim: String = row.short_dir.chars().take(32).collect();
        pen.text(c_bin, ry + 24, &dir_trim, 11, 400, sub, 0);

        // Origin / Interface
        pen.text(c_orig, ry + 6, row.origin, 11, 600, if hot { t.on_primary_container } else { t.primary }, 0);
        let iface_trim: String = if row.interface_name.chars().count() > 21 {
            let mut s: String = row.interface_name.chars().take(20).collect();
            s.push('…');
            s
        } else {
            row.interface_name.clone()
        };
        pen.text(c_orig, ry + 22, &iface_trim, DESKTOP_LABEL as i32, 400, fg, 0);

        // Local
        pen.mono(c_loc, ry + 14, &row.local, DESKTOP_LABEL as i32, 400, fg);

        // Remote / Target
        pen.mono(c_rem, ry + 7, &row.remote, DESKTOP_LABEL as i32, 400, fg);
        if let Some(peer) = &row.peer_binary {
            let ptxt = format!("-> {peer} (PID {})", row.peer_pid.unwrap_or(0));
            pen.text(c_rem, ry + 24, &ptxt, 11, 600, if hot { t.on_primary_container } else { t.primary }, 0);
        } else if let Some(svc) = row.service_hint {
            pen.text(c_rem, ry + 24, svc, 11, 400, sub, 0);
        }

        // Proto / State
        let proto_state = if row.proto.eq_ignore_ascii_case(&row.state) {
            row.proto.to_ascii_uppercase()
        } else {
            format!("{} {}", row.proto.to_ascii_uppercase(), row.state.to_ascii_uppercase())
        };
        pen.mono(
            c_st,
            ry + 14,
            &proto_state,
            DESKTOP_LABEL as i32,
            400,
            sub,
        );

        // Action
        if row.can_decompile {
            paint_filled_pill(cv, pen, t, c_act, ry + 10, 82, 24, "Decompile", DESKTOP_LABEL as i32, None);
        } else {
            pen.text(
                c_act + 6,
                ry + 15,
                if row.pid == 0 || row.pid == 4 { "Kernel" } else { "Protected" },
                DESKTOP_LABEL as i32,
                400,
                sub,
                0,
            );
        }
        ry += 44;
    }
}

fn paint_defend_context_menu(
    cv: &mut Canvas,
    pen: &mut Pen,
    t: &ghidrust_core::M3Tokens,
    x: i32,
    y: i32,
) {
    let entries: &[(&str, bool, bool)] = &[
        ("Decompile target binary (client.exe)", true, false),
        ("Decompile peer binary (server.exe)", true, false),
        ("Inspect disassembly in Reverse", false, false),
        ("Attach Debugger (PID 4120)", false, false),
        ("Dig remote target (127.0.0.1:8080)", false, false),
        ("Filter by binary (client.exe)", false, false),
        ("Filter by interface (Loopback Pseudo-Interface 1)", false, false),
        ("Copy binary path", false, false),
        ("Copy connection details", false, false),
        ("", false, true),
        ("Allow once", false, false),
        ("Always allow this program", false, false),
        ("Quarantine", false, false),
    ];
    let row_h = 28;
    let mw = 342;
    let mh = 10 + entries.iter().map(|(_, _, sep)| if *sep { 9 } else { row_h }).sum::<i32>();
    let y = y.min(H - 36 - mh);
    cv.shadow_rounded(x as f32, y as f32, mw as f32, mh as f32, DESKTOP_RADIUS, 12.0, false);
    cv.fill_rounded(x as f32, y as f32, mw as f32, mh as f32, DESKTOP_RADIUS, t.surface_container);
    cv.stroke_rounded(x as f32, y as f32, mw as f32, mh as f32, DESKTOP_RADIUS, t.outline);

    let mut cy = y + 5;
    for (i, (label, primary, sep)) in entries.iter().enumerate() {
        if *sep {
            cv.fill(x + 1, cy + 4, mw - 2, 1, t.outline_variant);
            cy += 9;
            continue;
        }
        if i == 0 {
            cv.fill_rounded((x + 4) as f32, cy as f32, (mw - 8) as f32, row_h as f32, 6.0, t.primary_container);
        }
        let fg = if i == 0 {
            t.on_primary_container
        } else if *primary {
            t.primary
        } else {
            t.on_surface
        };
        let weight = if *primary { 600 } else { 400 };
        let shown: String = if label.chars().count() > 49 {
            let mut s: String = label.chars().take(48).collect();
            s.push('…');
            s
        } else {
            (*label).to_string()
        };
        pen.text(x + 12, cy + 7, &shown, DESKTOP_MENU as i32, weight, fg, 0);
        cy += row_h;
    }
}

fn paint_defend_interfaces_scene(
    cv: &mut Canvas,
    pen: &mut Pen,
    t: &ghidrust_core::M3Tokens,
    usages: &[InterfaceUsage],
    _ifaces: &[IfaceSummary],
) {
    let x = DESKTOP_RAIL_W as i32;
    let bw = W - x;
    let body_y = paint_defend_header(cv, pen, t, NetworkPane::Capture);

    section(cv, pen, t, x, body_y, bw, "Network Interfaces & Capture");
    let tb_y = body_y + DESKTOP_MENU_ROW_H as i32;
    cv.fill(x, tb_y, bw, 44, t.surface_container_low);
    cv.fill(x, tb_y + 43, bw, 1, t.outline_variant);
    pen.text(x + 12, tb_y + 14, "Selected: Wi-Fi", DESKTOP_MENU as i32, 500, t.on_surface, 0);
    let mut bx = x + 132;
    for (lbl, filled) in [
        ("Refresh interfaces", false),
        ("Browse replay…", false),
        ("Start capture", true),
        ("Stop capture", false),
        ("Refresh flows", false),
        ("Detect", false),
        ("Pivots", false),
    ] {
        let w = pen.width(lbl, DESKTOP_MENU as i32, 500, 0) + 22;
        if filled {
            paint_filled_pill(cv, pen, t, bx, tb_y + 8, w, 28, lbl, DESKTOP_MENU as i32, None);
        } else {
            paint_outlined_btn(cv, pen, t, bx, tb_y + 8, w, 28, DESKTOP_RADIUS, lbl, DESKTOP_MENU as i32);
        }
        bx += w + 6;
    }

    let mut cy = tb_y + 54;
    for (i, u) in usages.iter().enumerate() {
        let hot = i == 0;
        let has_bins = !u.binaries.is_empty();
        let card_h = if has_bins { 96 } else { 68 };
        if cy + card_h > H - 40 {
            break;
        }
        cv.fill_rounded(
            (x + 12) as f32,
            cy as f32,
            (bw - 24) as f32,
            card_h as f32,
            DESKTOP_RADIUS,
            if hot { t.primary_container } else { t.surface_container },
        );
        cv.stroke_rounded(
            (x + 12) as f32,
            cy as f32,
            (bw - 24) as f32,
            card_h as f32,
            DESKTOP_RADIUS,
            if hot { t.primary } else { t.outline_variant },
        );
        let fg = if hot { t.on_primary_container } else { t.on_surface };
        let sub = if hot { t.on_primary_container } else { t.on_surface_variant };
        pen.text(x + 24, cy + 10, &u.iface.name, DESKTOP_BODY as i32, 600, fg, 0);
        let name_w = pen.width(&u.iface.name, DESKTOP_BODY as i32, 600, 0);
        let badge = if u.iface.kind == "replay" {
            "REPLAY"
        } else if u.iface.loopback {
            "LOOPBACK"
        } else if u.iface.up {
            "UP"
        } else {
            "DOWN"
        };
        let badge_w = pen.width(badge, 10, 600, 0) + 12;
        cv.fill_rounded(
            (x + 34 + name_w) as f32,
            (cy + 10) as f32,
            badge_w as f32,
            18.0,
            4.0,
            if hot { t.surface } else if u.iface.up { t.primary_container } else { t.surface_container_high },
        );
        pen.text(
            x + 40 + name_w,
            cy + 12,
            badge,
            10,
            600,
            if u.iface.up { t.on_primary_container } else { t.on_surface_variant },
            0,
        );
        pen.text(
            x + 44 + name_w + badge_w,
            cy + 12,
            &u.iface.description,
            DESKTOP_LABEL as i32,
            400,
            sub,
            0,
        );
        let cnt = format!("{} active conn(s)", u.conn_count);
        let cnt_w = pen.width(&cnt, DESKTOP_LABEL as i32, 500, 0);
        pen.text(W - 28 - cnt_w, cy + 12, &cnt, DESKTOP_LABEL as i32, 500, sub, 0);

        let ip_str = if u.iface.ips.is_empty() {
            "No IP assigned".to_string()
        } else {
            u.iface.ips.join("  ·  ")
        };
        let meta = match &u.iface.guid {
            Some(g) => format!("{ip_str}    {g}"),
            None => ip_str,
        };
        pen.mono(x + 24, cy + 36, &meta, DESKTOP_LABEL as i32, 400, sub);

        if has_bins {
            pen.text(x + 24, cy + 64, "Active binaries:", 11, 500, sub, 0);
            let mut bpx = x + 114;
            for b in &u.binaries {
                let blbl = format!("{} ({})", b.name, b.conn_count);
                let bw_chip = pen.width(&blbl, 11, 500, 0) + 16;
                cv.fill_rounded(bpx as f32, (cy + 60) as f32, bw_chip as f32, 22.0, 11.0, t.surface);
                cv.stroke_rounded(bpx as f32, (cy + 60) as f32, bw_chip as f32, 22.0, 11.0, t.outline);
                pen.text(bpx + 8, cy + 64, &blbl, 11, 500, t.on_surface, 0);
                bpx += bw_chip + 6;
            }
        }
        cy += card_h + 10;
    }
}
