#![allow(dead_code)]

//! Reverse workspace.
//!
//! Left: symbol tree stacked over the program tree.
//! Center: the existing egui_dock (Listing | Decompiler, Overview and Data Type Manager stay tabs).
//! Right: inspector for the listing cursor / focused function, plus one linked alert card.
//!
//! The frame loop calls this instead of `draw_side_trees` and instead of a second center dock.

use super::{side_trees, CenterTabViewer, GhidrustApp};
use crate::dock_tabs::DockTab;
use crate::icons::{m3_icon, M3Icon};
use crate::layout_tokens::card_frame;
use eframe::egui::{self, Color32, Stroke};
use egui_dock::{DockArea, DockState, Style as DockStyle};
use ghidrust_core::ThemeDensity;
use std::collections::BTreeSet;

const INSPECTOR_PREVIEW: usize = 12;

struct FocusSnap {
    va: u64,
    name: Option<String>,
    size: Option<u64>,
    size_kind: &'static str,
    xrefs: Vec<(u64, &'static str)>,
    callees: Vec<(u64, String)>,
}

struct AlertDetail {
    msg: String,
    severity: u8,
    action: String,
    sid: u32,
    host: Option<String>,
    ioc: Option<String>,
    summary: Option<String>,
}

struct AlertCard {
    id: String,
    detail: Option<AlertDetail>,
}

fn rgb(c: [u8; 3]) -> Color32 {
    Color32::from_rgb(c[0], c[1], c[2])
}

impl GhidrustApp {
    /// Reverse column layout. Symbol tree, program tree, dock, and inspector.
    pub(crate) fn draw_reverse_workspace(&mut self, ctx: &egui::Context) {
        let guard = side_trees::begin_reverse_tree_stack();
        self.draw_symbol_tree(ctx);
        self.draw_program_tree(ctx);
        let (symbol, program) = side_trees::reverse_tree_stack_bits();
        drop(guard);

        self.paint_reverse_left(ctx, symbol, program);
        self.draw_reverse_inspector(ctx);
        self.draw_reverse_center(ctx);
    }

    /// Switch to Reverse, optionally move the listing cursor, and remember a Defend alert id.
    pub(crate) fn open_in_reverse(&mut self, va: Option<u64>, alert_id: Option<String>) {
        self.workspace = crate::app::ws_shell::Workspace::Reverse;
        if let Some(va) = va {
            if let Err(e) = self.goto_address_str(&format!("{va:#x}")) {
                self.status = format!("error: {e}");
                self.log_error(self.status.clone());
            }
        }
        self.linked_alert_id = alert_id;
    }

    fn paint_reverse_left(&mut self, ctx: &egui::Context, symbol: bool, program: bool) {
        if !symbol && !program {
            return;
        }
        let d = self.theme_spec().density;
        let t = self.tokens();
        let frame = egui::Frame::side_top_panel(&ctx.style())
            .fill(rgb(t.surface))
            .stroke(Stroke::new(t.stroke_width, rgb(t.outline_variant)));
        egui::SidePanel::left("reverse_trees")
            .resizable(true)
            .default_width(d.panel_program)
            .min_width(d.panel_symbol_min)
            .frame(frame)
            .show(ctx, |ui| {
                self.stack_reverse_trees(ui, symbol, program);
            });
    }

    fn stack_reverse_trees(&mut self, ui: &mut egui::Ui, symbol: bool, program: bool) {
        let d = self.theme_spec().density;
        if symbol && program {
            let split = (ui.available_height() * 0.5).max(d.space_xl);
            egui::TopBottomPanel::top("reverse_symbol_stack")
                .resizable(true)
                .default_height(split)
                .min_height(d.space_xl)
                .show_inside(ui, |ui| self.ui_symbol_tree(ui));
            self.ui_program_tree(ui);
        } else if symbol {
            self.ui_symbol_tree(ui);
        } else if program {
            self.ui_program_tree(ui);
        }
    }

    fn draw_reverse_inspector(&mut self, ctx: &egui::Context) {
        let snap = self.focus_snap();
        let alert = self.linked_alert_card();
        let t = self.tokens();
        let sem = self.theme_spec().semantics;
        let d = self.theme_spec().density;
        let mut goto: Option<u64> = None;
        let frame = egui::Frame::side_top_panel(&ctx.style())
            .fill(rgb(t.surface_container))
            .stroke(Stroke::new(t.stroke_width, rgb(t.outline_variant)));
        egui::SidePanel::right("reverse_inspector")
            .resizable(true)
            .default_width(d.panel_symbol)
            .min_width(d.panel_symbol_min)
            .frame(frame)
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("reverse_inspector_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        paint_inspector(ui, &d, &t, &sem, snap.as_ref(), alert.as_ref(), &mut goto);
                    });
            });
        if let Some(va) = goto {
            if let Err(e) = self.goto_address_str(&format!("{va:#x}")) {
                self.status = format!("error: {e}");
                self.log_error(self.status.clone());
            }
        }
    }

    fn draw_reverse_center(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default().show(ctx, |ui| {
            let mut dock =
                std::mem::replace(&mut self.center_dock, DockState::new(Vec::<DockTab>::new()));
            DockArea::new(&mut dock)
                .style(DockStyle::from_egui(ui.style().as_ref()))
                .show_close_buttons(true)
                .show_add_buttons(false)
                .show_inside(ui, &mut CenterTabViewer { app: self });
            self.center_dock = dock;
            self.sync_center_from_dock();
        });
    }

    fn focus_snap(&self) -> Option<FocusSnap> {
        let va = self.listing_focus_va.or(self.focused_function_entry)?;
        let (name, fn_size, fn_entry) = self
            .program
            .as_ref()
            .map(|p| {
                let span = p.function_containing(va).map(|f| (f.entry, f.end));
                let name = span.and_then(|(entry, _)| p.display_function_name_at(entry));
                let fn_size = span.and_then(|(entry, end)| (end > entry).then_some(end - entry));
                let fn_entry = span.map(|(entry, _)| entry);
                (name, fn_size, fn_entry)
            })
            .unwrap_or((None, None, None));
        let insn_len = self
            .listing
            .iter()
            .find(|insn| insn.address == va)
            .map(|insn| u64::from(insn.length));
        let (size, size_kind) = if let Some(n) = fn_size {
            (Some(n), "function")
        } else if let Some(n) = insn_len {
            (Some(n), "instruction")
        } else {
            (None, "")
        };

        let xrefs = self
            .xrefs_to_va(va)
            .into_iter()
            .map(|xref| (xref.from, xref.kind))
            .collect();

        let mut callees = Vec::new();
        let mut seen = BTreeSet::new();
        if let Some(entry) = fn_entry {
            if let Some(prog) = self.program.as_ref() {
                for edge in ghidrust_core::calls_callees(prog, entry) {
                    if edge.kind != "call" {
                        continue;
                    }
                    push_callee(
                        &mut callees,
                        &mut seen,
                        edge.to_entry.unwrap_or(edge.to),
                        edge.to_function,
                    );
                }
            }
        } else {
            for xref in self.xrefs_from_va(va) {
                if xref.kind != "call" {
                    continue;
                }
                let dest = xref.to_entry.unwrap_or(xref.to);
                let name = self
                    .program
                    .as_ref()
                    .and_then(|p| p.display_function_name_at(dest));
                push_callee(&mut callees, &mut seen, dest, name);
            }
        }

        Some(FocusSnap {
            va,
            name,
            size,
            size_kind,
            xrefs,
            callees,
        })
    }

    /// Lookup `linked_alert_id` in `network.alerts`. Missing ids stay id-only.
    fn linked_alert_card(&self) -> Option<AlertCard> {
        let id = self.linked_alert_id.clone()?;
        let detail = self
            .network
            .alerts
            .iter()
            .find(|alert| alert.id == id)
            .map(|alert| AlertDetail {
                msg: alert.msg.clone(),
                severity: alert.severity,
                action: alert.action.clone(),
                sid: alert.sid,
                host: alert.host.clone(),
                ioc: alert.ioc.clone(),
                summary: alert.summary.clone(),
            });
        Some(AlertCard { id, detail })
    }
}

fn push_callee(
    out: &mut Vec<(u64, String)>,
    seen: &mut BTreeSet<u64>,
    dest: u64,
    name: Option<String>,
) {
    if !seen.insert(dest) {
        return;
    }
    let label = name.unwrap_or_else(|| format!("{dest:#x}"));
    out.push((dest, label));
}

fn paint_inspector(
    ui: &mut egui::Ui,
    d: &ThemeDensity,
    t: &ghidrust_core::M3Tokens,
    sem: &ghidrust_core::ThemeSemantics,
    snap: Option<&FocusSnap>,
    alert: Option<&AlertCard>,
    goto: &mut Option<u64>,
) {
    let on_surface = rgb(t.on_surface);
    let muted = rgb(t.on_surface_variant);
    let rows = crate::theme::RowColors {
        text: on_surface,
        support: muted,
        primary_container: rgb(t.primary_container),
        on_primary_container: rgb(t.on_primary_container),
    };
    let stroke = Stroke::new(t.stroke_width, rgb(t.outline_variant));
    ui.label(crate::theme::title_medium("Inspector", on_surface));
    crate::theme::hairline(ui, rgb(t.outline_variant));

    if let Some(card) = alert {
        let fill = rgb(t.surface_container_high);
        card_frame(ui, d)
            .fill(fill)
            .stroke(stroke)
            .corner_radius(egui::CornerRadius::same(t.corner_radius))
            .show(ui, |ui| {
                if let Some(detail) = &card.detail {
                    let sev = if detail.severity <= 2 {
                        rgb(t.error)
                    } else if detail.severity <= 4 {
                        rgb(sem.warn)
                    } else {
                        rgb(sem.muted)
                    };
                    ui.horizontal(|ui| {
                        m3_icon(ui, M3Icon::Bell, d.icon_sm, sev);
                        ui.label(crate::theme::body_medium(&detail.msg, on_surface));
                    });
                    ui.label(crate::theme::label_medium(
                        format!(
                            "sid {} · {} · severity {}",
                            detail.sid, detail.action, detail.severity
                        ),
                        muted,
                    ));
                    if let Some(host) = &detail.host {
                        ui.label(crate::theme::label_medium(host, muted));
                    }
                    if let Some(ioc) = &detail.ioc {
                        ui.label(crate::theme::label_medium(ioc, muted));
                    }
                    if let Some(summary) = &detail.summary {
                        ui.label(crate::theme::label_medium(summary, muted));
                    }
                    ui.monospace(egui::RichText::new(&card.id).color(muted));
                } else {
                    ui.monospace(&card.id);
                }
            });
        ui.add_space(d.space_sm);
    }

    let Some(snap) = snap else {
        ui.weak("No listing cursor.");
        return;
    };

    card_frame(ui, d)
        .fill(rgb(t.surface_container_high))
        .stroke(stroke)
        .corner_radius(egui::CornerRadius::same(t.corner_radius))
        .show(ui, |ui| {
            ui.label(crate::theme::label_medium("Address", muted));
            ui.monospace(format!("{:#x}", snap.va));
            if let Some(name) = &snap.name {
                ui.label(crate::theme::body_medium(name, on_surface));
            }
            if let Some(size) = snap.size {
                ui.label(crate::theme::label_medium("Size", muted));
                ui.monospace(format!("{size:#x} ({size}) {}", snap.size_kind));
            }
        });

    ui.add_space(d.space_sm);
    ui.label(crate::theme::label_medium(
        format!("Xrefs ({})", snap.xrefs.len()),
        muted,
    ));
    if snap.xrefs.is_empty() {
        ui.label(crate::theme::body_medium("(none)", muted));
    } else {
        for (from, kind) in snap.xrefs.iter().take(INSPECTOR_PREVIEW) {
            if crate::theme::list_row(ui, &format!("{from:#x}"), Some(kind), true, false, &rows)
                .clicked()
            {
                *goto = Some(*from);
            }
        }
        let rest = snap.xrefs.len().saturating_sub(INSPECTOR_PREVIEW);
        if rest > 0 {
            ui.label(crate::theme::label_medium(format!("{rest} more"), muted));
        }
    }

    ui.add_space(d.space_sm);
    ui.label(crate::theme::label_medium(
        format!("Callees ({})", snap.callees.len()),
        muted,
    ));
    if snap.callees.is_empty() {
        ui.label(crate::theme::body_medium("(none)", muted));
    } else {
        for (dest, label) in snap.callees.iter().take(INSPECTOR_PREVIEW) {
            if crate::theme::list_row(ui, &format!("{dest:#x}"), Some(label), true, false, &rows)
                .clicked()
            {
                *goto = Some(*dest);
            }
        }
        let rest = snap.callees.len().saturating_sub(INSPECTOR_PREVIEW);
        if rest > 0 {
            ui.label(crate::theme::label_medium(format!("{rest} more"), muted));
        }
    }
}
