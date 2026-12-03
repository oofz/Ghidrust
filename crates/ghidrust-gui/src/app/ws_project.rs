//! Project workspace.
//!
//! Startup project picker, and the Project rail page once a project is open.
//! The file tree is Reverse's `draw_project_tree`.

use super::GhidrustApp;
use crate::icons::{m3_icon, m3_icon_in, M3Icon};
use crate::layout_tokens::{card_frame, chip_frame, sized_button_height, FieldWidth};
use eframe::egui::{self, Color32, Stroke};
use ghidrust_core::{FibScale, M3Tokens, ThemeDensity};
use std::path::Path;

fn rgb(c: [u8; 3]) -> Color32 {
    Color32::from_rgb(c[0], c[1], c[2])
}

/// Colors copied from the active appearance tokens.
struct ProjectInk {
    primary: Color32,
    on_surface: Color32,
    muted: Color32,
    surface: Color32,
    inset: Color32,
    outline: Color32,
    outline_variant: Color32,
    radius: u8,
    stroke_w: f32,
}

impl ProjectInk {
    fn from_tokens(t: &M3Tokens) -> Self {
        Self {
            primary: rgb(t.primary),
            on_surface: rgb(t.on_surface),
            muted: rgb(t.on_surface_variant),
            surface: rgb(t.surface_container),
            inset: rgb(t.surface_container_lowest),
            outline: rgb(t.outline),
            outline_variant: rgb(t.outline_variant),
            radius: t.corner_radius,
            stroke_w: t.stroke_width,
        }
    }
}

impl GhidrustApp {
    pub(crate) fn ui_startup_picker(&mut self, ctx: &egui::Context) {
        self.paint_project_home(ctx, true);
    }

    /// Project rail page.
    ///
    /// No project: the startup picker. Project open: recent / create / open,
    /// plus Reverse's `draw_project_tree` (its panel is shown before this card).
    pub(crate) fn draw_project_workspace(&mut self, ctx: &egui::Context) {
        if self.project.is_none() {
            self.ui_startup_picker(ctx);
            return;
        }
        self.draw_project_tree(ctx);
        self.paint_project_home(ctx, false);
    }

    fn paint_project_home(&mut self, ctx: &egui::Context, startup: bool) {
        let ink = ProjectInk::from_tokens(&self.tokens());
        let d = self.theme_spec().density;
        let card_w = d
            .field_wide
            .min(ctx.screen_rect().width() - d.console_handle_w)
            .max(d.scroll_sm);

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.vertical_centered(|ui| {
                if startup {
                    self.paint_startup_hero(ui, &ink, &d);
                } else {
                    ui.add_space(d.space_xl);
                }
                self.paint_project_card(ui, &ink, &d, card_w, startup);
            });
        });
    }

    fn paint_startup_hero(&mut self, ui: &mut egui::Ui, ink: &ProjectInk, d: &ThemeDensity) {
        ui.add_space(FibScale::XL2);
        ui.label(crate::theme::title_large("Ghidrust", ink.on_surface));
        if let Some(tex) = self.logo_texture.as_ref() {
            ui.add_space(FibScale::LG);
            let logo_h = d.field_narrow + FibScale::XL2; // 89+34 = 123 ≈ prior 112
            let size = tex.size_vec2();
            let logo_w =
                (logo_h * size.x / size.y).clamp(d.field_micro + FibScale::SM, d.field_compact);
            ui.add(egui::Image::new(tex).fit_to_exact_size(egui::vec2(logo_w, logo_h)));
            ui.add_space(FibScale::MD);
        } else {
            ui.add_space(FibScale::MD);
        }
        ui.label(crate::theme::body_medium(
            "Open a project to reverse engineer",
            ink.muted,
        ));
        ui.add_space(FibScale::XL);
    }

    fn paint_project_card(
        &mut self,
        ui: &mut egui::Ui,
        ink: &ProjectInk,
        d: &ThemeDensity,
        card_w: f32,
        startup: bool,
    ) {
        card_frame(ui, d)
            .fill(ink.surface)
            .stroke(Stroke::new(ink.stroke_w, ink.outline))
            .corner_radius(egui::CornerRadius::same(ink.radius))
            .show(ui, |ui| {
                ui.set_width(card_w);
                ui.set_max_width(card_w);

                ui.horizontal(|ui| {
                    m3_icon(ui, M3Icon::Folder, d.icon_md, ink.primary);
                    ui.label(crate::theme::title_medium("Recent projects", ink.on_surface));
                });
                ui.add_space(FibScale::SM);

                let recents = self.recent_projects.clone();
                let list_h = if recents.is_empty() {
                    d.console_handle_w
                } else {
                    d.field_std
                };

                chip_frame(ui, d)
                    .fill(ink.inset)
                    .stroke(Stroke::new(ink.stroke_w, ink.outline_variant))
                    .corner_radius(egui::CornerRadius::same(ink.radius))
                    .show(ui, |ui| {
                        ui.set_width(card_w - d.space_md);
                        egui::ScrollArea::vertical()
                            .id_salt("startup_recent")
                            .max_height(list_h)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                ui.set_min_width(card_w - FibScale::XL);
                                if recents.is_empty() {
                                    ui.add_space(FibScale::MD);
                                    ui.label(crate::theme::body_medium(
                                        "No recent projects — open or create one below.",
                                        ink.muted,
                                    ));
                                    ui.add_space(FibScale::MD);
                                } else {
                                    let mut open_path: Option<String> = None;
                                    for path in &recents {
                                        let name = Path::new(path)
                                            .file_name()
                                            .map(|s| s.to_string_lossy().into_owned())
                                            .unwrap_or_else(|| path.clone());
                                        let row_w = (card_w - FibScale::XL).max(d.field_std);
                                        let row_h = crate::theme::LIST_ROW_TWO;
                                        let (rect, resp) = ui.allocate_exact_size(
                                            egui::vec2(row_w, row_h),
                                            egui::Sense::click(),
                                        );
                                        let row_fill = if resp.is_pointer_button_down_on() {
                                            ui.visuals().widgets.active.bg_fill
                                        } else if resp.hovered() || resp.has_focus() {
                                            ui.visuals().widgets.hovered.bg_fill
                                        } else {
                                            Color32::TRANSPARENT
                                        };
                                        if row_fill != Color32::TRANSPARENT {
                                            ui.painter().rect_filled(
                                                rect,
                                                egui::CornerRadius::same(ink.radius),
                                                row_fill,
                                            );
                                        }
                                        let icon = d.icon_sm;
                                        let icon_rect = egui::Rect::from_center_size(
                                            egui::pos2(
                                                rect.left() + FibScale::LG + icon * 0.5,
                                                rect.center().y,
                                            ),
                                            egui::vec2(icon, icon),
                                        );
                                        m3_icon_in(
                                            ui.painter(),
                                            icon_rect,
                                            M3Icon::Folder,
                                            ink.primary,
                                        );
                                        let text_rect = egui::Rect::from_min_max(
                                            egui::pos2(
                                                icon_rect.right() + FibScale::SM,
                                                rect.top() + FibScale::SM,
                                            ),
                                            egui::pos2(
                                                rect.right() - FibScale::LG,
                                                rect.bottom() - FibScale::SM,
                                            ),
                                        );
                                        let mut child = ui.new_child(
                                            egui::UiBuilder::new().max_rect(text_rect).layout(
                                                egui::Layout::top_down(egui::Align::LEFT),
                                            ),
                                        );
                                        child.label(crate::theme::body_medium(&name, ink.on_surface));
                                        child.label(crate::theme::label_medium(path, ink.muted));
                                        if resp.clicked() {
                                            open_path = Some(path.clone());
                                        }
                                        resp.on_hover_text(format!("Open project: {path}"));
                                    }
                                    if let Some(path) = open_path {
                                        self.project_dir_input = path;
                                        if let Err(e) = self.open_project() {
                                            self.status = format!("error: {e}");
                                            self.log(self.status.clone());
                                            self.show_startup_picker = true;
                                        }
                                    }
                                }
                            });
                    });

                ui.add_space(FibScale::LG);
                ui.separator();
                ui.add_space(FibScale::LG);

                let btn_w = card_w - d.space_md;
                let btn_h = sized_button_height(d);
                if ui
                    .add_sized([btn_w, btn_h], egui::Button::new("Open existing project…"))
                    .clicked()
                {
                    self.browse_and_open_project();
                    if self.project.is_none() {
                        self.show_startup_picker = true;
                    }
                }
                ui.add_space(FibScale::MD);
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("Name:").color(ink.on_surface));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.project_name_input)
                            .desired_width((btn_w - d.field_micro).max(FieldWidth::Compact.px(d)))
                            .hint_text("MyProject"),
                    );
                });
                ui.add_space(FibScale::XS);
                if ui
                    .add_sized([btn_w, btn_h], egui::Button::new("Create new project…"))
                    .clicked()
                {
                    self.browse_and_create_project();
                    if self.project.is_none() {
                        self.show_startup_picker = true;
                    }
                }
                if startup {
                    ui.add_space(FibScale::LG);
                    if ui.link("Continue without a project").clicked() {
                        self.show_startup_picker = false;
                        self.status =
                            "No project — File → Open / Load binary, or File → Open Project"
                                .into();
                    }
                    ui.add_space(FibScale::XS);
                    ui.small(
                        egui::RichText::new(
                            "Click a recent project name to open it. Analysis uses analysis.bin for fast load.",
                        )
                        .color(ink.muted),
                    );
                }
            });
    }
}
