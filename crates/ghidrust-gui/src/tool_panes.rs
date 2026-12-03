//! Agent Friction Closure §13 — tool panes backed by real `ghidrust-core` /
//! `ghidrust-il2cpp` APIs (no empty stubs where a backend already exists).
//!
//! Each pane owns its own session state (path inputs, last result, filter)
//! so it works standalone — a project/program does not have to be open,
//! though IL2CPP Methods / ICalls prefer the currently-loaded `Program`
//! when the user hasn't pointed at a separate binary.
//!
//! Frames read egui visuals compiled by `apply_spec` (Quiet by default).
//! Field widths stay on the shared Fibonacci density pack.

use crate::layout_tokens::{card_frame, chip_frame, FieldWidth};
use eframe::egui::{self, Color32, RichText, Ui};
use ghidrust_core::ThemeDensity;
use ghidrust_core::{
    artifact_get, artifact_query, list_artifacts, ArtifactEnvelope, ArtifactMeta, PeInventory,
    PeInventoryEntry, Program, ResolveResult, TreeEntry, TreeListOpts, TreeListResult,
};
use ghidrust_il2cpp::{
    binary::{correlate, MethodMap, MethodMapEntry},
    find_resolve_stubs,
    icall::{filter_entries, resolve_icalls_path, ICallEntry, ICallResolveReport},
    metadata::Il2CppMetadata,
    stub_matches_filter, touch_map, ResolveStub, TouchMapReport,
};
use ghidrust_unity_inventory::UnityInventory;

fn fib_density() -> ThemeDensity {
    ThemeDensity::FIB_DESKTOP
}

/// Surface card. Fill is `faint_bg_color`; stroke is `window_stroke`
/// (both compiled by `apply_spec`).
fn show_card(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui)) {
    let fill = ui.visuals().faint_bg_color;
    let stroke = ui.visuals().window_stroke;
    card_frame(ui, &fib_density())
        .fill(fill)
        .stroke(stroke)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            add_contents(ui);
        });
}

/// Header card: pane title plus the real backend name.
fn show_header(ui: &mut Ui, title: &str, backend: &str, muted: Color32) {
    show_card(ui, |ui| {
        ui.heading(title);
        ui.small(RichText::new(backend).color(muted));
    });
}

/// Inset for result rows and honest empty states. Fill is the code surface.
fn show_well(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui)) {
    let fill = ui.visuals().code_bg_color;
    let stroke = ui.visuals().window_stroke;
    chip_frame(ui, &fib_density())
        .fill(fill)
        .stroke(stroke)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            add_contents(ui);
        });
}

fn err_label(ui: &mut Ui, err: &str) {
    let color = ui.visuals().error_fg_color;
    ui.colored_label(color, err);
}

/// Aggregate session state for every §13 tool pane + the GPU Decompile dialog.
#[derive(Default)]
pub struct ToolPanesState {
    pub il2cpp_meta: Il2cppMetaState,
    pub il2cpp_methods: Il2cppMethodsState,
    pub il2cpp_icalls: Il2cppIcallsState,
    pub il2cpp_touch_map: Il2cppTouchMapState,
    pub il2cpp_stubs: Il2cppStubsState,
    pub unity_inventory: UnityInventoryState,
    pub install_inventory: InstallInventoryState,
    pub fs_browser: FileSystemBrowserState,
    pub artifacts: AnalysisArtifactsState,
    pub gpu_decompile: GpuDecompileDialogState,
}

// ── IL2CPP Metadata ─────────────────────────────────────────────────────

#[derive(Default)]
pub struct Il2cppMetaState {
    pub path_input: String,
    pub loaded: Option<Il2CppMetadata>,
    pub type_filter: String,
    pub method_filter: String,
    pub error: Option<String>,
}

pub fn ui_il2cpp_metadata(ui: &mut Ui, s: &mut Il2cppMetaState, muted: Color32) {
    show_header(
        ui,
        "IL2CPP Metadata",
        "ghidrust-il2cpp::metadata · hand-rolled global-metadata.dat parser (v27/v29/v31)",
        muted,
    );
    ui.horizontal(|ui| {
        ui.label("Path:");
        ui.add(
            egui::TextEdit::singleline(&mut s.path_input)
                .desired_width(FieldWidth::Wide.px(&ThemeDensity::FIB_DESKTOP))
                .hint_text("global-metadata.dat"),
        );
        if ui.button("Browse…").clicked() {
            if let Some(p) = rfd::FileDialog::new()
                .set_title("Select global-metadata.dat")
                .pick_file()
            {
                s.path_input = p.display().to_string();
            }
        }
        if ui
            .add_enabled(!s.path_input.trim().is_empty(), egui::Button::new("Load"))
            .clicked()
        {
            s.error = None;
            match Il2CppMetadata::load_path(s.path_input.trim()) {
                Ok(m) => s.loaded = Some(m),
                Err(e) => {
                    s.loaded = None;
                    s.error = Some(e.to_string());
                }
            }
        }
    });
    if let Some(e) = &s.error {
        err_label(ui, e);
    }
    let Some(meta) = &s.loaded else {
        show_well(ui, |ui| {
            ui.weak(
                "Load a global-metadata.dat to inspect types / methods / images / string heap.",
            );
        });
        return;
    };
    ui.small(format!(
        "dialect={:?} version={} · types={} · methods={} · images={} · string heap entries={}",
        meta.header.dialect,
        meta.header.version,
        meta.types.len(),
        meta.methods.len(),
        meta.images.len(),
        meta.strings.len(),
    ));
    egui::CollapsingHeader::new(format!("Types ({})", meta.types.len()))
        .default_open(true)
        .show(ui, |ui| {
            ui.add(
                egui::TextEdit::singleline(&mut s.type_filter)
                    .desired_width(FieldWidth::Wide.px(&ThemeDensity::FIB_DESKTOP))
                    .hint_text("filter Namespace.Type…"),
            );
            let rows = meta.filter_types(&s.type_filter);
            ui.small(format!("{} / {} types", rows.len(), meta.types.len()));
            show_well(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("il2cpp_types_scroll")
                    .max_height(ThemeDensity::FIB_DESKTOP.scroll_sm)
                    .show(ui, |ui| {
                        for t in rows.iter().take(2000) {
                            ui.monospace(format!(
                                "tok={:#x}  methods[{}..+{}]  {}",
                                t.token,
                                t.method_start,
                                t.method_count,
                                t.full_name()
                            ));
                        }
                    });
            });
        });
    egui::CollapsingHeader::new(format!("Methods ({})", meta.methods.len()))
        .default_open(false)
        .show(ui, |ui| {
            ui.add(
                egui::TextEdit::singleline(&mut s.method_filter)
                    .desired_width(FieldWidth::Wide.px(&ThemeDensity::FIB_DESKTOP))
                    .hint_text("filter method name…"),
            );
            let rows = meta.filter_methods(&s.method_filter);
            ui.small(format!("{} / {} methods", rows.len(), meta.methods.len()));
            show_well(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("il2cpp_methods_scroll_meta")
                    .max_height(ThemeDensity::FIB_DESKTOP.scroll_sm)
                    .show(ui, |ui| {
                        for m in rows.iter().take(2000) {
                            ui.monospace(format!(
                                "idx={} tok={:#x} params={}  {}",
                                m.index,
                                m.token,
                                m.parameter_count,
                                meta.method_full_name(m)
                            ));
                        }
                    });
            });
        });
    egui::CollapsingHeader::new(format!("Images ({})", meta.images.len()))
        .default_open(false)
        .show(ui, |ui| {
            show_well(ui, |ui| {
                for img in &meta.images {
                    ui.monospace(format!(
                        "[{}] {}  types[{}..+{}]",
                        img.index, img.name, img.type_start, img.type_count
                    ));
                }
            });
        });
}

// ── IL2CPP Methods (CodeRegistration correlation) ───────────────────────

#[derive(Default)]
pub struct Il2cppMethodsState {
    pub use_loaded_program: bool,
    pub binary_path_input: String,
    pub meta_path_input: String,
    pub map: Option<MethodMap>,
    pub filter: String,
    pub error: Option<String>,
}

impl Il2cppMethodsState {
    fn new_default() -> Self {
        Self {
            use_loaded_program: true,
            ..Default::default()
        }
    }
}

pub fn ui_il2cpp_methods(
    ui: &mut Ui,
    s: &mut Il2cppMethodsState,
    program: Option<&Program>,
    muted: Color32,
) {
    if s.binary_path_input.is_empty() && s.meta_path_input.is_empty() && s.map.is_none() {
        *s = Il2cppMethodsState::new_default();
    }
    show_header(
        ui,
        "IL2CPP Methods",
        "ghidrust-il2cpp::binary::correlate · metadata method index ↔ CodeRegistration binary VA",
        muted,
    );
    ui.checkbox(
        &mut s.use_loaded_program,
        "Use currently loaded program as the binary",
    );
    if s.use_loaded_program {
        match program {
            Some(p) => ui.small(format!("Binary: {} (loaded)", p.name)),
            None => ui.small(
                RichText::new("No program loaded — open a binary first or untick this box.")
                    .color(muted),
            ),
        };
    } else {
        ui.horizontal(|ui| {
            ui.label("Binary:");
            ui.add(
                egui::TextEdit::singleline(&mut s.binary_path_input)
                    .desired_width(FieldWidth::Wide.px(&ThemeDensity::FIB_DESKTOP))
                    .hint_text("GameAssembly.dll / binary path"),
            );
            if ui.button("Browse…").clicked() {
                if let Some(p) = rfd::FileDialog::new()
                    .set_title("Select binary")
                    .pick_file()
                {
                    s.binary_path_input = p.display().to_string();
                }
            }
        });
    }
    ui.horizontal(|ui| {
        ui.label("Metadata:");
        ui.add(
            egui::TextEdit::singleline(&mut s.meta_path_input)
                .desired_width(FieldWidth::Wide.px(&ThemeDensity::FIB_DESKTOP))
                .hint_text("global-metadata.dat"),
        );
        if ui.button("Browse…").clicked() {
            if let Some(p) = rfd::FileDialog::new()
                .set_title("Select global-metadata.dat")
                .pick_file()
            {
                s.meta_path_input = p.display().to_string();
            }
        }
    });
    let can_run = !s.meta_path_input.trim().is_empty()
        && (s.use_loaded_program || !s.binary_path_input.trim().is_empty());
    if ui
        .add_enabled(can_run, egui::Button::new("Correlate"))
        .clicked()
    {
        s.error = None;
        s.map = None;
        let meta = match Il2CppMetadata::load_path(s.meta_path_input.trim()) {
            Ok(m) => m,
            Err(e) => {
                s.error = Some(format!("metadata: {e}"));
                return;
            }
        };
        let owned_binary = if s.use_loaded_program {
            None
        } else {
            match ghidrust_core::load_path(s.binary_path_input.trim()) {
                Ok(p) => Some(p),
                Err(e) => {
                    s.error = Some(format!("binary: {e}"));
                    return;
                }
            }
        };
        let prog_ref = if s.use_loaded_program {
            program
        } else {
            owned_binary.as_ref()
        };
        let Some(prog_ref) = prog_ref else {
            s.error = Some("no program available — load a binary first".into());
            return;
        };
        match correlate(prog_ref, &meta) {
            Ok(map) => s.map = Some(map),
            Err(e) => s.error = Some(e.to_string()),
        }
    }
    if let Some(e) = &s.error {
        err_label(ui, e);
    }
    let Some(map) = &s.map else {
        show_well(ui, |ui| {
            ui.weak("Correlate a binary + global-metadata.dat to see the method map.");
        });
        return;
    };
    let resolved = map.entries.iter().filter(|e| e.va.is_some()).count();
    ui.small(format!(
        "binary={} metadata_version={} · {} entries · {} resolved VA · method_pointer_count={}",
        map.binary_name,
        map.metadata_version,
        map.entries.len(),
        resolved,
        map.method_pointer_count
            .map(|c| c.to_string())
            .unwrap_or_else(|| "?".into()),
    ));
    if !map.notes.is_empty() {
        for n in &map.notes {
            ui.small(RichText::new(n).color(muted).italics());
        }
    }
    ui.horizontal(|ui| {
        ui.label("Filter:");
        ui.add(
            egui::TextEdit::singleline(&mut s.filter)
                .desired_width(FieldWidth::Wide.px(&ThemeDensity::FIB_DESKTOP))
                .hint_text("method name…"),
        );
    });
    let q = s.filter.to_ascii_lowercase();
    let rows: Vec<&MethodMapEntry> = map
        .entries
        .iter()
        .filter(|e| q.is_empty() || e.full_name.to_ascii_lowercase().contains(&q))
        .collect();
    ui.small(format!("{} / {} entries", rows.len(), map.entries.len()));
    let row_h = ui.text_style_height(&egui::TextStyle::Monospace) + 2.0;
    show_well(ui, |ui| {
        egui::ScrollArea::vertical()
            .id_salt("il2cpp_methods_scroll")
            .auto_shrink([false, false])
            .max_height(ThemeDensity::FIB_DESKTOP.scroll_md)
            .show_rows(ui, row_h, rows.len(), |ui, range| {
                for i in range {
                    let e = rows[i];
                    let va =
                        e.va.map(|v| format!("{v:#x}"))
                            .unwrap_or_else(|| "unresolved".into());
                    ui.monospace(format!(
                        "idx={} tok={:#x} va={va}  {}",
                        e.method_index, e.token, e.full_name
                    ));
                }
            });
    });
}

// ── IL2CPP ICalls ────────────────────────────────────────────────────────

#[derive(Default)]
pub struct Il2cppIcallsState {
    pub use_loaded_program: bool,
    pub binary_path_input: String,
    pub report: Option<ICallResolveReport>,
    pub filter: String,
    pub error: Option<String>,
}

impl Il2cppIcallsState {
    fn new_default() -> Self {
        Self {
            use_loaded_program: true,
            ..Default::default()
        }
    }
}

pub fn ui_il2cpp_icalls(
    ui: &mut Ui,
    s: &mut Il2cppIcallsState,
    program: Option<&Program>,
    muted: Color32,
) {
    if s.binary_path_input.is_empty() && s.report.is_none() {
        *s = Il2cppIcallsState::new_default();
    }
    show_header(
        ui,
        "IL2CPP ICalls",
        "ghidrust-il2cpp::icall · parallel name‖fn table pairing (Create Address Tables)",
        muted,
    );
    ui.checkbox(
        &mut s.use_loaded_program,
        "Use currently loaded program as the binary",
    );
    if !s.use_loaded_program {
        ui.horizontal(|ui| {
            ui.label("Binary:");
            ui.add(
                egui::TextEdit::singleline(&mut s.binary_path_input)
                    .desired_width(FieldWidth::Wide.px(&ThemeDensity::FIB_DESKTOP))
                    .hint_text("UnityPlayer.dll / engine binary path"),
            );
            if ui.button("Browse…").clicked() {
                if let Some(p) = rfd::FileDialog::new()
                    .set_title("Select engine binary")
                    .pick_file()
                {
                    s.binary_path_input = p.display().to_string();
                }
            }
        });
    } else if let Some(p) = program {
        ui.small(format!("Binary: {} (loaded)", p.name));
    } else {
        ui.small(RichText::new("No program loaded.").color(muted));
    }
    let can_run = s.use_loaded_program || !s.binary_path_input.trim().is_empty();
    if ui
        .add_enabled(can_run, egui::Button::new("Resolve ICalls"))
        .clicked()
    {
        s.error = None;
        s.report = None;
        let result = if s.use_loaded_program {
            match program.cloned() {
                Some(mut p) => resolve_icalls_via_owned(&mut p),
                None => {
                    s.error = Some("no program loaded".into());
                    return;
                }
            }
        } else {
            resolve_icalls_path(s.binary_path_input.trim()).map_err(|e| e.to_string())
        };
        match result {
            Ok(rep) => s.report = Some(rep),
            Err(e) => s.error = Some(e),
        }
    }
    if let Some(e) = &s.error {
        err_label(ui, e);
    }
    let Some(report) = &s.report else {
        show_well(ui, |ui| {
            ui.weak("Resolve a Unity engine binary to pair icall name‖fn tables.");
        });
        return;
    };
    ui.small(format!("{} icall table(s)", report.tables.len()));
    ui.horizontal(|ui| {
        ui.label("Filter:");
        ui.add(
            egui::TextEdit::singleline(&mut s.filter)
                .desired_width(FieldWidth::Wide.px(&ThemeDensity::FIB_DESKTOP))
                .hint_text("icall name…"),
        );
    });
    let hits: Vec<(usize, ICallEntry)> = filter_entries(report, &s.filter);
    ui.small(format!("{} matching entries", hits.len()));
    let row_h = ui.text_style_height(&egui::TextStyle::Monospace) + 2.0;
    show_well(ui, |ui| {
        egui::ScrollArea::vertical()
            .id_salt("il2cpp_icalls_scroll")
            .auto_shrink([false, false])
            .max_height(ThemeDensity::FIB_DESKTOP.scroll_md)
            .show_rows(ui, row_h, hits.len(), |ui, range| {
                for i in range {
                    let (ti, e) = &hits[i];
                    ui.monospace(format!("[table {ti}] fn={:#x}  {}", e.fn_va, e.name));
                }
            });
    });
    if !report.tables.is_empty() {
        egui::CollapsingHeader::new("Tables")
            .default_open(false)
            .show(ui, |ui| {
                show_well(ui, |ui| {
                    for (i, t) in report.tables.iter().enumerate() {
                        ui.monospace(format!(
                            "[{i}] name_va={:#x} fn_va={:#x} count={} layout={:?} confidence={:.2}",
                            t.name_va, t.fn_va, t.count, t.layout, t.confidence
                        ));
                    }
                });
            });
    }
}

fn resolve_icalls_via_owned(prog: &mut Program) -> Result<ICallResolveReport, String> {
    ghidrust_il2cpp::icall::resolve_icalls(prog).map_err(|e| e.to_string())
}

// ── IL2CPP Touch Map ────────────────────────────────────────────────────

#[derive(Default)]
pub struct Il2cppTouchMapState {
    pub use_loaded_program: bool,
    pub meta_path_input: String,
    pub binary_path_input: String,
    pub filter: String,
    pub report: Option<TouchMapReport>,
    pub error: Option<String>,
}

impl Il2cppTouchMapState {
    fn new_default() -> Self {
        Self {
            use_loaded_program: true,
            ..Default::default()
        }
    }
}

pub fn ui_il2cpp_touch_map(
    ui: &mut Ui,
    s: &mut Il2cppTouchMapState,
    program: Option<&Program>,
    muted: Color32,
) {
    if s.meta_path_input.is_empty() && s.report.is_none() && s.filter.is_empty() {
        *s = Il2cppTouchMapState::new_default();
    }
    show_header(
        ui,
        "IL2CPP Touch Map",
        "ghidrust-il2cpp::touch_map · metadata string-heap → method/type hits (+ optional RVA)",
        muted,
    );
    ui.horizontal(|ui| {
        ui.label("Metadata:");
        ui.add(
            egui::TextEdit::singleline(&mut s.meta_path_input)
                .desired_width(FieldWidth::Wide.px(&ThemeDensity::FIB_DESKTOP))
                .hint_text("global-metadata.dat"),
        );
        if ui.button("Browse…").clicked() {
            if let Some(p) = rfd::FileDialog::new()
                .set_title("Select global-metadata.dat")
                .pick_file()
            {
                s.meta_path_input = p.display().to_string();
            }
        }
    });
    ui.checkbox(
        &mut s.use_loaded_program,
        "Correlate RVA against currently loaded program (optional)",
    );
    if !s.use_loaded_program {
        ui.horizontal(|ui| {
            ui.label("Binary:");
            ui.add(
                egui::TextEdit::singleline(&mut s.binary_path_input)
                    .desired_width(FieldWidth::Wide.px(&ThemeDensity::FIB_DESKTOP))
                    .hint_text("GameAssembly.dll (optional)"),
            );
            if ui.button("Browse…").clicked() {
                if let Some(p) = rfd::FileDialog::new()
                    .set_title("Select binary")
                    .pick_file()
                {
                    s.binary_path_input = p.display().to_string();
                }
            }
        });
    } else if let Some(p) = program {
        ui.small(format!("Binary: {} (loaded)", p.name));
    }
    ui.horizontal(|ui| {
        ui.label("Filter:");
        ui.add(
            egui::TextEdit::singleline(&mut s.filter)
                .desired_width(FieldWidth::Std.px(&ThemeDensity::FIB_DESKTOP))
                .hint_text("substring…"),
        );
        let can_run = !s.meta_path_input.trim().is_empty() && !s.filter.trim().is_empty();
        if ui
            .add_enabled(can_run, egui::Button::new("Build touch map"))
            .clicked()
        {
            s.error = None;
            s.report = None;
            let owned = if s.use_loaded_program {
                None
            } else if s.binary_path_input.trim().is_empty() {
                None
            } else {
                match ghidrust_core::load_path(s.binary_path_input.trim()) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        s.error = Some(format!("binary: {e}"));
                        return;
                    }
                }
            };
            let prog_ref = if s.use_loaded_program {
                program
            } else {
                owned.as_ref()
            };
            let meta = std::path::Path::new(s.meta_path_input.trim());
            match touch_map(Some(meta), None, s.filter.trim(), prog_ref) {
                Ok(rep) => s.report = Some(rep),
                Err(e) => s.error = Some(e.to_string()),
            }
        }
    });
    if let Some(e) = &s.error {
        err_label(ui, e);
    }
    let Some(report) = &s.report else {
        show_well(ui, |ui| {
            ui.weak("Enter a metadata path + filter substring to build the touch map.");
        });
        return;
    };
    ui.small(format!(
        "filter={:?} · {} row(s)",
        report.filter, report.row_count
    ));
    for n in &report.notes {
        ui.small(RichText::new(n).color(muted).italics());
    }
    let row_h = ui.text_style_height(&egui::TextStyle::Monospace) + 2.0;
    show_well(ui, |ui| {
        egui::ScrollArea::vertical()
            .id_salt("il2cpp_touch_map_scroll")
            .auto_shrink([false, false])
            .max_height(ThemeDensity::FIB_DESKTOP.scroll_md)
            .show_rows(ui, row_h, report.rows.len(), |ui, range| {
                for i in range {
                    let r = &report.rows[i];
                    let va =
                        r.va.map(|v| format!("{v:#x}"))
                            .unwrap_or_else(|| "—".into());
                    ui.monospace(format!(
                        "{:?}  conf={:?}  va={va}  {}  {}",
                        r.kind,
                        r.confidence,
                        r.string,
                        r.full_name.as_deref().unwrap_or("-")
                    ));
                }
            });
    });
}

// ── IL2CPP Stubs ────────────────────────────────────────────────────────

pub struct Il2cppStubsState {
    pub use_loaded_program: bool,
    pub binary_path_input: String,
    pub filter: String,
    pub max_scan: usize,
    pub stubs: Vec<ResolveStub>,
    pub error: Option<String>,
    pub scanned: bool,
}

impl Default for Il2cppStubsState {
    fn default() -> Self {
        Self {
            use_loaded_program: true,
            binary_path_input: String::new(),
            filter: String::new(),
            max_scan: 250_000,
            stubs: Vec::new(),
            error: None,
            scanned: false,
        }
    }
}

pub fn ui_il2cpp_stubs(
    ui: &mut Ui,
    s: &mut Il2cppStubsState,
    program: Option<&Program>,
    muted: Color32,
) {
    show_header(
        ui,
        "IL2CPP Stubs",
        "ghidrust-il2cpp::find_resolve_stubs · lazy resolve thunks (LEA name → call → jmp reg)",
        muted,
    );
    ui.checkbox(
        &mut s.use_loaded_program,
        "Use currently loaded program as the binary",
    );
    if !s.use_loaded_program {
        ui.horizontal(|ui| {
            ui.label("Binary:");
            ui.add(
                egui::TextEdit::singleline(&mut s.binary_path_input)
                    .desired_width(FieldWidth::Wide.px(&ThemeDensity::FIB_DESKTOP))
                    .hint_text("GameAssembly.dll / il2cpp binary"),
            );
            if ui.button("Browse…").clicked() {
                if let Some(p) = rfd::FileDialog::new()
                    .set_title("Select binary")
                    .pick_file()
                {
                    s.binary_path_input = p.display().to_string();
                }
            }
        });
    } else if let Some(p) = program {
        ui.small(format!("Binary: {} (loaded)", p.name));
    } else {
        ui.small(RichText::new("No program loaded.").color(muted));
    }
    ui.horizontal(|ui| {
        ui.label("Filter:");
        ui.add(
            egui::TextEdit::singleline(&mut s.filter)
                .desired_width(FieldWidth::Std.px(&ThemeDensity::FIB_DESKTOP))
                .hint_text("icall name…"),
        );
        ui.label("Max scan:");
        ui.add(egui::DragValue::new(&mut s.max_scan).range(1_000..=2_000_000));
        let can_run = s.use_loaded_program || !s.binary_path_input.trim().is_empty();
        if ui
            .add_enabled(can_run, egui::Button::new("Scan stubs"))
            .clicked()
        {
            s.error = None;
            s.stubs.clear();
            s.scanned = true;
            let owned = if s.use_loaded_program {
                None
            } else {
                match ghidrust_core::load_path(s.binary_path_input.trim()) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        s.error = Some(format!("binary: {e}"));
                        return;
                    }
                }
            };
            let Some(prog_ref) = (if s.use_loaded_program {
                program
            } else {
                owned.as_ref()
            }) else {
                s.error = Some("no program available — load a binary first".into());
                return;
            };
            let mut stubs = find_resolve_stubs(prog_ref, s.max_scan);
            if !s.filter.trim().is_empty() {
                stubs.retain(|st| stub_matches_filter(prog_ref, st, s.filter.trim()));
            }
            s.stubs = stubs;
        }
    });
    if let Some(e) = &s.error {
        err_label(ui, e);
    }
    if !s.scanned {
        show_well(ui, |ui| {
            ui.weak("Scan an IL2CPP binary for resolve stubs.");
        });
        return;
    }
    ui.small(format!("{} stub(s)", s.stubs.len()));
    let row_h = ui.text_style_height(&egui::TextStyle::Monospace) + 2.0;
    show_well(ui, |ui| {
        egui::ScrollArea::vertical()
            .id_salt("il2cpp_stubs_scroll")
            .auto_shrink([false, false])
            .max_height(ThemeDensity::FIB_DESKTOP.scroll_md)
            .show_rows(ui, row_h, s.stubs.len(), |ui, range| {
                for i in range {
                    let st = &s.stubs[i];
                    ui.monospace(format!(
                        "{:#x}  {}  slot={}",
                        st.entry,
                        st.icall_name.as_deref().unwrap_or("(unnamed)"),
                        st.slot_va
                            .map(|v| format!("{v:#x}"))
                            .unwrap_or_else(|| "—".into())
                    ));
                }
            });
    });
}

// ── Unity Inventory ─────────────────────────────────────────────────────

#[derive(Default)]
pub struct UnityInventoryState {
    pub root_input: String,
    pub inventory: Option<UnityInventory>,
    pub error: Option<String>,
}

pub fn ui_unity_inventory(ui: &mut Ui, s: &mut UnityInventoryState, muted: Color32) {
    show_header(
        ui,
        "Unity Inventory",
        "ghidrust-unity-inventory::inventory_path · player dir → assemblies / plugins / XR / metadata",
        muted,
    );
    ui.horizontal(|ui| {
        ui.label("Game folder:");
        ui.add(
            egui::TextEdit::singleline(&mut s.root_input)
                .desired_width(FieldWidth::Wide.px(&ThemeDensity::FIB_DESKTOP))
                .hint_text("Unity player install root…"),
        );
        if ui.button("Browse…").clicked() {
            if let Some(p) = rfd::FileDialog::new()
                .set_title("Select Unity game folder")
                .pick_folder()
            {
                s.root_input = p.display().to_string();
            }
        }
        if ui
            .add_enabled(
                !s.root_input.trim().is_empty(),
                egui::Button::new("Inventory"),
            )
            .clicked()
        {
            s.error = None;
            match ghidrust_unity_inventory::inventory_path(s.root_input.trim()) {
                Ok(inv) => s.inventory = Some(inv),
                Err(e) => {
                    s.inventory = None;
                    s.error = Some(e);
                }
            }
        }
    });
    if let Some(e) = &s.error {
        err_label(ui, e);
    }
    let Some(inv) = &s.inventory else {
        show_well(ui, |ui| {
            ui.weak("Pick a Unity player folder (exe + *_Data/) to inventory.");
        });
        return;
    };
    ui.small(format!(
        "schema={} root={} · verdict={:?} confidence={:?} · il2cpp={} mono={}",
        inv.schema_version,
        inv.root,
        inv.verdict,
        inv.confidence,
        inv.engine.il2cpp,
        inv.engine.mono
    ));
    if let Some(meta) = &inv.metadata {
        ui.monospace(format!(
            "metadata present={} version={:?} encrypted={}",
            meta.present, meta.version, meta.encrypted_or_obfuscated
        ));
    }
    egui::CollapsingHeader::new(format!(
        "Scripting assemblies ({})",
        inv.scripting_assemblies.len()
    ))
    .default_open(true)
    .show(ui, |ui| {
        show_well(ui, |ui| {
            for a in inv.scripting_assemblies.iter().take(200) {
                ui.monospace(a);
            }
        });
    });
    egui::CollapsingHeader::new(format!("Plugins ({})", inv.plugins.len()))
        .default_open(false)
        .show(ui, |ui| {
            show_well(ui, |ui| {
                for p in inv.plugins.iter().take(200) {
                    ui.monospace(p);
                }
            });
        });
    egui::CollapsingHeader::new(format!("Notes ({})", inv.notes.len()))
        .default_open(false)
        .show(ui, |ui| {
            show_well(ui, |ui| {
                for n in &inv.notes {
                    ui.small(n);
                }
            });
        });
}

// ── Install Inventory ───────────────────────────────────────────────────

pub struct InstallInventoryState {
    pub root_input: String,
    pub max_depth: usize,
    pub with_hash: bool,
    pub inventory: Option<PeInventory>,
    pub filter: String,
    pub error: Option<String>,
}

impl Default for InstallInventoryState {
    fn default() -> Self {
        Self {
            root_input: String::new(),
            max_depth: 4,
            with_hash: false,
            inventory: None,
            filter: String::new(),
            error: None,
        }
    }
}

pub fn ui_install_inventory(ui: &mut Ui, s: &mut InstallInventoryState, muted: Color32) {
    show_header(
        ui,
        "Install Inventory",
        "ghidrust-core::inventory::inventory_pe_dir · exe/dll/sys/scr + VERSIONINFO catalog",
        muted,
    );
    ui.horizontal(|ui| {
        ui.label("Folder:");
        ui.add(
            egui::TextEdit::singleline(&mut s.root_input)
                .desired_width(FieldWidth::Wide.px(&ThemeDensity::FIB_DESKTOP))
                .hint_text("install folder…"),
        );
        if ui.button("Browse…").clicked() {
            if let Some(p) = rfd::FileDialog::new()
                .set_title("Select install folder")
                .pick_folder()
            {
                s.root_input = p.display().to_string();
            }
        }
    });
    ui.horizontal(|ui| {
        ui.label("Max depth:");
        ui.add(egui::DragValue::new(&mut s.max_depth).range(0..=32));
        ui.checkbox(&mut s.with_hash, "Compute sha256 (slow on large trees)");
        if ui
            .add_enabled(!s.root_input.trim().is_empty(), egui::Button::new("Scan"))
            .clicked()
        {
            s.error = None;
            match ghidrust_core::inventory_pe_dir(s.root_input.trim(), s.max_depth, s.with_hash) {
                Ok(inv) => s.inventory = Some(inv),
                Err(e) => {
                    s.inventory = None;
                    s.error = Some(e.to_string());
                }
            }
        }
    });
    if let Some(e) = &s.error {
        err_label(ui, e);
    }
    let Some(inv) = &s.inventory else {
        show_well(ui, |ui| {
            ui.weak("Scan a folder to catalog exe/dll/sys/scr files + VERSIONINFO.");
        });
        return;
    };
    ui.small(format!(
        "root={} · {} file(s) · {} note(s)",
        inv.root,
        inv.entries.len(),
        inv.notes.len()
    ));
    ui.horizontal(|ui| {
        ui.label("Filter:");
        ui.add(
            egui::TextEdit::singleline(&mut s.filter)
                .desired_width(FieldWidth::Wide.px(&ThemeDensity::FIB_DESKTOP))
                .hint_text("path / product name…"),
        );
    });
    let q = s.filter.to_ascii_lowercase();
    let rows: Vec<&PeInventoryEntry> = inv
        .entries
        .iter()
        .filter(|e| {
            q.is_empty()
                || e.path.to_ascii_lowercase().contains(&q)
                || e.version
                    .product_name
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains(&q)
        })
        .collect();
    ui.small(format!("{} / {} shown", rows.len(), inv.entries.len()));
    show_well(ui, |ui| {
        egui::ScrollArea::vertical()
            .id_salt("install_inventory_scroll")
            .max_height(ThemeDensity::FIB_DESKTOP.scroll_md)
            .show(ui, |ui| {
                egui::Grid::new("install_inventory_grid")
                    .num_columns(5)
                    .striped(true)
                    .show(ui, |ui| {
                        ui.strong("Path");
                        ui.strong("Size");
                        ui.strong("Product");
                        ui.strong("File version");
                        ui.strong("Company");
                        ui.end_row();
                        for e in &rows {
                            ui.label(&e.path);
                            ui.monospace(format!("{}", e.size));
                            ui.label(e.version.product_name.as_deref().unwrap_or("—"));
                            ui.label(e.version.file_version.as_deref().unwrap_or("—"));
                            ui.label(e.version.company_name.as_deref().unwrap_or("—"));
                            ui.end_row();
                        }
                    });
            });
    });
    if !inv.notes.is_empty() {
        egui::CollapsingHeader::new(format!("Notes ({})", inv.notes.len()))
            .default_open(false)
            .show(ui, |ui| {
                show_well(ui, |ui| {
                    for n in &inv.notes {
                        ui.small(n);
                    }
                });
            });
    }
}

// ── File System Browser ─────────────────────────────────────────────────

pub struct FileSystemBrowserState {
    pub root_input: String,
    pub extensions_input: String,
    pub name_glob_input: String,
    pub max_depth: usize,
    pub result: Option<TreeListResult>,
    pub filter: String,
    pub error: Option<String>,
}

impl Default for FileSystemBrowserState {
    fn default() -> Self {
        Self {
            root_input: String::new(),
            extensions_input: String::new(),
            name_glob_input: String::new(),
            max_depth: 6,
            result: None,
            filter: String::new(),
            error: None,
        }
    }
}

pub fn ui_file_system_browser(ui: &mut Ui, s: &mut FileSystemBrowserState, muted: Color32) {
    show_header(
        ui,
        "File System Browser",
        "ghidrust-core::tree_index::list_tree · bounded std::fs walk (no walkdir)",
        muted,
    );
    ui.horizontal(|ui| {
        ui.label("Folder:");
        ui.add(
            egui::TextEdit::singleline(&mut s.root_input)
                .desired_width(FieldWidth::Wide.px(&ThemeDensity::FIB_DESKTOP))
                .hint_text("folder to browse…"),
        );
        if ui.button("Browse…").clicked() {
            if let Some(p) = rfd::FileDialog::new()
                .set_title("Select folder")
                .pick_folder()
            {
                s.root_input = p.display().to_string();
            }
        }
    });
    ui.horizontal(|ui| {
        ui.label("Extensions:");
        ui.add(
            egui::TextEdit::singleline(&mut s.extensions_input)
                .desired_width(FieldWidth::Compact.px(&ThemeDensity::FIB_DESKTOP))
                .hint_text("exe,dll (blank = all)"),
        );
        ui.label("Name glob:");
        ui.add(
            egui::TextEdit::singleline(&mut s.name_glob_input)
                .desired_width(FieldWidth::Compact.px(&ThemeDensity::FIB_DESKTOP))
                .hint_text("*.dll"),
        );
        ui.label("Max depth:");
        ui.add(egui::DragValue::new(&mut s.max_depth).range(0..=64));
        if ui
            .add_enabled(!s.root_input.trim().is_empty(), egui::Button::new("List"))
            .clicked()
        {
            s.error = None;
            let extensions = {
                let list: Vec<String> = s
                    .extensions_input
                    .split(',')
                    .map(|e| e.trim().to_string())
                    .filter(|e| !e.is_empty())
                    .collect();
                if list.is_empty() {
                    None
                } else {
                    Some(list)
                }
            };
            let name_glob = if s.name_glob_input.trim().is_empty() {
                None
            } else {
                Some(s.name_glob_input.trim().to_string())
            };
            let opts = TreeListOpts {
                max_depth: s.max_depth,
                extensions,
                name_glob,
                follow_symlinks: false,
                max_entries: 20_000,
            };
            let root = s.root_input.trim().to_string();
            if std::path::Path::new(&root).is_dir() {
                s.result = Some(ghidrust_core::list_tree(&root, opts));
            } else {
                s.result = None;
                s.error = Some(format!("not a directory: {root}"));
            }
        }
    });
    if let Some(e) = &s.error {
        err_label(ui, e);
    }
    let Some(res) = &s.result else {
        show_well(ui, |ui| {
            ui.weak("List a folder to browse its files/directories (bounded depth + entry cap).");
        });
        return;
    };
    ui.small(format!(
        "root={} · {} entr{} · truncated={}",
        res.root,
        res.entries.len(),
        if res.entries.len() == 1 { "y" } else { "ies" },
        res.truncated
    ));
    ui.horizontal(|ui| {
        ui.label("Filter:");
        ui.add(
            egui::TextEdit::singleline(&mut s.filter)
                .desired_width(FieldWidth::Wide.px(&ThemeDensity::FIB_DESKTOP))
                .hint_text("path substring…"),
        );
    });
    let q = s.filter.to_ascii_lowercase();
    let rows: Vec<&TreeEntry> = res
        .entries
        .iter()
        .filter(|e| q.is_empty() || e.path.to_ascii_lowercase().contains(&q))
        .collect();
    ui.small(format!("{} / {} shown", rows.len(), res.entries.len()));
    let row_h = ui.text_style_height(&egui::TextStyle::Monospace) + 2.0;
    show_well(ui, |ui| {
        egui::ScrollArea::vertical()
            .id_salt("fs_browser_scroll")
            .auto_shrink([false, false])
            .max_height(ThemeDensity::FIB_DESKTOP.scroll_md)
            .show_rows(ui, row_h, rows.len(), |ui, range| {
                for i in range {
                    let e = rows[i];
                    let kind = if e.is_dir { "DIR " } else { "FILE" };
                    let size = e.size.map(|n| format!("{n}")).unwrap_or_else(|| "-".into());
                    let err = e
                        .error
                        .as_deref()
                        .map(|x| format!("  [{x}]"))
                        .unwrap_or_default();
                    ui.monospace(format!("{kind}  {size:>10}  {}{err}", e.path));
                }
            });
    });
}

// ── Analysis Artifacts ───────────────────────────────────────────────────

pub struct AnalysisArtifactsState {
    pub artifacts: Vec<ArtifactMeta>,
    pub selected_id: Option<String>,
    pub preview: Option<ArtifactEnvelope>,
    /// Full JSON from `artifact_get` when the user opens the selected item.
    pub full_json: Option<String>,
    pub offset: usize,
    pub limit: usize,
    pub error: Option<String>,
    pub loaded_once: bool,
}

impl Default for AnalysisArtifactsState {
    fn default() -> Self {
        Self {
            artifacts: Vec::new(),
            selected_id: None,
            preview: None,
            full_json: None,
            offset: 0,
            limit: 32,
            error: None,
            loaded_once: false,
        }
    }
}

pub fn ui_analysis_artifacts(ui: &mut Ui, s: &mut AnalysisArtifactsState, muted: Color32) {
    show_header(
        ui,
        "Analysis Artifacts",
        "ghidrust-core::artifacts · spilled MCP/CLI result catalog + paged preview",
        muted,
    );
    if !s.loaded_once {
        s.loaded_once = true;
        refresh_artifacts(s);
    }
    ui.horizontal(|ui| {
        if ui.button("Refresh").clicked() {
            refresh_artifacts(s);
        }
        ui.small(
            RichText::new(format!(
                "spill dir: {}",
                ghidrust_core::artifacts::artifact_dir().display()
            ))
            .color(muted),
        );
    });
    if let Some(e) = &s.error {
        err_label(ui, e);
    }
    if s.artifacts.is_empty() {
        show_well(ui, |ui| {
            ui.weak("No spilled artifacts yet — large MCP/CLI results spill here.");
        });
        return;
    }
    ui.columns(2, |cols| {
        cols[0].strong(format!("Artifacts ({})", s.artifacts.len()));
        let mut clicked: Option<String> = None;
        show_well(&mut cols[0], |ui| {
            egui::ScrollArea::vertical()
                .id_salt("artifacts_left_scroll")
                .max_height(ThemeDensity::FIB_DESKTOP.scroll_md)
                .show(ui, |ui| {
                    for a in &s.artifacts {
                        let sel = s.selected_id.as_deref() == Some(a.id.as_str());
                        let label = format!("{}  ({} entries)", a.kind, a.entry_count);
                        if ui.selectable_label(sel, label).clicked() {
                            clicked = Some(a.id.clone());
                        }
                    }
                });
        });
        if let Some(id) = clicked {
            s.selected_id = Some(id);
            s.offset = 0;
            s.full_json = None;
            load_preview(s);
        }

        cols[1].strong("Preview");
        let mut open_full = false;
        let mut clear_full = false;
        cols[1].horizontal(|ui| {
            if ui
                .add_enabled(
                    s.selected_id.is_some(),
                    egui::Button::new("Open (artifact_get)"),
                )
                .on_hover_text("Load full artifact JSON via ghidrust_core::artifact_get")
                .clicked()
            {
                open_full = true;
            }
            if s.full_json.is_some() && ui.button("Show paged preview").clicked() {
                clear_full = true;
            }
        });
        if open_full {
            load_full(s);
        }
        if clear_full {
            s.full_json = None;
        }
        if let Some(full) = &mut s.full_json {
            show_well(&mut cols[1], |ui| {
                ui.small(
                    RichText::new("Full content (artifact_get)")
                        .color(muted)
                        .italics(),
                );
                egui::ScrollArea::vertical()
                    .id_salt("artifacts_full_scroll")
                    .max_height(ThemeDensity::FIB_DESKTOP.scroll_md)
                    .show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(full)
                                .code_editor()
                                .desired_rows(18)
                                .desired_width(f32::INFINITY),
                        );
                    });
            });
            return;
        }
        let Some(env) = &s.preview else {
            show_well(&mut cols[1], |ui| {
                ui.weak("Select an artifact on the left to preview, or Open for full content.");
            });
            return;
        };
        cols[1].small(format!(
            "kind={} entry_count={} preview_count={} offset={}",
            env.kind, env.entry_count, env.preview_count, s.offset
        ));
        let can_prev = s.offset >= s.limit;
        let next_offset = env.next_offset;
        let mut pretty =
            serde_json::to_string_pretty(&env.preview).unwrap_or_else(|_| "<unprintable>".into());
        let mut go_prev = false;
        let mut go_next = false;
        cols[1].horizontal(|ui| {
            if ui
                .add_enabled(can_prev, egui::Button::new("← Prev page"))
                .clicked()
            {
                go_prev = true;
            }
            if ui
                .add_enabled(next_offset.is_some(), egui::Button::new("Next page →"))
                .clicked()
            {
                go_next = true;
            }
        });
        if go_prev {
            s.offset = s.offset.saturating_sub(s.limit);
            load_preview(s);
        } else if go_next {
            if let Some(n) = next_offset {
                s.offset = n;
                load_preview(s);
            }
        }
        show_well(&mut cols[1], |ui| {
            egui::ScrollArea::vertical()
                .id_salt("artifacts_right_scroll")
                .max_height(ThemeDensity::FIB_DESKTOP.scroll_md)
                .show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut pretty)
                            .code_editor()
                            .desired_rows(16)
                            .desired_width(f32::INFINITY),
                    );
                });
        });
    });
}

fn refresh_artifacts(s: &mut AnalysisArtifactsState) {
    s.error = None;
    match list_artifacts(200) {
        Ok(v) => s.artifacts = v,
        Err(e) => {
            s.artifacts.clear();
            s.error = Some(e.to_string());
        }
    }
}

fn load_preview(s: &mut AnalysisArtifactsState) {
    let Some(id) = s.selected_id.clone() else {
        return;
    };
    match artifact_query(&id, s.offset, s.limit) {
        Ok(env) => s.preview = Some(env),
        Err(e) => {
            s.preview = None;
            s.error = Some(e.to_string());
        }
    }
}

fn load_full(s: &mut AnalysisArtifactsState) {
    let Some(id) = s.selected_id.clone() else {
        return;
    };
    s.error = None;
    match artifact_get(&id) {
        Ok(v) => {
            s.full_json = Some(serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string()));
        }
        Err(e) => {
            s.full_json = None;
            s.error = Some(e.to_string());
        }
    }
}

// ── Analysis → GPU Decompile dialog ─────────────────────────────────────

#[derive(Default)]
pub struct GpuDecompileDialogState {
    pub addr_input: String,
    pub max_bytes_input: String,
    pub resolve: Option<ResolveResult>,
    pub summary: Option<GpuDecompileSummary>,
    pub error: Option<String>,
}

/// Small copy of the fields we render (the full report also carries the
/// pseudo-C dump text, kept separately so the dialog struct stays `Clone`-cheap).
pub struct GpuDecompileSummary {
    pub backend: String,
    pub device: String,
    pub entry: u64,
    pub name: String,
    pub ms: f64,
    pub device_ms: f64,
    pub pcie_upload_ms: f64,
    pub pcie_download_ms: f64,
    pub mid_pipeline_host_reads: u32,
    pub dump_path: String,
    pub dump_bytes: usize,
    pub ir_count: usize,
    pub block_count: usize,
    pub pseudo_c_preview: String,
}

/// Render the GPU Decompile dialog body (window chrome + the resolve/decompile
/// call itself are owned by the caller in `main.rs`, since both need a mutable
/// borrow of the live `Program` that this module does not hold).
pub fn ui_gpu_decompile_dialog_header(
    ui: &mut Ui,
    s: &mut GpuDecompileDialogState,
    muted: Color32,
) {
    show_card(ui, |ui| {
        ui.small(
            RichText::new(
                "ghidrust_decomp::gpu_decompile_to_file · GPU pipeline with automatic CPU multipass fallback",
            )
            .color(muted),
        );
        ui.horizontal(|ui| {
            ui.label("Address:");
            ui.add(
                egui::TextEdit::singleline(&mut s.addr_input)
                    .desired_width(FieldWidth::Compact.px(&ThemeDensity::FIB_DESKTOP))
                    .hint_text("0x140001000 (blank = entry)"),
            );
            ui.label("Max bytes:");
            ui.add(
                egui::TextEdit::singleline(&mut s.max_bytes_input)
                    .desired_width(FieldWidth::Narrow.px(&ThemeDensity::FIB_DESKTOP))
                    .hint_text("256"),
            );
        });
    });
}

/// Render the resolve/report portion once `s.resolve` / `s.summary` are populated.
pub fn ui_gpu_decompile_dialog_result(ui: &mut Ui, s: &GpuDecompileDialogState, muted: Color32) {
    if let Some(e) = &s.error {
        err_label(ui, e);
    }
    if let Some(r) = &s.resolve {
        show_well(ui, |ui| {
            ui.small(format!(
                "resolve_status={:?} requested={:#x} resolved_entry={} ambiguous={}",
                r.resolve_status,
                r.requested_addr,
                r.resolved_entry
                    .map(|e| format!("{e:#x}"))
                    .unwrap_or_else(|| "—".into()),
                r.ambiguous,
            ));
            if let Some(reason) = &r.reason {
                ui.small(RichText::new(reason).color(muted).italics());
            }
        });
    }
    if let Some(sum) = &s.summary {
        show_well(ui, |ui| {
            ui.monospace(format!("backend={}  device={}", sum.backend, sum.device));
            ui.monospace(format!(
                "{} @ {:#x} · total={:.2}ms device={:.2}ms upload={:.2}ms download={:.2}ms",
                sum.name,
                sum.entry,
                sum.ms,
                sum.device_ms,
                sum.pcie_upload_ms,
                sum.pcie_download_ms
            ));
            ui.monospace(format!(
                "mid_pipeline_host_reads={} ir_count={} block_count={} dump_bytes={}",
                sum.mid_pipeline_host_reads, sum.ir_count, sum.block_count, sum.dump_bytes
            ));
            ui.small(format!("dump: {}", sum.dump_path));
            egui::CollapsingHeader::new("Pseudo-C preview")
                .default_open(true)
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .max_height(ThemeDensity::FIB_DESKTOP.scroll_sm)
                        .show(ui, |ui| {
                            ui.monospace(&sum.pseudo_c_preview);
                        });
                });
        });
    }
}
