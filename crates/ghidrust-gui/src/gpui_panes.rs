//! Program panes the egui shell already draws.
//! Each click goes through [`crate::gpui_click::perform`].
//! No program, or no listing cursor when one is required, sets a status line.

use crate::entropy::entropy_samples;
use crate::gpui_click::{self, ClickState};
use crate::menu_actions::decompile_entry_for_va;
use crate::register_manager::{RegisterNode, X86_64_REGISTERS};
use crate::relocations::parse_relocations;
use crate::scripts::builtin_catalog;
use ghidrust_core::{scan_ascii_strings, scan_utf16le_strings, CommentKind, Program};
use std::collections::{HashMap, HashSet};

const CAP: usize = 24;

/// Which decompiler engine produced a cached [`DecompRecord`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum DecompEngine {
    /// Fast linear CFG → commented pseudo-C preview (Stage-0).
    Stage0,
    /// Full structured SSA-C pipeline (`ghidrust_decomp::decompile_stage1_at`).
    #[default]
    Stage1,
    /// Multi-pass GPU-accelerated decompiler (`ghidrust_decomp::gpu_decompile_function`).
    Gpu,
}

impl DecompEngine {
    pub fn badge_label(self) -> &'static str {
        match self {
            DecompEngine::Stage0 => "Preview (Stage 0)",
            DecompEngine::Stage1 => "Decompiled · Full C",
            DecompEngine::Gpu => "Decompiled · GPU",
        }
    }

    pub fn short_tag(self) -> &'static str {
        match self {
            DecompEngine::Stage0 => "S0",
            DecompEngine::Stage1 => "C",
            DecompEngine::Gpu => "GPU",
        }
    }
}

/// Cached decompile output and metadata for a single function entry VA.
#[derive(Clone, Debug)]
pub struct DecompRecord {
    pub entry_va: u64,
    pub fn_name: String,
    pub engine: DecompEngine,
    pub pseudo_c: String,
    pub block_count: usize,
    pub insn_count: usize,
    pub line_count: usize,
    pub lift_ratio: Option<f32>,
    /// Populated when produced by `DecompEngine::Gpu` so badges & metrics report
    /// the real hardware adapter or honest CPU fallback.
    pub gpu_backend: Option<ghidrust_decomp::GpuBackendInfo>,
    /// Elapsed wall-clock time in milliseconds (populated for GPU decompile runs).
    pub elapsed_ms: Option<f64>,
    /// GPU multipass IR operation count (populated for GPU decompile runs).
    pub ir_count: Option<usize>,
}

impl DecompRecord {
    /// Explicit UI badge label distinguishing hardware GPU vs honest CPU fallback.
    pub fn badge_label(&self) -> &'static str {
        match self.engine {
            DecompEngine::Gpu => match &self.gpu_backend {
                Some(info) => info.short_badge(),
                None => "Decompiled · GPU (CPU fallback)",
            },
            other => other.badge_label(),
        }
    }

    /// Build a cached `DecompRecord` from a `GpuFunctionDecompile` + backend metadata.
    pub fn from_gpu_function(
        func: &ghidrust_decomp::GpuFunctionDecompile,
        backend: ghidrust_decomp::GpuBackendInfo,
        elapsed_ms_override: Option<f64>,
    ) -> Self {
        Self {
            entry_va: func.entry,
            fn_name: func.name.clone(),
            engine: DecompEngine::Gpu,
            pseudo_c: func.pseudo_c.clone(),
            block_count: func.block_count,
            insn_count: func.insn_count.max(func.ir_count),
            line_count: func.line_count,
            lift_ratio: Some(func.lift_ratio),
            gpu_backend: Some(backend),
            elapsed_ms: Some(elapsed_ms_override.unwrap_or(func.elapsed_ms)),
            ir_count: Some(func.ir_count),
        }
    }

    pub fn metrics_summary(&self) -> String {
        let blk = if self.block_count == 1 { "block" } else { "blocks" };
        let insn = if self.insn_count == 1 { "insn" } else { "insns" };
        let line = if self.line_count == 1 { "line" } else { "lines" };
        let core = match self.lift_ratio {
            Some(r) => format!(
                "{} {blk} · {} {insn} · {} {line} · {:.0}% lifted",
                self.block_count,
                self.insn_count,
                self.line_count,
                (r * 100.0).clamp(0.0, 100.0)
            ),
            None => format!(
                "{} {blk} · {} {insn} · {} {line}",
                self.block_count, self.insn_count, self.line_count
            ),
        };
        if self.engine == DecompEngine::Gpu {
            let backend_lbl = match &self.gpu_backend {
                Some(info) if info.hardware_gpu => format!("GPU: {} ({})", info.adapter, info.api),
                _ => "CPU fallback".to_string(),
            };
            let time_part = self
                .elapsed_ms
                .map(|ms| format!(" · {ms:.1} ms"))
                .unwrap_or_default();
            let ir_part = self
                .ir_count
                .map(|n| format!(" · {n} IR"))
                .unwrap_or_default();
            format!("{backend_lbl}{time_part}{ir_part} · {core}")
        } else {
            core
        }
    }
}

#[derive(Clone, Debug)]
pub struct FunctionNavRow {
    pub va: u64,
    pub name: String,
    pub size: u64,
    pub is_entry: bool,
    pub is_decompiled: bool,
    pub engine: Option<DecompEngine>,
}

#[derive(Clone, Debug)]
pub struct StringNavRow {
    pub va: u64,
    pub encoding: String,
    pub value: String,
}

#[derive(Clone, Debug)]
pub struct ImportNavRow {
    pub va: u64,
    pub library: String,
    pub symbol: String,
    pub is_export: bool,
}

#[derive(Clone, Debug)]
pub struct SectionNavRow {
    pub va: u64,
    pub name: String,
    pub role: &'static str,
    pub perms: String,
    pub size: u64,
    pub size_label: String,
}

#[derive(Clone, Debug)]
pub struct ProgramReverseStats {
    pub function_count: usize,
    pub string_count: usize,
    pub import_count: usize,
    pub xref_count: usize,
    pub section_count: usize,
    pub total_bytes: u64,
    pub arch_chip: String,
}

impl ProgramReverseStats {
    pub fn counts_summary(&self) -> String {
        let f = if self.function_count == 1 { "function" } else { "functions" };
        let s = if self.string_count == 1 { "string" } else { "strings" };
        let i = if self.import_count == 1 { "import" } else { "imports" };
        let x = if self.xref_count == 1 { "xref" } else { "xrefs" };
        format!(
            "{} {f} · {} {s} · {} {i} · {} {x}",
            self.function_count, self.string_count, self.import_count, self.xref_count
        )
    }
}

#[derive(Clone)]
pub(crate) enum PaneLine {
    Head(String),
    Note(String),
    Jump { va: u64, text: String },
}

pub(crate) fn handle(id: &str, st: &mut ClickState) -> bool {
    if let Some(rest) = id
        .strip_prefix("ptree-go-")
        .or_else(|| id.strip_prefix("symtree-go-"))
        .or_else(|| id.strip_prefix("fn-go-"))
        .or_else(|| id.strip_prefix("str-go-"))
        .or_else(|| id.strip_prefix("imp-go-"))
        .or_else(|| id.strip_prefix("sec-go-"))
        .or_else(|| id.strip_prefix("entropy-go-"))
        .or_else(|| id.strip_prefix("reloc-go-"))
        .or_else(|| id.strip_prefix("dstr-go-"))
        .or_else(|| id.strip_prefix("ddata-go-"))
        .or_else(|| id.strip_prefix("ext-go-"))
        .or_else(|| id.strip_prefix("cmt-go-"))
        .or_else(|| id.strip_prefix("eq-go-"))
        .or_else(|| id.strip_prefix("bytes-go-"))
    {
        jump_tail(st, rest);
        return true;
    }
    if let Some(rest) = id.strip_prefix("eq-del-") {
        delete_equate_id(st, rest);
        return true;
    }
    if let Some(rest) = id.strip_prefix("cmt-del-") {
        delete_comment_id(st, rest);
        return true;
    }
    if let Some(rest) = id.strip_prefix("tag-rm-") {
        tag_remove_index(st, rest);
        return true;
    }
    if let Some(rest) = id.strip_prefix("tag-del-") {
        tag_delete_index(st, rest);
        return true;
    }
    if let Some(rest) = id.strip_prefix("tag-use-") {
        tag_use_index(st, rest);
        return true;
    }
    match id {
        "pane.pane_program_tree_win" | "window.dock.program" => show_lines(
            st,
            "program",
            "Program Trees",
            |prog| program_tree_lines(prog),
        ),
        "pane.pane_symbol_tree_win" | "window.dock.symbol" | "symbol.selection_nav" => {
            show_lines(st, "symbol", "Symbol Tree", symbol_tree_lines)
        }
        "pane.pane_entropy" => show_lines(st, "entropy", "Entropy", entropy_lines),
        "pane.pane_relocations" => show_lines(st, "relocations", "Relocation Table", relocation_lines),
        "pane.pane_defined_strings" => show_lines(st, "strings", "Defined Strings", defined_string_lines),
        "pane.pane_defined_data" => show_lines(st, "data", "Defined Data", defined_data_lines),
        "pane.pane_external_programs" => {
            show_lines(st, "external", "External Programs", external_lines)
        }
        "pane.pane_comments" => show_lines(st, "comments", "Comments", comment_lines),
        "pane.pane_equates" | "equates.add_cursor" => show_equates(st, id == "equates.add_cursor"),
        "equates.del" => equates_del(st),
        "comments.del" => comments_del(st),
        "pane.pane_fn_tags" => show_tags(st),
        "tags.add" => tags_add(st, false),
        "tags.add_to_fn" => tags_add(st, true),
        "tags.remove" => tags_remove_line(st),
        "tags.delete" => tags_delete_line(st),
        "pane.pane_bytes" | "listing.ctx.bytes" => show_bytes(st),
        "bytes.follow" => bytes_follow(st),
        "pane.pane_dtpreview" => show_preview(st),
        "pane.pane_register_manager" | "reg.clear_filter" => show_registers(st, id == "reg.clear_filter"),
        "reg.set_value" => reg_set(st),
        "reg.clear" => reg_clear(st),
        "pane.pane_text_editor" => show_editor(st),
        "text.new" => text_new(st),
        "text.open" => text_open(st),
        "text.save" => text_save(st),
        "text.save_as" => text_save_as(st),
        "text.close" => text_close(st),
        "text.body" => text_body(st),
        "pane.pane_python" => show_repl(st),
        "repl.run" => repl_run(st),
        "pane.pane_script_manager" => show_scripts(st),
        "script.run" => gpui_click::run_script(st, "run"),
        "pane.pane_il2cpp_methods"
        | "il2cpp.methods.correlate"
        | "il2cpp.methods.use_loaded"
        | "il2cpp.methods.browse_binary"
        | "il2cpp.methods.browse_metadata" => il2cpp_methods(st, id),
        "listing.ctx.rename" | "decomp.ctx.rename" | "decomp.rename_function" | "editdlg.rename" => {
            rename_at(st)
        }
        "listing.ctx.signature" | "decomp.edit_signature" => edit_signature(st),
        _ => return false,
    }
    true
}

fn jump_tail(st: &mut ClickState, rest: &str) {
    if gpui_click::no_program(st) {
        return;
    }
    let hex = rest.rsplit('-').next().unwrap_or(rest);
    let Some(va) = gpui_click::parse_va_any(hex) else {
        gpui_click::say(st, "No cursor");
        return;
    };
    gpui_click::move_va(st, va, format!("Go to {va:#x}"));
}

fn show_lines(
    st: &mut ClickState,
    tool: &str,
    title: &str,
    lines: impl FnOnce(&Program) -> Vec<PaneLine>,
) {
    if gpui_click::no_program(st) {
        return;
    }
    if st.arm_os && matches!(tool, "entropy" | "relocations" | "strings" | "data") {
        // Live GPUI shell populates Entropy / Relocations / Defined Strings / Defined Data
        // via its background CacheJobHandle so clicking the menu item never stalls the UI.
        gpui_click::show_tool(st, tool);
        gpui_click::say(st, format!("{title}: scanning…"));
        return;
    }
    let rows = lines(st.program.as_deref().unwrap());
    let n = rows.iter().filter(|row| matches!(row, PaneLine::Jump { .. })).count();
    st.hits = rows.iter().map(line_text).collect();
    gpui_click::show_tool(st, tool);
    gpui_click::say(st, format!("{title}: {n}"));
}

fn line_text(row: &PaneLine) -> String {
    match row {
        PaneLine::Head(text) | PaneLine::Note(text) | PaneLine::Jump { text, .. } => text.clone(),
    }
}

pub(crate) fn format_byte_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

pub(crate) fn section_role(
    name: &str,
    readable: bool,
    writable: bool,
    executable: bool,
) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower.contains("idata") || lower.contains("iat") || lower == ".plt" || lower == ".got" {
        return "Imports";
    }
    if lower.contains("edata") {
        return "Exports";
    }
    if lower.contains("rsrc") {
        return "Resources";
    }
    if lower.contains("pdata") || lower.contains("xdata") || lower.contains("eh_frame") {
        return "Unwind / Exception Info";
    }
    if lower.contains("reloc") {
        return "Relocations";
    }
    if executable {
        "Executable Code"
    } else if writable {
        "Read/Write Data"
    } else if readable {
        "Read-Only Data"
    } else {
        "Data"
    }
}

pub(crate) fn program_arch_chip(prog: &Program) -> String {
    let fmt = prog.format.trim();
    let fmt_clean = if fmt.eq_ignore_ascii_case("pe") || fmt.eq_ignore_ascii_case("pe64") {
        "PE"
    } else if fmt.eq_ignore_ascii_case("elf") || fmt.eq_ignore_ascii_case("elf64") {
        "ELF"
    } else if fmt.to_ascii_lowercase().contains("mach") {
        "Mach-O"
    } else if fmt.is_empty() {
        "BIN"
    } else {
        fmt
    };
    format!("{fmt_clean} · x86-64")
}

pub(crate) fn active_function_info(prog: &Program, va: u64) -> (u64, String, Option<String>) {
    let entry = decompile_entry_for_va(prog, va);
    let name = prog
        .display_function_name_at(entry)
        .or_else(|| {
            prog.analysis
                .functions
                .iter()
                .find(|f| f.entry == entry)
                .map(|f| f.name.clone())
        })
        .unwrap_or_else(|| {
            if prog.entry == Some(entry) {
                "entry".to_string()
            } else {
                format!("FUN_{entry:x}")
            }
        });
    let section = prog
        .blocks
        .iter()
        .find(|b| va >= b.va && va < b.va.saturating_add(b.size))
        .map(|b| b.name.clone());
    (entry, name, section)
}

pub(crate) fn function_nav_rows(
    prog: &Program,
    decompiled: &HashMap<u64, DecompRecord>,
    filter: &str,
) -> Vec<FunctionNavRow> {
    let q = filter.trim().to_ascii_lowercase();
    let entry_va = prog.entry;
    let mut seen = HashSet::new();
    let mut rows = Vec::new();
    for f in &prog.analysis.functions {
        if !seen.insert(f.entry) {
            continue;
        }
        let name = prog
            .display_function_name_at(f.entry)
            .unwrap_or_else(|| f.name.clone());
        let rec = decompiled.get(&f.entry);
        let size = f.end.saturating_sub(f.entry);
        rows.push(FunctionNavRow {
            va: f.entry,
            name,
            size,
            is_entry: entry_va == Some(f.entry),
            is_decompiled: rec.is_some(),
            engine: rec.map(|r| r.engine),
        });
    }
    if let Some(ev) = entry_va {
        if seen.insert(ev) {
            let name = prog
                .display_function_name_at(ev)
                .unwrap_or_else(|| "entry".to_string());
            let rec = decompiled.get(&ev);
            rows.push(FunctionNavRow {
                va: ev,
                name,
                size: 0,
                is_entry: true,
                is_decompiled: rec.is_some(),
                engine: rec.map(|r| r.engine),
            });
        }
    }
    rows.sort_by(|a, b| (!a.is_entry).cmp(&(!b.is_entry)).then(a.va.cmp(&b.va)));
    if !q.is_empty() {
        rows.retain(|r| {
            r.name.to_ascii_lowercase().contains(&q)
                || format!("{:#x}", r.va).contains(&q)
                || format!("{:x}", r.va).contains(&q)
        });
    }
    rows
}

pub(crate) fn string_nav_rows(prog: &Program, filter: &str) -> Vec<StringNavRow> {
    let q = filter.trim().to_ascii_lowercase();
    let mut seen = HashSet::new();
    let mut rows = Vec::new();
    for s in scan_ascii_strings(prog, 4)
        .into_iter()
        .chain(scan_utf16le_strings(prog, 4))
    {
        if !seen.insert(s.va) {
            continue;
        }
        let value: String = s.value.chars().take(72).collect();
        if !q.is_empty()
            && !value.to_ascii_lowercase().contains(&q)
            && !format!("{:#x}", s.va).contains(&q)
        {
            continue;
        }
        rows.push(StringNavRow {
            va: s.va,
            encoding: s.encoding,
            value,
        });
    }
    rows.sort_by_key(|r| r.va);
    rows.truncate(200);
    rows
}

pub(crate) fn import_nav_rows(prog: &Program, filter: &str) -> Vec<ImportNavRow> {
    let q = filter.trim().to_ascii_lowercase();
    let (imports, exports) = imports_exports(prog);
    let mut rows = Vec::new();
    for (va, full) in imports {
        let (library, symbol) = match full.split_once('!') {
            Some((dll, sym)) => (dll.to_string(), sym.to_string()),
            None => (String::new(), full),
        };
        rows.push(ImportNavRow {
            va,
            library,
            symbol,
            is_export: false,
        });
    }
    for (va, name) in exports {
        rows.push(ImportNavRow {
            va,
            library: "Export".into(),
            symbol: name,
            is_export: true,
        });
    }
    if !q.is_empty() {
        rows.retain(|r| {
            r.symbol.to_ascii_lowercase().contains(&q)
                || r.library.to_ascii_lowercase().contains(&q)
                || format!("{:#x}", r.va).contains(&q)
        });
    }
    rows.truncate(200);
    rows
}

pub(crate) fn section_nav_rows(prog: &Program, filter: &str) -> Vec<SectionNavRow> {
    let q = filter.trim().to_ascii_lowercase();
    let mut rows = Vec::new();
    for block in &prog.blocks {
        let perms = format!(
            "{}{}{}",
            if block.readable { "r" } else { "-" },
            if block.writable { "w" } else { "-" },
            if block.executable { "x" } else { "-" },
        );
        let role = section_role(&block.name, block.readable, block.writable, block.executable);
        let size_label = format_byte_size(block.size);
        rows.push(SectionNavRow {
            va: block.va,
            name: block.name.clone(),
            role,
            perms,
            size: block.size,
            size_label,
        });
    }
    if !q.is_empty() {
        rows.retain(|r| {
            r.name.to_ascii_lowercase().contains(&q)
                || r.role.to_ascii_lowercase().contains(&q)
                || r.perms.contains(&q)
                || format!("{:#x}", r.va).contains(&q)
        });
    }
    rows
}

pub(crate) fn quick_reverse_stats(prog: &Program, string_count: usize) -> ProgramReverseStats {
    let function_count = prog.analysis.functions.len();
    let (imports, _) = imports_exports(prog);
    let import_count = imports.len();
    let xref_count = prog.analysis.references.len();
    let section_count = prog.blocks.len().max(prog.sections.len());
    let total_bytes: u64 = if !prog.file_bytes.is_empty() {
        prog.file_bytes.len() as u64
    } else {
        prog.blocks.iter().map(|b| b.size).sum()
    };
    ProgramReverseStats {
        function_count,
        string_count,
        import_count,
        xref_count,
        section_count,
        total_bytes,
        arch_chip: program_arch_chip(prog),
    }
}

/// Single-pass computation of Reverse stats, Strings navigator rows, Imports navigator rows,
/// and Overview lines (scans ASCII + UTF-16LE strings once instead of multiple times).
pub(crate) fn compute_reverse_cache_bundle(
    prog: &Program,
) -> (
    ProgramReverseStats,
    Vec<StringNavRow>,
    Vec<ImportNavRow>,
    Vec<String>,
) {
    let ascii = scan_ascii_strings(prog, 4);
    let ascii_count = ascii.len();
    let utf16 = scan_utf16le_strings(prog, 4);
    let total_strings = ascii_count + utf16.len();

    let mut seen = HashSet::new();
    let mut string_rows = Vec::new();
    for s in ascii.into_iter().chain(utf16.into_iter()) {
        if !seen.insert(s.va) {
            continue;
        }
        let value: String = s.value.chars().take(72).collect();
        string_rows.push(StringNavRow {
            va: s.va,
            encoding: s.encoding,
            value,
        });
    }
    string_rows.sort_by_key(|r| r.va);
    string_rows.truncate(200);

    let (imports_all, _) = imports_exports(prog);
    let import_count = imports_all.len();
    let import_rows = import_nav_rows(prog, "");

    let section_count = prog.blocks.len().max(prog.sections.len());
    let total_bytes: u64 = if !prog.file_bytes.is_empty() {
        prog.file_bytes.len() as u64
    } else {
        prog.blocks.iter().map(|b| b.size).sum()
    };
    let stats = ProgramReverseStats {
        function_count: prog.analysis.functions.len(),
        string_count: total_strings,
        import_count,
        xref_count: prog.analysis.references.len(),
        section_count,
        total_bytes,
        arch_chip: program_arch_chip(prog),
    };
    let overview = gpui_click::overview_lines_with_strings(prog, ascii_count);
    (stats, string_rows, import_rows, overview)
}

pub(crate) fn program_reverse_stats(prog: &Program) -> ProgramReverseStats {
    let string_count =
        scan_ascii_strings(prog, 4).len() + scan_utf16le_strings(prog, 4).len();
    quick_reverse_stats(prog, string_count)
}

pub(crate) fn decompile_with_engine(
    prog: &Program,
    va: u64,
    engine: DecompEngine,
) -> Result<DecompRecord, String> {
    let entry = decompile_entry_for_va(prog, va);
    let (_, display_name, _) = active_function_info(prog, entry);
    match engine {
        DecompEngine::Stage1 => {
            match ghidrust_decomp::decompile_stage1_at(
                prog,
                entry,
                256,
                ghidrust_types::CallConv::Windows,
            ) {
                Ok((d, rep)) if !rep.pseudo_c.trim().is_empty() => {
                    let line_count = rep.pseudo_c.lines().count();
                    Ok(DecompRecord {
                        entry_va: entry,
                        fn_name: display_name,
                        engine: DecompEngine::Stage1,
                        pseudo_c: rep.pseudo_c,
                        block_count: d.blocks.len(),
                        insn_count: d.insn_count,
                        line_count,
                        lift_ratio: Some(rep.coverage.ratio()),
                        gpu_backend: None,
                        elapsed_ms: None,
                        ir_count: None,
                    })
                }
                _ => decompile_with_engine(prog, entry, DecompEngine::Stage0),
            }
        }
        DecompEngine::Stage0 => {
            let d = ghidrust_decomp::decompile_at(prog, entry, 256)
                .map_err(|e| e.to_string())?;
            let line_count = d.pseudo_c.lines().count();
            Ok(DecompRecord {
                entry_va: d.entry,
                fn_name: display_name,
                engine: DecompEngine::Stage0,
                pseudo_c: d.pseudo_c,
                block_count: d.blocks.len(),
                insn_count: d.insn_count,
                line_count,
                lift_ratio: None,
                gpu_backend: None,
                elapsed_ms: None,
                ir_count: None,
            })
        }
        DecompEngine::Gpu => {
            let report = ghidrust_decomp::gpu_decompile_function(prog, Some(entry), 256)?;
            let func = report
                .functions
                .first()
                .ok_or_else(|| format!("GPU decompile returned no function at {entry:#x}"))?;
            let backend = ghidrust_decomp::GpuBackendInfo {
                mode: report.backend_mode,
                backend: report.backend.clone(),
                adapter: report.adapter.clone(),
                api: report.api.clone(),
                hardware_gpu: report.hardware_gpu,
                summary: if report.hardware_gpu {
                    format!("Detected device: {} ({})", report.adapter, report.api)
                } else {
                    "CPU fallback — no hardware GPU adapter detected; runs identical parallel batch pipeline on CPU".into()
                },
                fallback_reason: report.fallback_reason.clone(),
            };
            let mut rec = DecompRecord::from_gpu_function(func, backend, Some(report.elapsed_ms));
            rec.fn_name = display_name;
            Ok(rec)
        }
    }
}

pub(crate) fn program_tree_lines(prog: &Program) -> Vec<PaneLine> {
    let sections = section_nav_rows(prog, "");
    let mut out = vec![PaneLine::Head(format!("Sections ({})", sections.len()))];
    if sections.is_empty() {
        out.push(PaneLine::Note("No mapped sections".into()));
        return out;
    }
    for sec in sections.into_iter().take(CAP) {
        out.push(PaneLine::Jump {
            va: sec.va,
            text: format!(
                "{} · {} · {} · {:#x} ({})",
                sec.name, sec.role, sec.perms, sec.va, sec.size_label
            ),
        });
    }
    out
}

/// Imports and exports from analyzer output and `Program::imports`.
/// Same rules as `GhidrustApp::imports_exports`, plus import-directory rows already on the program.
pub(crate) fn imports_exports(prog: &Program) -> (Vec<(u64, String)>, Vec<(u64, String)>) {
    let mut imports = Vec::new();
    let mut exports = Vec::new();
    for entry in &prog.imports {
        let name = match &entry.name {
            Some(name) if !name.is_empty() => format!("{}!{name}", entry.dll),
            _ => entry.dll.clone(),
        };
        imports.push((entry.iat_va, name));
    }
    for symbol in &prog.analysis.pdb_symbols {
        if symbol.name.starts_with("__imp_")
            || symbol.name.starts_with("_imp_")
            || symbol.name.starts_with("__imp")
        {
            imports.push((symbol.va, symbol.name.clone()));
        }
    }
    for section in &prog.sections {
        let n = section.name.to_ascii_lowercase();
        if n.contains("idata") || n.contains("iat") {
            imports.push((section.va, format!("{} @ {:#x}", section.name, section.va)));
        }
        if n.contains("edata") {
            exports.push((section.va, format!("{} @ {:#x}", section.name, section.va)));
        }
    }
    for symbol in &prog.analysis.symbols {
        if symbol
            .demangled
            .as_ref()
            .map(|d| d.contains("__declspec(dllexport)"))
            .unwrap_or(false)
        {
            exports.push((symbol.va, symbol.name.clone()));
        }
    }
    imports.sort_by_key(|(va, _)| *va);
    imports.dedup_by(|a, b| a.1 == b.1);
    exports.sort_by_key(|(va, _)| *va);
    exports.dedup_by(|a, b| a.1 == b.1);
    (imports, exports)
}

pub(crate) fn symbol_tree_lines(prog: &Program) -> Vec<PaneLine> {
    let (imports, exports) = imports_exports(prog);
    let functions: Vec<(u64, String)> = prog
        .analysis
        .functions
        .iter()
        .map(|func| (func.entry, func.name.clone()))
        .collect();
    let labels: Vec<(u64, String)> = prog
        .analysis
        .symbols
        .iter()
        .map(|symbol| (symbol.va, symbol.name.clone()))
        .collect();
    let classes: Vec<(Option<u64>, String)> = prog
        .rtti
        .classes
        .iter()
        .map(|class| {
            let va = class.type_info_va.or(class.vtable_va).or(class.col_va);
            (va, class.name.clone())
        })
        .collect();
    let mut out = Vec::new();
    push_named(&mut out, "Imports", &imports, "No imports");
    push_named(&mut out, "Exports", &exports, "No exports");
    push_named(&mut out, "Functions", &functions, "No functions");
    push_named(&mut out, "Labels", &labels, "No labels");
    out.push(PaneLine::Head(format!("Classes ({})", classes.len())));
    if classes.is_empty() {
        out.push(PaneLine::Note("No classes".into()));
    } else {
        for (va, name) in classes.into_iter().take(CAP) {
            match va {
                Some(va) => out.push(PaneLine::Jump {
                    va,
                    text: format!("{va:#x} {name}"),
                }),
                None => out.push(PaneLine::Note(name)),
            }
        }
    }
    out
}

fn push_named(out: &mut Vec<PaneLine>, title: &str, rows: &[(u64, String)], empty: &str) {
    out.push(PaneLine::Head(format!("{title} ({})", rows.len())));
    if rows.is_empty() {
        out.push(PaneLine::Note(empty.into()));
        return;
    }
    for (va, name) in rows.iter().take(CAP) {
        out.push(PaneLine::Jump {
            va: *va,
            text: format!("{va:#x} {name}"),
        });
    }
}

pub(crate) fn entropy_lines(prog: &Program) -> Vec<PaneLine> {
    let samples = entropy_samples(prog, 256);
    let mut out = vec![PaneLine::Head(format!(
        "Entropy ({} windows, 256 bytes)",
        samples.len()
    ))];
    if samples.is_empty() {
        out.push(PaneLine::Note("No mapped bytes".into()));
        return out;
    }
    for sample in samples.into_iter().take(CAP) {
        out.push(PaneLine::Jump {
            va: sample.va,
            text: format!("{:#x}  {:.2} bits", sample.va, sample.entropy),
        });
    }
    out
}

pub(crate) fn relocation_lines(prog: &Program) -> Vec<PaneLine> {
    let rows = parse_relocations(prog);
    if rows.is_empty() {
        let mut out = vec![PaneLine::Note(
            "No PE base-reloc / ELF RELA entries parsed — showing section metadata.".into(),
        )];
        if prog.sections.is_empty() {
            out.push(PaneLine::Note("No sections".into()));
            return out;
        }
        for section in prog.sections.iter().take(CAP) {
            out.push(PaneLine::Jump {
                va: section.va,
                text: format!(
                    "section {} {:#x} size {:#x}",
                    section.name, section.va, section.virtual_size
                ),
            });
        }
        return out;
    }
    let mut out = vec![PaneLine::Head(format!("Relocations ({})", rows.len()))];
    for row in rows.into_iter().take(CAP) {
        out.push(PaneLine::Jump {
            va: row.va,
            text: format!("{:#x}  {}  {}", row.va, row.kind, row.detail),
        });
    }
    out
}

fn scanned_strings(prog: &Program) -> Vec<(u64, String, String)> {
    scan_ascii_strings(prog, 4)
        .into_iter()
        .take(CAP)
        .map(|item| {
            let value: String = item.value.chars().take(48).collect();
            (item.va, item.encoding, value)
        })
        .collect()
}

pub(crate) fn defined_string_lines(prog: &Program) -> Vec<PaneLine> {
    let rows = scanned_strings(prog);
    let mut out = vec![PaneLine::Head(format!("Defined Strings ({})", rows.len()))];
    if rows.is_empty() {
        out.push(PaneLine::Note("No strings".into()));
        return out;
    }
    for (va, encoding, value) in rows {
        out.push(PaneLine::Jump {
            va,
            text: format!("{va:#x} {encoding} {value}"),
        });
    }
    out
}

pub(crate) fn defined_data_lines(prog: &Program) -> Vec<PaneLine> {
    let strings = scanned_strings(prog);
    let classes: Vec<(u64, String)> = prog
        .rtti
        .classes
        .iter()
        .filter_map(|class| class.type_info_va.map(|va| (va, class.name.clone())))
        .take(CAP)
        .collect();
    let mut out = vec![PaneLine::Head(format!(
        "Defined Data ({} strings, {} rtti)",
        strings.len(),
        classes.len()
    ))];
    if strings.is_empty() && classes.is_empty() {
        out.push(PaneLine::Note("No defined data".into()));
        return out;
    }
    for (va, _encoding, value) in strings {
        out.push(PaneLine::Jump {
            va,
            text: format!("{va:#x} string {value}"),
        });
    }
    for (va, name) in classes {
        out.push(PaneLine::Jump {
            va,
            text: format!("{va:#x} rtti {name}"),
        });
    }
    out
}

pub(crate) fn external_lines(prog: &Program) -> Vec<PaneLine> {
    let (imports, exports) = imports_exports(prog);
    let mut out = Vec::new();
    push_named(&mut out, "Imports", &imports, "No imports");
    push_named(&mut out, "Exports", &exports, "No exports");
    out
}

pub(crate) fn comment_lines(prog: &Program) -> Vec<PaneLine> {
    let mut rows: Vec<(u64, usize, String)> = prog
        .edits
        .comments
        .iter()
        .filter_map(|((va, kind), text)| {
            let index = CommentKind::ALL.iter().position(|item| item == kind)?;
            Some((*va, index, format!("{va:#x} {} {text}", kind.label())))
        })
        .collect();
    rows.sort_by_key(|(va, index, _)| (*va, *index));
    let mut out = vec![PaneLine::Head(format!("Comments ({})", rows.len()))];
    if rows.is_empty() {
        out.push(PaneLine::Note("No comments".into()));
        return out;
    }
    for (va, _index, text) in rows.into_iter().take(CAP) {
        out.push(PaneLine::Jump { va, text });
    }
    out
}

pub(crate) struct EquateRow {
    pub name: String,
    pub value: i64,
    pub count: usize,
    pub va: Option<u64>,
    pub op: u8,
}

pub(crate) fn equate_rows(prog: &Program) -> Vec<EquateRow> {
    prog.edits
        .equate_groups()
        .into_iter()
        .take(CAP)
        .map(|(name, value, count)| {
            let refs = prog.edits.equate_references(&name);
            let (va, op) = refs.first().map(|(va, op, _)| (Some(*va), *op)).unwrap_or((None, 0));
            EquateRow {
                name,
                value,
                count,
                va,
                op,
            }
        })
        .collect()
}

fn show_equates(st: &mut ClickState, add: bool) {
    if gpui_click::no_program(st) {
        return;
    }
    if add {
        if st.listing_va.is_none() {
            gpui_click::say(st, "No cursor");
            return;
        }
        st.dialog = Some("Equate".into());
        st.capture_line = true;
        gpui_click::show_tool(st, "equates");
        gpui_click::say(st, "Equate");
        return;
    }
    let rows = equate_rows(st.program.as_ref().unwrap());
    st.hits = rows
        .iter()
        .map(|row| format!("{} {:#x} {} refs", row.name, row.value, row.count))
        .collect();
    gpui_click::show_tool(st, "equates");
    gpui_click::say(st, format!("Equates Table: {}", rows.len()));
}

fn equates_del(st: &mut ClickState) {
    if gpui_click::no_program(st) {
        return;
    }
    let mut parts = st.line.split_whitespace();
    let va = parts
        .next()
        .and_then(gpui_click::parse_va_any)
        .or(st.listing_va);
    let Some(va) = va else {
        gpui_click::say(st, "No cursor");
        return;
    };
    let op = parts.next().and_then(|text| text.parse().ok()).unwrap_or(0);
    delete_equate_at(st, va, op);
}

fn delete_equate_id(st: &mut ClickState, rest: &str) {
    if gpui_click::no_program(st) {
        return;
    }
    let mut parts = rest.split('-');
    let Some(va) = parts.next().and_then(gpui_click::parse_va_any) else {
        gpui_click::say(st, "No cursor");
        return;
    };
    let op = parts.next().and_then(|text| text.parse().ok()).unwrap_or(0);
    delete_equate_at(st, va, op);
}

fn delete_equate_at(st: &mut ClickState, va: u64, op: u8) {
    st.program_mut().unwrap().edits.set_equate(va, op, "", 0);
    gpui_click::say(st, format!("Cleared equate @ {va:#x} op {op}"));
}

fn comments_del(st: &mut ClickState) {
    if gpui_click::no_program(st) {
        return;
    }
    let Some(va) = st.listing_va else {
        gpui_click::say(st, "No cursor");
        return;
    };
    let kind = CommentKind::ALL
        .iter()
        .copied()
        .find(|kind| st.line.trim().eq_ignore_ascii_case(kind.label()))
        .unwrap_or(CommentKind::Eol);
    st.program_mut().unwrap().edits.set_comment(va, kind, "");
    gpui_click::say(st, format!("Cleared {} comment at {va:#x}", kind.label()));
}

fn delete_comment_id(st: &mut ClickState, rest: &str) {
    if gpui_click::no_program(st) {
        return;
    }
    let mut parts = rest.split('-');
    let Some(va) = parts.next().and_then(gpui_click::parse_va_any) else {
        gpui_click::say(st, "No cursor");
        return;
    };
    let index: usize = parts.next().and_then(|text| text.parse().ok()).unwrap_or(99);
    let Some(kind) = CommentKind::ALL.get(index).copied() else {
        gpui_click::say(st, "comment kind");
        return;
    };
    st.program_mut().unwrap().edits.set_comment(va, kind, "");
    gpui_click::say(st, format!("Cleared {} comment at {va:#x}", kind.label()));
}

pub(crate) struct TagView {
    pub entry: Option<u64>,
    pub label: String,
    pub assigned: Vec<String>,
    pub all: Vec<(String, usize)>,
}

pub(crate) fn tag_view(prog: &Program, cursor: Option<u64>) -> TagView {
    let entry = cursor.map(|va| decompile_entry_for_va(prog, va));
    let label = match entry {
        Some(va) => {
            let name = prog
                .display_function_name_at(va)
                .unwrap_or_else(|| format!("{va:#x}"));
            format!("{name} @ {va:#x}")
        }
        None => "<no function>".into(),
    };
    let assigned = entry
        .map(|va| prog.edits.function_tags_for(va))
        .unwrap_or_default();
    TagView {
        entry,
        label,
        assigned,
        all: prog.edits.all_tag_counts(),
    }
}

fn show_tags(st: &mut ClickState) {
    if gpui_click::no_program(st) {
        return;
    }
    let view = tag_view(st.program.as_ref().unwrap(), st.listing_va);
    st.hits = view
        .all
        .iter()
        .map(|(tag, n)| format!("{tag} {n}"))
        .collect();
    gpui_click::show_tool(st, "tags");
    gpui_click::say(
        st,
        format!("Function Tags: {} @ {}", view.all.len(), view.label),
    );
}

fn tags_add(st: &mut ClickState, require_cursor: bool) {
    if gpui_click::no_program(st) {
        return;
    }
    let entry = st
        .listing_va
        .map(|va| decompile_entry_for_va(st.program.as_ref().unwrap(), va));
    if require_cursor && entry.is_none() {
        gpui_click::say(st, "No cursor");
        return;
    }
    let tag = st.line.trim().to_string();
    if tag.is_empty() {
        gpui_click::say(st, "empty tag");
        return;
    }
    if require_cursor {
        let entry = entry.unwrap();
        st.program_mut().unwrap().edits.add_function_tag(entry, &tag);
        gpui_click::say(st, format!("Tag '{tag}' added to fn @ {entry:#x}"));
        return;
    }
    if let Some(entry) = entry {
        st.program_mut().unwrap().edits.add_function_tag(entry, &tag);
        gpui_click::say(st, format!("Tag '{tag}' added to fn @ {entry:#x}"));
    } else {
        st.program_mut()
            .unwrap()
            .edits
            .all_function_tags
            .insert(tag.clone());
        gpui_click::say(st, format!("Created tag '{tag}'"));
    }
}

fn tags_remove_line(st: &mut ClickState) {
    if gpui_click::no_program(st) {
        return;
    }
    let Some(va) = st.listing_va else {
        gpui_click::say(st, "No cursor");
        return;
    };
    let tag = st.line.trim().to_string();
    if tag.is_empty() {
        gpui_click::say(st, "empty tag");
        return;
    }
    let entry = decompile_entry_for_va(st.program.as_deref().unwrap(), va);
    let removed = st
        .program_mut()
        .unwrap()
        .edits
        .remove_function_tag(entry, &tag);
    if removed {
        gpui_click::say(st, format!("Tag '{tag}' removed from fn @ {entry:#x}"));
    } else {
        gpui_click::say(st, format!("fn @ {entry:#x} has no tag '{tag}'"));
    }
}

fn tags_delete_line(st: &mut ClickState) {
    if gpui_click::no_program(st) {
        return;
    }
    let tag = st.line.trim().to_string();
    if tag.is_empty() {
        gpui_click::say(st, "empty tag");
        return;
    }
    let n = st.program_mut().unwrap().edits.delete_tag_everywhere(&tag);
    gpui_click::say(st, format!("Tag '{tag}' deleted from {n} function(s)"));
}

fn tag_remove_index(st: &mut ClickState, rest: &str) {
    if gpui_click::no_program(st) {
        return;
    }
    let Some(va) = st.listing_va else {
        gpui_click::say(st, "No cursor");
        return;
    };
    let Ok(index) = rest.parse::<usize>() else {
        gpui_click::say(st, "empty tag");
        return;
    };
    let entry = decompile_entry_for_va(st.program.as_deref().unwrap(), va);
    let Some(tag) = st
        .program
        .as_deref()
        .unwrap()
        .edits
        .function_tags_for(entry)
        .get(index)
        .cloned()
    else {
        gpui_click::say(st, "empty tag");
        return;
    };
    st.program_mut()
        .unwrap()
        .edits
        .remove_function_tag(entry, &tag);
    gpui_click::say(st, format!("Tag '{tag}' removed from fn @ {entry:#x}"));
}

fn tag_delete_index(st: &mut ClickState, rest: &str) {
    if gpui_click::no_program(st) {
        return;
    }
    let Ok(index) = rest.parse::<usize>() else {
        gpui_click::say(st, "empty tag");
        return;
    };
    let Some(tag) = st
        .program
        .as_deref()
        .unwrap()
        .edits
        .all_tag_counts()
        .get(index)
        .map(|(tag, _)| tag.clone())
    else {
        gpui_click::say(st, "empty tag");
        return;
    };
    let n = st.program_mut().unwrap().edits.delete_tag_everywhere(&tag);
    gpui_click::say(st, format!("Tag '{tag}' deleted from {n} function(s)"));
}

fn tag_use_index(st: &mut ClickState, rest: &str) {
    if gpui_click::no_program(st) {
        return;
    }
    let Some(va) = st.listing_va else {
        gpui_click::say(st, "No cursor");
        return;
    };
    let Ok(index) = rest.parse::<usize>() else {
        gpui_click::say(st, "empty tag");
        return;
    };
    let Some(tag) = st
        .program
        .as_deref()
        .unwrap()
        .edits
        .all_tag_counts()
        .get(index)
        .map(|(tag, _)| tag.clone())
    else {
        gpui_click::say(st, "empty tag");
        return;
    };
    let entry = decompile_entry_for_va(st.program.as_deref().unwrap(), va);
    st.program_mut().unwrap().edits.add_function_tag(entry, &tag);
    gpui_click::say(st, format!("Tag '{tag}' added to fn @ {entry:#x}"));
}

pub(crate) fn byte_lines(prog: &Program, va: u64) -> Vec<String> {
    let bytes = prog.read_va(va, 16).unwrap_or_default();
    if bytes.is_empty() {
        return Vec::new();
    }
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x} ")).collect();
    let ascii: String = bytes
        .iter()
        .map(|byte| {
            if (0x20..=0x7f).contains(byte) {
                *byte as char
            } else {
                '.'
            }
        })
        .collect();
    vec![format!("{va:016x}  {} {ascii}", hex.trim_end())]
}

fn byte_va(st: &ClickState) -> Option<u64> {
    if st.bytes_follow {
        st.listing_va
    } else {
        st.bytes_anchor.or(st.listing_va)
    }
}

fn show_bytes(st: &mut ClickState) {
    if gpui_click::no_program(st) {
        return;
    }
    let Some(va) = byte_va(st) else {
        gpui_click::say(st, "No cursor");
        return;
    };
    let lines = byte_lines(st.program.as_ref().unwrap(), va);
    if lines.is_empty() {
        gpui_click::say(st, format!("No bytes at {va:#x}"));
        return;
    }
    st.hits = lines;
    gpui_click::show_tool(st, "bytes");
    gpui_click::say(st, format!("Bytes {va:#x}"));
}

fn bytes_follow(st: &mut ClickState) {
    if gpui_click::no_program(st) {
        return;
    }
    st.bytes_follow = true;
    let Some(va) = st.listing_va else {
        gpui_click::say(st, "No cursor");
        return;
    };
    st.bytes_anchor = Some(va);
    gpui_click::say(st, format!("Follow cursor {va:#x}"));
}

pub(crate) fn preview_lines(prog: &Program, va: u64) -> Vec<String> {
    let bytes = prog.read_va(va, 16).unwrap_or_default();
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x} ")).collect();
    let mut lines = vec![format!("{va:#x}"), format!("bytes {}", hex.trim_end())];
    for (name, preview) in crate::app::preview_all(&bytes) {
        lines.push(format!("{name} {preview}"));
    }
    lines
}

fn show_preview(st: &mut ClickState) {
    if gpui_click::no_program(st) {
        return;
    }
    let Some(va) = st.listing_va else {
        gpui_click::say(st, "No cursor");
        return;
    };
    st.hits = preview_lines(st.program.as_ref().unwrap(), va);
    gpui_click::show_tool(st, "preview");
    gpui_click::say(st, format!("Data Type Preview {va:#x}"));
}

pub(crate) fn register_lattice() -> Vec<String> {
    fn walk(node: &RegisterNode, out: &mut Vec<String>) {
        out.push(format!("{}  {}b", node.name, node.bits));
        for child in node.children {
            walk(child, out);
        }
    }
    let mut out = Vec::new();
    for node in X86_64_REGISTERS {
        walk(node, &mut out);
    }
    out
}

fn lattice_names() -> Vec<String> {
    fn walk(node: &RegisterNode, out: &mut Vec<String>) {
        out.push(node.name.to_string());
        for child in node.children {
            walk(child, out);
        }
    }
    let mut out = Vec::new();
    for node in X86_64_REGISTERS {
        walk(node, &mut out);
    }
    out
}

fn show_registers(st: &mut ClickState, clear_filter: bool) {
    if clear_filter {
        gpui_click::say(st, "Register filter cleared");
        return;
    }
    if gpui_click::no_program(st) {
        return;
    }
    let mut hits = register_lattice();
    let values: Vec<String> = st
        .program
        .as_ref()
        .unwrap()
        .edits
        .register_values
        .iter()
        .map(|(name, value)| format!("{name} = {value}"))
        .collect();
    hits.extend(values);
    let n = hits.len();
    st.hits = hits;
    gpui_click::show_tool(st, "registers");
    if st.debugger.session.is_some() {
        gpui_click::say(st, format!("Register Manager: {n} · live debug session"));
    } else {
        gpui_click::say(st, format!("Register Manager: {n}"));
    }
}

fn reg_set(st: &mut ClickState) {
    if gpui_click::no_program(st) {
        return;
    }
    if st.debugger.session.is_some() {
        st.hits = register_lattice();
        gpui_click::say(st, "Live debug session — register values are not written");
        return;
    }
    let mut parts = st.line.split_whitespace();
    let Some(name) = parts.next() else {
        gpui_click::say(st, "register name missing");
        return;
    };
    let value = parts.next().unwrap_or("").to_string();
    if value.is_empty() {
        gpui_click::say(st, "register value missing");
        return;
    }
    let known = lattice_names()
        .iter()
        .any(|item| item.eq_ignore_ascii_case(name));
    if !known {
        gpui_click::say(st, format!("register {name}"));
        return;
    }
    let name = name.to_string();
    st.program_mut().unwrap().edits.set_register(&name, &value);
    gpui_click::say(st, format!("register {name} = {value}"));
}

fn reg_clear(st: &mut ClickState) {
    if gpui_click::no_program(st) {
        return;
    }
    if st.debugger.session.is_some() {
        st.hits = register_lattice();
        gpui_click::say(st, "Live debug session — register values are not written");
        return;
    }
    let name = st.line.trim().to_string();
    if name.is_empty() {
        gpui_click::say(st, "register name missing");
        return;
    }
    let removed = st
        .program_mut()
        .unwrap()
        .edits
        .register_values
        .remove(&name);
    if removed.is_some() {
        gpui_click::say(st, format!("Cleared register {name}"));
    } else {
        gpui_click::say(st, format!("register {name}"));
    }
}

fn show_editor(st: &mut ClickState) {
    gpui_click::show_tool(st, "editor");
    if st.editor.tabs.is_empty() {
        st.hits.clear();
        gpui_click::say(st, "Text editor: no files");
        return;
    }
    let active = st.editor.active.min(st.editor.tabs.len() - 1);
    let title = st.editor.tabs[active].title.clone();
    st.hits = st
        .editor
        .tabs
        .iter()
        .map(|tab| tab.title.clone())
        .collect();
    gpui_click::say(st, format!("Text editor: {title}"));
}

fn text_new(st: &mut ClickState) {
    st.editor.open_untitled();
    let title = st
        .editor
        .tabs
        .last()
        .map(|tab| tab.title.clone())
        .unwrap_or_else(|| "Untitled".into());
    gpui_click::show_tool(st, "editor");
    gpui_click::say(st, format!("Text editor: {title}"));
}

fn text_open(st: &mut ClickState) {
    let Some(path) = st.picked.clone() else {
        gpui_click::say(st, "Open cancelled");
        return;
    };
    match st.editor.open_file(path) {
        Ok(()) => {
            let title = st
                .editor
                .tabs
                .last()
                .map(|tab| tab.title.clone())
                .unwrap_or_default();
            gpui_click::say(st, format!("Text editor: {title}"));
        }
        Err(err) => gpui_click::say(st, format!("open error: {err}")),
    }
}

fn text_save(st: &mut ClickState) {
    if st.editor.tabs.is_empty() {
        gpui_click::say(st, "save error: no file");
        return;
    }
    match st.editor.save_active() {
        Ok(()) => gpui_click::say(st, "Text editor saved"),
        Err(err) => gpui_click::say(st, format!("save error: {err}")),
    }
}

fn text_save_as(st: &mut ClickState) {
    if st.editor.tabs.is_empty() {
        gpui_click::say(st, "save error: no file");
        return;
    }
    let Some(path) = st.picked.clone() else {
        gpui_click::say(st, "Save as cancelled");
        return;
    };
    match st.editor.save_active_as(path) {
        Ok(()) => gpui_click::say(st, "Text editor saved"),
        Err(err) => gpui_click::say(st, format!("save error: {err}")),
    }
}

fn text_close(st: &mut ClickState) {
    if st.editor.tabs.is_empty() {
        gpui_click::say(st, "No tab");
        return;
    }
    st.editor.close_active();
    gpui_click::say(st, "Text editor closed");
}

fn text_body(st: &mut ClickState) {
    if st.editor.tabs.is_empty() {
        gpui_click::say(st, "No tab");
        return;
    }
    let active = st.editor.active.min(st.editor.tabs.len() - 1);
    st.editor.tabs[active].body = st.line.clone();
    st.editor.tabs[active].dirty = true;
    gpui_click::say(st, "Text editor body");
}

fn show_repl(st: &mut ClickState) {
    gpui_click::show_tool(st, "python");
    st.hits = st
        .repl
        .transcript
        .iter()
        .map(|line| line.text.clone())
        .collect();
    gpui_click::say(st, "Python REPL");
}

fn repl_run(st: &mut ClickState) {
    let cmd = st.line.trim().to_string();
    if cmd.is_empty() {
        gpui_click::say(st, "Python REPL: empty");
        return;
    }
    if !st.arm_os {
        gpui_click::say(st, "Python REPL not launched");
        return;
    }
    st.repl.input = cmd;
    let out = st.repl.submit();
    st.hits = st
        .repl
        .transcript
        .iter()
        .map(|line| line.text.clone())
        .collect();
    if out.trim().is_empty() {
        gpui_click::say(st, "Python REPL");
    } else {
        gpui_click::say(st, out.chars().take(240).collect::<String>());
    }
}

fn show_scripts(st: &mut ClickState) {
    let catalog = builtin_catalog();
    let n = catalog.len();
    st.hits = catalog.into_iter().map(|entry| entry.name).collect();
    gpui_click::show_tool(st, "scripts");
    gpui_click::say(st, format!("Scripts: {n}"));
}

/// Lists methods already stored by `il2cpp-meta`. Does not read a file or scan a binary.
fn il2cpp_methods(st: &mut ClickState, id: &str) {
    if matches!(
        id,
        "il2cpp.methods.browse_binary" | "il2cpp.methods.browse_metadata"
    ) && st.picked.is_none()
    {
        gpui_click::say(st, "IL2CPP metadata cancelled");
        return;
    }
    if id == "il2cpp.methods.use_loaded" && st.program.is_none() && st.il2cpp_methods.is_empty() {
        gpui_click::say(st, "No program open");
        return;
    }
    if st.il2cpp_methods.is_empty() {
        gpui_click::say(st, "IL2CPP metadata not loaded");
        return;
    }
    st.hits = st.il2cpp_methods.clone();
    gpui_click::show_tool(st, "il2cpp");
    gpui_click::say(st, format!("IL2CPP methods: {}", st.il2cpp_methods.len()));
}

fn rename_at(st: &mut ClickState) {
    if gpui_click::no_program(st) {
        return;
    }
    let Some(va) = st.listing_va else {
        gpui_click::say(st, "No cursor");
        return;
    };
    let name = st.line.trim().to_string();
    if name.is_empty() {
        gpui_click::say(st, "empty name");
        return;
    }
    let prog = st.program_mut().unwrap();
    if let Some(func) = prog.function_at_mut(va) {
        func.name = name.clone();
    } else if let Some(symbol) = prog.analysis.symbols.iter_mut().find(|symbol| symbol.va == va) {
        symbol.name = name.clone();
    }
    prog.edits.set_rename(va, &name);
    let entry = decompile_entry_for_va(prog, va);
    st.decompiled_cache.remove(&entry);
    st.decomp_record = None;
    st.decomp = None;
    gpui_click::say(st, format!("Renamed {va:#x} → {name}"));
}

fn edit_signature(st: &mut ClickState) {
    if gpui_click::no_program(st) {
        return;
    }
    let Some(va) = st.listing_va else {
        gpui_click::say(st, "No cursor");
        return;
    };
    let text = st.line.trim().to_string();
    if text.is_empty() {
        gpui_click::say(st, "signature is empty");
        return;
    }
    let entry = decompile_entry_for_va(st.program.as_deref().unwrap(), va);
    let prog = st.program_mut().unwrap();
    let mut sig = prog
        .edits
        .function_signature(entry)
        .cloned()
        .unwrap_or_default();
    sig.signature = text.clone();
    prog.edits.set_function_signature(entry, sig);
    st.decompiled_cache.remove(&entry);
    st.decomp_record = None;
    st.decomp = None;
    gpui_click::say(st, format!("Function signature @ {entry:#x} → {text}"));
}

pub(crate) fn comment_kind_index(kind: CommentKind) -> usize {
    CommentKind::ALL
        .iter()
        .position(|item| *item == kind)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use crate::gpui_click::{perform, ClickState};

    fn empty(id: &str) -> ClickState {
        let mut st = ClickState::default();
        perform(id, &mut st);
        assert!(!st.status.is_empty(), "{id} set no status");
        st
    }

    #[test]
    fn gpui_ported_handlers_empty_program_set_status() {
        let need_program = [
            "pane.pane_program_tree_win",
            "window.dock.program",
            "pane.pane_symbol_tree_win",
            "window.dock.symbol",
            "symbol.selection_nav",
            "pane.pane_entropy",
            "pane.pane_relocations",
            "pane.pane_fn_tags",
            "pane.pane_defined_strings",
            "pane.pane_defined_data",
            "pane.pane_bytes",
            "listing.ctx.bytes",
            "bytes.follow",
            "pane.pane_equates",
            "equates.add_cursor",
            "equates.del",
            "pane.pane_external_programs",
            "pane.pane_dtpreview",
            "pane.pane_comments",
            "comments.del",
            "pane.pane_register_manager",
            "tags.add",
            "tags.remove",
            "tags.add_to_fn",
            "tags.delete",
            "tag-rm-0",
            "tag-del-0",
            "tag-use-0",
            "reg.set_value",
            "reg.clear",
            "listing.ctx.rename",
            "decomp.ctx.rename",
            "decomp.rename_function",
            "editdlg.rename",
            "listing.ctx.signature",
            "decomp.edit_signature",
            "ptree-go-0-1000",
            "symtree-go-0-1000",
            "entropy-go-0-1000",
            "reloc-go-0-1000",
            "dstr-go-0-1000",
            "ddata-go-0-1000",
            "ext-go-0-1000",
            "cmt-go-0-1000",
            "eq-go-0-1000",
            "bytes-go-0-1000",
            "eq-del-1000-0",
            "cmt-del-1000-0",
        ];
        for id in need_program {
            let st = empty(id);
            assert!(
                st.status.contains("No program"),
                "{id} status {:?}",
                st.status
            );
        }
        let standalone = [
            ("pane.pane_text_editor", "Text editor"),
            ("text.new", "Text editor"),
            ("text.open", "Open cancelled"),
            ("text.save", "save error"),
            ("text.save_as", "save error"),
            ("text.close", "No tab"),
            ("text.body", "No tab"),
            ("pane.pane_python", "Python REPL"),
            ("repl.run", "Python REPL: empty"),
            ("pane.pane_script_manager", "Scripts:"),
            ("script.run", "Script name is empty"),
            ("pane.pane_il2cpp_methods", "IL2CPP metadata not loaded"),
            ("il2cpp.methods.correlate", "IL2CPP metadata not loaded"),
            ("il2cpp.methods.use_loaded", "No program open"),
            ("il2cpp.methods.browse_binary", "cancelled"),
            ("il2cpp.methods.browse_metadata", "cancelled"),
            ("reg.clear_filter", "Register filter cleared"),
        ];
        for (id, needle) in standalone {
            let st = empty(id);
            assert!(
                st.status.contains(needle),
                "{id} status {:?}",
                st.status
            );
        }
    }

    #[test]
    fn gpui_il2cpp_methods_list_stored_rows_without_a_path() {
        let mut st = ClickState::default();
        st.il2cpp_methods = vec!["0 Game::Start".into()];
        perform("pane.pane_il2cpp_methods", &mut st);
        assert_eq!(st.hits, vec!["0 Game::Start".to_string()]);
        assert!(st.status.starts_with("IL2CPP methods:"), "{}", st.status);
        assert!(st.picked.is_none());
    }

    #[test]
    fn gpui_missing_cursor_sets_status_on_loaded_program() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/tiny_x64.pe");
        let mut st = ClickState::default();
        st.picked = Some(path);
        perform("file.load", &mut st);
        assert!(st.program.is_some(), "{}", st.status);
        st.listing_va = None;
        for id in [
            "listing.ctx.rename",
            "listing.ctx.signature",
            "pane.pane_bytes",
            "bytes.follow",
            "pane.pane_dtpreview",
            "equates.add_cursor",
            "tags.remove",
            "tags.add_to_fn",
            "comments.del",
        ] {
            perform(id, &mut st);
            assert!(
                st.status.contains("No cursor"),
                "{id} status {:?}",
                st.status
            );
        }
        perform("pane.pane_program_tree_win", &mut st);
        assert!(st.status.starts_with("Program Trees:"), "{}", st.status);
        perform("pane.pane_symbol_tree_win", &mut st);
        assert!(st.status.starts_with("Symbol Tree:"), "{}", st.status);
        perform("pane.pane_entropy", &mut st);
        assert!(st.status.starts_with("Entropy:"), "{}", st.status);
        perform("pane.pane_relocations", &mut st);
        assert!(st.status.starts_with("Relocation Table:"), "{}", st.status);
        perform("pane.pane_defined_strings", &mut st);
        assert!(st.status.starts_with("Defined Strings:"), "{}", st.status);
        perform("pane.pane_defined_data", &mut st);
        assert!(st.status.starts_with("Defined Data:"), "{}", st.status);
        perform("pane.pane_external_programs", &mut st);
        assert!(st.status.starts_with("External Programs:"), "{}", st.status);
        perform("pane.pane_equates", &mut st);
        assert!(st.status.starts_with("Equates Table:"), "{}", st.status);
        perform("pane.pane_comments", &mut st);
        assert!(st.status.starts_with("Comments:"), "{}", st.status);
        perform("pane.pane_fn_tags", &mut st);
        assert!(st.status.starts_with("Function Tags:"), "{}", st.status);
        perform("pane.pane_register_manager", &mut st);
        assert!(st.status.starts_with("Register Manager:"), "{}", st.status);
    }

    #[test]
    fn gpu_decompile_engine_produces_honest_record_badge_and_metrics() {
        use super::{decompile_with_engine, DecompEngine, DecompRecord};
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/tiny_x64.pe");
        let prog = ghidrust_core::load_path(path).expect("load fixture");
        let entry_va = prog.entry.unwrap_or(prog.image_base);

        let rec = decompile_with_engine(&prog, entry_va, DecompEngine::Gpu)
            .expect("gpu decompile should succeed");
        assert_eq!(rec.engine, DecompEngine::Gpu);
        assert_eq!(rec.entry_va, entry_va);
        assert!(!rec.pseudo_c.trim().is_empty());
        assert!(rec.gpu_backend.is_some());
        assert!(rec.elapsed_ms.is_some());
        assert!(rec.ir_count.is_some());

        let backend = rec.gpu_backend.as_ref().unwrap();
        let badge = rec.badge_label();
        if backend.hardware_gpu {
            assert_eq!(badge, "Decompiled · GPU");
            assert!(rec.metrics_summary().contains("GPU:"));
        } else {
            assert_eq!(badge, "Decompiled · GPU (CPU fallback)");
            assert!(rec.metrics_summary().contains("CPU fallback"));
        }
        assert!(rec.metrics_summary().contains("ms"));
        assert!(rec.metrics_summary().contains("IR"));

        // Verify synthetic hardware GPU metadata produces hardware badge and adapter string.
        let fake_hw = ghidrust_decomp::GpuBackendInfo {
            mode: ghidrust_decomp::GpuBackendMode::GpuHardware,
            backend: "gpu_vram_multipass".into(),
            adapter: "RTX 4090".into(),
            api: "Vulkan".into(),
            hardware_gpu: true,
            summary: "Detected device: RTX 4090 (Vulkan)".into(),
            fallback_reason: None,
        };
        let fake_func = ghidrust_decomp::GpuFunctionDecompile {
            entry: entry_va,
            entry_hex: format!("{entry_va:#x}"),
            name: "sub_test".into(),
            pseudo_c: "void sub_test(void) { return; }\n".into(),
            ir_count: 12,
            block_count: 1,
            edge_count: 0,
            insn_count: 4,
            line_count: 1,
            lift_ratio: 1.0,
            elapsed_ms: 0.7,
            mid_pipeline_host_reads: 0,
            pcie_upload_ms: 0.1,
            device_ms: 0.5,
            pcie_download_ms: 0.1,
        };
        let hw_rec = DecompRecord::from_gpu_function(&fake_func, fake_hw, None);
        assert_eq!(hw_rec.badge_label(), "Decompiled · GPU");
        assert!(hw_rec.metrics_summary().contains("GPU: RTX 4090 (Vulkan)"));
        assert!(hw_rec.metrics_summary().contains("12 IR"));
    }
}
