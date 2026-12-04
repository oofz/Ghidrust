//! Reverse Engineering CLI + MCP parity commands:
//! `info`, `sections`, `functions`, `symbols`, `exports`, `entropy`,
//! `relocations`, `cfg`/`graph`, `search`, `gpu-info`, and project annotations.

use crate::friction;
use ghidrust_core::{
    bulk_scan::entropy_windows_seq, disassemble_range, load_path, recover_obfuscated_strings,
    run_analyzers, run_analyzers_opts, scan_ascii_strings, scan_crypt_constants,
    scan_utf16le_strings, section_notes_for, CommentKind, Program, Project, RecoverStringsOpts,
    SavedAnalysis,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn opt(args: &[String], name: &str) -> Option<String> {
    let keys = [format!("-{name}"), format!("--{name}")];
    let mut i = 0;
    while i < args.len() {
        if keys.iter().any(|k| args[i] == *k) {
            return args.get(i + 1).cloned();
        }
        i += 1;
    }
    None
}

fn flag(args: &[String], name: &str) -> bool {
    args.iter()
        .any(|a| a == name || a == &format!("-{name}") || a == &format!("--{name}"))
}

fn parse_u64(s: &str) -> Result<u64, String> {
    friction::parse_u64(s)
}

fn section_role(name: &str, executable: bool, writable: bool) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if executable || lower.contains("text") || lower.contains("code") {
        "Code"
    } else if lower.contains("rsrc") {
        "Resources"
    } else if lower.contains("reloc") {
        "Relocations"
    } else if lower.contains("idata") || lower.contains("iat") {
        "Imports"
    } else if lower.contains("edata") {
        "Exports"
    } else if lower.contains("rdata") || lower.contains("rodata") {
        "Read-only"
    } else if writable {
        "Data"
    } else {
        "Read-only"
    }
}

fn perms_string(r: bool, w: bool, x: bool) -> String {
    format!(
        "{}{}{}",
        if r { 'R' } else { '-' },
        if w { 'W' } else { '-' },
        if x { 'X' } else { '-' }
    )
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut ent = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    ent
}

fn rdu16(data: &[u8], off: usize) -> Option<u16> {
    if off + 2 > data.len() {
        return None;
    }
    Some(u16::from_le_bytes(data[off..off + 2].try_into().ok()?))
}

fn rdu32(data: &[u8], off: usize) -> Option<u32> {
    if off + 4 > data.len() {
        return None;
    }
    Some(u32::from_le_bytes(data[off..off + 4].try_into().ok()?))
}

fn rdu64(data: &[u8], off: usize) -> Option<u64> {
    if off + 8 > data.len() {
        return None;
    }
    Some(u64::from_le_bytes(data[off..off + 8].try_into().ok()?))
}

fn cstr_from(buf: &[u8], off: usize) -> String {
    if off >= buf.len() {
        return String::new();
    }
    let end = buf[off..]
        .iter()
        .position(|&b| b == 0)
        .map(|p| off + p)
        .unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[off..end]).into_owned()
}

fn pe_rva_to_file(data: &[u8], rva: u64) -> Option<usize> {
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = rdu32(data, 0x3C)? as usize;
    let coff = e_lfanew.checked_add(4)?;
    let num_sections = rdu16(data, coff + 2)? as usize;
    let opt_size = rdu16(data, coff + 16)? as usize;
    let sec_table = coff + 20 + opt_size;
    for i in 0..num_sections {
        let off = sec_table + i * 40;
        if off + 40 > data.len() {
            break;
        }
        let virt_size = rdu32(data, off + 8)? as u64;
        let va_rva = rdu32(data, off + 12)? as u64;
        let raw_size = rdu32(data, off + 16)? as u64;
        let file_off = rdu32(data, off + 20)? as u64;
        let span = virt_size.max(raw_size);
        if rva >= va_rva && rva < va_rva + span {
            let delta = rva - va_rva;
            if delta < raw_size {
                return Some((file_off + delta) as usize);
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// 1. Binary Info & Sections
// ---------------------------------------------------------------------------

pub fn build_binary_info_json(prog: &Program, resolved_path: Option<&str>) -> Value {
    let total_bytes: u64 = prog.blocks.iter().map(|b| b.size).sum();
    let exports = collect_exports(prog);
    let ascii_count = scan_ascii_strings(prog, 4).len();
    let utf16_count = scan_utf16le_strings(prog, 4).len();
    let file_entropy = shannon_entropy(&prog.file_bytes);
    let sections = build_sections_rows(prog);
    let notes = section_notes_for(prog);

    json!({
        "name": prog.name,
        "format": prog.format,
        "resolved_path": resolved_path,
        "image_base": format!("{:#x}", prog.image_base),
        "entry": prog.entry.map(|e| format!("{e:#x}")),
        "file_size": prog.file_bytes.len(),
        "mapped_bytes": total_bytes,
        "file_entropy": (file_entropy * 1000.0).round() / 1000.0,
        "packed_hint": file_entropy > 7.2,
        "counts": {
            "sections": prog.sections.len(),
            "blocks": prog.blocks.len(),
            "functions": prog.analysis.functions.len(),
            "imports": prog.imports.len(),
            "exports": exports.len(),
            "symbols": prog.analysis.symbols.len() + prog.analysis.pdb_symbols.len(),
            "strings": ascii_count + utf16_count,
            "xrefs": prog.analysis.references.len(),
            "rtti_classes": prog.rtti.classes.len(),
        },
        "sections": sections,
        "section_notes": notes,
    })
}

fn build_sections_rows(prog: &Program) -> Vec<Value> {
    prog.sections
        .iter()
        .map(|s| {
            let blk = prog.blocks.iter().find(|b| b.va == s.va || b.name == s.name);
            let r = blk.map(|b| b.readable).unwrap_or(true);
            let w = blk.map(|b| b.writable).unwrap_or(false);
            let x = blk.map(|b| b.executable).unwrap_or(false);
            let ent = blk.map(|b| shannon_entropy(&b.bytes)).unwrap_or(0.0);
            json!({
                "name": s.name,
                "va": format!("{:#x}", s.va),
                "virtual_size": s.virtual_size,
                "raw_size": s.raw_size,
                "file_offset": format!("{:#x}", s.file_offset),
                "characteristics": format!("{:#x}", s.characteristics),
                "perms": perms_string(r, w, x),
                "role": section_role(&s.name, x, w),
                "entropy": (ent * 1000.0).round() / 1000.0,
            })
        })
        .collect()
}

pub fn build_sections_json(prog: &Program) -> Value {
    let sections = build_sections_rows(prog);
    let blocks: Vec<Value> = prog
        .blocks
        .iter()
        .map(|b| {
            json!({
                "name": b.name,
                "va": format!("{:#x}", b.va),
                "size": b.size,
                "perms": perms_string(b.readable, b.writable, b.executable),
                "readable": b.readable,
                "writable": b.writable,
                "executable": b.executable,
            })
        })
        .collect();
    json!({
        "name": prog.name,
        "format": prog.format,
        "image_base": format!("{:#x}", prog.image_base),
        "section_count": sections.len(),
        "sections": sections,
        "blocks": blocks,
    })
}

pub fn cmd_info(args: &[String], json_out: bool) -> ExitCode {
    let (path, _) = match friction::resolve_program_path(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("usage: ghidrust info <path> [--json]\nerror: {e}");
            return ExitCode::from(2);
        }
    };
    match load_path(&path) {
        Ok(prog) => {
            let v = build_binary_info_json(&prog, Some(&path.display().to_string()));
            if json_out {
                println!("{}", serde_json::to_string_pretty(&v).unwrap());
            } else {
                println!(
                    "{} ({}) base={:#x} entry={} size={} bytes entropy={:.2}",
                    prog.name,
                    prog.format,
                    prog.image_base,
                    prog.entry
                        .map(|e| format!("{e:#x}"))
                        .unwrap_or_else(|| "none".into()),
                    prog.file_bytes.len(),
                    v["file_entropy"].as_f64().unwrap_or(0.0),
                );
                println!(
                    "sections={} imports={} exports={} strings={}",
                    v["counts"]["sections"],
                    v["counts"]["imports"],
                    v["counts"]["exports"],
                    v["counts"]["strings"],
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

pub fn cmd_sections(args: &[String], json_out: bool) -> ExitCode {
    let (path, _) = match friction::resolve_program_path(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("usage: ghidrust sections <path> [--json]\nerror: {e}");
            return ExitCode::from(2);
        }
    };
    match load_path(&path) {
        Ok(prog) => {
            let v = build_sections_json(&prog);
            if json_out {
                println!("{}", serde_json::to_string_pretty(&v).unwrap());
            } else {
                for s in v["sections"].as_array().into_iter().flatten() {
                    println!(
                        "{:<12} {} {:<4} {:<10} vsize={:<8} rsize={:<8} ent={:.2}",
                        s["name"].as_str().unwrap_or(""),
                        s["va"].as_str().unwrap_or(""),
                        s["perms"].as_str().unwrap_or(""),
                        s["role"].as_str().unwrap_or(""),
                        s["virtual_size"].as_u64().unwrap_or(0),
                        s["raw_size"].as_u64().unwrap_or(0),
                        s["entropy"].as_f64().unwrap_or(0.0),
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Functions & Symbols
// ---------------------------------------------------------------------------

pub fn build_functions_json(
    prog: &mut Program,
    filter: Option<&str>,
    limit: usize,
) -> Result<Value, String> {
    if prog.analysis.functions.is_empty() {
        let _ = run_analyzers(prog, &["Function Start Search"]).map_err(|e| e.to_string())?;
    }
    let q = filter.map(|s| s.to_ascii_lowercase());
    let mut rows: Vec<_> = prog.analysis.functions.iter().collect();
    rows.sort_by_key(|f| f.entry);
    if let Some(ref fl) = q {
        rows.retain(|f| {
            f.name.to_ascii_lowercase().contains(fl)
                || format!("{:#x}", f.entry).contains(fl)
        });
    }
    let total = rows.len();
    let functions: Vec<Value> = rows
        .into_iter()
        .take(limit)
        .map(|f| {
            let name = prog
                .display_function_name_at(f.entry)
                .unwrap_or_else(|| f.name.clone());
            json!({
                "entry": format!("{:#x}", f.entry),
                "end": format!("{:#x}", f.end),
                "size": f.end.saturating_sub(f.entry),
                "name": name,
                "calling_convention": f.calling_convention,
                "noreturn": f.noreturn,
                "seed_kind": f.seed_kind,
            })
        })
        .collect();
    Ok(json!({
        "name": prog.name,
        "total": total,
        "count": functions.len(),
        "functions": functions,
    }))
}

pub fn cmd_functions(args: &[String], json_out: bool) -> ExitCode {
    let (path, _) = match friction::resolve_program_path(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("usage: ghidrust functions <path> [--filter SUB] [--limit N] [--json]\nerror: {e}");
            return ExitCode::from(2);
        }
    };
    let filter = opt(args, "filter");
    let limit = opt(args, "limit")
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    let mut prog = match load_path(&path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    match build_functions_json(&mut prog, filter.as_deref(), limit) {
        Ok(v) => {
            if json_out {
                println!("{}", serde_json::to_string_pretty(&v).unwrap());
            } else {
                println!("functions: {} (showing {})", v["total"], v["count"]);
                for f in v["functions"].as_array().into_iter().flatten() {
                    println!(
                        "{} size={:<6} {}",
                        f["entry"].as_str().unwrap_or(""),
                        f["size"].as_u64().unwrap_or(0),
                        f["name"].as_str().unwrap_or(""),
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

pub fn build_symbols_json(
    prog: &mut Program,
    filter: Option<&str>,
    limit: usize,
) -> Result<Value, String> {
    if prog.analysis.functions.is_empty() {
        let _ = run_analyzers(prog, &["Function Start Search"]);
    }
    let mut rows: Vec<(u64, String, Option<String>, &'static str)> = Vec::new();
    for s in &prog.analysis.symbols {
        rows.push((s.va, s.name.clone(), s.demangled.clone(), "symbol"));
    }
    for s in &prog.analysis.pdb_symbols {
        rows.push((s.va, s.name.clone(), s.demangled.clone(), "pdb"));
    }
    for f in &prog.analysis.functions {
        let name = prog
            .display_function_name_at(f.entry)
            .unwrap_or_else(|| f.name.clone());
        rows.push((f.entry, name, None, "function"));
    }
    for imp in &prog.imports {
        let label = match &imp.name {
            Some(n) if !n.is_empty() => format!("{}!{n}", imp.dll),
            _ => format!("{}!#{}", imp.dll, imp.ordinal.unwrap_or(0)),
        };
        rows.push((imp.iat_va, label, None, "import"));
    }
    if let Some(f) = filter {
        let fl = f.to_ascii_lowercase();
        rows.retain(|(va, name, dem, kind)| {
            name.to_ascii_lowercase().contains(&fl)
                || dem
                    .as_deref()
                    .map(|d| d.to_ascii_lowercase().contains(&fl))
                    .unwrap_or(false)
                || kind.contains(&fl)
                || format!("{va:#x}").contains(&fl)
        });
    }
    rows.sort_by_key(|(va, _, _, _)| *va);
    let total = rows.len();
    let symbols: Vec<Value> = rows
        .into_iter()
        .take(limit)
        .map(|(va, name, demangled, kind)| {
            json!({
                "va": format!("{va:#x}"),
                "name": name,
                "demangled": demangled,
                "kind": kind,
            })
        })
        .collect();
    Ok(json!({
        "name": prog.name,
        "total": total,
        "count": symbols.len(),
        "symbols": symbols,
    }))
}

pub fn cmd_symbols(args: &[String], json_out: bool) -> ExitCode {
    let (path, _) = match friction::resolve_program_path(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("usage: ghidrust symbols <path> [--filter SUB] [--limit N] [--json]\nerror: {e}");
            return ExitCode::from(2);
        }
    };
    let filter = opt(args, "filter");
    let limit = opt(args, "limit")
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    let mut prog = match load_path(&path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    match build_symbols_json(&mut prog, filter.as_deref(), limit) {
        Ok(v) => {
            if json_out {
                println!("{}", serde_json::to_string_pretty(&v).unwrap());
            } else {
                println!("symbols: {} (showing {})", v["total"], v["count"]);
                for s in v["symbols"].as_array().into_iter().flatten() {
                    println!(
                        "{} {:<9} {}",
                        s["va"].as_str().unwrap_or(""),
                        s["kind"].as_str().unwrap_or(""),
                        s["name"].as_str().unwrap_or(""),
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Exports (PE Export Directory + ELF dynsym + analyzer export symbols)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct ExportRow {
    pub va: String,
    pub rva: String,
    pub name: String,
    pub ordinal: Option<u32>,
    pub forwarder: Option<String>,
}

pub fn collect_exports(prog: &Program) -> Vec<ExportRow> {
    let fmt = prog.format.to_ascii_lowercase();
    let mut out = if fmt.starts_with("pe") {
        parse_pe_exports(&prog.file_bytes, prog.image_base)
    } else if fmt.starts_with("elf") {
        parse_elf_exports(&prog.file_bytes)
    } else {
        Vec::new()
    };

    if out.is_empty() {
        for f in &prog.analysis.functions {
            if f.seed_kind == Some(ghidrust_core::FunctionSeedKind::Export) {
                out.push(ExportRow {
                    va: format!("{:#x}", f.entry),
                    rva: format!("{:#x}", f.entry.saturating_sub(prog.image_base)),
                    name: f.name.clone(),
                    ordinal: None,
                    forwarder: None,
                });
            }
        }
    }
    out
}

fn parse_pe_exports(data: &[u8], image_base: u64) -> Vec<ExportRow> {
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return Vec::new();
    }
    let Some(e_lfanew) = rdu32(data, 0x3C).map(|v| v as usize) else {
        return Vec::new();
    };
    if e_lfanew + 24 > data.len() || &data[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return Vec::new();
    }
    let opt = e_lfanew + 24;
    let magic = rdu16(data, opt).unwrap_or(0);
    let data_dir = match magic {
        0x10b => opt + 96,
        0x20b => opt + 112,
        _ => return Vec::new(),
    };
    // IMAGE_DIRECTORY_ENTRY_EXPORT = 0
    let Some(exp_rva) = rdu32(data, data_dir).map(|v| v as u64) else {
        return Vec::new();
    };
    let Some(exp_size) = rdu32(data, data_dir + 4).map(|v| v as u64) else {
        return Vec::new();
    };
    if exp_rva == 0 || exp_size == 0 {
        return Vec::new();
    }
    let Some(dir_off) = pe_rva_to_file(data, exp_rva) else {
        return Vec::new();
    };
    if dir_off + 40 > data.len() {
        return Vec::new();
    }
    let ordinal_base = rdu32(data, dir_off + 16).unwrap_or(1);
    let num_funcs = rdu32(data, dir_off + 20).unwrap_or(0).min(65536) as usize;
    let num_names = rdu32(data, dir_off + 24).unwrap_or(0).min(65536) as usize;
    let addr_table_rva = rdu32(data, dir_off + 28).unwrap_or(0) as u64;
    let name_table_rva = rdu32(data, dir_off + 32).unwrap_or(0) as u64;
    let ord_table_rva = rdu32(data, dir_off + 36).unwrap_or(0) as u64;

    let Some(addr_off) = pe_rva_to_file(data, addr_table_rva) else {
        return Vec::new();
    };
    let name_off = pe_rva_to_file(data, name_table_rva);
    let ord_off = pe_rva_to_file(data, ord_table_rva);

    let mut name_by_idx: BTreeMap<usize, String> = BTreeMap::new();
    if let (Some(no), Some(oo)) = (name_off, ord_off) {
        for i in 0..num_names {
            let Some(nrva) = rdu32(data, no + i * 4).map(|v| v as u64) else {
                break;
            };
            let Some(ord_idx) = rdu16(data, oo + i * 2).map(|v| v as usize) else {
                break;
            };
            if let Some(fo) = pe_rva_to_file(data, nrva) {
                let s = cstr_from(data, fo);
                if !s.is_empty() {
                    name_by_idx.insert(ord_idx, s);
                }
            }
        }
    }

    let mut out = Vec::new();
    for idx in 0..num_funcs {
        let Some(fn_rva) = rdu32(data, addr_off + idx * 4).map(|v| v as u64) else {
            break;
        };
        if fn_rva == 0 {
            continue;
        }
        let ord = ordinal_base + idx as u32;
        let name = name_by_idx
            .get(&idx)
            .cloned()
            .unwrap_or_else(|| format!("ordinal_{ord}"));
        let forwarder = if fn_rva >= exp_rva && fn_rva < exp_rva + exp_size {
            pe_rva_to_file(data, fn_rva).map(|fo| cstr_from(data, fo))
        } else {
            None
        };
        out.push(ExportRow {
            va: format!("{:#x}", image_base.wrapping_add(fn_rva)),
            rva: format!("{fn_rva:#x}"),
            name,
            ordinal: Some(ord),
            forwarder,
        });
    }
    out
}

fn parse_elf_exports(data: &[u8]) -> Vec<ExportRow> {
    if data.len() < 64 || data[0..4] != [0x7f, b'E', b'L', b'F'] || data[4] != 2 || data[5] != 1 {
        return Vec::new();
    }
    let e_shoff = rdu64(data, 40).unwrap_or(0) as usize;
    let e_shentsize = rdu16(data, 58).unwrap_or(0) as usize;
    let e_shnum = rdu16(data, 60).unwrap_or(0) as usize;
    if e_shoff == 0 || e_shentsize < 64 || e_shnum == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for i in 0..e_shnum {
        let off = e_shoff + i * e_shentsize;
        if off + 64 > data.len() {
            break;
        }
        let sh_type = rdu32(data, off + 4).unwrap_or(0);
        // SHT_DYNSYM = 11
        if sh_type != 11 {
            continue;
        }
        let sh_offset = rdu64(data, off + 24).unwrap_or(0) as usize;
        let sh_size = rdu64(data, off + 32).unwrap_or(0) as usize;
        let sh_link = rdu32(data, off + 40).unwrap_or(0) as usize;
        let sh_entsize = rdu64(data, off + 56).unwrap_or(24) as usize;
        if sh_entsize < 24 || sh_link >= e_shnum {
            continue;
        }
        let str_sh = e_shoff + sh_link * e_shentsize;
        let str_off = rdu64(data, str_sh + 24).unwrap_or(0) as usize;
        let str_size = rdu64(data, str_sh + 32).unwrap_or(0) as usize;
        if str_off + str_size > data.len() {
            continue;
        }
        let strtab = &data[str_off..str_off + str_size];
        let mut cur = sh_offset;
        let end = sh_offset.saturating_add(sh_size).min(data.len());
        while cur + 24 <= end && out.len() < 10_000 {
            let st_name = rdu32(data, cur).unwrap_or(0) as usize;
            let st_info = data[cur + 4];
            let st_shndx = rdu16(data, cur + 6).unwrap_or(0);
            let st_value = rdu64(data, cur + 8).unwrap_or(0);
            cur += sh_entsize;
            let bind = st_info >> 4;
            // STB_GLOBAL=1 or STB_WEAK=2, defined (shndx != 0)
            if (bind == 1 || bind == 2) && st_shndx != 0 && st_value != 0 {
                let name = cstr_from(strtab, st_name);
                if !name.is_empty() {
                    out.push(ExportRow {
                        va: format!("{st_value:#x}"),
                        rva: format!("{st_value:#x}"),
                        name,
                        ordinal: None,
                        forwarder: None,
                    });
                }
            }
        }
    }
    out
}

pub fn build_exports_json(prog: &Program, filter: Option<&str>) -> Value {
    let mut rows = collect_exports(prog);
    if let Some(f) = filter {
        let fl = f.to_ascii_lowercase();
        rows.retain(|r| r.name.to_ascii_lowercase().contains(&fl));
    }
    json!({
        "name": prog.name,
        "count": rows.len(),
        "exports": rows,
    })
}

pub fn cmd_exports(args: &[String], json_out: bool) -> ExitCode {
    let (path, _) = match friction::resolve_program_path(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("usage: ghidrust exports <path> [--filter SUB] [--json]\nerror: {e}");
            return ExitCode::from(2);
        }
    };
    let filter = opt(args, "filter");
    match load_path(&path) {
        Ok(prog) => {
            let v = build_exports_json(&prog, filter.as_deref());
            if json_out {
                println!("{}", serde_json::to_string_pretty(&v).unwrap());
            } else {
                println!("exports: {}", v["count"]);
                for e in v["exports"].as_array().into_iter().flatten() {
                    println!(
                        "{} {}",
                        e["va"].as_str().unwrap_or(""),
                        e["name"].as_str().unwrap_or(""),
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

// ---------------------------------------------------------------------------
// 4. Entropy
// ---------------------------------------------------------------------------

pub fn build_entropy_json(prog: &Program, window: usize) -> Value {
    let win = window.clamp(64, 65536);
    let overall = shannon_entropy(&prog.file_bytes);
    let mut windows = Vec::new();
    let mut sections = Vec::new();

    for b in &prog.blocks {
        let sec_ent = shannon_entropy(&b.bytes);
        sections.push(json!({
            "name": b.name,
            "va": format!("{:#x}", b.va),
            "size": b.size,
            "entropy": (sec_ent * 1000.0).round() / 1000.0,
            "packed_hint": sec_ent > 7.2,
        }));
        let ents = entropy_windows_seq(&b.bytes, win);
        for (idx, ent) in ents.into_iter().enumerate() {
            if windows.len() >= 256 {
                break;
            }
            let va = b.va + (idx * win) as u64;
            windows.push(json!({
                "section": b.name,
                "va": format!("{va:#x}"),
                "entropy": (ent * 1000.0).round() / 1000.0,
                "high": ent > 7.2,
            }));
        }
    }
    let high_windows = windows
        .iter()
        .filter(|w| w["high"].as_bool().unwrap_or(false))
        .count();

    json!({
        "name": prog.name,
        "window_bytes": win,
        "overall_entropy": (overall * 1000.0).round() / 1000.0,
        "packed_hint": overall > 7.2 || high_windows > 0,
        "high_entropy_windows": high_windows,
        "sections": sections,
        "windows": windows,
    })
}

pub fn cmd_entropy(args: &[String], json_out: bool) -> ExitCode {
    let (path, _) = match friction::resolve_program_path(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("usage: ghidrust entropy <path> [--window N] [--json]\nerror: {e}");
            return ExitCode::from(2);
        }
    };
    let window = opt(args, "window")
        .and_then(|s| s.parse().ok())
        .unwrap_or(256);
    match load_path(&path) {
        Ok(prog) => {
            let v = build_entropy_json(&prog, window);
            if json_out {
                println!("{}", serde_json::to_string_pretty(&v).unwrap());
            } else {
                println!(
                    "{}: overall_entropy={:.3} packed_hint={} high_windows={}",
                    prog.name,
                    v["overall_entropy"].as_f64().unwrap_or(0.0),
                    v["packed_hint"].as_bool().unwrap_or(false),
                    v["high_entropy_windows"].as_u64().unwrap_or(0),
                );
                for s in v["sections"].as_array().into_iter().flatten() {
                    println!(
                        "  {:<12} {} entropy={:.3}",
                        s["name"].as_str().unwrap_or(""),
                        s["va"].as_str().unwrap_or(""),
                        s["entropy"].as_f64().unwrap_or(0.0),
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

// ---------------------------------------------------------------------------
// 5. Relocations (PE base relocs + ELF RELA)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct RelocationEntry {
    pub va: String,
    pub kind: String,
    pub detail: String,
}

fn pe_reloc_kind(t: u8) -> &'static str {
    match t {
        1 => "HIGH",
        2 => "LOW",
        3 => "HIGHLOW",
        4 => "HIGHADJ",
        5 => "MIPS_JMPADDR",
        10 => "DIR64",
        _ => "OTHER",
    }
}

fn elf_rela_kind(t: u32) -> &'static str {
    match t {
        0 => "R_X86_64_NONE",
        1 => "R_X86_64_64",
        2 => "R_X86_64_PC32",
        8 => "R_X86_64_RELATIVE",
        10 => "R_X86_64_32",
        _ => "R_X86_64_*",
    }
}

pub fn collect_relocations(prog: &Program, limit: usize) -> Vec<RelocationEntry> {
    let fmt = prog.format.to_ascii_lowercase();
    let data = &prog.file_bytes;
    let mut out = Vec::new();
    let cap = limit.min(50_000);

    if fmt.starts_with("pe") {
        if data.len() < 0x40 || &data[0..2] != b"MZ" {
            return out;
        }
        let Some(e_lfanew) = rdu32(data, 0x3C).map(|v| v as usize) else {
            return out;
        };
        if e_lfanew + 24 > data.len() || &data[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
            return out;
        }
        let opt = e_lfanew + 24;
        let magic = rdu16(data, opt).unwrap_or(0);
        let data_dir = match magic {
            0x10b => opt + 96,
            0x20b => opt + 112,
            _ => return out,
        };
        let dir_off = data_dir + 5 * 8;
        let Some(reloc_rva) = rdu32(data, dir_off).map(|v| v as u64) else {
            return out;
        };
        let Some(reloc_size) = rdu32(data, dir_off + 4).map(|v| v as u64) else {
            return out;
        };
        if reloc_rva == 0 || reloc_size == 0 {
            return out;
        }
        let Some(mut off) = pe_rva_to_file(data, reloc_rva) else {
            return out;
        };
        let end = off.saturating_add(reloc_size as usize).min(data.len());
        while off + 8 <= end && out.len() < cap {
            let Some(block_rva) = rdu32(data, off).map(|v| v as u64) else {
                break;
            };
            let Some(block_size) = rdu32(data, off + 4).map(|v| v as usize) else {
                break;
            };
            if block_size < 8 {
                break;
            }
            let block_end = off.saturating_add(block_size).min(end);
            let mut entry = off + 8;
            while entry + 2 <= block_end && out.len() < cap {
                let Some(raw) = rdu16(data, entry) else {
                    break;
                };
                entry += 2;
                let typ = (raw >> 12) as u8;
                let ofs = (raw & 0x0fff) as u64;
                if typ == 0 {
                    continue;
                }
                let va = prog.image_base.wrapping_add(block_rva).wrapping_add(ofs);
                out.push(RelocationEntry {
                    va: format!("{va:#x}"),
                    kind: pe_reloc_kind(typ).into(),
                    detail: format!("block_rva={block_rva:#x} type={typ}"),
                });
            }
            off = block_end;
        }
    } else if fmt.starts_with("elf")
        && data.len() >= 64
        && data[0..4] == [0x7f, b'E', b'L', b'F']
        && data[4] == 2
        && data[5] == 1
    {
        let e_shoff = rdu64(data, 40).unwrap_or(0) as usize;
        let e_shentsize = rdu16(data, 58).unwrap_or(0) as usize;
        let e_shnum = rdu16(data, 60).unwrap_or(0) as usize;
        let e_shstrndx = rdu16(data, 62).unwrap_or(0) as usize;
        if e_shoff == 0 || e_shentsize < 64 || e_shnum == 0 {
            return out;
        }
        let shstr_off = e_shoff + e_shstrndx * e_shentsize;
        let shstr_offset = rdu64(data, shstr_off + 24).unwrap_or(0) as usize;
        let shstr_size = rdu64(data, shstr_off + 32).unwrap_or(0) as usize;
        let shstr = if shstr_offset + shstr_size <= data.len() {
            &data[shstr_offset..shstr_offset + shstr_size]
        } else {
            &[][..]
        };
        for i in 0..e_shnum {
            let off = e_shoff + i * e_shentsize;
            if off + 64 > data.len() {
                break;
            }
            let name_off = rdu32(data, off).unwrap_or(0) as usize;
            let sh_type = rdu32(data, off + 4).unwrap_or(0);
            if sh_type != 4 {
                continue;
            }
            let sh_offset = rdu64(data, off + 24).unwrap_or(0) as usize;
            let sh_size = rdu64(data, off + 32).unwrap_or(0) as usize;
            let sh_entsize = rdu64(data, off + 56).unwrap_or(24) as usize;
            if sh_entsize < 24 || sh_size == 0 {
                continue;
            }
            let sec_name = cstr_from(shstr, name_off);
            let mut cur = sh_offset;
            let end = sh_offset.saturating_add(sh_size).min(data.len());
            while cur + 24 <= end && out.len() < cap {
                let r_offset = rdu64(data, cur).unwrap_or(0);
                let r_info = rdu64(data, cur + 8).unwrap_or(0);
                let r_addend = rdu64(data, cur + 16).unwrap_or(0) as i64;
                cur += sh_entsize;
                let typ = (r_info & 0xffff_ffff) as u32;
                out.push(RelocationEntry {
                    va: format!("{r_offset:#x}"),
                    kind: elf_rela_kind(typ).into(),
                    detail: format!("section={sec_name} info={r_info:#x} addend={r_addend}"),
                });
            }
        }
    }
    out
}

pub fn build_relocations_json(prog: &Program, limit: usize) -> Value {
    let rows = collect_relocations(prog, limit);
    json!({
        "name": prog.name,
        "count": rows.len(),
        "relocations": rows,
    })
}

pub fn cmd_relocations(args: &[String], json_out: bool) -> ExitCode {
    let (path, _) = match friction::resolve_program_path(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("usage: ghidrust relocations <path> [--limit N] [--json]\nerror: {e}");
            return ExitCode::from(2);
        }
    };
    let limit = opt(args, "limit")
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    match load_path(&path) {
        Ok(prog) => {
            let v = build_relocations_json(&prog, limit);
            if json_out {
                println!("{}", serde_json::to_string_pretty(&v).unwrap());
            } else {
                println!("relocations: {}", v["count"]);
                for r in v["relocations"].as_array().into_iter().flatten() {
                    println!(
                        "{} {:<14} {}",
                        r["va"].as_str().unwrap_or(""),
                        r["kind"].as_str().unwrap_or(""),
                        r["detail"].as_str().unwrap_or(""),
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

// ---------------------------------------------------------------------------
// 6. Function CFG / Graph
// ---------------------------------------------------------------------------

pub fn build_cfg_json(prog: &mut Program, va: Option<u64>, count: usize) -> Result<Value, String> {
    let (entry, resolve_meta) = friction::resolve_and_entry(prog, va)?;
    let d = ghidrust_decomp::decompile_at(prog, entry, count.clamp(8, 2048))
        .map_err(|e| e.to_string())?;
    let blocks: Vec<Value> = d
        .blocks
        .iter()
        .map(|b| {
            json!({
                "id": b.id,
                "start": format!("{:#x}", b.start),
                "end": format!("{:#x}", b.end),
                "insn_count": b.instructions.len(),
                "is_return": b.is_return,
                "is_branch": b.is_branch,
                "successors": b.successors,
                "instructions": b.instructions.iter().map(|i| json!({
                    "va": format!("{:#x}", i.address),
                    "mnemonic": i.mnemonic,
                    "operands": i.operands,
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    let edges: Vec<Value> = d
        .edges
        .iter()
        .map(|e| {
            json!({
                "from": e.from,
                "to": e.to,
                "kind": e.kind,
            })
        })
        .collect();
    Ok(json!({
        "name": d.name,
        "entry": format!("{:#x}", d.entry),
        "resolve": resolve_meta,
        "block_count": blocks.len(),
        "edge_count": edges.len(),
        "insn_count": d.insn_count,
        "blocks": blocks,
        "edges": edges,
    }))
}

pub fn cmd_cfg(args: &[String], json_out: bool) -> ExitCode {
    let (path, _) = match friction::resolve_program_path(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("usage: ghidrust cfg <path> [--va HEX] [--count N] [--json]\nerror: {e}");
            return ExitCode::from(2);
        }
    };
    let va = opt(args, "va")
        .or_else(|| opt(args, "addr"))
        .and_then(|s| parse_u64(&s).ok());
    let count = opt(args, "count")
        .and_then(|s| s.parse().ok())
        .unwrap_or(256);
    let mut prog = match load_path(&path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    match build_cfg_json(&mut prog, va, count) {
        Ok(v) => {
            if json_out {
                println!("{}", serde_json::to_string_pretty(&v).unwrap());
            } else {
                println!(
                    "CFG {} @ {} - {} blocks, {} edges, {} insns",
                    v["name"].as_str().unwrap_or(""),
                    v["entry"].as_str().unwrap_or(""),
                    v["block_count"],
                    v["edge_count"],
                    v["insn_count"],
                );
                for b in v["blocks"].as_array().into_iter().flatten() {
                    println!(
                        "  B{}: {}..{} ({} insns) -> {:?}",
                        b["id"],
                        b["start"].as_str().unwrap_or(""),
                        b["end"].as_str().unwrap_or(""),
                        b["insn_count"],
                        b["successors"],
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

// ---------------------------------------------------------------------------
// 7. Memory / Text / Strings / Crypto Search
// ---------------------------------------------------------------------------

fn parse_hex_wildcard_pattern(input: &str) -> Result<Vec<Option<u8>>, String> {
    let tokens: Vec<&str> = input.split_whitespace().collect();
    if tokens.is_empty() {
        return Err("empty hex pattern".into());
    }
    let mut pat = Vec::with_capacity(tokens.len());
    for tok in tokens {
        if tok == "?" || tok == "??" || tok == "*" {
            pat.push(None);
        } else {
            let t = tok.trim_start_matches("0x").trim_start_matches("0X");
            if t.len() == 2 {
                let b = u8::from_str_radix(t, 16)
                    .map_err(|_| format!("invalid hex byte '{tok}'"))?;
                pat.push(Some(b));
            } else if t.len() % 2 == 0 && !t.is_empty() {
                for i in (0..t.len()).step_by(2) {
                    let b = u8::from_str_radix(&t[i..i + 2], 16)
                        .map_err(|_| format!("invalid hex sequence '{tok}'"))?;
                    pat.push(Some(b));
                }
            } else {
                return Err(format!("invalid hex token '{tok}'"));
            }
        }
    }
    Ok(pat)
}

pub fn build_search_json(
    prog: &Program,
    mode: &str,
    hex: Option<&str>,
    text: Option<&str>,
    case_sensitive: bool,
    limit: usize,
) -> Result<Value, String> {
    let limit = limit.clamp(1, 5000);
    let effective_mode = if !mode.is_empty() {
        mode
    } else if hex.is_some() {
        "hex"
    } else if text.is_some() {
        "text"
    } else {
        "strings"
    };

    match effective_mode {
        "hex" => {
            let pat_str = hex.ok_or_else(|| "hex pattern required (e.g. \"48 89 ??\")".to_string())?;
            let pat = parse_hex_wildcard_pattern(pat_str)?;
            let mut hits = Vec::new();
            for blk in &prog.blocks {
                if blk.bytes.len() < pat.len() {
                    continue;
                }
                for off in 0..=(blk.bytes.len() - pat.len()) {
                    let mut ok = true;
                    for (j, want) in pat.iter().enumerate() {
                        if let Some(b) = want {
                            if blk.bytes[off + j] != *b {
                                ok = false;
                                break;
                            }
                        }
                    }
                    if ok {
                        let va = blk.va + off as u64;
                        hits.push(json!({
                            "va": format!("{va:#x}"),
                            "block": blk.name,
                            "offset": off,
                        }));
                        if hits.len() >= limit {
                            break;
                        }
                    }
                }
                if hits.len() >= limit {
                    break;
                }
            }
            Ok(json!({
                "mode": "hex",
                "pattern": pat_str,
                "count": hits.len(),
                "hits": hits,
            }))
        }
        "text" => {
            let query = text.ok_or_else(|| "text query required".to_string())?;
            if query.is_empty() {
                return Err("empty text query".into());
            }
            let needle = if case_sensitive {
                query.to_string()
            } else {
                query.to_ascii_lowercase()
            };
            let mut hits = Vec::new();
            for s in scan_ascii_strings(prog, 2)
                .into_iter()
                .chain(scan_utf16le_strings(prog, 2))
            {
                let hay = if case_sensitive {
                    s.value.clone()
                } else {
                    s.value.to_ascii_lowercase()
                };
                if hay.contains(&needle) {
                    hits.push(json!({
                        "va": format!("{:#x}", s.va),
                        "encoding": s.encoding,
                        "value": s.value,
                    }));
                    if hits.len() >= limit {
                        break;
                    }
                }
            }
            Ok(json!({
                "mode": "text",
                "query": query,
                "count": hits.len(),
                "hits": hits,
            }))
        }
        "strings" => {
            let mut all = scan_ascii_strings(prog, 4);
            all.extend(scan_utf16le_strings(prog, 4));
            if let Some(q) = text {
                let ql = if case_sensitive {
                    q.to_string()
                } else {
                    q.to_ascii_lowercase()
                };
                all.retain(|s| {
                    let h = if case_sensitive {
                        s.value.clone()
                    } else {
                        s.value.to_ascii_lowercase()
                    };
                    h.contains(&ql)
                });
            }
            let total = all.len();
            let hits: Vec<Value> = all
                .into_iter()
                .take(limit)
                .map(|s| {
                    json!({
                        "va": format!("{:#x}", s.va),
                        "encoding": s.encoding,
                        "value": s.value,
                    })
                })
                .collect();
            Ok(json!({
                "mode": "strings",
                "total": total,
                "count": hits.len(),
                "hits": hits,
            }))
        }
        "crypto" | "crypt_constants" => {
            let found = scan_crypt_constants(prog);
            let total = found.len();
            let hits: Vec<Value> = found
                .into_iter()
                .take(limit)
                .map(|h| serde_json::to_value(h).unwrap())
                .collect();
            Ok(json!({
                "mode": "crypto",
                "total": total,
                "count": hits.len(),
                "hits": hits,
            }))
        }
        "recovered_strings" | "recovered-strings" => {
            let found = recover_obfuscated_strings(prog, &RecoverStringsOpts::default());
            let total = found.len();
            let hits: Vec<Value> = found
                .into_iter()
                .take(limit)
                .map(|h| serde_json::to_value(h).unwrap())
                .collect();
            Ok(json!({
                "mode": "recovered_strings",
                "total": total,
                "count": hits.len(),
                "hits": hits,
            }))
        }
        other => Err(format!(
            "unknown search mode '{other}' (expected hex|text|strings|crypto|recovered_strings)"
        )),
    }
}

pub fn cmd_search(args: &[String], json_out: bool) -> ExitCode {
    let (path, _) = match friction::resolve_program_path(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!(
                "usage: ghidrust search <path> [--hex \"48 89 ??\" | --text Q | --strings | --crypto | --recovered-strings] [--case-sensitive] [--limit N] [--json]\nerror: {e}"
            );
            return ExitCode::from(2);
        }
    };
    let hex = opt(args, "hex");
    let text = opt(args, "text");
    let mode = if let Some(m) = opt(args, "mode") {
        m
    } else if hex.is_some() {
        "hex".into()
    } else if flag(args, "crypto") {
        "crypto".into()
    } else if flag(args, "recovered-strings") || flag(args, "recovered_strings") {
        "recovered_strings".into()
    } else if flag(args, "strings") {
        "strings".into()
    } else if text.is_some() {
        "text".into()
    } else {
        "strings".into()
    };
    let case_sensitive = flag(args, "case-sensitive") || flag(args, "case_sensitive");
    let limit = opt(args, "limit")
        .and_then(|s| s.parse().ok())
        .unwrap_or(200);
    let prog = match load_path(&path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    match build_search_json(&prog, &mode, hex.as_deref(), text.as_deref(), case_sensitive, limit) {
        Ok(v) => {
            if json_out {
                println!("{}", serde_json::to_string_pretty(&v).unwrap());
            } else {
                println!(
                    "search ({}): {} hit(s)",
                    v["mode"].as_str().unwrap_or(""),
                    v["count"]
                );
                for h in v["hits"].as_array().into_iter().flatten().take(40) {
                    println!("  {h}");
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

// ---------------------------------------------------------------------------
// 8. GPU Info Probe
// ---------------------------------------------------------------------------

pub fn cmd_gpu_info(json_out: bool) -> ExitCode {
    let info = ghidrust_decomp::probe_gpu_backend();
    if json_out {
        println!("{}", serde_json::to_string_pretty(&info).unwrap());
    } else {
        println!("{}", info.summary);
        println!("Backend: {} ({}, {})", info.backend, info.adapter, info.api);
        if let Some(reason) = &info.fallback_reason {
            println!("Fallback reason: {reason}");
        }
    }
    ExitCode::SUCCESS
}

// ---------------------------------------------------------------------------
// 9. Project Annotations (rename, comment, bookmark) + MCP project tools
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BookmarkRec {
    va: u64,
    note: String,
}

fn bookmarks_path(proj: &Project, file_id: &str) -> PathBuf {
    proj.results_dir().join(file_id).join("bookmarks.json")
}

fn load_bookmarks(proj: &Project, file_id: &str) -> Vec<BookmarkRec> {
    let p = bookmarks_path(proj, file_id);
    std::fs::read_to_string(&p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_bookmarks(proj: &Project, file_id: &str, items: &[BookmarkRec]) -> Result<(), String> {
    let p = bookmarks_path(proj, file_id);
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let text = serde_json::to_string_pretty(items).map_err(|e| e.to_string())?;
    std::fs::write(&p, text).map_err(|e| e.to_string())
}

fn parse_comment_kind(s: &str) -> CommentKind {
    match s.to_ascii_lowercase().as_str() {
        "pre" => CommentKind::Pre,
        "post" => CommentKind::Post,
        "plate" => CommentKind::Plate,
        "repeatable" => CommentKind::Repeatable,
        _ => CommentKind::Eol,
    }
}

fn ensure_saved_analysis(proj: &Project, file_id: &str) -> Result<SavedAnalysis, String> {
    if let Some(saved) = proj
        .load_saved_analysis(file_id)
        .map_err(|e| e.to_string())?
    {
        return Ok(saved);
    }
    let entry = proj
        .list_files()
        .into_iter()
        .find(|f| f.id == file_id)
        .ok_or_else(|| format!("file_id not found: {file_id}"))?;
    let prog = proj.load_program(&entry).map_err(|e| e.to_string())?;
    let entry_va = prog.entry.unwrap_or(prog.image_base);
    let listing = disassemble_range(&prog, entry_va, 64).unwrap_or_default();
    Ok(SavedAnalysis {
        program_name: prog.name,
        format: prog.format,
        image_base: prog.image_base,
        entry: prog.entry,
        analysis: prog.analysis,
        rtti: prog.rtti,
        listing,
        saved_analyzers: Vec::new(),
        edits: prog.edits,
    })
}

pub fn project_annotate_op(
    project_dir: &Path,
    file_id: Option<&str>,
    action: &str,
    va: Option<u64>,
    text: Option<&str>,
    comment_kind: &str,
) -> Result<Value, String> {
    let proj = Project::open(project_dir).map_err(|e| e.to_string())?;
    let fid = match file_id {
        Some(id) => id.to_string(),
        None => proj
            .active_file()
            .map(|f| f.id.clone())
            .ok_or_else(|| "no active file in project (pass file_id)".to_string())?,
    };
    let mut saved = ensure_saved_analysis(&proj, &fid)?;
    let mut bookmarks = load_bookmarks(&proj, &fid);

    match action {
        "rename" => {
            let va = va.ok_or_else(|| "va required for rename".to_string())?;
            let new_name = text.ok_or_else(|| "text/name required for rename".to_string())?;
            saved.edits.set_rename(va, new_name);
            proj.save_analysis(&fid, &saved).map_err(|e| e.to_string())?;
            Ok(json!({
                "ok": true,
                "action": "rename",
                "file_id": fid,
                "va": format!("{va:#x}"),
                "name": new_name,
            }))
        }
        "comment" => {
            let va = va.ok_or_else(|| "va required for comment".to_string())?;
            let body = text.ok_or_else(|| "text required for comment".to_string())?;
            let kind = parse_comment_kind(comment_kind);
            saved.edits.set_comment(va, kind, body);
            proj.save_analysis(&fid, &saved).map_err(|e| e.to_string())?;
            Ok(json!({
                "ok": true,
                "action": "comment",
                "file_id": fid,
                "va": format!("{va:#x}"),
                "kind": kind.label(),
                "text": body,
            }))
        }
        "bookmark" => {
            let va = va.ok_or_else(|| "va required for bookmark".to_string())?;
            let note = text.unwrap_or("").to_string();
            bookmarks.retain(|b| b.va != va);
            if !note.is_empty() {
                bookmarks.push(BookmarkRec { va, note: note.clone() });
            }
            bookmarks.sort_by_key(|b| b.va);
            save_bookmarks(&proj, &fid, &bookmarks)?;
            Ok(json!({
                "ok": true,
                "action": "bookmark",
                "file_id": fid,
                "va": format!("{va:#x}"),
                "note": note,
                "bookmark_count": bookmarks.len(),
            }))
        }
        "list" => {
            let renames: Vec<Value> = saved
                .edits
                .renames
                .iter()
                .map(|(va, name)| json!({"va": format!("{va:#x}"), "name": name}))
                .collect();
            let comments: Vec<Value> = saved
                .edits
                .comments
                .iter()
                .map(|((va, kind), body)| {
                    json!({"va": format!("{va:#x}"), "kind": kind.label(), "text": body})
                })
                .collect();
            let bms: Vec<Value> = bookmarks
                .iter()
                .map(|b| json!({"va": format!("{:#x}", b.va), "note": b.note}))
                .collect();
            Ok(json!({
                "file_id": fid,
                "renames": renames,
                "comments": comments,
                "bookmarks": bms,
            }))
        }
        other => Err(format!(
            "unknown annotation action '{other}' (expected list|rename|comment|bookmark)"
        )),
    }
}

pub fn cmd_project_annotate(args: &[String], json_out: bool) -> ExitCode {
    let Some(dir) = args.first() else {
        eprintln!(
            "usage: ghidrust project annotate <dir> [--file ID] [--list | --rename VA=NAME | --comment VA=TEXT [--kind eol|pre|post|plate|repeatable] | --bookmark VA=NOTE] [--json]"
        );
        return ExitCode::from(2);
    };
    let file_id = opt(args, "file").or_else(|| opt(args, "file-id"));
    let kind = opt(args, "kind").unwrap_or_else(|| "eol".into());

    let (action, va, text) = if let Some(pair) = opt(args, "rename") {
        let Some((v, n)) = pair.split_once('=') else {
            eprintln!("error: --rename expects VA=NAME");
            return ExitCode::from(2);
        };
        let Ok(va) = parse_u64(v) else {
            eprintln!("error: invalid VA '{v}'");
            return ExitCode::from(2);
        };
        ("rename", Some(va), Some(n.to_string()))
    } else if let Some(pair) = opt(args, "comment") {
        let Some((v, t)) = pair.split_once('=') else {
            eprintln!("error: --comment expects VA=TEXT");
            return ExitCode::from(2);
        };
        let Ok(va) = parse_u64(v) else {
            eprintln!("error: invalid VA '{v}'");
            return ExitCode::from(2);
        };
        ("comment", Some(va), Some(t.to_string()))
    } else if let Some(pair) = opt(args, "bookmark") {
        let Some((v, t)) = pair.split_once('=') else {
            eprintln!("error: --bookmark expects VA=NOTE");
            return ExitCode::from(2);
        };
        let Ok(va) = parse_u64(v) else {
            eprintln!("error: invalid VA '{v}'");
            return ExitCode::from(2);
        };
        ("bookmark", Some(va), Some(t.to_string()))
    } else {
        ("list", None, None)
    };

    match project_annotate_op(
        Path::new(dir),
        file_id.as_deref(),
        action,
        va,
        text.as_deref(),
        &kind,
    ) {
        Ok(v) => {
            if json_out {
                println!("{}", serde_json::to_string_pretty(&v).unwrap());
            } else {
                println!("{v}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

// ---------------------------------------------------------------------------
// 10. MCP Dispatch for new RE + GPU Info + Project tools
// ---------------------------------------------------------------------------

pub fn mcp_re_tool(tool: &str, args: &Value) -> Option<Result<String, String>> {
    match tool {
        "binary_info" => Some((|| {
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let prog = load_path(path).map_err(|e| e.to_string())?;
            let v = build_binary_info_json(&prog, Some(path));
            Ok(serde_json::to_string_pretty(&v).unwrap())
        })()),
        "list_sections" => Some((|| {
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let prog = load_path(path).map_err(|e| e.to_string())?;
            let v = build_sections_json(&prog);
            Ok(serde_json::to_string_pretty(&v).unwrap())
        })()),
        "list_functions" => Some((|| {
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let filter = args.get("filter").and_then(|v| v.as_str());
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(500) as usize;
            let mut prog = load_path(path).map_err(|e| e.to_string())?;
            let v = build_functions_json(&mut prog, filter, limit)?;
            Ok(serde_json::to_string_pretty(&v).unwrap())
        })()),
        "list_symbols" => Some((|| {
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let filter = args.get("filter").and_then(|v| v.as_str());
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(500) as usize;
            let mut prog = load_path(path).map_err(|e| e.to_string())?;
            let v = build_symbols_json(&mut prog, filter, limit)?;
            Ok(serde_json::to_string_pretty(&v).unwrap())
        })()),
        "list_exports" => Some((|| {
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let filter = args.get("filter").and_then(|v| v.as_str());
            let prog = load_path(path).map_err(|e| e.to_string())?;
            let v = build_exports_json(&prog, filter);
            Ok(serde_json::to_string_pretty(&v).unwrap())
        })()),
        "binary_entropy" => Some((|| {
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let window = args.get("window").and_then(|v| v.as_u64()).unwrap_or(256) as usize;
            let prog = load_path(path).map_err(|e| e.to_string())?;
            let v = build_entropy_json(&prog, window);
            Ok(serde_json::to_string_pretty(&v).unwrap())
        })()),
        "list_relocations" => Some((|| {
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(500) as usize;
            let prog = load_path(path).map_err(|e| e.to_string())?;
            let v = build_relocations_json(&prog, limit);
            Ok(serde_json::to_string_pretty(&v).unwrap())
        })()),
        "function_cfg" => Some((|| {
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let va = match args
                .get("va")
                .or_else(|| args.get("addr"))
                .and_then(|v| v.as_str())
            {
                Some(s) => Some(parse_u64(s)?),
                None => None,
            };
            let count = args.get("count").and_then(|v| v.as_u64()).unwrap_or(256) as usize;
            let mut prog = load_path(path).map_err(|e| e.to_string())?;
            let v = build_cfg_json(&mut prog, va, count)?;
            Ok(serde_json::to_string_pretty(&v).unwrap())
        })()),
        "search_memory" => Some((|| {
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let mode = args.get("mode").and_then(|v| v.as_str()).unwrap_or("");
            let hex = args.get("hex").and_then(|v| v.as_str());
            let text = args
                .get("text")
                .or_else(|| args.get("query"))
                .and_then(|v| v.as_str());
            let case_sensitive = args
                .get("case_sensitive")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(200) as usize;
            let prog = load_path(path).map_err(|e| e.to_string())?;
            let v = build_search_json(&prog, mode, hex, text, case_sensitive, limit)?;
            Ok(serde_json::to_string_pretty(&v).unwrap())
        })()),
        "gpu_info" => Some({
            let info = ghidrust_decomp::probe_gpu_backend();
            Ok(serde_json::to_string_pretty(&info).unwrap())
        }),
        "project_create" => Some((|| {
            let dir = args
                .get("dir")
                .or_else(|| args.get("project"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing arguments.dir".to_string())?;
            let name = args
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .unwrap_or_else(|| {
                    Path::new(dir)
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "GhidrustProject".into())
                });
            let p = Project::create(dir, name).map_err(|e| e.to_string())?;
            Ok(serde_json::to_string_pretty(&p.meta).unwrap())
        })()),
        "project_list" => Some((|| {
            let dir = args
                .get("dir")
                .or_else(|| args.get("project"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing arguments.dir".to_string())?;
            let p = Project::open(dir).map_err(|e| e.to_string())?;
            Ok(serde_json::to_string_pretty(&p.meta).unwrap())
        })()),
        "project_import" => Some((|| {
            let dir = args
                .get("dir")
                .or_else(|| args.get("project"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing arguments.dir".to_string())?;
            let binary = args
                .get("path")
                .or_else(|| args.get("binary"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let mut p = Project::open(dir).map_err(|e| e.to_string())?;
            let entry = p.import_file(binary).map_err(|e| e.to_string())?;
            Ok(serde_json::to_string_pretty(&entry).unwrap())
        })()),
        "project_analyze" => Some((|| {
            let dir = args
                .get("dir")
                .or_else(|| args.get("project"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing arguments.dir".to_string())?;
            let file_id = args.get("file_id").and_then(|v| v.as_str());
            let use_gpu = args.get("gpu").and_then(|v| v.as_bool()).unwrap_or(false);
            let names_owned: Vec<String> = args
                .get("analyzers")
                .and_then(|a| a.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let name_refs: Vec<&str> = names_owned.iter().map(String::as_str).collect();
            let p = Project::open(dir).map_err(|e| e.to_string())?;
            let entry = match file_id {
                Some(id) => p
                    .list_files()
                    .into_iter()
                    .find(|f| f.id == id)
                    .ok_or_else(|| format!("file_id not found: {id}"))?,
                None => p
                    .active_file()
                    .ok_or_else(|| "no active file in project".to_string())?,
            };
            let (mut prog, mut saved) = p
                .load_program_with_results(&entry)
                .map_err(|e| e.to_string())?;
            let report = run_analyzers_opts(&mut prog, &name_refs, use_gpu)
                .map_err(|e| e.to_string())?;
            let entry_va = prog.entry.unwrap_or(prog.image_base);
            let listing = disassemble_range(&prog, entry_va, 128).unwrap_or_default();
            let new_saved = SavedAnalysis {
                program_name: prog.name.clone(),
                format: prog.format.clone(),
                image_base: prog.image_base,
                entry: prog.entry,
                analysis: prog.analysis.clone(),
                rtti: prog.rtti.clone(),
                listing,
                saved_analyzers: report.results.iter().map(|r| r.name.clone()).collect(),
                edits: saved.take().map(|s| s.edits).unwrap_or_default(),
            };
            p.save_analysis(&entry.id, &new_saved)
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_string_pretty(&json!({
                "file_id": entry.id,
                "program": prog.name,
                "counts": {
                    "functions": prog.analysis.functions.len(),
                    "imports": prog.imports.len(),
                    "symbols": prog.analysis.symbols.len(),
                    "xrefs": prog.analysis.references.len(),
                },
                "results": report.results,
            }))
            .unwrap())
        })()),
        "project_annotate" => Some((|| {
            let dir = args
                .get("dir")
                .or_else(|| args.get("project"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing arguments.dir".to_string())?;
            let file_id = args.get("file_id").and_then(|v| v.as_str());
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("list");
            let va = match args
                .get("va")
                .or_else(|| args.get("addr"))
                .and_then(|v| v.as_str())
            {
                Some(s) => Some(parse_u64(s)?),
                None => None,
            };
            let text = args
                .get("text")
                .or_else(|| args.get("name"))
                .or_else(|| args.get("note"))
                .and_then(|v| v.as_str());
            let kind = args.get("kind").and_then(|v| v.as_str()).unwrap_or("eol");
            let v = project_annotate_op(Path::new(dir), file_id, action, va, text, kind)?;
            Ok(serde_json::to_string_pretty(&v).unwrap())
        })()),
        _ => None,
    }
}
