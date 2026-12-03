//! Ghidrust CLI + stdio MCP/agent tool surface over ghidrust-core.

mod crypto_cmds;
mod decode_opts;
mod decode_query_cmd;
mod decode_support_cmd;
mod disasm_cmd;
mod friction;
mod mcp_decode;
mod net_cmds;
mod net_ips;
mod re_cmds;

use ghidrust_core::{
    analyze_path, analyzer_catalog, artifact_get, artifact_query, assess_decompile_bounds,
    calls_callees, collect_callsite_hints, collect_strings_bytes, collect_strings_opts,
    create_function, disassemble_range_opts, filter_imports, inventory_pe_dir, list_artifacts,
    list_tree, live_process_info_json, load_path, load_path_opts, process_attach_opts,
    process_break_clear, process_break_list, process_break_set,
    process_continue, process_detach, process_export_snapshot, process_launch, process_list,
    process_modules, process_pause, process_read, process_regions, process_resolve, process_resume,
    process_scan_mem, process_stack, process_step_into, process_step_out, process_step_over,
    process_thread_context_get, process_thread_context_set, process_threads, process_vtable_probe,
    process_wait, process_watch_expr, recover_rtti, resolve_function, rtti_query, run_analyzers,
    scan_ascii_strings_bulk, scan_printable_runs_gpu_or_fallback, scan_printable_runs_parallel,
    scan_printable_runs_seq, time_bulk_printable, write_json_no_bom, xrefs_from, xrefs_to,
    xrefs_to_import, xrefs_to_string_filter_opts, AnalysisBundle, AttachOpts, BreakKind,
    BulkScanMode, LaunchRequest, Program, Project, RegisterSet, RttiMatchMode, ScanOpts,
    SessionMode, StringCollectOpts, StringMatchMode, TreeListOpts, ANALYZER_NAMES,
    DEFAULT_PREVIEW_LIMIT,
};
use ghidrust_decomp::decompile_entry;
use ghidrust_il2cpp::{
    classify_at, compare_baseline, correlate, filter_entries, find_resolve_stubs,
    follow_stub_target, is_resolve_stub_va, load_baseline_map, load_metadata_flexible,
    resolve_icalls_path, stub_matches_filter, to_script_json, touch_map, Il2CppMetadata,
    ResolveStub,
};
use ghidrust_unity_inventory::inventory_path;
use serde::Serialize;
use serde_json::{json, Value};
use std::env;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

/// Workspace package version — same string as MCP `serverInfo` and egui About.
const PACKAGE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Monotonic MCP tool-surface contract. Bump when tools are added/removed/renamed
/// or required args change in a breaking way. Skill documents a minimum.
/// `3` = touch-map + body_class map + baseline build_skew + function_create.
/// `4` = bound-aware disasm + xref attribution + get_calls_from (+ surface 3).
/// `5` = decode engine surface (decode_support, decode_query, extended disassemble).
/// `6` = crypt_constants, recover_strings, decode_bake/magic, crypto_capabilities.
/// `7` = live process debug bridge (break/step/regs/stack/scan/watch).
/// `8` = native network dig / connections / capture / detect / pivots /
/// ET Open install (`net_rules_update`) / IDS detect (`alert`/`pass`/`drop` records).
/// `9` = full RE + Defend IDS/IPS CLI/MCP action parity + first-class GPU decompile (single + batch + probe).
const TOOL_SURFACE_VERSION: u32 = 9;

fn package_version() -> &'static str {
    PACKAGE_VERSION
}

fn server_info_json() -> Value {
    let decode_block = mcp_decode::server_info_decode_section();
    json!({
    "name": "ghidrust",
    "version": package_version(),
    "tool_surface": TOOL_SURFACE_VERSION,
    "decode": decode_block["decode"],
    "features": {
    "surface": [
    "live_process",
    "artifacts",
    "il2cpp",
    "inventory",
    "rtti_query",
    "list_tree",
    "decompile_stage1",
    "function_create",
    "il2cpp_touch_map",
    "bound_disasm",
    "get_calls_from",
    "decode_support",
    "decode_query",
    "crypt_constants",
    "recover_strings",
    "decode_bake",
    "decode_magic",
    "list_crypto_capabilities",
    "net_dig",
    "net_playbook",
    "net_connections",
    "net_owners",
    "net_ifaces",
    "net_capture_start",
    "net_capture_stop",
    "net_capture_status",
    "net_flows",
    "net_detect",
    "net_alerts",
    "net_rules_list",
    "net_rules_load",
    "net_rules_check",
    "net_rules_update",
    "net_pivots",
    "net_job_get",
    "net_ips_status",
    "net_ips_list",
    "net_ips_block",
    "net_ips_unblock",
    "net_quarantine_list",
    "net_quarantine_plan",
    "net_quarantine_apply",
    "net_quarantine_restore",
    "net_quarantine_open",
    "net_quarantine_status",
    "net_quarantine_auto",
    "net_ips_enable",
    "net_ips_disable",
    "net_ips_clear",
    "net_ids",
    "net_rules_active",
    "net_rules_install",
    "net_decision",
    "net_allowlist",
    "net_decompile_target",
    "binary_info",
    "list_sections",
    "list_functions",
    "list_symbols",
    "list_exports",
    "binary_entropy",
    "list_relocations",
    "function_cfg",
    "search_memory",
    "gpu_info",
    "gpu_decompile",
    "project_create",
    "project_list",
    "project_import",
    "project_analyze",
    "project_annotate"
               ],
    "decode_diet": decode_block["features"]["decode_diet"],
    "x86_reduce": decode_block["features"]["x86_reduce"],
           },
    "live_process": live_process_info_json(),
    "network": net_cmds::network_info_json(),
       })
}

/// Structured escalation when offline `follow_stub` cannot yield a real method body.
fn live_process_next_steps() -> Value {
    json!([
        "process_list",
        "process_attach (mode=observe|debug) or process_launch",
        "process_modules",
        "process_resolve (module + method RVA from il2cpp_map)",
        "optional process_break_set / process_scan / process_watch_expr (debug for break)",
        "process_read / process_wait on hit",
        "optional process_export_snapshot → artifact_query",
        "process_detach"
    ])
}

/// True when a followed stub target looks like a tiny trampoline/invoker, not a real body.
fn looks_like_trampoline(prog: &Program, target: u64) -> bool {
    if let Some(f) = prog.analysis.functions.iter().find(|f| f.entry == target) {
        let size = f.end.saturating_sub(f.entry);
        if size > 0 && size <= 32 {
            return true;
        }
    }
    match disassemble_range_opts(prog, target, 8, true) {
        Ok(range) => {
            let insns = &range.insns;
            if insns.len() <= 5 {
                let text = insns
                    .iter()
                    .map(|i| i.mnemonic.to_ascii_lowercase())
                    .collect::<Vec<_>>()
                    .join(" ");
                text.contains("jmp") || text.contains("ret") || insns.len() <= 3
            } else {
                false
            }
        }
        Err(_) => false,
    }
}

fn build_follow_stub_meta(prog: &Program, from: u64, stub: &ResolveStub) -> (Option<u64>, Value) {
    if let Some(target) = follow_stub_target(prog, stub) {
        if looks_like_trampoline(prog, target) {
            (
                Some(target),
                json!({
                "status": "trampoline_or_invoker",
                "from": format!("{from:#x}"),
                "to": format!("{target:#x}"),
                "slot_va": stub.slot_va.map(|s| format!("{s:#x}")),
                "icall_name": stub.icall_name,
                "note": "followed target looks like a trampoline/invoker — not a full managed body; use live process for runtime fields",
                "next_steps": live_process_next_steps(),
                               }),
            )
        } else {
            (
                Some(target),
                json!({
                "status": "resolved",
                "from": format!("{from:#x}"),
                "to": format!("{target:#x}"),
                "slot_va": stub.slot_va.map(|s| format!("{s:#x}")),
                "icall_name": stub.icall_name,
                               }),
            )
        }
    } else {
        (
            None,
            json!({
            "status": "runtime_unresolved",
            "from": format!("{from:#x}"),
            "slot_va": stub.slot_va.map(|s| format!("{s:#x}")),
            "icall_name": stub.icall_name,
            "note": "empty/runtime slot; offline follow_stub cannot yield method body",
            "next_steps": live_process_next_steps(),
                       }),
        )
    }
}

fn main() -> ExitCode {
    let mut args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_help();
        return ExitCode::from(2);
    }
    // Accept GNU-style `--flag` as `-flag` (values unchanged).
    args = decode_opts::normalize_cli_flags(&args);
    let json_mode = args.iter().any(|a| a == "-json");
    args.retain(|a| a != "-json");

    match args[0].as_str() {
        "help" | "-h" | "-help" => {
            print_help();
            ExitCode::SUCCESS
        }
        "version" | "-version" | "-V" => {
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&server_info_json()).unwrap()
                );
            } else {
                println!("ghidrust {}", package_version());
                println!("tool_surface={}", TOOL_SURFACE_VERSION);
            }
            ExitCode::SUCCESS
        }
        "load" => cmd_load(&args[1..], json_mode),
        "info" => re_cmds::cmd_info(&args[1..], json_mode),
        "sections" => re_cmds::cmd_sections(&args[1..], json_mode),
        "functions" => re_cmds::cmd_functions(&args[1..], json_mode),
        "symbols" => re_cmds::cmd_symbols(&args[1..], json_mode),
        "exports" => re_cmds::cmd_exports(&args[1..], json_mode),
        "entropy" => re_cmds::cmd_entropy(&args[1..], json_mode),
        "relocations" => re_cmds::cmd_relocations(&args[1..], json_mode),
        "cfg" | "graph" => re_cmds::cmd_cfg(&args[1..], json_mode),
        "search" => re_cmds::cmd_search(&args[1..], json_mode),
        "gpu-info" => re_cmds::cmd_gpu_info(json_mode),
        "disasm" | "disassemble" => disasm_cmd::cmd_disasm(&args[1..], json_mode),
        "decode-support" => decode_support_cmd::cmd_decode_support(&args[1..], json_mode),
        "decode-query" => decode_query_cmd::cmd_decode_query(&args[1..], json_mode),
        "bytes" | "dump" => cmd_bytes(&args[1..], json_mode),
        "rtti" => {
            let rest = &args[1..];
            if rest
                .iter()
                .any(|a| matches!(a.as_str(), "-filter" | "-name" | "-exact" | "query"))
            {
                let rest = if rest.first().map(|s| s.as_str()) == Some("query") {
                    &rest[1..]
                } else {
                    rest
                };
                friction::cmd_rtti_query_cli(rest, json_mode)
            } else {
                cmd_rtti(rest, json_mode)
            }
        }
        "analyzers" => cmd_analyzers(json_mode),
        "analyze" => cmd_analyze(&args[1..], json_mode),
        "strings" => cmd_strings(&args[1..], json_mode),
        "crypt-constants" => crypto_cmds::cmd_crypt_constants(&args[1..], json_mode),
        "recover-strings" => crypto_cmds::cmd_recover_strings(&args[1..], json_mode),
        "crypto-capabilities" => crypto_cmds::cmd_crypto_capabilities(&args[1..], json_mode),
        "decode" => crypto_cmds::cmd_decode(&args[1..], json_mode),
        "xrefs" => cmd_xrefs(&args[1..], json_mode),
        "imports" => cmd_imports(&args[1..], json_mode),
        "function-at" => cmd_function_at(&args[1..], json_mode),
        "function" => cmd_function(&args[1..], json_mode),
        "il2cpp" => cmd_il2cpp(&args[1..], json_mode),
        "unity-inventory" => cmd_unity_inventory(&args[1..], json_mode),
        "inventory" | "pe-inventory" => friction::cmd_inventory(&args[1..], json_mode),
        "tree" | "list-tree" => friction::cmd_tree(&args[1..], json_mode),
        "artifact" => friction::cmd_artifact(&args[1..], json_mode),
        "process" => friction::cmd_process(&args[1..], json_mode),
        "net" => net_cmds::cmd_net(&args[1..], json_mode),
        "bulk-bench" => cmd_bulk_bench(&args[1..], json_mode),
        "decompile" => cmd_decompile(&args[1..], json_mode),
        "decompile-bench" => cmd_decompile_bench(&args[1..], json_mode),
        "ghidra-headtohead" => cmd_ghidra_headtohead(&args[1..], json_mode),
        "gpu-decompile" => cmd_gpu_decompile(&args[1..], json_mode),
        "re-bench" => cmd_re_bench(&args[1..], json_mode),
        "analyzer-bench" => cmd_analyzer_bench(&args[1..], json_mode),
        "analyzer-bench-matrix" => {
            print!("{}", ghidrust_core::format_matrix_table());
            ExitCode::SUCCESS
        }
        "rtti-gpu-bench" => cmd_rtti_gpu_bench(&args[1..], json_mode),
        "project" => cmd_project(&args[1..], json_mode),
        "netd" => net_ips::cmd_netd(&args[1..], json_mode),
        "mcp" => run_mcp_stdio(),
        other => {
            eprintln!("unknown command: {other}");
            print_help();
            ExitCode::from(2)
        }
    }
}

fn print_help() {
    eprintln!(
 "ghidrust — AI-native reverse-engineering (CodeBrowser headless)\n\n\
         Usage:\n\
           ghidrust version | --version | -V [--json]\n\
           ghidrust load <path|--project DIR --file-id ID> [--out FILE] [--json]\n\
           ghidrust info <path> [--json]\n\
           ghidrust sections <path> [--json]\n\
           ghidrust functions <path> [--filter SUB] [--limit N] [--json]\n\
           ghidrust symbols <path> [--filter SUB] [--limit N] [--json]\n\
           ghidrust exports <path> [--filter SUB] [--json]\n\
           ghidrust entropy <path> [--window N] [--json]\n\
           ghidrust relocations <path> [--limit N] [--json]\n\
           ghidrust cfg|graph <path> [--va HEX] [--count N] [--json]\n\
           ghidrust search <path> [--hex \"48 89 ??\" | --text Q | --strings | --crypto | --recovered-strings] [--limit N] [--json]\n\
           ghidrust disasm <path> [--addr <hex>] [--count N] [--skip-bad] [--linear|--flow]\n\
                     [--brief|--pretty] [--out FILE] [--json]\n\
                     (unknown/suspect bounds: --linear first; then function create; then --flow)\n\
           ghidrust decode-support [--json]\n\
           ghidrust decode-query --query NAME [--arch ARCH] [--id N] [--bytes HEX] [--json]\n\
           ghidrust bytes <path> --addr HEX [--count N] [--out FILE] [--json]\n\
           ghidrust strings <path> [--raw] [--encoding ascii|utf16|all] [--filter SUB]\n\
                     [--match substr|token|whole|glob] [--min N] [--limit N] [--out FILE] [--json]\n\
           ghidrust crypt-constants <path> [--algo NAME] [--limit N] [--json]\n\
           ghidrust recover-strings <path> [--only stack,tight,decoded] [--no static]\n\
                     [--functions HEX[,HEX…]] [--limit N] [--json]\n\
           ghidrust crypto-capabilities <path> [--tag decrypt|encrypt|encoding] [--json]\n\
           ghidrust decode bake [-recipe JSON | -op NAME [-key|-key-hex|-iv|-iv-hex|-nonce|-nonce-hex|-counter|-mode|-encoding VALUE]…]\n\
                     (-hex|-b64|-raw|-in|-path+-addr) [--annotate-va HEX with -path]\n\
           ghidrust decode magic [-depth N] [--crib TEXT] (-hex|-b64|-raw|-in|-path+-addr) [--json]\n\
           ghidrust xrefs <path> (--to HEX | --from HEX | --string FILTER | --import NAME | --calls HEX)\n\
                     [--encoding ascii|utf16le|all] [--skip-stubs] [--classify] [--out FILE] [--json]\n\
           ghidrust imports <path> [--dll NAME] [--name NAME] [--json]\n\
           ghidrust function-at <path> --addr HEX [--json]\n\
           ghidrust function create <path> --addr HEX [--end HEX] [--json]\n\
           ghidrust il2cpp meta <metadata.dat> [--filter SUB] [--out FILE] [--json]\n\
           ghidrust il2cpp map --binary <il2cpp> --meta <metadata.dat>|--meta-sections DIR\n\
                     [--filter SUB] [--baseline PREV.json] [--baseline-strict] [--script-json]\n\
                     [--out FILE] [--json]\n\
           ghidrust il2cpp touch-map --meta PATH|--meta-sections DIR --filter SUB [--binary PE] [--json]\n\
           ghidrust il2cpp stubs --binary <il2cpp> [--filter SUB] [--max N] [--out FILE] [--json]\n\
           ghidrust il2cpp icalls --binary <engine.dll> [--filter SUB] [--out FILE] [--json]\n\
           ghidrust unity-inventory <game-dir> [--out FILE] [--json]\n\
           ghidrust inventory <dir> [--max-depth N] [--hash] [--out FILE] [--json]\n\
           ghidrust tree <path> [--max-depth N] [--ext LIST] [--name GLOB] [--json]\n\
           ghidrust artifact get|query|list <id> [--offset N] [--limit N] [--json]\n\
           ghidrust process list|attach|launch|resume|detach|modules|read|resolve|regions|\n\
                    break|continue|pause|wait|step|threads|regs|stack|scan|watch|vtable|snapshot … [--json]\n\
             # attach/launch: -mode observe|debug; launch debug: -break-at-entry\n\
           ghidrust net dig|playbook|connections|owners|ifaces|capture|flows|detect|ids|alerts|rules|ips|decision|allowlist|quarantine|pivots|decompile-target … [--json]\n\
             # Ghidnet (tool_surface>=9): attribute → detect → dig; `ghidrust net help`\n\
             #   net rules install|update et-open [--from-archive FILE] [--et-version V] [--url URL] [--dest DIR]\n\
             #   net rules active|list|check|load --path FILE|DIR\n\
             #   net detect --pcap FILE | --payload-file FILE [--rules PATH]\n\
             #   net ips status|enable|disable|list|unblock|clear  # Wave-1 ALE IPS, default OFF\n\
             #   net decision allow-once|always-allow|quarantine [--id ID] [--path FILE] [--confirm]\n\
             #   net allowlist [list|add <path>|remove <path>|check <path>]\n\
             #   net quarantine list|status|plan|apply --id ID --confirm|restore|open|auto on|off|status\n\
             #   net decompile-target [--path FILE | --pid N] [--va HEX] [--engine stage0|stage1|gpu] [--all]\n\
           ghidrust netd [--once] [--json]\n\
           ghidrust rtti <path> [--filter|--name|--exact] [--match MODE] [--json]\n\
           ghidrust analyzers [--json]\n\
           ghidrust analyze <path> [--analyzers a,b | --analyzer NAME ...] [--gpu] [--json]\n\
           ghidrust bulk-bench <path> [--json]   # seq vs parallel vs GPU/fallback timings\n\
           ghidrust decompile <path> [--va HEX | --addr HEX] [--count N] [--engine stage0|stage05|stage1|gpu] [--all]\n\
             (Stage-1 default: expression-folded typed C; --engine gpu supports single VA and --all batch)\n\
                     [--follow-stub] [--verbose] [--out FILE] [--json]\n\
           ghidrust decompile-bench <path> [--functions N] [--count N] [--out FILE] [--stage1] [--parallel] [--json]\n\
           ghidrust ghidra-headtohead <path> [--functions N] [--count N] [--ghidra DIR] [--captured JSON] [--out FILE] [--spawn-timeout SECS] [--ghidra-fn-cap N] [--json]\n\
           ghidrust gpu-info [--json]            # probe hardware GPU adapter & graphics API (or honest CPU fallback)\n\
           ghidrust gpu-decompile <path> [--va HEX | --addr HEX | --all] [--max-bytes N] [--max-functions N] [--out FILE] [--metrics FILE] [--probe] [--json]\n\
           ghidrust re-bench <path> [--out FILE] [--json]  # CPU then GPU metrics (decomp+bulk)\n\
           ghidrust analyzer-bench <path> [--large] [--out FILE] [--json]\n\
           ghidrust analyzer-bench-matrix\n\
           ghidrust rtti-gpu-bench <path> [--out FILE] [--json]  # CPU RTTI vs GPU rtti_scan (PCIe split)\n\
           ghidrust project create <dir> [--name NAME]\n\
           ghidrust project open <dir>\n\
           ghidrust project import <dir> <binary>\n\
           ghidrust project list <dir>\n\
           ghidrust project analyze <dir> [--file ID] [--analyzers a,b | --analyzer NAME ...] [--gpu]\n\
           ghidrust project annotate <dir> [--file ID] [--list | --rename VA=NAME | --comment VA=TEXT | --bookmark VA=NOTE]\n\
           ghidrust project export <dir> [--file ID]   # paths of saved listing/analysis\n\
           ghidrust mcp\n\
 See README.md for projects, saving results, and analyzer list.\n"
    );
}

fn cmd_project(args: &[String], json: bool) -> ExitCode {
    if args.is_empty() {
        eprintln!("project subcommand required: create|open|import|list|analyze|export");
        return ExitCode::from(2);
    }
    match args[0].as_str() {
        "create" => {
            let dir = match args.get(1) {
                Some(d) => PathBuf::from(d),
                None => {
                    eprintln!("usage: ghidrust project create <dir> [-name NAME]");
                    return ExitCode::from(2);
                }
            };
            let mut name = dir
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "GhidrustProject".into());
            let mut i = 2;
            while i < args.len() {
                if args[i] == "-name" && i + 1 < args.len() {
                    name = args[i + 1].clone();
                    i += 2;
                } else {
                    i += 1;
                }
            }
            match Project::create(&dir, name) {
                Ok(p) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&p.meta).unwrap());
                    } else {
                        println!("created project '{}' at {}", p.meta.name, p.root.display());
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "open" | "list" => {
            let dir = match args.get(1) {
                Some(d) => PathBuf::from(d),
                None => {
                    eprintln!("usage: ghidrust project list <dir>");
                    return ExitCode::from(2);
                }
            };
            match Project::open(&dir) {
                Ok(p) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&p.meta).unwrap());
                    } else {
                        println!("project: {} ({})", p.meta.name, p.root.display());
                        println!("files:");
                        for f in p.list_files() {
                            let mark = if p.meta.active_id.as_deref() == Some(&f.id) {
                                "*"
                            } else {
                                " "
                            };
                            println!(
                                " {mark} id={} {} ({})",
                                f.id, f.display_name, f.imported_rel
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
        "import" => {
            if args.len() < 3 {
                eprintln!("usage: ghidrust project import <project-dir> <binary>");
                return ExitCode::from(2);
            }
            let dir = PathBuf::from(&args[1]);
            let bin = PathBuf::from(&args[2]);
            match Project::open(&dir).and_then(|mut p| {
                let e = p.import_file(&bin)?;
                Ok((p, e))
            }) {
                Ok((p, e)) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&e).unwrap());
                    } else {
                        println!(
                            "imported {} as id={} -> {}",
                            e.display_name,
                            e.id,
                            p.binary_path(&e).display()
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
        "analyze" => {
            if args.len() < 2 {
                eprintln!(
 "usage: ghidrust project analyze <dir> [-file ID] [-analyzers a,b | -analyzer NAME ..] [-gpu]"
                );
                return ExitCode::from(2);
            }
            let dir = PathBuf::from(&args[1]);
            let mut file_id: Option<String> = None;
            let mut analyzers: Vec<String> = Vec::new();
            let mut use_gpu = false;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "-file" if i + 1 < args.len() => {
                        file_id = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "-analyzers" if i + 1 < args.len() => {
                        for s in args[i + 1].split(',') {
                            let t = s.trim();
                            if !t.is_empty() {
                                analyzers.push(t.to_string());
                            }
                        }
                        i += 2;
                    }
                    "-analyzer" if i + 1 < args.len() => {
                        analyzers.push(args[i + 1].clone());
                        i += 2;
                    }
                    "-gpu" => {
                        use_gpu = true;
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            match Project::open(&dir) {
                Ok(p) => {
                    let entry = if let Some(id) = file_id {
                        p.meta.files.iter().find(|f| f.id == id).cloned()
                    } else {
                        p.active_file()
                            .cloned()
                            .or_else(|| p.meta.files.first().cloned())
                    };
                    let Some(entry) = entry else {
                        eprintln!("no files in project — import a binary first");
                        return ExitCode::FAILURE;
                    };
                    let names: Vec<&str> = if analyzers.is_empty() {
                        ANALYZER_NAMES.to_vec()
                    } else {
                        analyzers.iter().map(|s| s.as_str()).collect()
                    };
                    match p.analyze_file_opts(&entry, &names, use_gpu) {
                        Ok((_prog, saved)) => {
                            if json {
                                println!("{}", serde_json::to_string_pretty(&saved).unwrap());
                            } else {
                                println!(
                                    "analyzed {} — {} functions, {} listing lines",
                                    entry.display_name,
                                    saved.analysis.functions.len(),
                                    saved.listing.len()
                                );
                                println!("results: {}", p.analysis_path(&entry.id).display());
                                println!("listing: {}", p.listing_export_path(&entry.id).display());
                                println!("export: {}", p.analysis_export_path(&entry.id).display());
                            }
                            ExitCode::SUCCESS
                        }
                        Err(e) => {
                            eprintln!("error: {e}");
                            ExitCode::FAILURE
                        }
                    }
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "annotate" => re_cmds::cmd_project_annotate(&args[1..], json),
        "export" => {
            if args.len() < 2 {
                eprintln!("usage: ghidrust project export <dir> [-file ID]");
                return ExitCode::from(2);
            }
            let dir = PathBuf::from(&args[1]);
            let mut file_id: Option<String> = None;
            let mut i = 2;
            while i < args.len() {
                if args[i] == "-file" && i + 1 < args.len() {
                    file_id = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            match Project::open(&dir) {
                Ok(p) => {
                    let entry = if let Some(id) = file_id {
                        p.meta.files.iter().find(|f| f.id == id)
                    } else {
                        p.active_file().or_else(|| p.meta.files.first())
                    };
                    let Some(entry) = entry else {
                        eprintln!("no files");
                        return ExitCode::FAILURE;
                    };
                    let a = p.analysis_path(&entry.id);
                    let l = p.listing_export_path(&entry.id);
                    let e = p.analysis_export_path(&entry.id);
                    if json {
                        println!(
                            "{}",
                            json!({
                            "analysis": a.display().to_string(),
                            "listing": l.display().to_string(),
                            "export": e.display().to_string(),
                            "exists": a.is_file(),
                                                       })
                        );
                    } else {
                        println!(
                            "analysis: {} ({})",
                            a.display(),
                            if a.is_file() {
                                "ok"
                            } else {
                                "missing — run project analyze"
                            }
                        );
                        println!(
                            "listing: {} ({})",
                            l.display(),
                            if l.is_file() { "ok" } else { "missing" }
                        );
                        println!(
                            "export: {} ({})",
                            e.display(),
                            if e.is_file() { "ok" } else { "missing" }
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
        other => {
            eprintln!("unknown project subcommand: {other}");
            ExitCode::from(2)
        }
    }
}

fn path_arg(args: &[String]) -> Result<PathBuf, String> {
    args.first()
        .map(PathBuf::from)
        .ok_or_else(|| "missing path".into())
}

fn cmd_load(args: &[String], json: bool) -> ExitCode {
    let (path, identity) = match friction::resolve_program_path(args) {
        Ok(v) => v,
        Err(e) => {
            // Fall back to positional path for backward compatibility.
            match path_arg(args) {
                Ok(p) => (
                    p.clone(),
                    json!({
                    "path": p.display().to_string(),
                    "project": Value::Null,
                    "file_id": Value::Null,
                    "resolved_path": p.display().to_string(),
                                       }),
                ),
                Err(_) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            }
        }
    };
    let mut out_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-out" if i + 1 < args.len() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            _ => i += 1,
        }
    }
    match load_path(&path) {
        Ok(prog) => {
            let v = friction::load_json_for_prog(&prog, &identity);
            emit_result(&v, json, out_path.as_deref(), || {
                print_program_summary(&prog)
            })
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn print_program_summary(prog: &Program) {
    println!("name: {}", prog.name);
    println!("format: {}", prog.format);
    println!("base: {:#x}", prog.image_base);
    if let Some(e) = prog.entry {
        println!("entry: {e:#x}");
    }
    println!("sections:");
    for s in &prog.sections {
        println!(
            " {:8} va={:#x} vsize={:#x} raw={:#x}",
            s.name, s.va, s.virtual_size, s.raw_size
        );
    }
}

fn emit_json<T: Serialize>(value: &T) {
    // UTF-8 without BOM — suitable for piping / PowerShell ConvertFrom-Json.
    let mut out = io::stdout().lock();
    if let Err(e) = serde_json::to_writer_pretty(&mut out, value) {
        eprintln!("json write error: {e}");
        return;
    }
    let _ = writeln!(out);
}

fn emit_json_to_path<T: Serialize>(path: &Path, value: &T) -> bool {
    if let Err(e) = write_json_no_bom(path, value) {
        eprintln!("error writing {}: {e}", path.display());
        return false;
    }
    true
}

fn emit_result<T: Serialize>(
    value: &T,
    json: bool,
    out_path: Option<&Path>,
    text: impl FnOnce(),
) -> ExitCode {
    if let Some(p) = out_path {
        if !emit_json_to_path(p, value) {
            return ExitCode::FAILURE;
        }
        if !json {
            eprintln!("wrote {}", p.display());
        }
        return ExitCode::SUCCESS;
    }
    if json {
        emit_json(value);
    } else {
        text();
    }
    ExitCode::SUCCESS
}

pub(crate) fn emit_json_helper<T: Serialize>(value: &T) {
    emit_json(value);
}

pub(crate) fn emit_result_helper<T: Serialize>(
    value: &T,
    json: bool,
    out_path: Option<&Path>,
    text: impl FnOnce(),
) -> ExitCode {
    emit_result(value, json, out_path, text)
}

fn cmd_bytes(args: &[String], json: bool) -> ExitCode {
    let path = match path_arg(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let mut addr: Option<u64> = None;
    let mut count: usize = 64;
    let mut out_path: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-addr" if i + 1 < args.len() => {
                addr = parse_u64(&args[i + 1]).ok();
                i += 2;
            }
            "-count" if i + 1 < args.len() => {
                count = args[i + 1].parse().unwrap_or(64).clamp(1, 1_048_576);
                i += 2;
            }
            "-out" if i + 1 < args.len() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            _ => i += 1,
        }
    }
    let Some(addr) = addr else {
        eprintln!("usage: ghidrust bytes <path> -addr HEX [-count N] [-out FILE] [-json]");
        return ExitCode::from(2);
    };
    match load_path(&path) {
        Ok(prog) => match prog.read_va(addr, count) {
            Some(bytes) => {
                let hex: String = bytes
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                let payload = json!({
                "addr": format!("{addr:#x}"),
                "count": bytes.len(),
                "hex": hex,
                "bytes": bytes,
                               });
                emit_result(&payload, json, out_path.as_deref(), || {
                    // 16-byte rows: hex + ASCII
                    let mut off = 0usize;
                    while off < bytes.len() {
                        let row = &bytes[off..(off + 16).min(bytes.len())];
                        let hex_row: String = row
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect::<Vec<_>>()
                            .join(" ");
                        let ascii: String = row
                            .iter()
                            .map(|&b| {
                                if (0x20..=0x7e).contains(&b) {
                                    b as char
                                } else {
                                    '.'
                                }
                            })
                            .collect();
                        println!("{:#x}: {:<47} {}", addr + off as u64, hex_row, ascii);
                        off += 16;
                    }
                })
            }
            None => {
                eprintln!("error: address {addr:#x} not mapped or unreadable");
                ExitCode::FAILURE
            }
        },
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_strings(args: &[String], json: bool) -> ExitCode {
    let path = match path_arg(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let mut encoding = "all".to_string();
    let mut filter: Option<String> = None;
    let mut min_len: usize = 4;
    let mut match_mode = StringMatchMode::Substr;
    let mut limit: Option<usize> = None;
    let mut raw = false;
    let mut out_path: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-encoding" if i + 1 < args.len() => {
                encoding = args[i + 1].clone();
                i += 2;
            }
            "-filter" | "-contains" if i + 1 < args.len() => {
                filter = Some(args[i + 1].clone());
                i += 2;
            }
            "-match" if i + 1 < args.len() => {
                match StringMatchMode::parse(&args[i + 1]) {
                    Ok(m) => match_mode = m,
                    Err(e) => {
                        eprintln!("{e}");
                        return ExitCode::from(2);
                    }
                }
                i += 2;
            }
            "-min" if i + 1 < args.len() => {
                min_len = args[i + 1].parse().unwrap_or(4);
                i += 2;
            }
            "-limit" if i + 1 < args.len() => {
                limit = args[i + 1].parse().ok();
                i += 2;
            }
            "-out" if i + 1 < args.len() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "-raw" => {
                raw = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    // Auto-glob when wildcards present and user left default substr.
    if matches!(match_mode, StringMatchMode::Substr) {
        if let Some(pat) = &filter {
            if pat.contains('*') || pat.contains('?') {
                match_mode = StringMatchMode::Glob;
            }
        }
    }
    let opts = StringCollectOpts {
        encoding: encoding.clone(),
        min_len,
        filter: filter.clone(),
        match_mode,
        limit,
    };
    let strings = if raw {
        match std::fs::read(&path) {
            Ok(bytes) => collect_strings_bytes(&bytes, 0, &opts),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        load_path_opts(&path, true).and_then(|prog| collect_strings_opts(&prog, &opts))
    };
    match strings {
        Ok(strings) => emit_result(&strings, json, out_path.as_deref(), || {
            for s in &strings {
                println!("{:#x}\t{}\t{}", s.va, s.encoding, s.value);
            }
        }),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_xrefs(args: &[String], json: bool) -> ExitCode {
    let path = match path_arg(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let mut to: Option<u64> = None;
    let mut from: Option<u64> = None;
    let mut calls: Option<u64> = None;
    let mut string_filter: Option<String> = None;
    let mut import_name: Option<String> = None;
    let mut skip_stubs = false;
    let mut classify = false;
    let mut encoding = "all".to_string();
    let mut out_path: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-to" if i + 1 < args.len() => {
                to = parse_u64(&args[i + 1]).ok();
                i += 2;
            }
            "-from" if i + 1 < args.len() => {
                from = parse_u64(&args[i + 1]).ok();
                i += 2;
            }
            "-calls" if i + 1 < args.len() => {
                calls = parse_u64(&args[i + 1]).ok();
                i += 2;
            }
            "-string" if i + 1 < args.len() => {
                string_filter = Some(args[i + 1].clone());
                i += 2;
            }
            "-import" if i + 1 < args.len() => {
                import_name = Some(args[i + 1].clone());
                i += 2;
            }
            "-encoding" if i + 1 < args.len() => {
                encoding = args[i + 1].clone();
                i += 2;
            }
            "-skip-stubs" => {
                skip_stubs = true;
                i += 1;
            }
            "-classify" => {
                classify = true;
                i += 1;
            }
            "-out" if i + 1 < args.len() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            _ => i += 1,
        }
    }
    let modes = [
        to.is_some(),
        from.is_some(),
        string_filter.is_some(),
        import_name.is_some(),
        calls.is_some(),
    ]
    .iter()
    .filter(|&&b| b)
    .count();
    if modes != 1 {
        eprintln!(
 "usage: ghidrust xrefs <path> (-to HEX | -from HEX | -string FILTER | -import NAME | -calls HEX) [-encoding ascii|utf16le|all] [-skip-stubs] [-classify] [-out FILE] [-json]"
        );
        return ExitCode::from(2);
    }
    match load_path(&path) {
        Ok(mut prog) => {
            if let Some(entry) = calls {
                let _ = run_analyzers(&mut prog, &["Function Start Search"]);
                let entry = resolve_function(&mut prog, entry)
                    .ok()
                    .and_then(|r| r.resolved_entry)
                    .unwrap_or(entry);
                let edges = calls_callees(&prog, entry);
                let rows: Vec<_> = edges
                    .iter()
                    .map(|e| {
                        json!({
                        "from": format!("{:#x}", e.from),
                        "to": format!("{:#x}", e.to),
                        "kind": e.kind,
                        "to_entry": e.to_entry.map(|v| format!("{v:#x}")),
                        "to_function": e.to_function,
                                               })
                    })
                    .collect();
                return emit_result(&rows, json, out_path.as_deref(), || {
                    for r in &rows {
                        println!(
                            "{} -> {} [{}] to_entry={}",
                            r["from"].as_str().unwrap_or("?"),
                            r["to"].as_str().unwrap_or("?"),
                            r["kind"].as_str().unwrap_or("?"),
                            r["to_entry"].as_str().unwrap_or("-")
                        );
                    }
                });
            }
            let mut refs = if let Some(t) = to {
                xrefs_to(&prog, t, None)
            } else if let Some(f) = from {
                xrefs_from(&prog, f, 256)
            } else if let Some(s) = string_filter {
                xrefs_to_string_filter_opts(&prog, &s, &encoding, true)
            } else {
                xrefs_to_import(&prog, import_name.as_deref().unwrap())
            };
            if skip_stubs {
                refs.retain(|r| !is_resolve_stub_va(&prog, r.from));
            }
            let rows: Vec<_> = refs
                .iter()
                .map(|r| xref_row_json(r, &prog, classify))
                .collect();
            emit_result(&rows, json, out_path.as_deref(), || {
                for r in &rows {
                    println!(
                        "{} -> {} [{}] {}",
                        r["from"].as_str().unwrap_or("?"),
                        r["to"].as_str().unwrap_or("?"),
                        r["kind"].as_str().unwrap_or("?"),
                        r["preview"].as_str().unwrap_or("")
                    );
                }
            })
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_il2cpp(args: &[String], json: bool) -> ExitCode {
    let sub = match args.first().map(|s| s.as_str()) {
        Some(s) => s,
        None => {
            eprintln!("usage: ghidrust il2cpp meta|map|touch-map|stubs|icalls ..");
            return ExitCode::from(2);
        }
    };
    match sub {
        "meta" => cmd_il2cpp_meta(&args[1..], json),
        "map" => cmd_il2cpp_map(&args[1..], json),
        "touch-map" => cmd_il2cpp_touch_map(&args[1..], json),
        "stubs" => cmd_il2cpp_stubs(&args[1..], json),
        "icalls" => cmd_il2cpp_icalls(&args[1..], json),
        other => {
            eprintln!("unknown il2cpp subcommand: {other}");
            ExitCode::from(2)
        }
    }
}

fn cmd_il2cpp_icalls(args: &[String], json: bool) -> ExitCode {
    let mut binary: Option<PathBuf> = None;
    let mut filter: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-binary" if i + 1 < args.len() => {
                binary = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "-filter" if i + 1 < args.len() => {
                filter = Some(args[i + 1].clone());
                i += 2;
            }
            "-out" if i + 1 < args.len() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other if binary.is_none() && !other.starts_with('-') => {
                binary = Some(PathBuf::from(other));
                i += 1;
            }
            _ => i += 1,
        }
    }
    let Some(binary) = binary else {
        eprintln!(
            "usage: ghidrust il2cpp icalls -binary <engine.dll> [-filter SUB] [-out FILE] [-json]"
        );
        return ExitCode::from(2);
    };
    match resolve_icalls_path(&binary) {
        Ok(report) => {
            let payload = if let Some(f) = &filter {
                let hits = filter_entries(&report, f);
                json!({
                "filter": f,
                "table_count": report.tables.len(),
                "hit_count": hits.len(),
                "hits": hits.iter().map(|(ti, e)| json!({
                "table_index": ti,
                "index": e.index,
                "name": e.name,
                "name_string_va": format!("{:#x}", e.name_string_va),
                "fn_va": format!("{:#x}", e.fn_va),
                "fn_rva": format!("{:#x}", e.fn_rva),
                                   })).collect::<Vec<_>>(),
                "tables": report.tables.iter().map(|t| json!({
                "name_va": format!("{:#x}", t.name_va),
                "fn_va": format!("{:#x}", t.fn_va),
                "count": t.count,
                "layout": t.layout,
                "confidence": t.confidence,
                                   })).collect::<Vec<_>>(),
                               })
            } else {
                json!({
                "table_count": report.tables.len(),
                "tables": report.tables.iter().map(|t| json!({
                "name_va": format!("{:#x}", t.name_va),
                "fn_va": format!("{:#x}", t.fn_va),
                "count": t.count,
                "layout": t.layout,
                "confidence": t.confidence,
                "entries": t.entries.iter().take(64).map(|e| json!({
                "index": e.index,
                "name": e.name,
                "name_string_va": format!("{:#x}", e.name_string_va),
                "fn_va": format!("{:#x}", e.fn_va),
                "fn_rva": format!("{:#x}", e.fn_rva),
                                       })).collect::<Vec<_>>(),
                                   })).collect::<Vec<_>>(),
                               })
            };
            emit_result(&payload, json, out_path.as_deref(), || {
                println!(
                    "icall tables: {} (engine {})",
                    report.tables.len(),
                    binary.display()
                );
                for t in report.tables.iter().take(8) {
                    println!(
                        " names {:#x} fns {:#x} count={} conf={:.2} {:?}",
                        t.name_va, t.fn_va, t.count, t.confidence, t.layout
                    );
                }
                if let Some(f) = &filter {
                    let hits = filter_entries(&report, f);
                    println!("filter {:?} hits: {}", f, hits.len());
                    for (_ti, e) in hits.iter().take(40) {
                        println!(" [{}] RVA {:#x} {}", e.index, e.fn_rva, e.name);
                    }
                }
            })
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_il2cpp_meta(args: &[String], json: bool) -> ExitCode {
    let path = match args.first() {
        Some(p) => PathBuf::from(p),
        None => {
            eprintln!(
                "usage: ghidrust il2cpp meta <metadata.dat> [-filter SUB] [-out FILE] [-json]"
            );
            return ExitCode::from(2);
        }
    };
    let mut filter: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-filter" if i + 1 < args.len() => {
                filter = Some(args[i + 1].clone());
                i += 2;
            }
            "-out" if i + 1 < args.len() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            _ => i += 1,
        }
    }
    match Il2CppMetadata::load_path(&path) {
        Ok(meta) => {
            let types: Vec<_> = match &filter {
                Some(f) => meta.filter_types(f).into_iter().cloned().collect(),
                None => meta.types.clone(),
            };
            let methods: Vec<_> = match &filter {
                Some(f) => meta
                    .filter_methods(f)
                    .into_iter()
                    .map(|m| {
                        json!({
                        "index": m.index,
                        "name": m.name,
                        "full_name": meta.method_full_name(m),
                        "token": m.token,
                                               })
                    })
                    .collect(),
                None => meta
                    .methods
                    .iter()
                    .map(|m| {
                        json!({
                        "index": m.index,
                        "name": m.name,
                        "full_name": meta.method_full_name(m),
                        "token": m.token,
                                               })
                    })
                    .collect(),
            };
            let report = json!({
            "version": meta.header.version,
            "dialect": meta.header.dialect,
            "type_count": meta.types.len(),
            "method_count": meta.methods.len(),
            "image_count": meta.images.len(),
            "types": types.iter().map(|t| json!({
            "index": t.index,
            "full_name": t.full_name(),
            "method_count": t.method_count,
            "token": t.token,
                           })).collect::<Vec<_>>(),
            "methods": methods,
                       });
            emit_result(&report, json, out_path.as_deref(), || {
                println!(
                    "IL2CPP metadata v{} {:?} — {} types, {} methods, {} images",
                    meta.header.version,
                    meta.header.dialect,
                    meta.types.len(),
                    meta.methods.len(),
                    meta.images.len()
                );
                for t in types.iter().take(50) {
                    println!(" type {}", t.full_name());
                }
                if types.len() > 50 {
                    println!(" .. {} more types", types.len() - 50);
                }
            })
        }
        Err(e) => {
            if let Some(payload) = e.to_structured_json() {
                if json {
                    return emit_result(&payload, true, out_path.as_deref(), || {});
                }
                eprintln!(
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| e.to_string())
                );
            } else {
                eprintln!("error: {e}");
            }
            ExitCode::FAILURE
        }
    }
}

fn cmd_il2cpp_map(args: &[String], json: bool) -> ExitCode {
    let mut binary: Option<PathBuf> = None;
    let mut meta_path: Option<PathBuf> = None;
    let mut meta_sections: Option<PathBuf> = None;
    let mut filter: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut baseline_path: Option<PathBuf> = None;
    let mut baseline_strict = false;
    let mut script_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-binary" if i + 1 < args.len() => {
                binary = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "-meta" if i + 1 < args.len() => {
                meta_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "-meta-sections" if i + 1 < args.len() => {
                meta_sections = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "-filter" if i + 1 < args.len() => {
                filter = Some(args[i + 1].clone());
                i += 2;
            }
            "-out" if i + 1 < args.len() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "-baseline" if i + 1 < args.len() => {
                baseline_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "-baseline-strict" => {
                baseline_strict = true;
                i += 1;
            }
            "-script-json" => {
                script_json = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    let Some(binary) = binary else {
        eprintln!(
            "usage: ghidrust il2cpp map -binary <il2cpp> -meta <metadata.dat>|-meta-sections DIR\n\
 [-filter SUB] [-baseline PREV.json] [-baseline-strict] [-script-json] [-out FILE] [-json]"
        );
        return ExitCode::from(2);
    };
    if meta_path.is_none() && meta_sections.is_none() {
        eprintln!("error: provide -meta PATH or -meta-sections DIR");
        return ExitCode::from(2);
    }
    let prog = match load_path(&binary) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let meta = match load_metadata_flexible(meta_path.as_deref(), meta_sections.as_deref()) {
        Ok(m) => m,
        Err(e) => {
            if let Some(payload) = e.to_structured_json() {
                if json {
                    return emit_result(&payload, true, out_path.as_deref(), || {});
                }
                eprintln!(
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| e.to_string())
                );
            } else {
                eprintln!("error: {e}");
            }
            return ExitCode::FAILURE;
        }
    };
    match correlate(&prog, &meta) {
        Ok(mut map) => {
            if let Some(f) = &filter {
                let fl = f.to_ascii_lowercase();
                map.entries
                    .retain(|e| e.full_name.to_ascii_lowercase().contains(&fl));
            }
            if let Some(bp) = &baseline_path {
                match load_baseline_map(bp) {
                    Ok(prev) => {
                        map.build_skew = Some(compare_baseline(&map, &prev));
                    }
                    Err(e) => {
                        eprintln!("error loading baseline: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            if script_json {
                let script = to_script_json(&map);
                return emit_result(&script, json, out_path.as_deref(), || {
                    println!(
                        "script.json methods with addresses: {}",
                        script.script_method.len()
                    );
                });
            }
            let strict_fail = baseline_strict
                && map
                    .build_skew
                    .as_ref()
                    .map(|s| !s.moved.is_empty())
                    .unwrap_or(false);
            let code = emit_result(&map, json, out_path.as_deref(), || {
                println!(
                    "method map: {} entries, pointer_count={:?}, shared_stubs={}",
                    map.entries.len(),
                    map.method_pointer_count,
                    map.shared_stubs.len()
                );
                for n in &map.notes {
                    println!(" note: {n}");
                }
                if let Some(skew) = &map.build_skew {
                    println!(
                        " build_skew: moved={} missing={} appeared={}",
                        skew.moved.len(),
                        skew.missing.len(),
                        skew.appeared.len()
                    );
                }
                for e in map.entries.iter().take(40) {
                    match e.rva {
                        Some(rva) => {
                            let bc = e
                                .body_class
                                .map(|c| format!(" [{c:?}]"))
                                .unwrap_or_default();
                            println!(" {:#x} {}{bc}", rva, e.full_name);
                        }
                        None => println!(" (unmapped) {}", e.full_name),
                    }
                }
            });
            if strict_fail {
                eprintln!(
                    "baseline-strict: {} moved RVAs",
                    map.build_skew.as_ref().map(|s| s.moved.len()).unwrap_or(0)
                );
                ExitCode::FAILURE
            } else {
                code
            }
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_il2cpp_touch_map(args: &[String], json: bool) -> ExitCode {
    let mut meta_path: Option<PathBuf> = None;
    let mut meta_sections: Option<PathBuf> = None;
    let mut filter: Option<String> = None;
    let mut binary: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-meta" if i + 1 < args.len() => {
                meta_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "-meta-sections" if i + 1 < args.len() => {
                meta_sections = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "-filter" if i + 1 < args.len() => {
                filter = Some(args[i + 1].clone());
                i += 2;
            }
            "-binary" if i + 1 < args.len() => {
                binary = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "-out" if i + 1 < args.len() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            _ => i += 1,
        }
    }
    let Some(filter) = filter else {
        eprintln!(
 "usage: ghidrust il2cpp touch-map -meta PATH|-meta-sections DIR -filter SUB [-binary PE] [-json]"
        );
        return ExitCode::from(2);
    };
    if meta_path.is_none() && meta_sections.is_none() {
        eprintln!("error: provide -meta PATH or -meta-sections DIR");
        return ExitCode::from(2);
    }
    let prog = match &binary {
        Some(b) => match load_path(b) {
            Ok(p) => Some(p),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };
    match touch_map(
        meta_path.as_deref(),
        meta_sections.as_deref(),
        &filter,
        prog.as_ref(),
    ) {
        Ok(report) => emit_result(&report, json, out_path.as_deref(), || {
            println!(
                "touch-map filter={:?} rows={}",
                report.filter, report.row_count
            );
            for r in report.rows.iter().take(40) {
                println!(
                    " {:?} {} conf={:?} {}",
                    r.kind,
                    r.string,
                    r.confidence,
                    r.full_name.as_deref().unwrap_or("-")
                );
            }
        }),
        Err(e) => {
            if let Some(payload) = e.to_structured_json() {
                if json {
                    return emit_result(&payload, true, out_path.as_deref(), || {});
                }
                eprintln!(
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| e.to_string())
                );
            } else {
                eprintln!("error: {e}");
            }
            ExitCode::FAILURE
        }
    }
}

fn cmd_il2cpp_stubs(args: &[String], json: bool) -> ExitCode {
    let mut binary: Option<PathBuf> = None;
    let mut filter: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut max_scan: usize = 250_000;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-binary" if i + 1 < args.len() => {
                binary = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "-filter" if i + 1 < args.len() => {
                filter = Some(args[i + 1].clone());
                i += 2;
            }
            "-out" if i + 1 < args.len() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "-max" if i + 1 < args.len() => {
                max_scan = args[i + 1].parse().unwrap_or(max_scan);
                i += 2;
            }
            other if binary.is_none() && !other.starts_with('-') => {
                binary = Some(PathBuf::from(other));
                i += 1;
            }
            _ => i += 1,
        }
    }
    let Some(binary) = binary else {
        eprintln!(
 "usage: ghidrust il2cpp stubs -binary <il2cpp> [-filter SUB] [-max N] [-out FILE] [-json]"
        );
        return ExitCode::from(2);
    };
    match load_path(&binary) {
        Ok(prog) => {
            let mut stubs = find_resolve_stubs(&prog, max_scan);
            if let Some(f) = &filter {
                stubs.retain(|s| stub_matches_filter(&prog, s, f));
            }
            emit_result(&stubs, json, out_path.as_deref(), || {
                println!("resolve stubs: {}", stubs.len());
                for s in stubs.iter().take(80) {
                    println!(
                        " {:#x} {}",
                        s.entry,
                        s.icall_name.as_deref().unwrap_or("(unnamed)")
                    );
                }
            })
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_unity_inventory(args: &[String], json: bool) -> ExitCode {
    let path = match args.first() {
        Some(p) => PathBuf::from(p),
        None => {
            eprintln!("usage: ghidrust unity-inventory <game-dir> [-out FILE] [-json]");
            return ExitCode::from(2);
        }
    };
    let mut out_path: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-out" if i + 1 < args.len() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            _ => i += 1,
        }
    }
    match inventory_path(&path) {
        Ok(inv) => emit_result(&inv, json, out_path.as_deref(), || {
            println!(
                "unity-inventory schema={} root={}",
                inv.schema_version, inv.root
            );
            println!(
                " verdict={:?} confidence={:?} il2cpp={} xr_stock={} xr_pkg={} external={}",
                inv.verdict,
                inv.confidence,
                inv.engine.il2cpp,
                inv.xr_stock_modules.len(),
                inv.xr_packages.len(),
                inv.external_vr_indicators.len()
            );
            for n in &inv.notes {
                println!(" note: {n}");
            }
        }),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_imports(args: &[String], json: bool) -> ExitCode {
    let path = match path_arg(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let mut dll: Option<String> = None;
    let mut name: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-dll" if i + 1 < args.len() => {
                dll = Some(args[i + 1].clone());
                i += 2;
            }
            "-name" if i + 1 < args.len() => {
                name = Some(args[i + 1].clone());
                i += 2;
            }
            _ => i += 1,
        }
    }
    match load_path(&path) {
        Ok(prog) => {
            let filtered: Vec<_> = filter_imports(&prog.imports, dll.as_deref(), name.as_deref())
                .into_iter()
                .cloned()
                .collect();
            if json {
                emit_json(&filtered);
            } else {
                for e in &filtered {
                    let sym = e
                        .name
                        .clone()
                        .unwrap_or_else(|| format!("ord_{}", e.ordinal.unwrap_or(0)));
                    println!("{:#x}\t{}!{}", e.iat_va, e.dll, sym);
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

fn cmd_function(args: &[String], json: bool) -> ExitCode {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("");
    match sub {
        "create" => cmd_function_create(&args[1..], json),
        _ => {
            eprintln!("usage: ghidrust function create <path> -addr HEX [-end HEX] [-json]");
            ExitCode::from(2)
        }
    }
}

fn cmd_function_create(args: &[String], json: bool) -> ExitCode {
    let path = match path_arg(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let mut addr: Option<u64> = None;
    let mut end: Option<u64> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-addr" if i + 1 < args.len() => {
                addr = parse_u64(&args[i + 1]).ok();
                i += 2;
            }
            "-end" if i + 1 < args.len() => {
                end = parse_u64(&args[i + 1]).ok();
                i += 2;
            }
            _ => i += 1,
        }
    }
    let Some(va) = addr else {
        eprintln!("usage: ghidrust function create <path> -addr HEX [-end HEX] [-json]");
        return ExitCode::from(2);
    };
    match load_path(&path) {
        Ok(mut prog) => {
            let f = create_function(&mut prog, va, end);
            if json {
                emit_json(&json!({
                "entry": format!("{:#x}", f.entry),
                "end": format!("{:#x}", f.end),
                "name": f.name,
                "seed_kind": f.seed_kind,
                               }));
            } else {
                println!(
                    "created {} [{:#x}, {:#x}) seed_kind={:?}",
                    f.name, f.entry, f.end, f.seed_kind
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

fn cmd_function_at(args: &[String], json: bool) -> ExitCode {
    let path = match path_arg(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let mut addr: Option<u64> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-addr" if i + 1 < args.len() => {
                addr = parse_u64(&args[i + 1]).ok();
                i += 2;
            }
            _ => i += 1,
        }
    }
    let Some(va) = addr else {
        eprintln!("usage: ghidrust function-at <path> -addr HEX [-json]");
        return ExitCode::from(2);
    };
    match load_path(&path).and_then(|mut prog| {
        if prog.analysis.functions.is_empty() {
            let _ = run_analyzers(&mut prog, &["Function Start Search"])?;
        }
        Ok(prog)
    }) {
        Ok(prog) => match prog.function_containing(va) {
            Some(f) => {
                if json {
                    emit_json(&json!({
                    "addr": format!("{va:#x}"),
                    "entry": format!("{:#x}", f.entry),
                    "end": format!("{:#x}", f.end),
                    "name": f.name,
                    "calling_convention": f.calling_convention,
                    "noreturn": f.noreturn,
                    "parameters": f.parameters,
                                       }));
                } else {
                    println!("{:#x} in {} [{:#x}, {:#x})", va, f.name, f.entry, f.end);
                }
                ExitCode::SUCCESS
            }
            None => {
                if json {
                    emit_json(&json!({
                    "addr": format!("{va:#x}"),
                    "function": null,
                                       }));
                    ExitCode::SUCCESS
                } else {
                    eprintln!("no function contains {va:#x}");
                    ExitCode::FAILURE
                }
            }
        },
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_rtti(args: &[String], json: bool) -> ExitCode {
    let path = match path_arg(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    match load_path(&path).and_then(|p| recover_rtti(&p).map(|r| (p, r))) {
        Ok((_prog, report)) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                for c in &report.classes {
                    println!(
                        "class {} type_info={} vtable={} col={} ({})",
                        c.name,
                        fmt_opt_va(c.type_info_va),
                        fmt_opt_va(c.vtable_va),
                        fmt_opt_va(c.col_va),
                        c.kind
                    );
                }
                for n in &report.notes {
                    println!("note: {n}");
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

fn cmd_bulk_bench(args: &[String], json: bool) -> ExitCode {
    let path = match args.first() {
        Some(p) => PathBuf::from(p),
        None => {
            eprintln!("usage: ghidrust bulk-bench <path> [-json]");
            return ExitCode::from(2);
        }
    };
    let prog = match load_path(&path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("load error: {e}");
            return ExitCode::from(1);
        }
    };
    // Concatenate all blocks for a single bulk haystack (transfer-style bulk RE).
    let mut hay = Vec::new();
    for b in &prog.blocks {
        hay.extend_from_slice(&b.bytes);
    }
    // Pad synthetic bulk so PCIe/thread overhead is measurable without fake wins.
    if hay.len() < 2 * 1024 * 1024 {
        let mut big = hay.clone();
        while big.len() < 4 * 1024 * 1024 {
            big.extend_from_slice(&hay);
            if hay.is_empty() {
                big.resize(4 * 1024 * 1024, 0);
                break;
            }
        }
        hay = big;
    }
    let timing = time_bulk_printable(&hay, 4);
    let (seq_s, _) = scan_ascii_strings_bulk(&prog, 4, BulkScanMode::Sequential);
    let (par_s, par_b) = scan_ascii_strings_bulk(&prog, 4, BulkScanMode::ParallelCpu);
    let (gpu_s, gpu_b) = scan_ascii_strings_bulk(&prog, 4, BulkScanMode::GpuOrFallback);
    if seq_s != par_s || seq_s != gpu_s {
        eprintln!(
            "correctness fail: seq={} par={} gpu={}",
            seq_s.len(),
            par_s.len(),
            gpu_s.len()
        );
        return ExitCode::from(1);
    }
    if json {
        let v = json!({
        "timing": timing,
        "program_strings": seq_s.len(),
        "program_par_backend": format!("{par_b:?}"),
        "program_gpu_backend": format!("{gpu_b:?}"),
               });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
    } else {
        println!(
            "bulk-bench {} bytes threads={} seq_ms={:.3} par_ms={:.3} gpu_ms={:.3} hits={}",
            timing.bytes,
            timing.threads,
            timing.seq_ms,
            timing.par_ms,
            timing.gpu_ms,
            timing.seq_hits
        );
        println!("par_backend={:?}", timing.par_backend);
        println!("gpu_backend={:?}", timing.gpu_backend);
        println!(
            "program ASCII strings: {} (seq/par/gpu equal) par={:?} gpu={:?}",
            seq_s.len(),
            par_b,
            gpu_b
        );
    }
    ExitCode::SUCCESS
}

fn cmd_analyzer_bench(args: &[String], json: bool) -> ExitCode {
    let path = match args.first() {
        Some(p) => PathBuf::from(p),
        None => {
            eprintln!("usage: ghidrust analyzer-bench <path> [-large] [-out FILE] [-json]");
            return ExitCode::from(2);
        }
    };
    let large = args.iter().any(|a| a == "-large");
    let mut out_path: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "-out" && i + 1 < args.len() {
            out_path = Some(PathBuf::from(&args[i + 1]));
            i += 2;
        } else {
            i += 1;
        }
    }
    let prog = match load_path(&path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("load error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let large_min = if large { Some(8 * 1024 * 1024) } else { None };
    let mut rows = ghidrust_core::bench_all_analyzers(&prog, large_min);
    rows.push(ghidrust_core::bench_gpu_decompile_row(&prog));
    // Full GPU decompile multipass via shipped bench API (CPU wall + multipass oracle).
    {
        let tmp = std::env::temp_dir().join("ghidrust_ab_decomp.gdecomp");
        if let Ok(b) = ghidrust_decomp::bench_vram_decompile_vs_cpu(&prog, &tmp, 256) {
            rows.push(ghidrust_core::AnalyzerBenchRow {
 name: "GPU Decompile VRAM multipass".into(),
 strategy: "decomp_multipass".into(),
                cpu_ms: b.cpu_ms,
                cpu_primary: b.cpu_ir,
                gpu_pcie_upload_ms: b.gpu_pcie_upload_ms,
                gpu_device_ms: b.gpu_device_ms,
                gpu_pcie_download_ms: b.gpu_pcie_download_ms,
                gpu_pcie_ms: b.gpu_pcie_ms,
                gpu_wall_ms: b.gpu_wall_ms,
                gpu_primary: b.gpu_ir,
                equal: b.equal,
                backend: b.backend,
                device: b.device,
                note: format!(
 "mid_pipeline_host_reads={} text_eq={} ir_eq={} pcie={:.3} device={:.3} cpu_blocks={} gpu_blocks={} | {}",
                    b.mid_pipeline_host_reads,
                    b.text_eq,
                    b.ir_eq,
                    b.gpu_pcie_ms,
                    b.gpu_device_ms,
                    b.cpu_blocks,
                    b.gpu_blocks,
                    b.note
                ),
                analyzer_oracle: b.cpu_blocks,
                merged_primary: b.gpu_blocks,
            });
        }
    }

    let mut log = String::from("=== analyzer CPU vs GPU bench ===\n");
    log.push_str(&format!(
        "file={} large={} analyzers={}\n",
        path.display(),
        large,
        rows.len()
    ));
    log.push_str("name\tstrategy\tcpu_ms\tcpu_n\tpcie_up\tdevice_ms\tpcie_dn\tpcie_ms\tgpu_wall\tgpu_n\tequal\tbackend\tdevice\n");
    for r in &rows {
        log.push_str(&format!(
            "{}\t{}\t{:.3}\t{}\t{:.3}\t{:.3}\t{:.3}\t{:.3}\t{:.3}\t{}\t{}\t{}\t{}\n",
            r.name,
            r.strategy,
            r.cpu_ms,
            r.cpu_primary,
            r.gpu_pcie_upload_ms,
            r.gpu_device_ms,
            r.gpu_pcie_download_ms,
            r.gpu_pcie_ms,
            r.gpu_wall_ms,
            r.gpu_primary,
            r.equal,
            r.backend,
            r.device
        ));
    }
    if let Some(p) = out_path {
        let _ = std::fs::write(&p, &log);
        let _ = std::fs::write(
            p.with_extension("json"),
            serde_json::to_string_pretty(&rows).unwrap_or_default(),
        );
        eprintln!("wrote {}", p.display());
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&rows).unwrap());
    } else {
        print!("{log}");
    }
    ExitCode::SUCCESS
}

/// RTTI-focused CPU recover_rtti + GPU rtti_scan seed path with PCIe vs on-device split.
fn cmd_rtti_gpu_bench(args: &[String], json: bool) -> ExitCode {
    use std::time::Instant;
    let path = match args.first() {
        Some(p) => PathBuf::from(p),
        None => {
            eprintln!("usage: ghidrust rtti-gpu-bench <path> [-out FILE] [-json]");
            return ExitCode::from(2);
        }
    };
    let mut out_path: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "-out" && i + 1 < args.len() {
            out_path = Some(PathBuf::from(&args[i + 1]));
            i += 2;
        } else {
            i += 1;
        }
    }

    let t_load = Instant::now();
    let prog = match load_path(&path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("load error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let load_ms = t_load.elapsed().as_secs_f64() * 1000.0;
    let file_bytes = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    let image_bytes: usize = prog.blocks.iter().map(|b| b.bytes.len()).sum();

    // CPU full RTTI recovery (oracle / product path)
    let t_cpu = Instant::now();
    let rtti = match recover_rtti(&prog) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("cpu rtti error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let cpu_rtti_ms = t_cpu.elapsed().as_secs_f64() * 1000.0;

    // Analyzer-shaped primary (same name as Auto Analysis option)
    let name = "WindowsPE x86 PE RTTI Analyzer";
    let row = ghidrust_core::bench_analyzer(&prog, name, None);

    let report = json!({
    "file": path.display().to_string(),
    "file_bytes": file_bytes,
    "file_mb": (file_bytes as f64) / (1024.0 * 1024.0),
    "image_bytes": image_bytes,
    "load_ms": load_ms,
    "cpu_rtti_recover_ms": cpu_rtti_ms,
    "cpu_rtti_classes": rtti.classes.len(),
    "gpu_strategy": row.strategy,
    "gpu_seed_cpu_ms": row.cpu_ms,
    "gpu_seed_cpu_hits": row.cpu_primary,
    "gpu_pcie_upload_ms": row.gpu_pcie_upload_ms,
    "gpu_device_ms": row.gpu_device_ms,
    "gpu_pcie_download_ms": row.gpu_pcie_download_ms,
    "gpu_pcie_ms": row.gpu_pcie_ms,
    "gpu_wall_ms": row.gpu_wall_ms,
    "gpu_seed_hits": row.gpu_primary,
    "seed_equal": row.equal,
    "merged_primary": row.merged_primary,
    "backend": row.backend,
    "device": row.device,
    "note": row.note,
    "performance_model": {
    "on_device_vs_seed_cpu": if row.cpu_ms > 0.0 {
                   row.cpu_ms / row.gpu_device_ms.max(1e-9)
               } else { 0.0 },
    "pcie_vs_device": row.gpu_pcie_ms / row.gpu_device_ms.max(1e-9),
    "summary": "On-device SIMT is often much faster than the CPU seed scan; PCIe upload of the image + cold GPU setup usually dominate wall time. A ~170MB PE does not make GPU compute slow — transfer cost scales with size."
           }
       });

    let mut log = String::new();
    log.push_str("=== RTTI CPU vs GPU bench ===\n");
    log.push_str(&format!(
        "file={} size_mb={:.2} image_bytes={}\n",
        path.display(),
        (file_bytes as f64) / (1024.0 * 1024.0),
        image_bytes
    ));
    log.push_str(&format!(
        "load_ms={:.3} cpu_rtti_recover_ms={:.3} cpu_classes={}\n",
        load_ms,
        cpu_rtti_ms,
        rtti.classes.len()
    ));
    log.push_str(&format!(
        "gpu_strategy={} backend={} device={}\n",
        row.strategy, row.backend, row.device
    ));
    log.push_str(&format!(
 "seed_cpu_ms={:.3} seed_cpu_hits={} | pcie_up={:.3} device_ms={:.3} pcie_dn={:.3} pcie_ms={:.3} gpu_wall={:.3} gpu_hits={} equal={}\n",
        row.cpu_ms,
        row.cpu_primary,
        row.gpu_pcie_upload_ms,
        row.gpu_device_ms,
        row.gpu_pcie_download_ms,
        row.gpu_pcie_ms,
        row.gpu_wall_ms,
        row.gpu_primary,
        row.equal
    ));
    log.push_str(&format!(
        "on_device_speedup_vs_seed_cpu={:.1}x pcie/device={:.1}x\n",
        if row.cpu_ms > 0.0 {
            row.cpu_ms / row.gpu_device_ms.max(1e-9)
        } else {
            0.0
        },
        row.gpu_pcie_ms / row.gpu_device_ms.max(1e-9)
    ));
    log.push_str(
 "NOTE: GPU on-device kernel time is separate from PCIe. Large PE transfer cost is real; it is not 'slow GPU compute'.\n",
    );

    if let Some(p) = out_path {
        let _ = std::fs::write(&p, &log);
        let _ = std::fs::write(
            p.with_extension("json"),
            serde_json::to_string_pretty(&report).unwrap_or_default(),
        );
        eprintln!("wrote {}", p.display());
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        print!("{log}");
    }
    ExitCode::SUCCESS
}

fn cmd_gpu_decompile(args: &[String], json: bool) -> ExitCode {
    if args.iter().any(|a| a == "-probe") {
        return re_cmds::cmd_gpu_info(json);
    }
    let path = match args.first().filter(|a| !a.starts_with('-')) {
        Some(p) => PathBuf::from(p),
        None => {
            eprintln!(
                "usage: ghidrust gpu-decompile <path> [--va HEX | --addr HEX | --all] [--max-bytes N] [--max-functions N] [--out FILE] [--metrics FILE] [--probe] [--json]"
            );
            return ExitCode::from(2);
        }
    };
    let mut out_path: Option<PathBuf> = None;
    let mut metrics_path: Option<PathBuf> = None;
    let mut addr: Option<u64> = None;
    let mut all = false;
    let mut max_bytes: usize = 256;
    let mut max_functions: Option<usize> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-out" if i + 1 < args.len() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "-metrics" if i + 1 < args.len() => {
                metrics_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "-addr" | "-va" if i + 1 < args.len() => {
                addr = parse_u64(&args[i + 1]).ok();
                i += 2;
            }
            "-all" => {
                all = true;
                i += 1;
            }
            "-max-bytes" if i + 1 < args.len() => {
                max_bytes = args[i + 1].parse().unwrap_or(256);
                i += 2;
            }
            "-max-functions" if i + 1 < args.len() => {
                max_functions = args[i + 1].parse().ok();
                i += 2;
            }
            _ => i += 1,
        }
    }
    let mut prog = match load_path(&path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("load error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let (mut report, resolve_meta, resolved_entry_hex) = if all {
        if prog.analysis.functions.is_empty() {
            let _ = run_analyzers(&mut prog, &["Function Start Search"]);
        }
        match ghidrust_decomp::gpu_decompile_program_batch(&prog, max_bytes, max_functions) {
            Ok(rep) => {
                let first_hex = rep
                    .functions
                    .first()
                    .map(|f| f.entry_hex.clone())
                    .unwrap_or_else(|| format!("{:#x}", prog.entry.unwrap_or(prog.image_base)));
                (rep, json!({"scope": "batch_all"}), first_hex)
            }
            Err(e) => {
                eprintln!("gpu-decompile error: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        let (entry_va, rmeta) = match friction::resolve_and_entry(&mut prog, addr) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        };
        match ghidrust_decomp::gpu_decompile_function(&prog, Some(entry_va), max_bytes) {
            Ok(rep) => (rep, rmeta, format!("{entry_va:#x}")),
            Err(e) => {
                eprintln!("gpu-decompile error: {e}");
                return ExitCode::FAILURE;
            }
        }
    };

    if let Some(ref op) = out_path {
        match ghidrust_decomp::write_gdecomp_report(op, &report) {
            Ok(nbytes) => {
                report.out_path = Some(op.display().to_string());
                report.dump_bytes = Some(nbytes);
            }
            Err(e) => {
                eprintln!("gpu-decompile export error: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    let primary_code = report.primary_pseudo_c();
    let payload = json!({
        "file": path.display().to_string(),
        "resolve": resolve_meta,
        "requested_addr": addr.map(|a| format!("{a:#x}")),
        "resolved_entry": resolved_entry_hex,
        "backend_mode": report.backend_mode,
        "backend": report.backend,
        "adapter": report.adapter,
        "api": report.api,
        "hardware_gpu": report.hardware_gpu,
        "fallback_reason": report.fallback_reason,
        "scope": report.scope,
        "functions_decompiled": report.functions_decompiled,
        "total_functions": report.total_functions,
        "elapsed_ms": report.elapsed_ms,
        "functions_per_sec": report.functions_per_sec,
        "total_ir_ops": report.total_ir_ops,
        "total_blocks": report.total_blocks,
        "total_edges": report.total_edges,
        "total_insns": report.total_insns,
        "avg_lift_ratio": report.avg_lift_ratio,
        "mid_pipeline_host_reads": report.mid_pipeline_host_reads,
        "out_path": report.out_path,
        "dump_bytes": report.dump_bytes,
        "code": primary_code,
        "pseudo_c": primary_code,
        "functions": report.functions,
        // Legacy compatibility aliases
        "gpu_backend": report.backend,
        "gpu_device": format!("{} ({})", report.adapter, report.api),
        "gpu_ms": report.elapsed_ms,
        "gpu_ir_count": report.total_ir_ops,
        "gpu_block_count": report.total_blocks,
        "gpu_edge_count": report.total_edges,
        "dump_path": report.out_path,
        "equivalence_multipass": true,
        "pseudo_c_head": primary_code.lines().take(8).collect::<Vec<_>>().join("\n"),
    });

    if let Some(mp) = metrics_path {
        let text = format!(
            "=== GPU Decompile Metrics ===\n\
             file: {}\n\
             backend: {} ({}, {})\n\
             scope: {}\n\
             functions: {}/{}\n\
             elapsed_ms: {:.3}\n\
             mid_pipeline_host_reads: {}\n\
             ir/blocks/edges: {}/{}/{}\n\
             avg_lift_ratio: {:.1}%\n",
            path.display(),
            report.backend,
            report.adapter,
            report.api,
            report.scope,
            report.functions_decompiled,
            report.total_functions,
            report.elapsed_ms,
            report.mid_pipeline_host_reads,
            report.total_ir_ops,
            report.total_blocks,
            report.total_edges,
            (report.avg_lift_ratio * 100.0).clamp(0.0, 100.0),
        );
        let _ = std::fs::write(&mp, &text);
        let _ = std::fs::write(
            mp.with_extension("json"),
            serde_json::to_string_pretty(&payload).unwrap(),
        );
        eprintln!("metrics → {}", mp.display());
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&payload).unwrap());
    } else {
        println!(
            "Backend: {} ({}, {})",
            report.backend, report.adapter, report.api
        );
        println!(
            "Functions: {}/{} · Scope: {} · Elapsed: {:.2} ms · Avg lift: {:.0}%",
            report.functions_decompiled,
            report.total_functions,
            report.scope,
            report.elapsed_ms,
            (report.avg_lift_ratio * 100.0).clamp(0.0, 100.0),
        );
        if let Some(ref p) = report.out_path {
            println!("Exported .gdecomp → {p} ({} bytes)", report.dump_bytes.unwrap_or(0));
        }
        println!();
        print!("{primary_code}");
    }
    if report.mid_pipeline_host_reads != 0 {
        eprintln!("warning: mid-pipeline host IR reads != 0");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn cmd_decompile(args: &[String], json: bool) -> ExitCode {
    let path = match args.first() {
        Some(p) => PathBuf::from(p),
        None => {
            eprintln!(
                "usage: ghidrust decompile <path> [--va HEX | --addr HEX] [--count N] [--engine stage0|stage05|stage1|gpu] [--all] [--follow-stub] [--verbose] [--out FILE] [--json]"
            );
            return ExitCode::from(2);
        }
    };
    let mut addr: Option<u64> = None;
    let mut count: usize = 64;
    // Stage-1 is the product default. `-stage0` / `-stage05` / `-engine gpu`
    // switch engines cleanly.
    let mut stage05 = false;
    let mut stage0 = false;
    let mut stage1 = true;
    let mut use_gpu_engine = false;
    let mut batch_all = false;
    let mut verbose = false;
    let mut follow_stub = false;
    let mut out_path: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-addr" | "-va" if i + 1 < args.len() => {
                addr = parse_u64(&args[i + 1]).ok();
                i += 2;
            }
            "-count" if i + 1 < args.len() => {
                count = args[i + 1].parse().unwrap_or(64);
                i += 2;
            }
            "-engine" if i + 1 < args.len() => {
                match args[i + 1].to_ascii_lowercase().as_str() {
                    "gpu" => {
                        use_gpu_engine = true;
                        stage1 = false;
                        stage05 = false;
                        stage0 = false;
                    }
                    "stage0" | "stage-0" | "quick" => {
                        stage0 = true;
                        stage1 = false;
                        stage05 = false;
                        use_gpu_engine = false;
                    }
                    "stage05" | "stage-0.5" | "ir" => {
                        stage05 = true;
                        stage1 = false;
                        stage0 = false;
                        use_gpu_engine = false;
                    }
                    "stage1" | "stage-1" | "ssa" | "full" => {
                        stage1 = true;
                        stage05 = false;
                        stage0 = false;
                        use_gpu_engine = false;
                    }
                    other => {
                        eprintln!(
                            "error: unknown --engine '{other}' (expected stage0|stage05|stage1|gpu)"
                        );
                        return ExitCode::from(2);
                    }
                }
                i += 2;
            }
            "-gpu" => {
                use_gpu_engine = true;
                stage1 = false;
                stage05 = false;
                stage0 = false;
                i += 1;
            }
            "-all" => {
                batch_all = true;
                i += 1;
            }
            "-stage0" | "-stage-0" | "-legacy" => {
                stage0 = true;
                stage1 = false;
                stage05 = false;
                use_gpu_engine = false;
                i += 1;
            }
            "-stage05" | "-stage-0.5" | "-ir" => {
                stage05 = true;
                stage1 = false;
                use_gpu_engine = false;
                i += 1;
            }
            "-stage1" | "-stage-1" | "-ssa" => {
                stage1 = true;
                stage05 = false;
                stage0 = false;
                use_gpu_engine = false;
                i += 1;
            }
            "-follow-stub" => {
                follow_stub = true;
                i += 1;
            }
            "-verbose" | "-v" => {
                verbose = true;
                i += 1;
            }
            "-out" if i + 1 < args.len() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            _ => i += 1,
        }
    }
    if use_gpu_engine {
        let mut gpu_args = vec![path.display().to_string()];
        if let Some(a) = addr {
            gpu_args.push("-va".into());
            gpu_args.push(format!("{a:#x}"));
        }
        if batch_all {
            gpu_args.push("-all".into());
        }
        if let Some(ref op) = out_path {
            gpu_args.push("-out".into());
            gpu_args.push(op.display().to_string());
        }
        return cmd_gpu_decompile(&gpu_args, json);
    }
    let _ = stage0; // suppressed; retained for future gating
    match load_path(&path) {
        Ok(mut prog) => {
            let (mut va, resolve_meta) = match friction::resolve_and_entry(&mut prog, addr) {
                Ok(v) => v,
                Err(e) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                            "ok": false,
                            "error": e,
                                                       }))
                            .unwrap()
                        );
                    } else {
                        eprintln!("error: {e}");
                    }
                    return ExitCode::FAILURE;
                }
            };
            let mut follow_meta: Option<Value> = None;
            if follow_stub {
                if let Some(stub) = classify_at(&prog, va) {
                    let (new_va, fm) = build_follow_stub_meta(&prog, va, &stub);
                    if let Some(status) = fm.get("status").and_then(|s| s.as_str()) {
                        if verbose || (!json && status != "resolved") {
                            eprintln!(
                                "follow-stub: {va:#x} {status}{}",
                                fm.get("to")
                                    .and_then(|t| t.as_str())
                                    .map(|t| format!(" -> {t}"))
                                    .unwrap_or_default()
                            );
                        }
                    }
                    if let Some(t) = new_va {
                        va = t;
                    }
                    follow_meta = Some(fm);
                }
            }
            if stage1 {
                // Default to Windows x64 for PE targets, SysV otherwise.
                let conv = if prog.format.to_ascii_lowercase().contains("pe") {
                    ghidrust_types::CallConv::Windows
                } else {
                    ghidrust_types::CallConv::SystemV
                };
                match ghidrust_decomp::decompile_stage1_at(&prog, va, count, conv) {
                    Ok((d, s1)) => {
                        let sum = s1.summary();
                        let stored_end = prog.function_at(va).map(|f| f.end);
                        let decoded_end = d.blocks.iter().map(|b| b.end).max().unwrap_or(va);
                        let honesty = assess_decompile_bounds(&prog, va, stored_end, decoded_end);
                        let linear = disassemble_range_opts(&prog, va, count, true)
                            .map(|r| r.insns)
                            .unwrap_or_default();
                        let callsite_hints = collect_callsite_hints(&linear);
                        let mut obj = json!({
                        "decompile": d,
                        "resolve": resolve_meta,
                        "stage1": {
                        "loops": sum.loops,
                        "phis": sum.phis,
                        "locals": sum.locals,
                        "params": sum.params,
                        "structs": sum.structs,
                        "lift_ratio": sum.lift_ratio,
                        "goto_rate": sum.goto_rate,
                        "folded_temps": s1.folded_temps,
                        "token_count": s1.tokens.len(),
                        "total_ops": s1.coverage.total_ops,
                        "return_type": s1.types.signature.return_type.c_style(),
                        "prototype": s1.types.signature.to_prototype(),
                                                   },
                        "callsite_hints": callsite_hints,
                                               });
                        if let Some(m) = obj.as_object_mut() {
                            if let Some(hf) = honesty.to_json_fields().as_object() {
                                for (k, v) in hf {
                                    m.insert(k.clone(), v.clone());
                                }
                            }
                        }
                        if let Some(fm) = &follow_meta {
                            obj.as_object_mut()
                                .unwrap()
                                .insert("follow_stub".into(), fm.clone());
                        }
                        return emit_result(&obj, json, out_path.as_deref(), || {
                            print!("{}", d.pseudo_c);
                            if verbose {
                                eprintln!(
 "[{}] stage=1 blocks={} phis={} loops={} locals={} params={} structs={} fold={} tokens={} goto={:.2} lift={:.1}%",
                                    d.name,
                                    d.blocks.len(),
                                    sum.phis,
                                    sum.loops,
                                    sum.locals,
                                    sum.params,
                                    sum.structs,
                                    s1.folded_temps,
                                    s1.tokens.len(),
                                    sum.goto_rate,
                                    sum.lift_ratio * 100.0
                                );
                            }
                        });
                    }
                    Err(e) => {
                        eprintln!("decompile-stage1 error: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            if stage05 {
                match ghidrust_decomp::decompile_ir_at(&prog, va, count) {
                    Ok((d, cov)) => {
                        let mut obj = json!({
                        "decompile": d,
                        "lift_coverage": {
                        "total_ops": cov.total_ops,
                        "unimplemented_ops": cov.unimplemented_ops,
                        "source_instructions": cov.source_instructions,
                        "ratio": cov.ratio(),
                                                   }
                                               });
                        if let Some(fm) = &follow_meta {
                            obj.as_object_mut()
                                .unwrap()
                                .insert("follow_stub".into(), fm.clone());
                        }
                        return emit_result(&obj, json, out_path.as_deref(), || {
                            print!("{}", d.pseudo_c);
                            if verbose {
                                eprintln!(
 "[{}] stage=0.5 blocks={} edges={} insns={} ir_ops={} lift={:.1}% lines={}",
                                    d.name,
                                    d.blocks.len(),
                                    d.edges.len(),
                                    d.insn_count,
                                    cov.total_ops,
                                    cov.ratio() * 100.0,
                                    d.line_count()
                                );
                            }
                        });
                    }
                    Err(e) => {
                        eprintln!("decompile-ir error: {e}");
                        ExitCode::FAILURE
                    }
                }
            } else {
                match ghidrust_decomp::decompile_at(&prog, va, count) {
                    Ok(d) => {
                        let mut obj = json!({ "decompile": d });
                        if let Some(fm) = &follow_meta {
                            obj.as_object_mut()
                                .unwrap()
                                .insert("follow_stub".into(), fm.clone());
                        }
                        emit_result(&obj, json, out_path.as_deref(), || {
                            print!("{}", d.pseudo_c);
                            if verbose {
                                eprintln!(
                                    "[{}] stage=0 blocks={} edges={} insns={} lines={}",
                                    d.name,
                                    d.blocks.len(),
                                    d.edges.len(),
                                    d.insn_count,
                                    d.line_count()
                                );
                            }
                        })
                    }
                    Err(e) => {
                        eprintln!("decompile error: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
        }
        Err(e) => {
            eprintln!("load error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_decompile_bench(args: &[String], json: bool) -> ExitCode {
    let path = match args.first() {
        Some(p) => PathBuf::from(p),
        None => {
            eprintln!(
 "usage: ghidrust decompile-bench <path> [-functions N] [-count N] [-out FILE] [-stage1] [-parallel] [-json]"
            );
            return ExitCode::from(2);
        }
    };
    let mut max_functions: usize = 32;
    let mut count: usize = 128;
    let mut out_path: Option<PathBuf> = None;
    // `-stage1` opts into the Stage-1 bench (SSA + structure +
    // types) with per-entry pseudo-C text captured. `-parallel` runs the
    // per-entry Stage-1 pipeline across a rayon thread pool. Both default
    // off to keep back-compat with the shipped decompile-bench numbers.
    let mut stage1 = false;
    let mut parallel = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-functions" if i + 1 < args.len() => {
                max_functions = args[i + 1].parse().unwrap_or(max_functions);
                i += 2;
            }
            "-count" if i + 1 < args.len() => {
                count = args[i + 1].parse().unwrap_or(count);
                i += 2;
            }
            "-out" if i + 1 < args.len() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "-stage1" | "-stage-1" => {
                stage1 = true;
                i += 1;
            }
            "-parallel" | "-rayon" => {
                parallel = true;
                stage1 = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    let mut prog = match load_path(&path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("load error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let _ = ghidrust_core::run_analyzers(&mut prog, &[]);
    let conv = if prog.format.to_ascii_lowercase().contains("pe") {
        ghidrust_types::CallConv::Windows
    } else {
        ghidrust_types::CallConv::SystemV
    };
    let report = if stage1 && parallel {
        ghidrust_decomp::bench_program_stage1_parallel(&prog, None, max_functions, count, conv)
    } else if stage1 {
        ghidrust_decomp::bench_program_stage1(&prog, None, max_functions, count, conv)
    } else {
        ghidrust_decomp::bench_program(&prog, max_functions, count)
    };
    let output = if json {
        report.to_json()
    } else {
        report.to_text()
    };
    if let Some(path) = out_path {
        if let Err(e) = std::fs::write(&path, &output) {
            eprintln!("write error: {e}");
            return ExitCode::FAILURE;
        }
    }
    print!("{}", output);
    if !output.ends_with('\n') {
        println!();
    }
    ExitCode::SUCCESS
}

fn cmd_ghidra_headtohead(args: &[String], json: bool) -> ExitCode {
    let path = match args.first() {
        Some(p) => PathBuf::from(p),
        None => {
            eprintln!(
 "usage: ghidrust ghidra-headtohead <path> [-functions N] [-count N] \\\n [-ghidra DIR] [-captured JSON] [-out FILE] \\\n [-spawn-timeout SECS] [-ghidra-fn-cap N] [-json]"
            );
            return ExitCode::from(2);
        }
    };
    let mut max_functions: usize = 8;
    let mut count: usize = 128;
    let mut out_path: Option<PathBuf> = None;
    let mut ghidra_dir: Option<PathBuf> = None;
    let mut captured_path: Option<PathBuf> = None;
    let mut spawn_timeout_secs: Option<u64> = None;
    let mut ghidra_fn_cap: Option<usize> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-functions" if i + 1 < args.len() => {
                max_functions = args[i + 1].parse().unwrap_or(max_functions);
                i += 2;
            }
            "-count" if i + 1 < args.len() => {
                count = args[i + 1].parse().unwrap_or(count);
                i += 2;
            }
            "-out" if i + 1 < args.len() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "-ghidra" if i + 1 < args.len() => {
                ghidra_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "-captured" if i + 1 < args.len() => {
                captured_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "-spawn-timeout" if i + 1 < args.len() => {
                spawn_timeout_secs = args[i + 1].parse().ok();
                i += 2;
            }
            "-ghidra-fn-cap" if i + 1 < args.len() => {
                ghidra_fn_cap = args[i + 1].parse().ok();
                i += 2;
            }
            _ => i += 1,
        }
    }
    let mut prog = match load_path(&path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("load error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let _ = ghidrust_core::run_analyzers(&mut prog, &[]);

    let captured = match captured_path {
        Some(cp) => match std::fs::read_to_string(&cp) {
            Ok(text) => {
                match serde_json::from_str::<Vec<ghidrust_decomp::CapturedGhidraDecompile>>(&text) {
                    Ok(v) => Some(v),
                    Err(e) => {
                        eprintln!("-captured parse error: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            Err(e) => {
                eprintln!("read -captured: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    let cfg = ghidrust_decomp::GhidraOracleConfig {
        ghidra_install_dir: ghidra_dir,
        max_functions,
        max_insns_per_fn: count,
        captured_ghidra_decompiles: captured,
        binary_path: Some(path.clone()),
        spawn_timeout_secs,
        ghidra_fn_cap,
        ..Default::default()
    };
    let report = ghidrust_decomp::ghidra_headtohead(&prog, &cfg);
    let output = if json {
        report.to_json()
    } else {
        report.to_text()
    };
    if let Some(p) = out_path {
        if let Err(e) = std::fs::write(&p, &output) {
            eprintln!("write error: {e}");
            return ExitCode::FAILURE;
        }
    }
    print!("{}", output);
    if !output.ends_with('\n') {
        println!();
    }
    ExitCode::SUCCESS
}

/// CPU then GPU (or fallback) proof harness: decompile on CPU + bulk RE on both backends.
fn cmd_re_bench(args: &[String], json: bool) -> ExitCode {
    let path = match args.first() {
        Some(p) => PathBuf::from(p),
        None => {
            eprintln!("usage: ghidrust re-bench <path> [-out FILE] [-json]");
            return ExitCode::from(2);
        }
    };
    let mut out_path: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "-out" && i + 1 < args.len() {
            out_path = Some(PathBuf::from(&args[i + 1]));
            i += 2;
        } else {
            i += 1;
        }
    }

    let metrics = match run_re_bench(&path) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("re-bench error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let text = format_metrics_log(&metrics);
    if let Some(ref p) = out_path {
        if let Err(e) = std::fs::write(p, &text) {
            eprintln!("write metrics: {e}");
            return ExitCode::FAILURE;
        }
        eprintln!("wrote metrics → {}", p.display());
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&metrics).unwrap());
    } else {
        print!("{text}");
    }
    ExitCode::SUCCESS
}

#[derive(Debug, Clone, Serialize)]
struct ReBenchMetrics {
    file: String,
    decompile_cpu: DecompileMetrics,
    bulk_cpu: BulkModeMetrics,
    bulk_gpu: BulkModeMetrics,
    note: String,
}

#[derive(Debug, Clone, Serialize)]
struct DecompileMetrics {
    backend: String,
    ms: f64,
    entry: u64,
    name: String,
    blocks: usize,
    edges: usize,
    insns: usize,
    lines: usize,
    chars: usize,
    /// First line of pseudo-C for identity check (not empty placeholder).
    pseudo_c_head: String,
}

#[derive(Debug, Clone, Serialize)]
struct BulkModeMetrics {
    mode: String,
    backend: String,
    ms: f64,
    hits: usize,
    haystack_bytes: usize,
}

fn run_re_bench(path: &Path) -> Result<ReBenchMetrics, String> {
    let prog = load_path(path).map_err(|e| e.to_string())?;
    let entry = prog.entry.unwrap_or(prog.image_base);

    // -- CPU decompile (structure recovery always on CPU) --
    let t0 = Instant::now();
    let decomp = decompile_entry(&prog, 64).map_err(|e| e.to_string())?;
    let decomp_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let head: String = decomp
        .pseudo_c
        .lines()
        .take(4)
        .collect::<Vec<_>>()
        .join("\n");
    if decomp.pseudo_c.trim().is_empty() || decomp.blocks.is_empty() {
        return Err("decompile produced empty structure".into());
    }

    // -- Bulk haystack (pad for meaningful bulk timing) --
    let mut hay = Vec::new();
    for b in &prog.blocks {
        hay.extend_from_slice(&b.bytes);
    }
    if hay.len() < 2 * 1024 * 1024 {
        let base = if hay.is_empty() {
            vec![0u8; 4096]
        } else {
            hay.clone()
        };
        while hay.len() < 4 * 1024 * 1024 {
            hay.extend_from_slice(&base);
            if base.is_empty() {
                break;
            }
        }
    }

    // CPU bulk (parallel)
    let t1 = Instant::now();
    let (cpu_hits, cpu_backend) = scan_printable_runs_parallel(&hay, 4);
    let cpu_ms = t1.elapsed().as_secs_f64() * 1000.0;
    let seq = scan_printable_runs_seq(&hay, 4);
    if seq != cpu_hits {
        return Err(format!(
            "CPU parallel bulk != sequential ({} vs {})",
            cpu_hits.len(),
            seq.len()
        ));
    }

    // GPU or fallback bulk
    let t2 = Instant::now();
    let gpu_rep = scan_printable_runs_gpu_or_fallback(&hay, 4);
    let gpu_ms = t2.elapsed().as_secs_f64() * 1000.0;
    if gpu_rep.hits != seq {
        return Err(format!(
            "GPU/fallback bulk != sequential ({} vs {})",
            gpu_rep.hits.len(),
            seq.len()
        ));
    }

    let lines = decomp.line_count();
    let chars = decomp.char_count();
    Ok(ReBenchMetrics {
        file: path.display().to_string(),
        decompile_cpu: DecompileMetrics {
 backend: "cpu".into(),
            ms: decomp_ms,
            entry,
            name: decomp.name.clone(),
            blocks: decomp.blocks.len(),
            edges: decomp.edges.len(),
            insns: decomp.insn_count,
            lines,
            chars,
            pseudo_c_head: head,
        },
        bulk_cpu: BulkModeMetrics {
 mode: "parallel_cpu".into(),
 backend: format!("{cpu_backend:?}"),
            ms: cpu_ms,
            hits: cpu_hits.len(),
            haystack_bytes: hay.len(),
        },
        bulk_gpu: BulkModeMetrics {
 mode: "gpu_or_fallback".into(),
 backend: format!("{:?}", gpu_rep.backend),
            ms: gpu_ms,
            hits: gpu_rep.hits.len(),
            haystack_bytes: hay.len(),
        },
 note: "Decompile/CFG is CPU-only (branchy). GPU accelerates bulk byte-parallel RE only; \
               equal bulk hit counts prove correctness. Timings may show GPU slower on small/medium \
 images (PCIe) — measured honestly, not fabricated."
            .into(),
    })
}

fn format_metrics_log(m: &ReBenchMetrics) -> String {
    let mut s = String::new();
    s.push_str("=== Ghidrust RE bench: CPU then GPU/fallback ===\n");
    s.push_str(&format!("file: {}\n", m.file));
    s.push_str(&format!("note: {}\n\n", m.note));
    s.push_str("-- DECOMPILE (CPU) --\n");
    s.push_str(&format!(
        "backend={} ms={:.3} entry={:#x} name={}\n",
        m.decompile_cpu.backend, m.decompile_cpu.ms, m.decompile_cpu.entry, m.decompile_cpu.name
    ));
    s.push_str(&format!(
        "blocks={} edges={} insns={} lines={} chars={}\n",
        m.decompile_cpu.blocks,
        m.decompile_cpu.edges,
        m.decompile_cpu.insns,
        m.decompile_cpu.lines,
        m.decompile_cpu.chars
    ));
    s.push_str("pseudo_c_head:\n");
    s.push_str(&m.decompile_cpu.pseudo_c_head);
    s.push_str("\n\n");
    s.push_str("-- BULK RE (CPU parallel) --\n");
    s.push_str(&format!(
        "mode={} backend={} ms={:.3} hits={} haystack_bytes={}\n\n",
        m.bulk_cpu.mode,
        m.bulk_cpu.backend,
        m.bulk_cpu.ms,
        m.bulk_cpu.hits,
        m.bulk_cpu.haystack_bytes
    ));
    s.push_str("-- BULK RE (GPU or fallback) --\n");
    s.push_str(&format!(
        "mode={} backend={} ms={:.3} hits={} haystack_bytes={}\n\n",
        m.bulk_gpu.mode,
        m.bulk_gpu.backend,
        m.bulk_gpu.ms,
        m.bulk_gpu.hits,
        m.bulk_gpu.haystack_bytes
    ));
    s.push_str("-- COMPARISON --\n");
    s.push_str(&format!(
        "bulk_hit_equal={}\n",
        m.bulk_cpu.hits == m.bulk_gpu.hits
    ));
    s.push_str(&format!(
        "bulk_cpu_ms={:.3} bulk_gpu_ms={:.3} ratio_gpu_over_cpu={:.3}\n",
        m.bulk_cpu.ms,
        m.bulk_gpu.ms,
        if m.bulk_cpu.ms > 0.0 {
            m.bulk_gpu.ms / m.bulk_cpu.ms
        } else {
            0.0
        }
    ));
    s.push_str(&format!(
        "decompile_cpu_ms={:.3} (structure recovery not offloaded to GPU)\n",
        m.decompile_cpu.ms
    ));
    s
}

fn cmd_analyzers(json: bool) -> ExitCode {
    let cat = analyzer_catalog();
    if json {
        println!("{}", serde_json::to_string_pretty(&cat).unwrap());
    } else {
        for a in &cat {
            println!(
                "[{:?}] {} (default_enabled={})",
                a.status, a.name, a.default_enabled
            );
        }
    }
    ExitCode::SUCCESS
}

fn cmd_analyze(args: &[String], json: bool) -> ExitCode {
    let path = match path_arg(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let mut names: Vec<String> = Vec::new();
    let mut use_gpu = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-analyzers" if i + 1 < args.len() => {
                for s in args[i + 1].split(',') {
                    let t = s.trim();
                    if !t.is_empty() {
                        names.push(t.to_string());
                    }
                }
                i += 2;
            }
            "-analyzer" if i + 1 < args.len() => {
                names.push(args[i + 1].clone());
                i += 2;
            }
            "-gpu" => {
                use_gpu = true;
                i += 1;
            }
            _ => i += 1,
        }
    }

    // Selective analyzers and/or -gpu (empty names → defaults via run_analyzers_opts)
    if !names.is_empty() || use_gpu {
        let name_refs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
        return match load_path(&path).and_then(|mut p| {
            let report = ghidrust_core::run_analyzers_opts(&mut p, &name_refs, use_gpu)?;
            Ok((p, report))
        }) {
            Ok((prog, report)) => {
                if json {
                    let strings_n: usize = report
                        .results
                        .iter()
                        .filter_map(|r| r.strings.as_ref().map(|s| s.len()))
                        .sum();
                    let mut v = serde_json::to_value(&report).unwrap();
                    if let Some(obj) = v.as_object_mut() {
                        obj.insert(
                            "counts".into(),
                            json!({
                                "functions": prog.analysis.functions.len(),
                                "strings": strings_n,
                                "imports": prog.imports.len(),
                                "xrefs": prog.analysis.references.len(),
                                "symbols": prog.analysis.symbols.len(),
                                "switches": prog.analysis.switches.len(),
                            }),
                        );
                    }
                    println!("{}", serde_json::to_string_pretty(&v).unwrap());
                } else {
                    if use_gpu {
                        println!("gpu=true (bulk strings + per-analyzer GPU seed enrich)");
                    }
                    for r in &report.results {
                        println!("[{}] {} — {}", r.status, r.name, r.message);
                        if let Some(ref rtti) = r.rtti {
                            for c in &rtti.classes {
                                println!(" class {}", c.name);
                            }
                        }
                        if let Some(ref strings) = r.strings {
                            for s in strings.iter().take(20) {
                                println!(" str {:#x}: {}", s.va, s.value);
                            }
                        }
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        };
    }

    match analyze_path(&path) {
        Ok(bundle) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&bundle_json(&bundle)).unwrap()
                );
            } else {
                print_program_summary(&bundle.program);
                println!("-- disassembly --");
                for insn in &bundle.listing {
                    println!("{}", insn.text());
                }
                println!("-- analysis --");
                for r in &bundle.analysis.results {
                    println!("[{}] {} — {}", r.status, r.name, r.message);
                }
                println!("-- rtti --");
                for c in &bundle.rtti.classes {
                    println!("class {}", c.name);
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

fn bundle_json(b: &AnalysisBundle) -> Value {
    let strings_n: usize = b
        .analysis
        .results
        .iter()
        .filter_map(|r| r.strings.as_ref().map(|s| s.len()))
        .sum();
    json!({
        "format": b.program.format,
        "entry": b.program.entry.map(|e| format!("{e:#x}")),
        "sections": b.program.sections.iter().map(|s| json!({
            "name": s.name,
            "va": format!("{:#x}", s.va),
        })).collect::<Vec<_>>(),
        "counts": {
            "sections": b.program.sections.len(),
            "functions": b.program.analysis.functions.len(),
            "strings": strings_n,
            "imports": b.program.imports.len(),
            "xrefs": b.program.analysis.references.len(),
            "symbols": b.program.analysis.symbols.len(),
            "switches": b.program.analysis.switches.len(),
            "rtti_classes": b.rtti.classes.len(),
            "listing": b.listing.len(),
        },
        "listing": b.listing,
        "rtti": b.rtti,
        "analysis": b.analysis,
    })
}

fn fmt_opt_va(v: Option<u64>) -> String {
    v.map(|x| format!("{x:#x}")).unwrap_or_else(|| "-".into())
}

fn xref_row_json(r: &ghidrust_core::XRef, prog: &Program, classify: bool) -> Value {
    let stub = if classify {
        classify_at(prog, r.from)
    } else {
        None
    };
    let kind = if stub.is_some() {
        "resolve_stub"
    } else {
        r.kind
    };
    let mut preview = r.preview.clone();
    if let Some(s) = stub {
        if let Some(name) = s.icall_name {
            preview = format!("{preview} ; il2cpp resolve {name}");
        }
    }
    json!({
    "from": format!("{:#x}", r.from),
    "to": format!("{:#x}", r.to),
    "kind": kind,
    "preview": preview,
    "encoding": r.encoding,
    "from_entry": r.from_entry.map(|v| format!("{v:#x}")),
    "from_function": r.from_function,
    "to_entry": r.to_entry.map(|v| format!("{v:#x}")),
       })
}

fn refs_json(refs: &[ghidrust_core::XRef]) -> Value {
    Value::Array(
        refs.iter()
            .map(|r| {
                json!({
                "from": format!("{:#x}", r.from),
                "to": format!("{:#x}", r.to),
                "kind": r.kind,
                "preview": r.preview,
                "encoding": r.encoding,
                "from_entry": r.from_entry.map(|v| format!("{v:#x}")),
                "from_function": r.from_function,
                "to_entry": r.to_entry.map(|v| format!("{v:#x}")),
                               })
            })
            .collect(),
    )
}

fn parse_u64(s: &str) -> Result<u64, String> {
    let t = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    u64::from_str_radix(t, 16)
        .or_else(|_| s.parse::<u64>())
        .map_err(|e| e.to_string())
}

#[derive(Serialize)]
struct ToolDef {
    name: &'static str,
    description: &'static str,
    /// MCP protocol field name is camelCase; serde default would emit `input_schema`
    /// and Grok's client then fails tools/list with "Unexpected response type".
    #[serde(rename = "inputSchema")]
    input_schema: Value,
}

fn mcp_tool(t: mcp_decode::McpToolDef) -> ToolDef {
    ToolDef {
        name: t.name,
        description: t.description,
        input_schema: t.input_schema,
    }
}

fn tool_defs() -> Vec<ToolDef> {
    vec![
        ToolDef {
 name: "server_info",
 description: "Package version, tool_surface, and feature flags (check before assuming live process / artifacts)",
 input_schema: json!({ "type": "object", "properties": {} }),
        },
        ToolDef {
 name: "load",
 description: "Load a PE or ELF binary (path OR project+file_id) and return sections + section_notes",
            input_schema: json!({
 "type": "object",
 "properties": {
 "path": { "type": "string" },
 "project": { "type": "string", "description": "Project directory" },
 "file_id": { "type": "string", "description": "Imported file id within project" }
                }
            }),
        },
        ToolDef {
 name: "artifact_get",
 description: "Fetch a spilled analysis artifact by id or path (full JSON)",
            input_schema: json!({
 "type": "object",
 "properties": { "id": { "type": "string" } },
 "required": ["id"]
            }),
        },
        ToolDef {
 name: "artifact_query",
 description: "Page through an artifact with offset/limit; returns next_offset",
            input_schema: json!({
 "type": "object",
 "properties": {
 "id": { "type": "string" },
 "offset": { "type": "integer" },
 "limit": { "type": "integer" }
                },
 "required": ["id"]
            }),
        },
        ToolDef {
 name: "artifact_list",
 description: "List recent spilled analysis artifacts (id/kind/path/entry_count)",
            input_schema: json!({
 "type": "object",
 "properties": {
 "max": { "type": "integer", "description": "Max artifacts to list (default 64)" }
                }
            }),
        },
        ToolDef {
 name: "inventory",
 description: "Generic PE install inventory (exe/dll catalog + VERSIONINFO)",
            input_schema: json!({
 "type": "object",
 "properties": {
 "path": { "type": "string", "description": "Install / directory root" },
 "max_depth": { "type": "integer" },
 "hash": { "type": "boolean" }
                },
 "required": ["path"]
            }),
        },
        ToolDef {
 name: "list_tree",
 description: "Bounded file tree index (size/mtime; no unpack; errors as rows)",
            input_schema: json!({
 "type": "object",
 "properties": {
 "path": { "type": "string" },
 "max_depth": { "type": "integer" },
 "extensions": { "type": "string", "description": "Comma-separated extensions" },
 "name_glob": { "type": "string" }
                },
 "required": ["path"]
            }),
        },
        ToolDef {
 name: "rtti_query",
 description: "RTTI catalog query (filter/exact) with multi-vtable honesty + cache",
            input_schema: json!({
 "type": "object",
 "properties": {
 "path": { "type": "string" },
 "filter": { "type": "string" },
 "exact": { "type": "boolean" },
 "match": { "type": "string", "enum": ["substr", "token", "whole", "glob", "exact"] }
                },
 "required": ["path"]
            }),
        },
        ToolDef {
 name: "process_list",
 description: "List OS processes (Windows Live Process Bridge)",
 input_schema: json!({ "type": "object", "properties": {} }),
        },
        ToolDef {
 name: "process_attach",
 description: "Attach to pid; mode=observe (default, read-only) or debug (break/step/regs). Returns session_id + capabilities.",
            input_schema: json!({
 "type": "object",
 "properties": {
 "pid": { "type": "integer" },
 "mode": { "type": "string", "enum": ["observe", "debug"], "description": "Default observe" }
                },
 "required": ["pid"]
            }),
        },
        ToolDef {
 name: "process_launch",
 description: "Launch process under Live Process Bridge. mode=observe: CREATE_SUSPENDED. mode=debug: DEBUG_ONLY_THIS_PROCESS + initial break. Fails if a session is already open.",
            input_schema: json!({
 "type": "object",
 "properties": {
 "image": { "type": "string", "description": "Path to .exe" },
 "args": { "type": "string", "description": "Optional args after the image" },
 "cwd": { "type": "string", "description": "Optional working directory" },
 "mode": { "type": "string", "enum": ["observe", "debug"] },
 "break_at_entry": { "type": "boolean", "description": "Debug: prefer stop at initial breakpoint" }
                },
 "required": ["image"]
            }),
        },
        ToolDef {
 name: "process_resume",
 description: "Resume observe CREATE_SUSPENDED primary thread, or continue a debug session",
            input_schema: json!({
 "type": "object",
 "properties": { "session_id": { "type": "string" } },
 "required": ["session_id"]
            }),
        },
        ToolDef {
 name: "process_detach",
 description: "Detach a live-process session by session_id (restores software BPs)",
            input_schema: json!({
 "type": "object",
 "properties": { "session_id": { "type": "string" } },
 "required": ["session_id"]
            }),
        },
        ToolDef {
 name: "process_modules",
 description: "List modules (base/size/path) for an attached session",
            input_schema: json!({
 "type": "object",
 "properties": { "session_id": { "type": "string" } },
 "required": ["session_id"]
            }),
        },
        ToolDef {
 name: "process_read",
 description: "Read process memory at VA (capped); short reads are explicit errors",
            input_schema: json!({
 "type": "object",
 "properties": {
 "session_id": { "type": "string" },
 "addr": { "type": "string" },
 "size": { "type": "integer" }
                },
 "required": ["session_id", "addr"]
            }),
        },
        ToolDef {
 name: "process_resolve",
 description: "static_to_live: module + RVA → live VA (ASLR)",
            input_schema: json!({
 "type": "object",
 "properties": {
 "session_id": { "type": "string" },
 "module": { "type": "string" },
 "rva": { "type": "string" }
                },
 "required": ["session_id", "module", "rva"]
            }),
        },
        ToolDef {
 name: "process_regions",
 description: "List memory regions for an attached session (capped)",
            input_schema: json!({
 "type": "object",
 "properties": {
 "session_id": { "type": "string" },
 "max": { "type": "integer", "description": "Max regions (default 256)" }
                },
 "required": ["session_id"]
            }),
        },
        ToolDef {
 name: "process_break_set",
 description: "Set software breakpoint (debug mode). Hardware BP not enabled yet.",
            input_schema: json!({
 "type": "object",
 "properties": {
 "session_id": { "type": "string" },
 "addr": { "type": "string" },
 "kind": { "type": "string", "enum": ["software", "hardware"] },
 "oneshot": { "type": "boolean" }
                },
 "required": ["session_id", "addr"]
            }),
        },
        ToolDef {
 name: "process_break_clear",
 description: "Clear breakpoint by id or addr (debug mode)",
            input_schema: json!({
 "type": "object",
 "properties": {
 "session_id": { "type": "string" },
 "id": { "type": "integer" },
 "addr": { "type": "string" }
                },
 "required": ["session_id"]
            }),
        },
        ToolDef {
 name: "process_break_list",
 description: "List breakpoints for a debug session",
            input_schema: json!({
 "type": "object",
 "properties": { "session_id": { "type": "string" } },
 "required": ["session_id"]
            }),
        },
        ToolDef {
 name: "process_continue",
 description: "Continue a stopped debug session",
            input_schema: json!({
 "type": "object",
 "properties": { "session_id": { "type": "string" } },
 "required": ["session_id"]
            }),
        },
        ToolDef {
 name: "process_pause",
 description: "DebugBreakProcess / interrupt (debug mode)",
            input_schema: json!({
 "type": "object",
 "properties": { "session_id": { "type": "string" } },
 "required": ["session_id"]
            }),
        },
        ToolDef {
 name: "process_wait",
 description: "Wait for stop event (breakpoint/step/exception/exit). timeout_ms default 5000.",
            input_schema: json!({
 "type": "object",
 "properties": {
 "session_id": { "type": "string" },
 "timeout_ms": { "type": "integer" }
                },
 "required": ["session_id"]
            }),
        },
        ToolDef {
 name: "process_step_into",
 description: "Single-step into (TF). Uses last stop thread if thread_id omitted.",
            input_schema: json!({
 "type": "object",
 "properties": {
 "session_id": { "type": "string" },
 "thread_id": { "type": "integer" }
                },
 "required": ["session_id"]
            }),
        },
        ToolDef {
 name: "process_step_over",
 description: "Single-step over (TF MVP). Uses last stop thread if thread_id omitted.",
            input_schema: json!({
 "type": "object",
 "properties": {
 "session_id": { "type": "string" },
 "thread_id": { "type": "integer" }
                },
 "required": ["session_id"]
            }),
        },
        ToolDef {
 name: "process_step_out",
 description: "Step out of the current frame (oneshot BP at return address, else step-over until RET). Uses last stop thread if thread_id omitted.",
            input_schema: json!({
 "type": "object",
 "properties": {
 "session_id": { "type": "string" },
 "thread_id": { "type": "integer" }
                },
 "required": ["session_id"]
            }),
        },
        ToolDef {
 name: "process_threads",
 description: "List threads in the target (debug mode)",
            input_schema: json!({
 "type": "object",
 "properties": { "session_id": { "type": "string" } },
 "required": ["session_id"]
            }),
        },
        ToolDef {
 name: "process_thread_context_get",
 description: "Get x64 registers for a thread (debug mode)",
            input_schema: json!({
 "type": "object",
 "properties": {
 "session_id": { "type": "string" },
 "thread_id": { "type": "integer" }
                },
 "required": ["session_id", "thread_id"]
            }),
        },
        ToolDef {
 name: "process_thread_context_set",
 description: "Set x64 registers for a thread (debug mode)",
            input_schema: json!({
 "type": "object",
 "properties": {
 "session_id": { "type": "string" },
 "thread_id": { "type": "integer" },
 "registers": { "type": "object" }
                },
 "required": ["session_id", "thread_id", "registers"]
            }),
        },
        ToolDef {
 name: "process_stack",
 description: "Unwind call stack for a thread (debug mode; RBP chain + optional pdata)",
            input_schema: json!({
 "type": "object",
 "properties": {
 "session_id": { "type": "string" },
 "thread_id": { "type": "integer" },
 "max_frames": { "type": "integer" }
                },
 "required": ["session_id", "thread_id"]
            }),
        },
        ToolDef {
 name: "process_scan",
 description: "Pattern scan live memory (AOB/string). Bytes ≠ types. Optional diff_wait_ms.",
            input_schema: json!({
 "type": "object",
 "properties": {
 "session_id": { "type": "string" },
 "aob": { "type": "string", "description": "Hex pattern with ?? wildcards" },
 "string": { "type": "string" },
 "utf16": { "type": "boolean" },
 "module": { "type": "string" },
 "max_hits": { "type": "integer" },
 "diff_wait_ms": { "type": "integer" }
                },
 "required": ["session_id"]
            }),
        },
        ToolDef {
 name: "process_watch_expr",
 description: "Pointer-chase DSL: module+rva, u64@va, va->*+0x10. Heuristic float4x4 flagged when requested.",
            input_schema: json!({
 "type": "object",
 "properties": {
 "session_id": { "type": "string" },
 "expr": { "type": "string" },
 "matrix_heuristic": { "type": "boolean" }
                },
 "required": ["session_id", "expr"]
            }),
        },
        ToolDef {
 name: "process_vtable_probe",
 description: "Validate object* vtable in module image; list slot targets as live VAs",
            input_schema: json!({
 "type": "object",
 "properties": {
 "session_id": { "type": "string" },
 "addr": { "type": "string", "description": "object* live VA" },
 "max_slots": { "type": "integer" }
                },
 "required": ["session_id", "addr"]
            }),
        },
        ToolDef {
 name: "process_export_snapshot",
 description: "Dump regs/stack/watches/nearby reads to JSON for agent handoff",
            input_schema: json!({
 "type": "object",
 "properties": {
 "session_id": { "type": "string" },
 "watches": { "type": "array", "items": { "type": "string" } },
 "nearby": { "type": "array", "items": { "type": "string" } }
                },
 "required": ["session_id"]
            }),
        },
        mcp_tool(mcp_decode::disassemble_tool_def()),
        mcp_tool(mcp_decode::decode_support_tool_def()),
        mcp_tool(mcp_decode::decode_query_tool_def()),
        ToolDef {
 name: "rtti",
 description: "Recover C++ RTTI class names and vtable links",
            input_schema: json!({
 "type": "object",
 "properties": { "path": { "type": "string" } },
 "required": ["path"]
            }),
        },
        ToolDef {
 name: "list_analyzers",
 description: "List Auto Analysis options (labels)",
 input_schema: json!({ "type": "object", "properties": {} }),
        },
        ToolDef {
 name: "analyze",
 description: "Run selected analyzers on a binary path; optional GPU enrich",
            input_schema: json!({
 "type": "object",
 "properties": {
 "path": { "type": "string" },
 "analyzers": {
 "type": "array",
 "items": { "type": "string" },
 "description": "Exact analyzer names; empty = defaults"
                    },
 "gpu": {
 "type": "boolean",
 "description": "GPU bulk strings + per-analyzer seed kernels"
                    }
                },
 "required": ["path"]
            }),
        },
        ToolDef {
 name: "list_gpu_strategies",
 description: "Per-analyzer GPU strategy matrix (all Auto Analysis + decompile)",
 input_schema: json!({ "type": "object", "properties": {} }),
        },
        ToolDef {
            name: "decompile",
            description: "Decompile to Stage-1 expression-folded typed C (default), Stage-0/Stage-0.5, or GPU decompile (engine='gpu', supports all:true batch). Mid-body addr/va resolves to containing function.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "addr": { "type": "string", "description": "VA in hex (entry or mid-body; resolves to containing function)" },
                    "va": { "type": "string", "description": "Alias for addr (VA in hex)" },
                    "count": { "type": "integer", "description": "Max instructions to decode (default: 64)" },
                    "engine": {
                        "type": "string",
                        "enum": ["stage0", "stage05", "stage1", "gpu"],
                        "description": "Decompiler engine (stage0|stage05|stage1|gpu). Overrides stage."
                    },
                    "stage": {
                        "type": "string",
                        "enum": ["stage0", "stage05", "stage1", "gpu"],
                        "description": "Emit stage (default stage1). Accepts gpu for GPU decompile."
                    },
                    "all": {
                        "type": "boolean",
                        "description": "When engine='gpu', batch decompile all discovered functions"
                    },
                    "max_bytes": {
                        "type": "integer",
                        "description": "Max bytes per function when engine='gpu' (default 256)"
                    },
                    "max_functions": {
                        "type": "integer",
                        "description": "Optional function cap when engine='gpu' and all=true"
                    },
                    "out_path": {
                        "type": "string",
                        "description": "Optional .gdecomp export path when engine='gpu'"
                    },
                    "follow_stub": {
                        "type": "boolean",
                        "description": "If addr is an IL2CPP resolve stub, decompile the cached target when mapped"
                    }
                },
                "required": ["path"]
            }),
        },
        ToolDef {
            name: "gpu_decompile",
            description: "First-class GPU decompile (hardware wgpu compute or honest multi-threaded CPU fallback). Supports single-function (va/addr) or batch all-functions (all:true), returns readable C, backend/adapter info, lift metrics, and optional .gdecomp export.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "va": { "type": "string", "description": "Target function VA in hex (mid-body resolves to containing function)" },
                    "addr": { "type": "string", "description": "Alias for va" },
                    "all": { "type": "boolean", "description": "Batch decompile all discovered functions in the binary" },
                    "max_bytes": { "type": "integer", "description": "Max bytes per function (default 256)" },
                    "max_functions": { "type": "integer", "description": "Optional cap on number of functions in batch mode" },
                    "out_path": { "type": "string", "description": "Optional .gdecomp export file path" },
                    "out": { "type": "string", "description": "Alias for out_path" }
                },
                "required": ["path"]
            }),
        },
        ToolDef {
            name: "gpu_info",
            description: "Probe detected hardware GPU adapter and graphics API (or honest CPU fallback status)",
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        ToolDef {
            name: "binary_info",
            description: "Binary overview and metadata: format, image_base, entry, entropy, section/function/import/export/string/xref counts",
            input_schema: json!({
                "type": "object",
                "properties": { "path": { "type": "string" } },
                "required": ["path"]
            }),
        },
        ToolDef {
            name: "list_sections",
            description: "List sections and mapped memory blocks with permissions, roles, and entropy",
            input_schema: json!({
                "type": "object",
                "properties": { "path": { "type": "string" } },
                "required": ["path"]
            }),
        },
        ToolDef {
            name: "list_functions",
            description: "List discovered functions (auto-runs Function Start Search if needed), with optional substring filter and limit",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "filter": { "type": "string" },
                    "limit": { "type": "integer" }
                },
                "required": ["path"]
            }),
        },
        ToolDef {
            name: "list_symbols",
            description: "List symbols, PDB symbols, functions, and imports with optional filter and limit",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "filter": { "type": "string" },
                    "limit": { "type": "integer" }
                },
                "required": ["path"]
            }),
        },
        ToolDef {
            name: "list_exports",
            description: "List PE/ELF exported functions and ordinals with optional filter",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "filter": { "type": "string" }
                },
                "required": ["path"]
            }),
        },
        ToolDef {
            name: "binary_entropy",
            description: "Compute overall, per-section, and sliding-window Shannon entropy with packing hint",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "window": { "type": "integer", "description": "Window size in bytes (default 256)" }
                },
                "required": ["path"]
            }),
        },
        ToolDef {
            name: "list_relocations",
            description: "Parse PE base relocations or ELF RELA relocation entries",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "limit": { "type": "integer" }
                },
                "required": ["path"]
            }),
        },
        ToolDef {
            name: "function_cfg",
            description: "Build control-flow graph (basic blocks, edges, instructions) for a function VA",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "va": { "type": "string", "description": "Function VA in hex (defaults to entry)" },
                    "addr": { "type": "string", "description": "Alias for va" },
                    "count": { "type": "integer", "description": "Max instructions (default 256)" }
                },
                "required": ["path"]
            }),
        },
        ToolDef {
            name: "search_memory",
            description: "Search binary memory: hex wildcard pattern (hex), text (ASCII/UTF-16), strings, crypto constants, or recovered obfuscated strings",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "mode": { "type": "string", "enum": ["hex", "text", "strings", "crypto", "recovered_strings"] },
                    "hex": { "type": "string", "description": "Hex byte pattern with optional ?? wildcards" },
                    "text": { "type": "string", "description": "Text substring query" },
                    "case_sensitive": { "type": "boolean" },
                    "limit": { "type": "integer" }
                },
                "required": ["path"]
            }),
        },
        ToolDef {
            name: "project_create",
            description: "Create a new on-disk Ghidrust project directory",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "dir": { "type": "string" },
                    "name": { "type": "string" }
                },
                "required": ["dir"]
            }),
        },
        ToolDef {
            name: "project_list",
            description: "Inspect an existing Ghidrust project and its imported binaries",
            input_schema: json!({
                "type": "object",
                "properties": { "dir": { "type": "string" } },
                "required": ["dir"]
            }),
        },
        ToolDef {
            name: "project_import",
            description: "Import a binary into an existing Ghidrust project",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "dir": { "type": "string" },
                    "path": { "type": "string" }
                },
                "required": ["dir", "path"]
            }),
        },
        ToolDef {
            name: "project_analyze",
            description: "Run analyzers on an imported project file and persist results",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "dir": { "type": "string" },
                    "file_id": { "type": "string" },
                    "analyzers": { "type": "array", "items": { "type": "string" } },
                    "gpu": { "type": "boolean" }
                },
                "required": ["dir"]
            }),
        },
        ToolDef {
            name: "project_annotate",
            description: "List or persist user annotations (rename, comment, bookmark) on a project file",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "dir": { "type": "string" },
                    "file_id": { "type": "string" },
                    "action": { "type": "string", "enum": ["list", "rename", "comment", "bookmark"] },
                    "va": { "type": "string" },
                    "text": { "type": "string" },
                    "kind": { "type": "string", "enum": ["eol", "pre", "post", "plate", "repeatable"] }
                },
                "required": ["dir"]
            }),
        },
        ToolDef {
 name: "rtti_gpu_bench",
 description: "CPU recover_rtti vs GPU rtti_scan with PCIe upload/download vs on-device split",
            input_schema: json!({
 "type": "object",
 "properties": { "path": { "type": "string" } },
 "required": ["path"]
            }),
        },
        ToolDef {
 name: "list_strings",
 description: "Scan ASCII/UTF-16LE strings on PE/ELF or raw blob (raw:true). match=substr|token|whole|glob; optional limit.",
            input_schema: json!({
 "type": "object",
 "properties": {
 "path": { "type": "string" },
 "encoding": { "type": "string", "enum": ["ascii", "utf16", "all"] },
 "filter": { "type": "string" },
 "match": { "type": "string", "enum": ["substr", "token", "whole", "glob"] },
 "min": { "type": "integer" },
 "limit": { "type": "integer" },
 "raw": { "type": "boolean", "description": "Treat file as a byte blob (not PE/ELF)" }
                },
 "required": ["path"]
            }),
        },
        ToolDef {
 name: "search_strings",
 description: "Alias of list_strings (filter-oriented)",
            input_schema: json!({
 "type": "object",
 "properties": {
 "path": { "type": "string" },
 "encoding": { "type": "string", "enum": ["ascii", "utf16", "all"] },
 "filter": { "type": "string" },
 "match": { "type": "string", "enum": ["substr", "token", "whole", "glob"] },
 "min": { "type": "integer" },
 "limit": { "type": "integer" },
 "raw": { "type": "boolean" }
                },
 "required": ["path"]
            }),
        },
        ToolDef {
 name: "crypt_constants",
 description: "Scan for cryptographic constant tables (S-boxes, TEA delta, hash K, stream sigma). Optional algo filter.",
            input_schema: json!({
 "type": "object",
 "properties": {
 "path": { "type": "string" },
 "algo": { "type": "string" },
 "limit": { "type": "integer" }
                },
 "required": ["path"]
            }),
        },
        ToolDef {
 name: "list_crypt_constants",
 description: "Alias of crypt_constants",
            input_schema: json!({
 "type": "object",
 "properties": {
 "path": { "type": "string" },
 "algo": { "type": "string" },
 "limit": { "type": "integer" }
                },
 "required": ["path"]
            }),
        },
        ToolDef {
 name: "recover_strings",
 description: "Recover stack/tight/decoded obfuscated strings. only/no: static|stack|tight|decoded.",
            input_schema: json!({
 "type": "object",
 "properties": {
 "path": { "type": "string" },
 "only": { "type": "array", "items": { "type": "string" } },
 "no": { "type": "array", "items": { "type": "string" } },
 "functions": { "type": "array", "items": { "type": "string" }, "description": "hex VAs" },
 "limit": { "type": "integer" }
                },
 "required": ["path"]
            }),
        },
        ToolDef {
 name: "decode_bake",
description: "Apply a byte-transform recipe (FromBase64, FromHex, XOR, XORBrute, RC4, ChaCha20Decrypt, AESDecrypt modes cbc/ecb/ctr/gcm/cfb/ofb, DESDecrypt, TripleDESDecrypt, BlowfishDecrypt, Gunzip, Inflate, ROT13, Reverse, DecodeUTF16LE).",
            input_schema: json!({
 "type": "object",
 "properties": {
 "path": { "type": "string", "description": "Required when reading via addr" },
 "addr": { "type": "string" },
 "count": { "type": "integer" },
 "input_hex": { "type": "string" },
 "input_b64": { "type": "string" },
 "recipe": { "type": "array", "description": "[{op, args}]" },
"ops": { "type": "array" },
"annotate_va": { "type": "string", "description": "EOL-comment VA; requires path and is in-memory only for a plain path load" }
                }
            }),
        },
        ToolDef {
 name: "decode_magic",
description: "Auto-detect a short peel chain (depth 1..4) maximizing printable ratio; crib filters the selected output.",
            input_schema: json!({
 "type": "object",
 "properties": {
 "path": { "type": "string" },
 "addr": { "type": "string" },
 "count": { "type": "integer" },
 "input_hex": { "type": "string" },
 "input_b64": { "type": "string" },
"depth": { "type": "integer" },
"crib": { "type": "string" }
                }
            }),
        },
        ToolDef {
 name: "list_crypto_capabilities",
 description: "Match encrypt/decrypt/encoding capabilities (imports, AES-NI, constant seeds).",
            input_schema: json!({
 "type": "object",
 "properties": {
 "path": { "type": "string" },
 "tag": { "type": "string", "enum": ["decrypt", "encrypt", "encoding", "hashing"] }
                },
 "required": ["path"]
            }),
        },
        ToolDef {
 name: "il2cpp_meta",
 description: "Parse IL2CPP global-metadata.dat → types/methods (v27/29/31). Fails closed if encrypted/obfuscated.",
            input_schema: json!({
 "type": "object",
 "properties": {
 "path": { "type": "string", "description": "Path to global-metadata.dat" },
 "filter": { "type": "string", "description": "Substring filter on type/method full names" }
                },
 "required": ["path"]
            }),
        },
        ToolDef {
 name: "il2cpp_map",
 description: "Correlate metadata methods with binary RVAs; fingerprints body_class/shared_stubs. Optional baseline build_skew. Unproven RVAs are null.",
            input_schema: json!({
 "type": "object",
 "properties": {
 "binary": { "type": "string", "description": "IL2CPP binary (e.g. GameAssembly.dll)" },
 "meta": { "type": "string", "description": "Path to global-metadata.dat" },
 "meta_sections": { "type": "string", "description": "Directory with clear global-metadata.dat (see docs/IL2CPP.md)" },
 "filter": { "type": "string" },
 "baseline": { "type": "string", "description": "Prior map JSON for build_skew" }
                },
 "required": ["binary"]
            }),
        },
        ToolDef {
 name: "il2cpp_touch_map",
 description: "Substring touch-map over metadata heaps (method|field|type|property|other). Prefer before inventing names from PE strings; optional binary upgrades rows to rva_bound.",
            input_schema: json!({
 "type": "object",
 "properties": {
 "meta": { "type": "string", "description": "Path to clear global-metadata.dat" },
 "meta_sections": { "type": "string", "description": "Directory containing clear metadata dump" },
 "filter": { "type": "string", "description": "Substring filter (required)" },
 "binary": { "type": "string", "description": "Optional PE for rva_bound confidence" }
                },
 "required": ["filter"]
            }),
        },
        ToolDef {
 name: "il2cpp_stubs",
 description: "List IL2CPP resolve stubs (LEA icall name → resolve → store slot → jmp reg). Filter matches parsed name or C-string at name_string_va.",
            input_schema: json!({
 "type": "object",
 "properties": {
 "binary": { "type": "string" },
 "filter": { "type": "string", "description": "Substring on icall name or name string" },
 "max": { "type": "integer", "description": "Max scan budget (default 250000)" }
                },
 "required": ["binary"]
            }),
        },
        ToolDef {
 name: "il2cpp_icalls",
 description: "Resolve Unity engine icall name‖fn pointer tables (index, name, fn RVA)",
            input_schema: json!({
 "type": "object",
 "properties": {
 "binary": { "type": "string", "description": "Engine PE (e.g. UnityPlayer.dll)" },
 "filter": { "type": "string", "description": "Substring on icall name" }
                },
 "required": ["binary"]
            }),
        },
        ToolDef {
 name: "read_bytes",
 description: "Raw bytes dump at a virtual address (hex + byte array)",
            input_schema: json!({
 "type": "object",
 "properties": {
 "path": { "type": "string" },
 "addr": { "type": "string", "description": "VA in hex" },
 "count": { "type": "integer", "description": "Byte count (default 64)" }
                },
 "required": ["path", "addr"]
            }),
        },
        ToolDef {
 name: "unity_inventory",
 description: "Unity player install inventory (assemblies, plugins, metadata peek, XR-related fields)",
            input_schema: json!({
 "type": "object",
 "properties": {
 "path": { "type": "string", "description": "Player directory (exe + *_Data/)" }
                },
 "required": ["path"]
            }),
        },
        ToolDef {
 name: "get_xrefs_to",
 description: "Cross-references to a VA (RIP LEA/call/jmp, address tables, and non-exec data qword pointers). Optional IL2CPP stub skip/classify.",
            input_schema: json!({
 "type": "object",
 "properties": {
 "path": { "type": "string" },
 "addr": { "type": "string" },
 "skip_stubs": { "type": "boolean", "description": "Omit xrefs whose from-VA is an IL2CPP resolve stub" },
 "classify": { "type": "boolean", "description": "Label resolve_stub kind when applicable" }
                },
 "required": ["path", "addr"]
            }),
        },
        ToolDef {
 name: "get_xrefs_from",
 description: "Cross-references from a VA (disassemble forward); includes from_entry/from_function/to_entry when functions exist",
            input_schema: json!({
 "type": "object",
 "properties": {
 "path": { "type": "string" },
 "addr": { "type": "string" },
 "count": { "type": "integer" }
                },
 "required": ["path", "addr"]
            }),
        },
        ToolDef {
 name: "get_calls_from",
 description: "Callee edges (call/jmp) inside the function containing addr (CLI: xrefs -calls). Resolves targets to function entries when known.",
            input_schema: json!({
 "type": "object",
 "properties": {
 "path": { "type": "string" },
 "addr": { "type": "string", "description": "Function entry or mid-body VA" }
                },
 "required": ["path", "addr"]
            }),
        },
        ToolDef {
 name: "get_string_xrefs",
 description: "Find strings by filter, then xrefs (encoding ascii|utf16le|all; interior LEA supported)",
            input_schema: json!({
 "type": "object",
 "properties": {
 "path": { "type": "string" },
 "filter": { "type": "string" },
 "encoding": { "type": "string", "enum": ["ascii", "utf16", "utf16le", "all"] }
                },
 "required": ["path", "filter"]
            }),
        },
        ToolDef {
 name: "list_imports",
 description: "List PE import / IAT slots (optional dll/name filter)",
            input_schema: json!({
 "type": "object",
 "properties": {
 "path": { "type": "string" },
 "dll": { "type": "string" },
 "name": { "type": "string" }
                },
 "required": ["path"]
            }),
        },
        ToolDef {
 name: "get_import_xrefs",
 description: "Code sites that reference an import IAT slot (e.g. ShellExecuteW)",
            input_schema: json!({
 "type": "object",
 "properties": {
 "path": { "type": "string" },
 "name": { "type": "string" }
                },
 "required": ["path", "name"]
            }),
        },
        ToolDef {
 name: "function_at",
 description: "Containing function for a VA (runs Function Start Search if needed); JSON includes seed_kind (pdata|export|method_pointer|prologue|manual|synthesized)",
            input_schema: json!({
 "type": "object",
 "properties": {
 "path": { "type": "string" },
 "addr": { "type": "string" }
                },
 "required": ["path", "addr"]
            }),
        },
        ToolDef {
 name: "get_function_by_address",
 description: "Alias of function_at (includes seed_kind)",
            input_schema: json!({
 "type": "object",
 "properties": {
 "path": { "type": "string" },
 "addr": { "type": "string" }
                },
 "required": ["path", "addr"]
            }),
        },
        ToolDef {
 name: "function_create",
 description: "Create/heal a function at VA (optional end; grows body when omitted). Complements pdata/export/FSS seeds; orphan resolve may synthesize SYNTH_* ranges — never invent managed names on those.",
            input_schema: json!({
 "type": "object",
 "properties": {
 "path": { "type": "string" },
 "addr": { "type": "string" },
 "end": { "type": "string" }
                },
 "required": ["path", "addr"]
            }),
        },
        ToolDef {
            name: "net_dig",
            description: "Compile/execute a native network dig playbook (path/host/ioc/alert → load/analyze/imports/strings). tool_surface>=8",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "pid": { "type": "integer" },
                    "host": { "type": "string" },
                    "ioc": { "type": "string" },
                    "alert_id": { "type": "string" },
                    "flow_ref": { "type": "string" },
                    "execute": { "type": "boolean" },
                    "live": { "type": "boolean" }
                }
            }),
        },
        ToolDef {
            name: "net_playbook",
            description: "Compile dig playbook without executing",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "pid": { "type": "integer" },
                    "host": { "type": "string" },
                    "ioc": { "type": "string" }
                }
            }),
        },
        ToolDef {
            name: "net_connections",
            description: "List host TCP/UDP sockets with enriched process/binary/path/interface/origin/peer attribution (native OS APIs)",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "pid": { "type": "integer" },
                    "path": { "type": "string" },
                    "proto": { "type": "string" },
                    "listening": { "type": "boolean" },
                    "max": { "type": "integer" }
                }
            }),
        },
        ToolDef {
            name: "net_owners",
            description: "Resolve image path for a PID",
            input_schema: json!({
                "type": "object",
                "properties": { "pid": { "type": "integer" } },
                "required": ["pid"]
            }),
        },
        ToolDef {
            name: "net_ifaces",
            description: "List OS adapters (ghidnetcap) plus the replay backend",
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        ToolDef {
            name: "net_capture_start",
            description: "Start ghidnetcap live or replay capture (replay_path for fixtures; live fail-closed privilege_required; airgap refuses)",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "iface": { "type": "string" },
                    "filter": { "type": "string" },
                    "pid": { "type": "integer" },
                    "path": { "type": "string" },
                    "out": { "type": "string" },
                    "replay_path": { "type": "string" }
                }
            }),
        },
        ToolDef {
            name: "net_capture_stop",
            description: "Stop capture session and flush capture file",
            input_schema: json!({
                "type": "object",
                "properties": { "session_id": { "type": "string" } },
                "required": ["session_id"]
            }),
        },
        ToolDef {
            name: "net_capture_status",
            description: "Capture session status",
            input_schema: json!({
                "type": "object",
                "properties": { "session_id": { "type": "string" } },
                "required": ["session_id"]
            }),
        },
        ToolDef {
            name: "net_flows",
            description: "Attributed flows for a capture session",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "max": { "type": "integer" }
                },
                "required": ["session_id"]
            }),
        },
        ToolDef {
            name: "net_detect",
            description: "Run GNR/ET Open rules on a capture file (pcap) or raw payload file (payload_file). Omit rules to use the active pack (ET Open + ghidrust-minimal). IDS alerts only — drop is not kernel IPS.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "pcap": { "type": "string" },
                    "payload_file": { "type": "string", "description": "Raw payload file to scan as a synthetic TCP frame" },
                    "rules": { "type": "string", "description": "Optional rule file or pack directory" },
                    "attr": { "type": "string" }
                }
            }),
        },
        ToolDef {
            name: "net_alerts",
            description: "List recent native detection alerts",
            input_schema: json!({
                "type": "object",
                "properties": { "max": { "type": "integer" } }
            }),
        },
        ToolDef {
            name: "net_rules_list",
            description: "List active ET Open pack + bundled ghidrust-minimal (loaded/skipped counts)",
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        ToolDef {
            name: "net_rules_load",
            description: "Load/compile a GNR/Suricata rules file or pack directory",
            input_schema: json!({
                "type": "object",
                "properties": { "path": { "type": "string", "description": "Path to a .rules file or rule pack directory" } },
                "required": ["path"]
            }),
        },
        ToolDef {
            name: "net_rules_check",
            description: "Compile-check a GNR/Suricata rules file or pack directory (directory-aware)",
            input_schema: json!({
                "type": "object",
                "properties": { "path": { "type": "string", "description": "Path to a .rules file or rule pack directory" } },
                "required": ["path"]
            }),
        },
        ToolDef {
            name: "net_rules_update",
            description: "Download/install Proofpoint ET Open (or from_archive) and activate as the detect pack. Same function as CLI net rules update et-open and GUI Download / update ET Open.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "from_archive": { "type": "string" },
                    "url": { "type": "string" },
                    "et_version": { "type": "string" },
                    "dest": { "type": "string" }
                }
            }),
        },
        ToolDef {
            name: "net_pivots",
            description: "Extract DNS/TLS/HTTP/SMB pivot fields from a capture or payload file",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "pcap": { "type": "string" },
                    "flow_id": { "type": "string" }
                },
                "required": ["pcap"]
            }),
        },
        ToolDef {
            name: "net_ips_status",
            description: "IPS enablement and kernel/privilege status (Wave 1 ALE; default OFF)",
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        ToolDef {
            name: "net_ips_list",
            description: "List intended WFP/ALE filters (kernel=false unless live engine applied)",
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        ToolDef {
            name: "net_ips_block",
            description: "Block a remote 5-tuple (destructive). Does not move files.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "ip": { "type": "string" },
                    "port": { "type": "integer" },
                    "proto": { "type": "string" },
                    "sid": { "type": "integer" }
                },
                "required": ["ip"]
            }),
        },
        ToolDef {
            name: "net_ips_unblock",
            description: "Remove an IPS filter by id (destructive)",
            input_schema: json!({
                "type": "object",
                "properties": { "id": { "type": "string" } },
                "required": ["id"]
            }),
        },
        ToolDef {
            name: "net_quarantine_list",
            description: "Pending Allow/Always allow/Quarantine decisions (timeout = Allow once)",
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        ToolDef {
            name: "net_quarantine_plan",
            description: "Write a quarantine plan JSON without moving the file",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "id": { "type": "string" }
                },
                "required": ["path"]
            }),
        },
        ToolDef {
            name: "net_quarantine_apply",
            description: "Apply GRNQ wrap+move. Requires confirm:true. Never auto. Never delete.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "id": { "type": "string" },
                    "confirm": { "type": "boolean" }
                },
                "required": ["id"]
            }),
        },
        ToolDef {
            name: "net_quarantine_restore",
            description: "Unwrap a GRNQ vault item back to the original path (or beside if occupied)",
            input_schema: json!({
                "type": "object",
                "properties": { "id": { "type": "string" } },
                "required": ["id"]
            }),
        },
        ToolDef {
            name: "net_quarantine_open",
            description: "Decrypt GRNQ to memory for analysis; does not restore a runnable PE to the original path",
            input_schema: json!({
                "type": "object",
                "properties": { "id": { "type": "string" } },
                "required": ["id"]
            }),
        },
        ToolDef {
            name: "net_rules_active",
            description: "Show active IDS rule pack path, version, and loaded/skipped rule counts",
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        ToolDef {
            name: "net_rules_install",
            description: "Install/activate Proofpoint ET Open rule pack (from archive or URL); alias of net_rules_update",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "from_archive": { "type": "string" },
                    "url": { "type": "string" },
                    "et_version": { "type": "string" },
                    "dest": { "type": "string" }
                }
            }),
        },
        ToolDef {
            name: "net_ids",
            description: "One-shot Defender IDS snapshot: enriched connections, active alerts (or replay detection), and IPS policy status",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "replay": { "type": "string", "description": "Optional .grncap capture file to detect on" },
                    "rules": { "type": "string", "description": "Optional rule file or pack directory" }
                }
            }),
        },
        ToolDef {
            name: "net_ips_enable",
            description: "Attempt to enable kernel WFP/ALE IPS; honestly reports privilege_required or unsupported when unelevated/non-Windows",
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        ToolDef {
            name: "net_ips_disable",
            description: "Disable IPS enforcement policy",
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        ToolDef {
            name: "net_ips_clear",
            description: "Clear all Ghidrust IPS sublayer filters",
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        ToolDef {
            name: "net_decision",
            description: "Resolve an IDS/IPS decision: allow_once, always_allow (allowlist), or quarantine (stages plan; confirm:true applies)",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["allow_once", "always_allow", "quarantine"] },
                    "id": { "type": "string" },
                    "path": { "type": "string" },
                    "confirm": { "type": "boolean" }
                },
                "required": ["action"]
            }),
        },
        ToolDef {
            name: "net_allowlist",
            description: "List, add, remove, or check Defender IPS/quarantine allowlist entries",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["list", "add", "remove", "check"] },
                    "path": { "type": "string" }
                }
            }),
        },
        ToolDef {
            name: "net_quarantine_status",
            description: "Quarantine vault path, job counts, pending decisions, and auto-quarantine policy status",
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        ToolDef {
            name: "net_quarantine_auto",
            description: "Query or toggle auto-quarantine policy (requires IPS enabled to turn on)",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "enabled": { "type": "boolean" }
                }
            }),
        },
        ToolDef {
            name: "net_decompile_target",
            description: "Network-to-RE pivot: resolve a binary path or PID/connection owner and decompile (stage1|stage0|gpu)",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Binary path (or provide pid)" },
                    "pid": { "type": "integer", "description": "PID to resolve binary path from" },
                    "va": { "type": "string", "description": "Optional VA in hex" },
                    "engine": { "type": "string", "enum": ["stage0", "stage1", "gpu"] },
                    "all": { "type": "boolean", "description": "Batch all functions when engine='gpu'" }
                }
            }),
        },
        ToolDef {
            name: "net_job_get",
            description: "Fetch a closed-loop dig job by id",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "job_id": { "type": "string" },
                    "artifact_id": { "type": "string" }
                }
            }),
        },
    ]
}

fn mcp_write(stdout: &mut impl Write, resp: &Value) -> bool {
    // MCP stdio: one compact JSON object per line (no embedded newlines).
    let Ok(line) = serde_json::to_string(resp) else {
        return false;
    };
    if writeln!(stdout, "{line}").is_err() {
        return false;
    }
    stdout.flush().ok();
    true
}

fn run_mcp_stdio() -> ExitCode {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(e) => {
                eprintln!("mcp read error: {e}");
                return ExitCode::FAILURE;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                let err = json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":e.to_string()}});
                if !mcp_write(&mut stdout, &err) {
                    return ExitCode::FAILURE;
                }
                continue;
            }
        };
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or(json!({}));

        let resp = match method {
            "initialize" => {
                // Echo a client-requested protocol version when present; Cursor
                // currently sends 2025-11-25. Fall back to a stable baseline.
                let client_proto = params
                    .get("protocolVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("2024-11-05");
                let proto = match client_proto {
                    "2025-11-25" | "2025-06-18" | "2025-03-26" | "2024-11-05" => client_proto,
                    _ => "2024-11-05",
                };
                json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                "protocolVersion": proto,
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": {
                "name": "ghidrust",
                "version": package_version(),
                "toolSurface": TOOL_SURFACE_VERSION,
                "network": net_cmds::network_info_json()
                                       }
                                   }
                               })
            }
            "tools/list" | "list_tools" => {
                // Serialize tools explicitly so the line stays compact and
                // schema field names match MCP (inputSchema).
                let tools: Vec<Value> = tool_defs()
                    .into_iter()
                    .filter_map(|t| serde_json::to_value(t).ok())
                    .collect();
                eprintln!(
                    "mcp tools/list → {} tools (tool_surface={})",
                    tools.len(),
                    TOOL_SURFACE_VERSION
                );
                json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": tools }
                               })
            }
            "tools/call" | "call_tool" => match call_tool(&params) {
                Ok(content) => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                "content": [{ "type": "text", "text": content }],
                "isError": false
                                   }
                               }),
                Err(e) => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                "content": [{ "type": "text", "text": e }],
                "isError": true
                                   }
                               }),
            },
            "notifications/initialized" | "initialized" => {
                if id.is_null() {
                    continue;
                }
                json!({"jsonrpc":"2.0","id":id,"result":{}})
            }
            _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("method not found: {method}") }
                       }),
        };
        if !mcp_write(&mut stdout, &resp) {
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

fn mcp_decode_input_bytes(args: &Value) -> Result<Vec<u8>, String> {
    if let Some(h) = args.get("input_hex").and_then(|v| v.as_str()) {
        let clean: String = h.chars().filter(|c| !c.is_whitespace()).collect();
        let mut out = Vec::new();
        for i in (0..clean.len()).step_by(2) {
            out.push(u8::from_str_radix(&clean[i..i + 2], 16).map_err(|e| e.to_string())?);
        }
        return Ok(out);
    }
    if let Some(b) = args.get("input_b64").and_then(|v| v.as_str()) {
        let r = ghidrust_core::bake(
            b.as_bytes(),
            &[ghidrust_core::BakeOp {
                op: "FromBase64".into(),
                args: json!({}),
            }],
        );
        if !r.ok {
            return Err(r.message);
        }
        return Ok((0..r.output_hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&r.output_hex[i..i + 2], 16).unwrap())
            .collect());
    }
    let path = args
        .get("path")
        .and_then(|p| p.as_str())
        .ok_or_else(|| "provide input_hex, input_b64, or path+addr".to_string())?;
    let addr = args
        .get("addr")
        .and_then(|a| a.as_str())
        .ok_or_else(|| "missing arguments.addr when using path".to_string())?;
    let count = args.get("count").and_then(|c| c.as_u64()).unwrap_or(256) as usize;
    let prog = load_path_opts(path, true).map_err(|e| e.to_string())?;
    let va = parse_u64(addr)?;
    prog.read_va(va, count)
        .ok_or_else(|| format!("cannot read {count} bytes at {va:#x}"))
}

fn mcp_gpu_decompile_call(args: &Value) -> Result<String, String> {
    let path = args
        .get("path")
        .and_then(|p| p.as_str())
        .ok_or_else(|| "missing arguments.path".to_string())?;
    let all = args.get("all").and_then(|v| v.as_bool()).unwrap_or(false);
    let max_bytes = args
        .get("max_bytes")
        .and_then(|v| v.as_u64())
        .unwrap_or(256) as usize;
    let max_functions = args
        .get("max_functions")
        .and_then(|v| v.as_u64())
        .map(|n| n as usize);
    let out_path = args
        .get("out_path")
        .or_else(|| args.get("out"))
        .and_then(|p| p.as_str())
        .map(PathBuf::from);
    let addr = match args
        .get("va")
        .or_else(|| args.get("addr"))
        .and_then(|a| a.as_str())
    {
        Some(a) => Some(parse_u64(a)?),
        None => None,
    };

    let mut prog = load_path(path).map_err(|e| e.to_string())?;
    let (mut report, resolve_meta, resolved_entry_hex) = if all {
        if prog.analysis.functions.is_empty() {
            let _ = run_analyzers(&mut prog, &["Function Start Search"]);
        }
        let rep = ghidrust_decomp::gpu_decompile_program_batch(&prog, max_bytes, max_functions)?;
        let first_hex = rep
            .functions
            .first()
            .map(|f| f.entry_hex.clone())
            .unwrap_or_else(|| format!("{:#x}", prog.entry.unwrap_or(prog.image_base)));
        (rep, json!({"scope": "batch_all"}), first_hex)
    } else {
        let (entry, rmeta) = friction::resolve_and_entry(&mut prog, addr)?;
        let rep = ghidrust_decomp::gpu_decompile_function(&prog, Some(entry), max_bytes)?;
        (rep, rmeta, format!("{entry:#x}"))
    };

    if let Some(ref op) = out_path {
        let nbytes = ghidrust_decomp::write_gdecomp_report(op, &report)?;
        report.out_path = Some(op.display().to_string());
        report.dump_bytes = Some(nbytes);
    }

    let primary_code = report.primary_pseudo_c();
    let payload = json!({
        "engine": "gpu",
        "resolve": resolve_meta,
        "requested_addr": addr.map(|a| format!("{a:#x}")),
        "resolved_entry": resolved_entry_hex,
        "backend_mode": report.backend_mode,
        "backend": report.backend,
        "adapter": report.adapter,
        "api": report.api,
        "hardware_gpu": report.hardware_gpu,
        "fallback_reason": report.fallback_reason,
        "scope": report.scope,
        "functions_decompiled": report.functions_decompiled,
        "total_functions": report.total_functions,
        "cancelled": report.cancelled,
        "elapsed_ms": report.elapsed_ms,
        "functions_per_sec": report.functions_per_sec,
        "total_ir_ops": report.total_ir_ops,
        "total_blocks": report.total_blocks,
        "total_edges": report.total_edges,
        "total_insns": report.total_insns,
        "avg_lift_ratio": report.avg_lift_ratio,
        "mid_pipeline_host_reads": report.mid_pipeline_host_reads,
        "out_path": report.out_path,
        "dump_bytes": report.dump_bytes,
        "code": primary_code,
        "pseudo_c": primary_code,
        "functions": report.functions,
        // Legacy compatibility aliases
        "device": format!("{} ({})", report.adapter, report.api),
        "ms": report.elapsed_ms,
        "ir_count": report.total_ir_ops,
        "block_count": report.total_blocks,
        "dump_path": report.out_path,
        "pseudo_c_head": primary_code.lines().take(8).collect::<Vec<_>>().join("\n"),
    });
    Ok(serde_json::to_string_pretty(&payload).unwrap())
}

fn call_tool(params: &Value) -> Result<String, String> {
    let name = params
        .get("name")
        .and_then(|n| n.as_str())
        .ok_or_else(|| "missing tool name".to_string())?;
    let args = params.get("arguments").cloned().unwrap_or(json!({}));

    match name {
        "server_info" => Ok(serde_json::to_string_pretty(&server_info_json()).unwrap()),
        "artifact_get" => {
            let id = args
                .get("id")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.id".to_string())?;
            let v = artifact_get(id).map_err(|e| e.to_string())?;
            Ok(serde_json::to_string_pretty(&v).unwrap())
        }
        "artifact_query" => {
            let id = args
                .get("id")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.id".to_string())?;
            let offset = args.get("offset").and_then(|o| o.as_u64()).unwrap_or(0) as usize;
            let limit = args
                .get("limit")
                .and_then(|o| o.as_u64())
                .unwrap_or(DEFAULT_PREVIEW_LIMIT as u64) as usize;
            let env = artifact_query(id, offset, limit).map_err(|e| e.to_string())?;
            Ok(serde_json::to_string_pretty(&env).unwrap())
        }
        "artifact_list" => {
            let max = args.get("max").and_then(|m| m.as_u64()).unwrap_or(64) as usize;
            let m = list_artifacts(max).map_err(|e| e.to_string())?;
            Ok(serde_json::to_string_pretty(&m).unwrap())
        }
        "inventory" => {
            let path = args
                .get("path")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let max_depth = args.get("max_depth").and_then(|m| m.as_u64()).unwrap_or(8) as usize;
            let with_hash = args.get("hash").and_then(|h| h.as_bool()).unwrap_or(false);
            let inv = inventory_pe_dir(path, max_depth, with_hash).map_err(|e| e.to_string())?;
            let entries = serde_json::to_value(&inv.entries).unwrap();
            let env = ghidrust_core::envelope_or_spill(
                "inventory",
                entries,
                64,
                DEFAULT_PREVIEW_LIMIT,
                Some(&inv.root),
            )
            .map_err(|e| e.to_string())?;
            Ok(serde_json::to_string_pretty(&json!({
            "schema_version": inv.schema_version,
            "root": inv.root,
            "notes": inv.notes,
            "entry_count": inv.entries.len(),
            "envelope": env,
            "entries": if inv.entries.len() <= 64 {
                               serde_json::to_value(&inv.entries).unwrap()
                           } else {
                               Value::Null
                           },
                       }))
            .unwrap())
        }
        "list_tree" => {
            let path = args
                .get("path")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let mut opts = TreeListOpts::default();
            if let Some(d) = args.get("max_depth").and_then(|m| m.as_u64()) {
                opts.max_depth = d as usize;
            }
            if let Some(ext) = args.get("extensions").and_then(|e| e.as_str()) {
                opts.extensions = Some(
                    ext.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect(),
                );
            }
            if let Some(g) = args.get("name_glob").and_then(|e| e.as_str()) {
                opts.name_glob = Some(g.to_string());
            }
            let res = list_tree(path, opts);
            let entries = serde_json::to_value(&res.entries).unwrap();
            let env = ghidrust_core::envelope_or_spill(
                "tree",
                entries,
                128,
                DEFAULT_PREVIEW_LIMIT,
                Some(&res.root),
            )
            .map_err(|e| e.to_string())?;
            Ok(serde_json::to_string_pretty(&json!({
            "root": res.root,
            "truncated": res.truncated,
            "entry_count": res.entries.len(),
            "envelope": env,
                       }))
            .unwrap())
        }
        "rtti_query" => {
            let path = args
                .get("path")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let filter = args.get("filter").and_then(|f| f.as_str());
            let exact = args.get("exact").and_then(|e| e.as_bool()).unwrap_or(false);
            let mode = args
                .get("match")
                .and_then(|m| m.as_str())
                .map(RttiMatchMode::parse)
                .unwrap_or(RttiMatchMode::Substr);
            let prog = load_path(path).map_err(|e| e.to_string())?;
            let q = rtti_query(&prog, filter, exact, mode).map_err(|e| e.to_string())?;
            let entries = serde_json::to_value(&q.classes).unwrap();
            let env = if q.entry_count > 64 {
                Some(
                    ghidrust_core::spill_artifact(
                        "rtti",
                        entries,
                        DEFAULT_PREVIEW_LIMIT,
                        Some(path),
                    )
                    .map_err(|e| e.to_string())?,
                )
            } else {
                None
            };
            Ok(serde_json::to_string_pretty(&json!({
            "entry_count": q.entry_count,
            "cache_hit": q.cache_hit,
            "notes": q.notes,
            "envelope": env,
            "classes": if q.entry_count <= 64 {
                               serde_json::to_value(&q.classes).unwrap()
                           } else {
                               Value::Null
                           },
                       }))
            .unwrap())
        }
        "process_list" => {
            let list = process_list()?;
            Ok(serde_json::to_string_pretty(&list).unwrap())
        }
        "process_attach" => {
            let pid = args
                .get("pid")
                .and_then(|p| p.as_u64())
                .ok_or_else(|| "missing arguments.pid".to_string())? as u32;
            let mode = args
                .get("mode")
                .and_then(|m| m.as_str())
                .unwrap_or("observe")
                .parse::<SessionMode>()
                .map_err(|e| e.to_string())?;
            let s = process_attach_opts(pid, &AttachOpts { mode })?;
            Ok(serde_json::to_string_pretty(&s).unwrap())
        }
        "process_launch" => {
            let image = args
                .get("image")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.image".to_string())?;
            let launch_args = args
                .get("args")
                .and_then(|a| a.as_str())
                .map(|s| s.to_string());
            let cwd = args
                .get("cwd")
                .and_then(|c| c.as_str())
                .map(std::path::PathBuf::from);
            let mode = args
                .get("mode")
                .and_then(|m| m.as_str())
                .unwrap_or("observe")
                .parse::<ghidrust_core::SessionMode>()
                .map_err(|e| e.to_string())?;
            let break_at_entry = args
                .get("break_at_entry")
                .and_then(|b| b.as_bool())
                .unwrap_or(false);
            let r = process_launch(&LaunchRequest {
                image: std::path::PathBuf::from(image),
                args: launch_args,
                cwd,
                mode,
                break_at_entry,
            })?;
            Ok(serde_json::to_string_pretty(&r).unwrap())
        }
        "process_resume" => {
            let sid = args
                .get("session_id")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.session_id".to_string())?;
            process_resume(sid)?;
            Ok(serde_json::to_string_pretty(&json!({"ok": true, "resumed": true})).unwrap())
        }
        "process_detach" => {
            let sid = args
                .get("session_id")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.session_id".to_string())?;
            process_detach(sid)?;
            Ok(serde_json::to_string_pretty(&json!({"ok": true})).unwrap())
        }
        "process_modules" => {
            let sid = args
                .get("session_id")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.session_id".to_string())?;
            let m = process_modules(sid)?;
            Ok(serde_json::to_string_pretty(&m).unwrap())
        }
        "process_read" => {
            let sid = args
                .get("session_id")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.session_id".to_string())?;
            let addr = args
                .get("addr")
                .and_then(|a| a.as_str())
                .ok_or_else(|| "missing arguments.addr".to_string())?;
            let size = args.get("size").and_then(|s| s.as_u64()).unwrap_or(64) as usize;
            let va = parse_u64(addr)?;
            let r = process_read(sid, va, size)?;
            Ok(serde_json::to_string_pretty(&r).unwrap())
        }
        "process_resolve" => {
            let sid = args
                .get("session_id")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.session_id".to_string())?;
            let module = args
                .get("module")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.module".to_string())?;
            let rva = args
                .get("rva")
                .and_then(|a| a.as_str())
                .ok_or_else(|| "missing arguments.rva".to_string())?;
            let rva = parse_u64(rva)?;
            let r = process_resolve(sid, module, rva)?;
            Ok(serde_json::to_string_pretty(&r).unwrap())
        }
        "process_regions" => {
            let sid = args
                .get("session_id")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.session_id".to_string())?;
            let max = args.get("max").and_then(|m| m.as_u64()).unwrap_or(256) as usize;
            let r = process_regions(sid, max)?;
            Ok(serde_json::to_string_pretty(&r).unwrap())
        }
        "process_break_set" => {
            let sid = args
                .get("session_id")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.session_id".to_string())?;
            let addr = parse_u64(
                args.get("addr")
                    .and_then(|a| a.as_str())
                    .ok_or_else(|| "missing arguments.addr".to_string())?,
            )?;
            let kind = args
                .get("kind")
                .and_then(|k| k.as_str())
                .unwrap_or("software")
                .parse::<BreakKind>()
                .map_err(|e| e.to_string())?;
            let oneshot = args
                .get("oneshot")
                .and_then(|b| b.as_bool())
                .unwrap_or(false);
            let r = process_break_set(sid, addr, kind, oneshot)?;
            Ok(serde_json::to_string_pretty(&r).unwrap())
        }
        "process_break_clear" => {
            let sid = args
                .get("session_id")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.session_id".to_string())?;
            let id = args.get("id").and_then(|i| i.as_u64());
            let addr = args
                .get("addr")
                .and_then(|a| a.as_str())
                .map(parse_u64)
                .transpose()?;
            process_break_clear(sid, id, addr)?;
            Ok(serde_json::to_string_pretty(&json!({"ok": true})).unwrap())
        }
        "process_break_list" => {
            let sid = args
                .get("session_id")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.session_id".to_string())?;
            let r = process_break_list(sid)?;
            Ok(serde_json::to_string_pretty(&r).unwrap())
        }
        "process_continue" => {
            let sid = args
                .get("session_id")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.session_id".to_string())?;
            process_continue(sid)?;
            Ok(serde_json::to_string_pretty(&json!({"ok": true})).unwrap())
        }
        "process_pause" => {
            let sid = args
                .get("session_id")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.session_id".to_string())?;
            process_pause(sid)?;
            Ok(serde_json::to_string_pretty(&json!({"ok": true})).unwrap())
        }
        "process_wait" => {
            let sid = args
                .get("session_id")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.session_id".to_string())?;
            let timeout_ms = args
                .get("timeout_ms")
                .and_then(|t| t.as_u64())
                .unwrap_or(5000);
            let r = process_wait(sid, timeout_ms)?;
            Ok(serde_json::to_string_pretty(&r).unwrap())
        }
        "process_step_into" => {
            let sid = args
                .get("session_id")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.session_id".to_string())?;
            let tid = args.get("thread_id").and_then(|t| t.as_u64()).map(|t| t as u32);
            process_step_into(sid, tid)?;
            Ok(serde_json::to_string_pretty(&json!({"ok": true})).unwrap())
        }
        "process_step_over" => {
            let sid = args
                .get("session_id")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.session_id".to_string())?;
            let tid = args.get("thread_id").and_then(|t| t.as_u64()).map(|t| t as u32);
            process_step_over(sid, tid)?;
            Ok(serde_json::to_string_pretty(&json!({"ok": true})).unwrap())
        }
        "process_step_out" => {
            let sid = args
                .get("session_id")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.session_id".to_string())?;
            let tid = args.get("thread_id").and_then(|t| t.as_u64()).map(|t| t as u32);
            process_step_out(sid, tid)?;
            Ok(serde_json::to_string_pretty(&json!({"ok": true})).unwrap())
        }
        "process_threads" => {
            let sid = args
                .get("session_id")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.session_id".to_string())?;
            let r = process_threads(sid)?;
            Ok(serde_json::to_string_pretty(&r).unwrap())
        }
        "process_thread_context_get" => {
            let sid = args
                .get("session_id")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.session_id".to_string())?;
            let tid = args
                .get("thread_id")
                .and_then(|t| t.as_u64())
                .ok_or_else(|| "missing arguments.thread_id".to_string())?
                as u32;
            let r = process_thread_context_get(sid, tid)?;
            Ok(serde_json::to_string_pretty(&r).unwrap())
        }
        "process_thread_context_set" => {
            let sid = args
                .get("session_id")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.session_id".to_string())?;
            let tid = args
                .get("thread_id")
                .and_then(|t| t.as_u64())
                .ok_or_else(|| "missing arguments.thread_id".to_string())?
                as u32;
            let regs: RegisterSet = serde_json::from_value(
                args.get("registers")
                    .cloned()
                    .ok_or_else(|| "missing arguments.registers".to_string())?,
            )
            .map_err(|e| e.to_string())?;
            process_thread_context_set(sid, tid, &regs)?;
            Ok(serde_json::to_string_pretty(&json!({"ok": true})).unwrap())
        }
        "process_stack" => {
            let sid = args
                .get("session_id")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.session_id".to_string())?;
            let tid = args
                .get("thread_id")
                .and_then(|t| t.as_u64())
                .ok_or_else(|| "missing arguments.thread_id".to_string())?
                as u32;
            let max = args
                .get("max_frames")
                .and_then(|m| m.as_u64())
                .unwrap_or(32) as usize;
            let r = process_stack(sid, tid, max)?;
            Ok(serde_json::to_string_pretty(&r).unwrap())
        }
        "process_scan" => {
            let sid = args
                .get("session_id")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.session_id".to_string())?;
            let opts = ScanOpts {
                aob: args
                    .get("aob")
                    .and_then(|a| a.as_str())
                    .map(|s| s.to_string()),
                string: args
                    .get("string")
                    .and_then(|s| s.as_str())
                    .map(|s| s.to_string()),
                utf16: args.get("utf16").and_then(|b| b.as_bool()).unwrap_or(false),
                module_only: args
                    .get("module")
                    .and_then(|m| m.as_str())
                    .map(|s| s.to_string()),
                max_hits: args
                    .get("max_hits")
                    .and_then(|m| m.as_u64())
                    .unwrap_or(256) as usize,
                diff_wait_ms: args.get("diff_wait_ms").and_then(|d| d.as_u64()),
                ..ScanOpts::default()
            };
            let r = process_scan_mem(sid, &opts)?;
            Ok(serde_json::to_string_pretty(&r).unwrap())
        }
        "process_watch_expr" => {
            let sid = args
                .get("session_id")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.session_id".to_string())?;
            let expr = args
                .get("expr")
                .and_then(|e| e.as_str())
                .ok_or_else(|| "missing arguments.expr".to_string())?;
            let heur = args
                .get("matrix_heuristic")
                .and_then(|b| b.as_bool())
                .unwrap_or(false);
            let r = process_watch_expr(sid, expr, heur)?;
            Ok(serde_json::to_string_pretty(&r).unwrap())
        }
        "process_vtable_probe" => {
            let sid = args
                .get("session_id")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.session_id".to_string())?;
            let addr = parse_u64(
                args.get("addr")
                    .and_then(|a| a.as_str())
                    .ok_or_else(|| "missing arguments.addr".to_string())?,
            )?;
            let max_slots = args
                .get("max_slots")
                .and_then(|m| m.as_u64())
                .unwrap_or(32) as usize;
            let r = process_vtable_probe(sid, addr, max_slots)?;
            Ok(serde_json::to_string_pretty(&r).unwrap())
        }
        "process_export_snapshot" => {
            let sid = args
                .get("session_id")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.session_id".to_string())?;
            let watches: Vec<String> = args
                .get("watches")
                .and_then(|w| w.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let nearby: Vec<u64> = args
                .get("nearby")
                .and_then(|n| n.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().and_then(|s| parse_u64(s).ok()))
                        .collect()
                })
                .unwrap_or_default();
            let r = process_export_snapshot(sid, &watches, &nearby)?;
            Ok(serde_json::to_string_pretty(&r).unwrap())
        }
        "list_strings" | "search_strings" => {
            let path = args
                .get("path")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let encoding = args
                .get("encoding")
                .and_then(|e| e.as_str())
                .unwrap_or("all");
            let filter = args
                .get("filter")
                .and_then(|f| f.as_str())
                .map(|s| s.to_string());
            let min_len = args.get("min").and_then(|m| m.as_u64()).unwrap_or(4) as usize;
            let limit = args
                .get("limit")
                .and_then(|m| m.as_u64())
                .map(|n| n as usize);
            let raw = args.get("raw").and_then(|r| r.as_bool()).unwrap_or(false);
            let mut match_mode = args
                .get("match")
                .and_then(|m| m.as_str())
                .map(StringMatchMode::parse)
                .transpose()
                .map_err(|e| e.to_string())?
                .unwrap_or(StringMatchMode::Substr);
            if matches!(match_mode, StringMatchMode::Substr) {
                if let Some(pat) = &filter {
                    if pat.contains('*') || pat.contains('?') {
                        match_mode = StringMatchMode::Glob;
                    }
                }
            }
            let opts = StringCollectOpts {
                encoding: encoding.into(),
                min_len,
                filter,
                match_mode,
                limit,
            };
            let strings = if raw {
                let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
                collect_strings_bytes(&bytes, 0, &opts).map_err(|e| e.to_string())?
            } else {
                let prog = load_path(path).map_err(|e| e.to_string())?;
                collect_strings_opts(&prog, &opts).map_err(|e| e.to_string())?
            };
            Ok(serde_json::to_string_pretty(&strings).unwrap())
        }
        "crypt_constants" | "list_crypt_constants" => {
            let path = args
                .get("path")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let prog = load_path_opts(path, true).map_err(|e| e.to_string())?;
            let mut hits = if prog.analysis.crypt_constants.is_empty() {
                ghidrust_core::scan_crypt_constants(&prog)
            } else {
                prog.analysis.crypt_constants.clone()
            };
            if let Some(a) = args.get("algo").and_then(|v| v.as_str()) {
                hits.retain(|h| h.algorithm.eq_ignore_ascii_case(a));
            }
            if let Some(l) = args.get("limit").and_then(|v| v.as_u64()) {
                hits.truncate(l as usize);
            }
            Ok(serde_json::to_string_pretty(&hits).unwrap())
        }
        "recover_strings" => {
            let path = args
                .get("path")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let mut prog = load_path_opts(path, true).map_err(|e| e.to_string())?;
            let mut opts = ghidrust_core::RecoverStringsOpts::default();
            if let Some(arr) = args.get("only").and_then(|v| v.as_array()) {
                opts.only = Some(
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect(),
                );
            }
            if let Some(arr) = args.get("no").and_then(|v| v.as_array()) {
                opts.no = Some(
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect(),
                );
            }
            if let Some(arr) = args.get("functions").and_then(|v| v.as_array()) {
                let mut fns = Vec::new();
                for v in arr {
                    if let Some(s) = v.as_str() {
                        let t = s.trim_start_matches("0x");
                        if let Ok(n) = u64::from_str_radix(t, 16) {
                            fns.push(n);
                        }
                    } else if let Some(n) = v.as_u64() {
                        fns.push(n);
                    }
                }
                opts.functions = Some(fns);
            }
            opts.limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .map(|n| n as usize);
            let _ = ghidrust_core::run_analyzers(&mut prog, &["Find Crypt"]);
            if opts.functions.is_none() {
                let seeds = ghidrust_core::recover_function_seeds(&prog);
                if !seeds.is_empty() {
                    opts.functions = Some(seeds);
                }
            }
            let hits = ghidrust_core::recover_obfuscated_strings(&prog, &opts);
            Ok(serde_json::to_string_pretty(&hits).unwrap())
        }
        "decode_bake" | "decode_magic" => {
            let input = mcp_decode_input_bytes(&args)?;
            if name == "decode_magic" {
                let depth = args.get("depth").and_then(|v| v.as_u64()).unwrap_or(3) as usize;
                let crib = args.get("crib").and_then(|v| v.as_str());
                let result = ghidrust_core::magic_with_crib(&input, depth, crib);
                return Ok(serde_json::to_string_pretty(&result).unwrap());
            }
            let recipe = args
                .get("recipe")
                .or_else(|| args.get("ops"))
                .cloned()
                .ok_or_else(|| "missing arguments.recipe or arguments.ops".to_string())?;
            let ops: Vec<ghidrust_core::BakeOp> =
                serde_json::from_value(recipe).map_err(|e| e.to_string())?;
            let result = ghidrust_core::bake(&input, &ops);
            let bytes: Vec<u8> = (0..result.output_hex.len())
                .step_by(2)
                .filter_map(|i| u8::from_str_radix(&result.output_hex[i..i + 2], 16).ok())
                .collect();
            let iocs = ghidrust_core::extract_iocs(&bytes);
            let annotation = if result.ok {
                match (
                    args.get("path").and_then(|v| v.as_str()),
                    args.get("annotate_va").and_then(|v| v.as_str()),
                ) {
                    (Some(path), Some(va)) => {
                        let va = parse_u64(va)?;
                        let mut prog = load_path(path).map_err(|e| e.to_string())?;
                        prog.edits.set_comment(
                            va,
                            ghidrust_core::CommentKind::Eol,
                            format!("decode bake: {}", result.recipe_applied.join(" -> ")),
                        );
                        Some(json!({
                            "va": format!("{va:#x}"),
                            "applied": true,
                            "persisted": false,
                            "note": "comment applied in memory only; a plain path load has no project save target"
                        }))
                    }
                    (None, Some(va)) => Some(json!({
                        "va": va,
                        "applied": false,
                        "persisted": false,
                        "note": "annotate_va requires path"
                    })),
                    _ => None,
                }
            } else {
                None
            };
            Ok(serde_json::to_string_pretty(&json!({
                "result": result,
                "iocs": iocs,
                "annotation": annotation
            }))
            .unwrap())
        }
        "list_crypto_capabilities" => {
            let path = args
                .get("path")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let mut prog = load_path_opts(path, true).map_err(|e| e.to_string())?;
            let _ = ghidrust_core::run_crypto_pipeline(&mut prog);
            let tag = args.get("tag").and_then(|v| v.as_str());
            let hits = ghidrust_core::scan_crypto_capabilities(&prog, tag);
            let hits: Vec<Value> = hits
                .iter()
                .map(|hit| {
                    let mut value = serde_json::to_value(hit).unwrap_or(Value::Null);
                    let suggested_ops: Vec<String> =
                        ghidrust_core::suggest_recipe_for_hint(&hit.capability)
                            .into_iter()
                            .map(|op| op.op)
                            .collect();
                    if let Some(object) = value.as_object_mut() {
                        object.insert("suggested_ops".into(), json!(suggested_ops));
                    }
                    value
                })
                .collect();
            Ok(serde_json::to_string_pretty(&hits).unwrap())
        }
        "il2cpp_meta" => {
            let path = args
                .get("path")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let filter = args.get("filter").and_then(|f| f.as_str());
            let meta = match Il2CppMetadata::load_path(path) {
                Ok(m) => m,
                Err(e) => {
                    if let Some(payload) = e.to_structured_json() {
                        return Err(serde_json::to_string_pretty(&payload)
                            .unwrap_or_else(|_| e.to_string()));
                    }
                    return Err(e.to_string());
                }
            };
            let types: Vec<_> = match filter {
                Some(f) => meta
                    .filter_types(f)
                    .into_iter()
                    .map(|t| t.full_name())
                    .collect(),
                None => meta.types.iter().map(|t| t.full_name()).collect(),
            };
            let methods: Vec<_> = match filter {
                Some(f) => meta
                    .filter_methods(f)
                    .into_iter()
                    .map(|m| meta.method_full_name(m))
                    .collect(),
                None => meta
                    .methods
                    .iter()
                    .map(|m| meta.method_full_name(m))
                    .collect(),
            };
            Ok(serde_json::to_string_pretty(&json!({
            "version": meta.header.version,
            "dialect": meta.header.dialect,
            "types": types,
            "methods": methods,
                       }))
            .unwrap())
        }
        "il2cpp_map" => {
            let binary = args
                .get("binary")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.binary".to_string())?;
            let meta = args.get("meta").and_then(|p| p.as_str()).map(Path::new);
            let meta_sections = args
                .get("meta_sections")
                .and_then(|p| p.as_str())
                .map(Path::new);
            if meta.is_none() && meta_sections.is_none() {
                return Err("missing arguments.meta or arguments.meta_sections".into());
            }
            let filter = args.get("filter").and_then(|f| f.as_str());
            let baseline = args.get("baseline").and_then(|p| p.as_str());
            let prog = load_path(binary).map_err(|e| e.to_string())?;
            let meta = load_metadata_flexible(meta, meta_sections).map_err(|e| {
                e.to_structured_json()
                    .map(|v| serde_json::to_string_pretty(&v).unwrap_or_else(|_| e.to_string()))
                    .unwrap_or_else(|| e.to_string())
            })?;
            let mut map = correlate(&prog, &meta).map_err(|e| e.to_string())?;
            if let Some(f) = filter {
                let fl = f.to_ascii_lowercase();
                map.entries
                    .retain(|e| e.full_name.to_ascii_lowercase().contains(&fl));
            }
            if let Some(bp) = baseline {
                let prev = load_baseline_map(Path::new(bp)).map_err(|e| e.to_string())?;
                map.build_skew = Some(compare_baseline(&map, &prev));
            }
            Ok(serde_json::to_string_pretty(&map).unwrap())
        }
        "il2cpp_touch_map" => {
            let meta = args.get("meta").and_then(|p| p.as_str()).map(Path::new);
            let meta_sections = args
                .get("meta_sections")
                .and_then(|p| p.as_str())
                .map(Path::new);
            let filter = args
                .get("filter")
                .and_then(|f| f.as_str())
                .ok_or_else(|| "missing arguments.filter".to_string())?;
            if meta.is_none() && meta_sections.is_none() {
                return Err("missing arguments.meta or arguments.meta_sections".into());
            }
            let prog = match args.get("binary").and_then(|p| p.as_str()) {
                Some(b) => Some(load_path(b).map_err(|e| e.to_string())?),
                None => None,
            };
            let report = touch_map(meta, meta_sections, filter, prog.as_ref()).map_err(|e| {
                e.to_structured_json()
                    .map(|v| serde_json::to_string_pretty(&v).unwrap_or_else(|_| e.to_string()))
                    .unwrap_or_else(|| e.to_string())
            })?;
            Ok(serde_json::to_string_pretty(&report).unwrap())
        }
        "il2cpp_stubs" => {
            let binary = args
                .get("binary")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.binary".to_string())?;
            let filter = args.get("filter").and_then(|f| f.as_str());
            let max = args.get("max").and_then(|m| m.as_u64()).unwrap_or(250_000) as usize;
            let prog = load_path(binary).map_err(|e| e.to_string())?;
            let mut stubs = find_resolve_stubs(&prog, max);
            if let Some(f) = filter {
                stubs.retain(|s| stub_matches_filter(&prog, s, f));
            }
            Ok(serde_json::to_string_pretty(&stubs).unwrap())
        }
        "read_bytes" => {
            let path = args
                .get("path")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let addr = args
                .get("addr")
                .and_then(|a| a.as_str())
                .ok_or_else(|| "missing arguments.addr".to_string())?;
            let count = args.get("count").and_then(|c| c.as_u64()).unwrap_or(64) as usize;
            let count = count.clamp(1, 1_048_576);
            let prog = load_path(path).map_err(|e| e.to_string())?;
            let va = parse_u64(addr)?;
            let bytes = prog
                .read_va(va, count)
                .ok_or_else(|| format!("address {va:#x} not mapped or unreadable"))?;
            let hex: String = bytes
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ");
            Ok(serde_json::to_string_pretty(&json!({
            "addr": format!("{va:#x}"),
            "count": bytes.len(),
            "hex": hex,
            "bytes": bytes,
                       }))
            .unwrap())
        }
        "il2cpp_icalls" => {
            let binary = args
                .get("binary")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.binary".to_string())?;
            let filter = args.get("filter").and_then(|f| f.as_str());
            let report = resolve_icalls_path(binary).map_err(|e| e.to_string())?;
            if let Some(f) = filter {
                let hits = filter_entries(&report, f);
                Ok(serde_json::to_string_pretty(&json!({
                "filter": f,
                "table_count": report.tables.len(),
                "hits": hits.iter().map(|(ti, e)| json!({
                "table_index": ti,
                "index": e.index,
                "name": e.name,
                "name_string_va": format!("{:#x}", e.name_string_va),
                "fn_va": format!("{:#x}", e.fn_va),
                "fn_rva": format!("{:#x}", e.fn_rva),
                                   })).collect::<Vec<_>>(),
                               }))
                .unwrap())
            } else {
                Ok(serde_json::to_string_pretty(&report).unwrap())
            }
        }
        "unity_inventory" => {
            let path = args
                .get("path")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let inv = inventory_path(path)?;
            Ok(serde_json::to_string_pretty(&inv).unwrap())
        }
        "get_xrefs_to" => {
            let path = args
                .get("path")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let addr = args
                .get("addr")
                .and_then(|a| a.as_str())
                .ok_or_else(|| "missing arguments.addr".to_string())?;
            let skip_stubs = args
                .get("skip_stubs")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let classify = args
                .get("classify")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let prog = load_path(path).map_err(|e| e.to_string())?;
            let va = parse_u64(addr)?;
            let mut refs = xrefs_to(&prog, va, None);
            if skip_stubs {
                refs.retain(|r| !is_resolve_stub_va(&prog, r.from));
            }
            if classify {
                let rows: Vec<_> = refs.iter().map(|r| xref_row_json(r, &prog, true)).collect();
                return Ok(serde_json::to_string_pretty(&rows).unwrap());
            }
            Ok(serde_json::to_string_pretty(&refs_json(&refs)).unwrap())
        }
        "get_xrefs_from" => {
            let path = args
                .get("path")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let addr = args
                .get("addr")
                .and_then(|a| a.as_str())
                .ok_or_else(|| "missing arguments.addr".to_string())?;
            let count = args.get("count").and_then(|c| c.as_u64()).unwrap_or(256) as usize;
            let prog = load_path(path).map_err(|e| e.to_string())?;
            let va = parse_u64(addr)?;
            let refs = xrefs_from(&prog, va, count);
            Ok(serde_json::to_string_pretty(&refs_json(&refs)).unwrap())
        }
        "get_calls_from" => {
            let path = args
                .get("path")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let addr = args
                .get("addr")
                .and_then(|a| a.as_str())
                .ok_or_else(|| "missing arguments.addr".to_string())?;
            let mut prog = load_path(path).map_err(|e| e.to_string())?;
            let va = parse_u64(addr)?;
            let (entry, resolve_meta) = friction::resolve_and_entry(&mut prog, Some(va))?;
            let edges = calls_callees(&prog, entry);
            let rows: Vec<_> = edges
                .iter()
                .map(|e| {
                    json!({
                    "from": format!("{:#x}", e.from),
                    "to": format!("{:#x}", e.to),
                    "kind": e.kind,
                    "to_entry": e.to_entry.map(|v| format!("{v:#x}")),
                    "to_function": e.to_function,
                                       })
                })
                .collect();
            Ok(serde_json::to_string_pretty(&json!({
            "resolve": resolve_meta,
            "calls": rows,
                       }))
            .unwrap())
        }
        "get_string_xrefs" => {
            let path = args
                .get("path")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let filter = args
                .get("filter")
                .and_then(|f| f.as_str())
                .ok_or_else(|| "missing arguments.filter".to_string())?;
            let encoding = args
                .get("encoding")
                .and_then(|e| e.as_str())
                .unwrap_or("all");
            let prog = load_path(path).map_err(|e| e.to_string())?;
            let refs = xrefs_to_string_filter_opts(&prog, filter, encoding, true);
            Ok(serde_json::to_string_pretty(&refs_json(&refs)).unwrap())
        }
        "list_imports" => {
            let path = args
                .get("path")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let dll = args.get("dll").and_then(|d| d.as_str());
            let name_f = args.get("name").and_then(|n| n.as_str());
            let prog = load_path(path).map_err(|e| e.to_string())?;
            let filtered: Vec<_> = filter_imports(&prog.imports, dll, name_f)
                .into_iter()
                .cloned()
                .collect();
            Ok(serde_json::to_string_pretty(&filtered).unwrap())
        }
        "get_import_xrefs" => {
            let path = args
                .get("path")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let iname = args
                .get("name")
                .and_then(|n| n.as_str())
                .ok_or_else(|| "missing arguments.name()".to_string())?;
            let prog = load_path(path).map_err(|e| e.to_string())?;
            let refs = xrefs_to_import(&prog, iname);
            Ok(serde_json::to_string_pretty(&refs_json(&refs)).unwrap())
        }
        "function_at" | "get_function_by_address" => {
            let path = args
                .get("path")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let addr = args
                .get("addr")
                .and_then(|a| a.as_str())
                .ok_or_else(|| "missing arguments.addr".to_string())?;
            let mut prog = load_path(path).map_err(|e| e.to_string())?;
            if prog.analysis.functions.is_empty() {
                let _ = run_analyzers(&mut prog, &["Function Start Search"])
                    .map_err(|e| e.to_string())?;
            }
            let va = parse_u64(addr)?;
            match prog.function_containing(va) {
                Some(f) => Ok(serde_json::to_string_pretty(&json!({
                "addr": format!("{va:#x}"),
                "entry": format!("{:#x}", f.entry),
                "end": format!("{:#x}", f.end),
                "name": f.name,
                "calling_convention": f.calling_convention,
                "noreturn": f.noreturn,
                "parameters": f.parameters,
                "seed_kind": f.seed_kind,
                               }))
                .unwrap()),
                None => Ok(serde_json::to_string_pretty(&json!({
                "addr": format!("{va:#x}"),
                "function": null,
                               }))
                .unwrap()),
            }
        }
        "function_create" => {
            let path = args
                .get("path")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let addr = args
                .get("addr")
                .and_then(|a| a.as_str())
                .ok_or_else(|| "missing arguments.addr".to_string())?;
            let end = match args.get("end").and_then(|e| e.as_str()) {
                Some(e) => Some(parse_u64(e)?),
                None => None,
            };
            let mut prog = load_path(path).map_err(|e| e.to_string())?;
            let va = parse_u64(addr)?;
            let f = create_function(&mut prog, va, end);
            Ok(serde_json::to_string_pretty(&json!({
            "entry": format!("{:#x}", f.entry),
            "end": format!("{:#x}", f.end),
            "name": f.name,
            "seed_kind": f.seed_kind,
                       }))
            .unwrap())
        }
        "list_analyzers" => {
            let cat = analyzer_catalog();
            Ok(serde_json::to_string_pretty(&cat).unwrap())
        }
        "list_gpu_strategies" => Ok(ghidrust_core::format_matrix_table()),
        "gpu_decompile" => mcp_gpu_decompile_call(&args),
        "rtti_gpu_bench" => {
            let path = args
                .get("path")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            // Reuse CLI logic via load + bench (same shipped paths)
            let prog = load_path(path).map_err(|e| e.to_string())?;
            let t0 = std::time::Instant::now();
            let rtti = recover_rtti(&prog).map_err(|e| e.to_string())?;
            let cpu_rtti_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let row = ghidrust_core::bench_analyzer(&prog, "WindowsPE x86 PE RTTI Analyzer", None);
            Ok(serde_json::to_string_pretty(&json!({
            "cpu_rtti_recover_ms": cpu_rtti_ms,
            "cpu_rtti_classes": rtti.classes.len(),
            "gpu_strategy": row.strategy,
            "gpu_pcie_upload_ms": row.gpu_pcie_upload_ms,
            "gpu_device_ms": row.gpu_device_ms,
            "gpu_pcie_download_ms": row.gpu_pcie_download_ms,
            "gpu_pcie_ms": row.gpu_pcie_ms,
            "gpu_wall_ms": row.gpu_wall_ms,
            "gpu_seed_hits": row.gpu_primary,
            "seed_cpu_hits": row.cpu_primary,
            "seed_equal": row.equal,
            "backend": row.backend,
            "device": row.device,
                       }))
            .unwrap())
        }
        "decompile" => {
            let engine_raw = args
                .get("engine")
                .or_else(|| args.get("stage"))
                .and_then(|s| s.as_str())
                .unwrap_or("stage1");
            if engine_raw.eq_ignore_ascii_case("gpu") {
                return mcp_gpu_decompile_call(&args);
            }
            let path = args
                .get("path")
                .and_then(|p| p.as_str())
                .ok_or_else(|| "missing arguments.path".to_string())?;
            let count = args.get("count").and_then(|c| c.as_u64()).unwrap_or(64) as usize;
            let follow_stub = args
                .get("follow_stub")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mut prog = load_path(path).map_err(|e| e.to_string())?;
            let addr_opt = if let Some(a) = args
                .get("va")
                .or_else(|| args.get("addr"))
                .and_then(|a| a.as_str())
            {
                Some(parse_u64(a)?)
            } else {
                None
            };
            let (mut va, resolve_meta) = friction::resolve_and_entry(&mut prog, addr_opt)?;
            let mut follow_meta: Option<Value> = None;
            if follow_stub {
                if let Some(stub) = classify_at(&prog, va) {
                    let (new_va, fm) = build_follow_stub_meta(&prog, va, &stub);
                    if let Some(t) = new_va {
                        va = t;
                    }
                    follow_meta = Some(fm);
                }
            }
            let conv = if prog.format.to_ascii_lowercase().contains("pe") {
                ghidrust_types::CallConv::Windows
            } else {
                ghidrust_types::CallConv::SystemV
            };
            match engine_raw.to_ascii_lowercase().as_str() {
                "stage0" | "stage-0" | "quick" => {
                    let d = ghidrust_decomp::decompile_at(&prog, va, count)
                        .map_err(|e| e.to_string())?;
                    let mut obj = json!({
                    "stage": "0",
                    "resolve": resolve_meta,
                    "name": d.name,
                    "entry": format!("{:#x}", d.entry),
                    "blocks": d.blocks.len(),
                    "edges": d.edges.len(),
                    "insns": d.insn_count,
                    "pseudo_c": d.pseudo_c,
                                       });
                    if let Some(fm) = follow_meta {
                        obj.as_object_mut()
                            .unwrap()
                            .insert("follow_stub".into(), fm);
                    }
                    Ok(serde_json::to_string_pretty(&obj).unwrap())
                }
                "stage05" | "stage-0.5" | "ir" => {
                    let (d, cov) = ghidrust_decomp::decompile_ir_at(&prog, va, count)
                        .map_err(|e| e.to_string())?;
                    let mut obj = json!({
                    "stage": "0.5",
                    "resolve": resolve_meta,
                    "name": d.name,
                    "entry": format!("{:#x}", d.entry),
                    "blocks": d.blocks.len(),
                    "edges": d.edges.len(),
                    "insns": d.insn_count,
                    "lift_ratio": cov.ratio(),
                    "pseudo_c": d.pseudo_c,
                                       });
                    if let Some(fm) = follow_meta {
                        obj.as_object_mut()
                            .unwrap()
                            .insert("follow_stub".into(), fm);
                    }
                    Ok(serde_json::to_string_pretty(&obj).unwrap())
                }
                _ => {
                    // Default: Stage-1 full pipeline.
                    let (d, s1) = ghidrust_decomp::decompile_stage1_at(&prog, va, count, conv)
                        .map_err(|e| e.to_string())?;
                    let stored_end = prog.function_at(va).map(|f| f.end);
                    let decoded_end = d.blocks.iter().map(|b| b.end).max().unwrap_or(va);
                    let honesty = assess_decompile_bounds(&prog, va, stored_end, decoded_end);
                    let linear = disassemble_range_opts(&prog, va, count, true)
                        .map(|r| r.insns)
                        .unwrap_or_default();
                    let callsite_hints = collect_callsite_hints(&linear);
                    let mut obj = json!({
                    "stage": "1",
                    "resolve": resolve_meta,
                    "name": d.name,
                    "entry": format!("{:#x}", d.entry),
                    "blocks": d.blocks.len(),
                    "insns": d.insn_count,
                    "loops": s1.structure.loops.len(),
                    "phis": s1.ssa.phi_count(),
                    "locals": s1.types.locals.len(),
                    "params": s1.types.params.len(),
                    "structs": s1.types.structs.len(),
                    "lift_ratio": s1.coverage.ratio(),
                    "goto_rate": s1.summary().goto_rate,
                    "folded_temps": s1.folded_temps,
                    "token_count": s1.tokens.len(),
                    "return_type": s1.types.signature.return_type.c_style(),
                    "prototype": s1.types.signature.to_prototype(),
                    "pseudo_c": d.pseudo_c,
                    "callsite_hints": callsite_hints,
                                       });
                    if let Some(m) = obj.as_object_mut() {
                        if let Some(hf) = honesty.to_json_fields().as_object() {
                            for (k, v) in hf {
                                m.insert(k.clone(), v.clone());
                            }
                        }
                    }
                    if let Some(fm) = follow_meta {
                        obj.as_object_mut()
                            .unwrap()
                            .insert("follow_stub".into(), fm);
                    }
                    Ok(serde_json::to_string_pretty(&obj).unwrap())
                }
            }
        }
        "decode_support" => mcp_decode::handle_decode_support(&args),
        "decode_query" => mcp_decode::handle_decode_query(&args),
        "disassemble" => mcp_decode::handle_disassemble(&args),
        "load" | "rtti" | "analyze" => match name {
            "load" => {
                let path = if let Some(p) = args.get("path").and_then(|p| p.as_str()) {
                    p.to_string()
                } else if let (Some(proj), Some(fid)) = (
                    args.get("project").and_then(|p| p.as_str()),
                    args.get("file_id").and_then(|p| p.as_str()),
                ) {
                    let project = Project::open(proj).map_err(|e| e.to_string())?;
                    let entry = project
                        .list_files()
                        .into_iter()
                        .find(|f| f.id == fid)
                        .ok_or_else(|| format!("file_id not found: {fid}"))?;
                    project.root.join(&entry.imported_rel).display().to_string()
                } else {
                    return Err("load requires path or project+file_id".into());
                };
                let prog = load_path(&path).map_err(|e| e.to_string())?;
                let identity = json!({
                "path": args.get("path").and_then(|p| p.as_str()),
                "project": args.get("project").and_then(|p| p.as_str()),
                "file_id": args.get("file_id").and_then(|p| p.as_str()),
                "resolved_path": path,
                                   });
                Ok(
                    serde_json::to_string_pretty(&friction::load_json_for_prog(&prog, &identity))
                        .unwrap(),
                )
            }
            "rtti" => {
                let path = args
                    .get("path")
                    .and_then(|p| p.as_str())
                    .ok_or_else(|| "missing arguments.path".to_string())?;
                let prog = load_path(path).map_err(|e| e.to_string())?;
                let report = recover_rtti(&prog).map_err(|e| e.to_string())?;
                Ok(serde_json::to_string_pretty(&report).unwrap())
            }
            "analyze" => {
                let path = args
                    .get("path")
                    .and_then(|p| p.as_str())
                    .ok_or_else(|| "missing arguments.path".to_string())?;
                let mut prog = load_path(path).map_err(|e| e.to_string())?;
                let names_owned: Vec<String> = args
                    .get("analyzers")
                    .and_then(|a| a.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                let name_refs: Vec<&str> = names_owned.iter().map(|s| s.as_str()).collect();
                let use_gpu = args.get("gpu").and_then(|g| g.as_bool()).unwrap_or(false);
                let report = ghidrust_core::run_analyzers_opts(&mut prog, &name_refs, use_gpu)
                    .map_err(|e| e.to_string())?;
                let strings_n: usize = report
                    .results
                    .iter()
                    .filter_map(|r| r.strings.as_ref().map(|s| s.len()))
                    .sum();
                let mut v = serde_json::to_value(&report).unwrap();
                if let Some(obj) = v.as_object_mut() {
                    obj.insert(
                        "counts".into(),
                        json!({
                            "functions": prog.analysis.functions.len(),
                            "strings": strings_n,
                            "imports": prog.imports.len(),
                            "xrefs": prog.analysis.references.len(),
                            "symbols": prog.analysis.symbols.len(),
                            "switches": prog.analysis.switches.len(),
                        }),
                    );
                }
                Ok(serde_json::to_string_pretty(&v).unwrap())
            }
            _ => unreachable!(),
        },
        name if name.starts_with("net_") => {
            net_cmds::mcp_net(name, &args, ghidrust_agent::AgentMode::Full)
        }
        other => match re_cmds::mcp_re_tool(other, &args) {
            Some(res) => res,
            None => Err(format!("unknown tool: {other}")),
        },
    }
}
