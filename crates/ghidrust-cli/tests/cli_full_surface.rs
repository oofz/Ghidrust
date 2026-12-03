//! Exhaustive CLI full-surface integration test suite.
//!
//! Invokes the real compiled `ghidrust` CLI binary across EVERY Reverse Engineering
//! command, Project lifecycle + annotations, GPU Decompile & decompile engine options,
//! and EVERY Defend IDS/IPS (`net`) command in isolated temporary directories.

use ghidrust_core::fixture_path;
use ghidrust_net_capture::write_frames;
use ghidrust_net_flow::Frame;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static CLI_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_temp_dir(tag: &str) -> PathBuf {
    let n = CLI_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "ghidrust_cli_full_{tag}_{}_{}",
        std::process::id(),
        n
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("create temp dir");
    p
}

struct CliEnv {
    root: PathBuf,
    ips_dir: PathBuf,
    vault_dir: PathBuf,
    rules_dir: PathBuf,
}

impl CliEnv {
    fn new(tag: &str) -> Self {
        let root = unique_temp_dir(tag);
        let ips_dir = root.join("ips");
        let vault_dir = root.join("vault");
        let rules_dir = root.join("rules_home");
        std::fs::create_dir_all(&ips_dir).unwrap();
        std::fs::create_dir_all(&vault_dir).unwrap();
        std::fs::create_dir_all(&rules_dir).unwrap();
        Self {
            root,
            ips_dir,
            vault_dir,
            rules_dir,
        }
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_ghidrust"))
            .args(args)
            .env("GHIDRUST_IPS_DIR", &self.ips_dir)
            .env("GHIDRUST_QUARANTINE_DIR", &self.vault_dir)
            .env(
                "GHIDRUST_QUARANTINE_KEY_HEX",
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            )
            .env("GHIDRUST_RULES_DIR", &self.rules_dir)
            .output()
            .unwrap_or_else(|e| panic!("failed to spawn ghidrust {:?}: {e}", args))
    }

    fn run_ok_json(&self, args: &[&str]) -> Value {
        let out = self.run(args);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "CLI {:?} failed (code {:?})\nstdout={stdout}\nstderr={stderr}",
            args,
            out.status.code()
        );
        serde_json::from_str::<Value>(&stdout).unwrap_or_else(|e| {
            panic!("CLI {:?} did not emit valid JSON: {e}\nstdout={stdout}\nstderr={stderr}", args)
        })
    }

    fn run_ok_text(&self, args: &[&str]) -> String {
        let out = self.run(args);
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "CLI {:?} failed (code {:?})\nstdout={stdout}\nstderr={stderr}",
            args,
            out.status.code()
        );
        assert!(
            !stdout.trim().is_empty(),
            "CLI {:?} emitted empty stdout",
            args
        );
        stdout
    }
}

impl Drop for CliEnv {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn write_net_fixtures(root: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let rules_dir = root.join("et_pack_dir");
    std::fs::create_dir_all(&rules_dir).unwrap();
    let rule = "alert tcp any any -> any any (msg:\"CLI FULL SURFACE GATE\"; content:\"/gate.php\"; sid:9200001; rev:1;)\n";
    let single_rule = root.join("single.rules");
    std::fs::write(&single_rule, rule).unwrap();
    std::fs::write(rules_dir.join("emerging-all.rules"), rule).unwrap();
    std::fs::write(rules_dir.join("ghidrust.vars"), "HOME_NET=10.0.0.0/8\n").unwrap();

    let payload = b"GET /gate.php?token=abc HTTP/1.1\r\nHost: cli-test.example\r\n\r\n".to_vec();
    let payload_file = root.join("payload.bin");
    std::fs::write(&payload_file, &payload).unwrap();

    let cap_file = root.join("replay.grncap");
    let frame = Frame {
        ts_ms: 1_700_000_000_000,
        proto: "tcp".into(),
        src: "10.0.0.9".into(),
        src_port: 54321,
        dst: "203.0.113.10".into(),
        dst_port: 80,
        payload,
        tcp_seq: Some(1),
        tcp_ack: Some(1),
        tcp_flags: Some(0x18),
        owner: None,
    };
    write_frames(&cap_file, &[frame]).expect("write replay capture");
    (single_rule, rules_dir, payload_file, cap_file)
}

#[test]
fn cli_full_reverse_engineering_and_project_surface() {
    let env = CliEnv::new("re");
    let pe = fixture_path("tiny_x64.pe").display().to_string();
    let lab = fixture_path("analysis_lab.pe").display().to_string();
    let entry = "0x140001000";

    // Basic meta commands
    let help_out = env.run(&["help"]);
    assert!(help_out.status.success());
    let help_text = format!(
        "{}{}",
        String::from_utf8_lossy(&help_out.stdout),
        String::from_utf8_lossy(&help_out.stderr)
    );
    assert!(help_text.contains("gpu-decompile"), "help must list gpu-decompile: {help_text}");
    let ver = env.run_ok_json(&["version", "--json"]);
    assert!(ver["tool_surface"].as_u64().unwrap_or(0) >= 9);

    // Core binary inspection
    let loaded = env.run_ok_json(&["load", &pe, "--json"]);
    assert!(loaded["image_base"].is_string() || loaded["image_base"].is_number());

    let info = env.run_ok_json(&["info", &pe, "--json"]);
    assert!(info["sections"].is_array() || info["section_count"].is_number());

    let sections = env.run_ok_json(&["sections", &pe, "--json"]);
    assert!(
        !sections["sections"].as_array().unwrap().is_empty(),
        "sections must be non-empty"
    );

    let analyzers = env.run_ok_json(&["analyzers", "--json"]);
    assert!(analyzers.as_array().map(|a| !a.is_empty()).unwrap_or(false));

    let analyzed = env.run_ok_json(&["analyze", &lab, "--all", "--json"]);
    assert!(
        analyzed["counts"]["functions"].as_u64().unwrap_or(0) >= 1,
        "analyze must report real counts.functions: {analyzed}"
    );

    let funcs = env.run_ok_json(&["functions", &lab, "--analyze", "--json"]);
    assert!(funcs["count"].as_u64().unwrap_or(0) >= 1);

    let syms = env.run_ok_json(&["symbols", &lab, "--analyze", "--json"]);
    assert!(syms["symbols"].is_array());

    let imps = env.run_ok_json(&["imports", &pe, "--json"]);
    assert!(imps.is_array() || imps["imports"].is_array());

    let exps = env.run_ok_json(&["exports", &pe, "--json"]);
    assert!(exps.is_array() || exps["exports"].is_array());

    let strs = env.run_ok_json(&["strings", &pe, "--min-len", "4", "--json"]);
    assert!(strs.is_array() || strs["strings"].is_array());

    let xrefs = env.run_ok_json(&["xrefs", &pe, "--to", entry, "--json"]);
    assert!(xrefs.is_array() || xrefs.is_object());

    let disasm = env.run_ok_json(&["disasm", &pe, "--count", "8", "--json"]);
    assert!(disasm["listing_text"].as_str().is_some());

    let _ = env.run_ok_json(&["decode-support", "--json"]);
    let _ = env.run_ok_json(&["decode-query", "reg_name", "--arch", "x86", "--mode", "64", "--id", "1", "--json"]);

    let bytes = env.run_ok_json(&["bytes", &pe, "--addr", entry, "--len", "16", "--json"]);
    assert!(bytes["hex"].is_string() || bytes["bytes"].is_array());

    let ent = env.run_ok_json(&["entropy", &pe, "--window", "256", "--json"]);
    assert!(ent["overall"].is_number() || ent["overall_entropy"].is_number());

    let relocs = env.run_ok_json(&["relocations", &pe, "--json"]);
    assert!(relocs["relocations"].is_array());

    let cfg = env.run_ok_json(&["cfg", &pe, "--va", entry, "--json"]);
    assert!(cfg["block_count"].as_u64().unwrap_or(0) >= 1);
    let graph = env.run_ok_json(&["graph", &pe, "--va", entry, "--json"]);
    assert_eq!(graph["block_count"], cfg["block_count"]);

    let fn_at = env.run_ok_json(&["function-at", &pe, "--addr", entry, "--json"]);
    assert!(fn_at.is_object());

    let fn_create = env.run_ok_json(&["function", "create", &pe, "--addr", entry, "--json"]);
    assert!(fn_create.is_object());

    let rtti = env.run_ok_json(&["rtti", &pe, "--json"]);
    assert!(rtti.to_string().contains("Widget"));

    // Searches (hex, text, strings, crypto, recovered-strings)
    let sh_hex = env.run_ok_json(&["search", &pe, "--hex", "4D 5A", "--json"]);
    assert_eq!(sh_hex["mode"].as_str(), Some("hex"));
    let sh_text = env.run_ok_json(&["search", &pe, "--text", "Widget", "--json"]);
    assert_eq!(sh_text["mode"].as_str(), Some("text"));
    assert!(sh_text["count"].as_u64().unwrap_or(0) >= 1);
    let sh_str = env.run_ok_json(&["search", &pe, "--strings", "--json"]);
    assert_eq!(sh_str["mode"].as_str(), Some("strings"));
    let sh_cry = env.run_ok_json(&["search", &pe, "--crypto", "--json"]);
    assert_eq!(sh_cry["mode"].as_str(), Some("crypto"));
    let sh_rec = env.run_ok_json(&["search", &pe, "--recovered-strings", "--json"]);
    assert_eq!(sh_rec["mode"].as_str(), Some("recovered_strings"));

    // Crypto / Decode CLI commands
    let _ = env.run_ok_json(&["crypt-constants", &pe, "--json"]);
    let _ = env.run_ok_json(&["recover-strings", &pe, "--json"]);
    let _ = env.run_ok_json(&["crypto-capabilities", &pe, "--json"]);
    let _ = env.run_ok_json(&[
        "decode",
        "bake",
        "--hex",
        "534756736247383d",
        "--op",
        "FromBase64",
        "--json",
    ]);
    let _ = env.run_ok_json(&[
        "decode",
        "magic",
        "--hex",
        "534756736247383d",
        "--crib",
        "Hello",
        "--json",
    ]);

    // Inventory & tree
    let scan_dir = env.root.join("scan");
    std::fs::create_dir_all(&scan_dir).unwrap();
    std::fs::copy(&pe, scan_dir.join("tiny_x64.pe")).unwrap();
    let scan_s = scan_dir.display().to_string();
    let _ = env.run_ok_json(&["inventory", &scan_s, "--json"]);
    let _ = env.run_ok_json(&["tree", &scan_s, "--json"]);
    let _ = env.run_ok_json(&["artifact", "list", "--json"]);

    // Project lifecycle + annotations (create -> import -> list -> analyze -> annotate)
    let proj_dir = env.root.join("cli_proj");
    let proj_s = proj_dir.display().to_string();
    let _ = env.run_ok_json(&["project", "create", &proj_s, "--name", "cli_test", "--json"]);
    let _ = env.run_ok_json(&["project", "import", &proj_s, &pe, "--json"]);
    let plist = env.run_ok_json(&["project", "list", &proj_s, "--json"]);
    assert!(plist["files"].as_array().map(|a| !a.is_empty()).unwrap_or(false));
    let _ = env.run_ok_json(&["project", "analyze", &proj_s, "--json"]);
    let ann_c = env.run_ok_json(&[
        "project",
        "annotate",
        &proj_s,
        "--comment",
        &format!("{entry}=cli note"),
        "--json",
    ]);
    assert!(ann_c["ok"].as_bool().unwrap_or(true));
    let ann_r = env.run_ok_json(&[
        "project",
        "annotate",
        &proj_s,
        "--rename",
        &format!("{entry}=cli_entry_fn"),
        "--json",
    ]);
    assert!(ann_r["ok"].as_bool().unwrap_or(true));
    let ann_b = env.run_ok_json(&[
        "project",
        "annotate",
        &proj_s,
        "--bookmark",
        &format!("{entry}=entry bm"),
        "--json",
    ]);
    assert!(ann_b["ok"].as_bool().unwrap_or(true));
    let ann_l = env.run_ok_json(&["project", "annotate", &proj_s, "--list", "--json"]);
    assert!(ann_l.to_string().contains("cli note"));
    assert!(ann_l.to_string().contains("cli_entry_fn"));
}

#[test]
fn cli_full_gpu_decompile_and_engine_parity() {
    let env = CliEnv::new("gpu");
    let pe = fixture_path("tiny_x64.pe").display().to_string();
    let lab = fixture_path("analysis_lab.pe").display().to_string();
    let entry = "0x140001000";

    // gpu-info probe (JSON + text)
    let probe = env.run_ok_json(&["gpu-info", "--json"]);
    assert!(probe["mode"].is_string());
    assert!(probe["adapter"].is_string());
    assert!(probe["summary"].is_string());
    let _ = env.run_ok_text(&["gpu-info"]);

    // gpu-decompile --probe
    let gd_probe = env.run_ok_json(&["gpu-decompile", "--probe", "--json"]);
    assert!(gd_probe["mode"].is_string());

    // gpu-decompile single VA
    let gd_single = env.run_ok_json(&["gpu-decompile", &pe, "--va", entry, "--json"]);
    assert_eq!(gd_single["scope"].as_str(), Some("single_function"));
    assert_eq!(gd_single["functions_decompiled"].as_u64(), Some(1));
    assert!(gd_single["pseudo_c"].as_str().unwrap_or("").contains("FUN"));

    // gpu-decompile --all --out <file.gdecomp>
    let out_batch = env.root.join("cli_batch.gdecomp");
    let out_batch_s = out_batch.display().to_string();
    let gd_batch = env.run_ok_json(&[
        "gpu-decompile",
        &lab,
        "--all",
        "--out",
        &out_batch_s,
        "--json",
    ]);
    assert_eq!(gd_batch["scope"].as_str(), Some("batch_all"));
    assert!(gd_batch["functions_decompiled"].as_u64().unwrap_or(0) >= 1);
    let raw = std::fs::read(&out_batch).expect("read .gdecomp output");
    assert!(raw.starts_with(b"GDEC"));
    assert!(ghidrust_decomp::decode_gdecomp_pseudo_c(&raw).is_some());

    // decompile --engine stage0 | stage1 | gpu (single + batch)
    for eng in ["stage0", "stage1", "gpu"] {
        let dec = env.run_ok_json(&["decompile", &pe, "--va", entry, "--engine", eng, "--json"]);
        assert!(dec.is_object(), "decompile --engine {eng} must return JSON object");
    }
    let out_dec_gpu = env.root.join("decompile_engine_gpu.gdecomp");
    let out_dec_gpu_s = out_dec_gpu.display().to_string();
    let dec_gpu_all = env.run_ok_json(&[
        "decompile",
        &lab,
        "--engine",
        "gpu",
        "--all",
        "--out",
        &out_dec_gpu_s,
        "--json",
    ]);
    assert_eq!(dec_gpu_all["scope"].as_str(), Some("batch_all"));
    assert!(out_dec_gpu.is_file());
}

#[test]
fn cli_full_defend_ids_ips_surface() {
    let env = CliEnv::new("net");
    let pe = fixture_path("tiny_x64.pe").display().to_string();
    let (single_rule, rules_dir, payload_file, cap_file) = write_net_fixtures(&env.root);
    let single_rule_s = single_rule.display().to_string();
    let rules_dir_s = rules_dir.display().to_string();
    let payload_s = payload_file.display().to_string();
    let cap_s = cap_file.display().to_string();

    // Interfaces, connections, owners
    let ifaces = env.run_ok_json(&["net", "ifaces", "--json"]);
    assert!(ifaces["interfaces"].is_array() || ifaces.is_array());

    let conns = env.run_ok_json(&["net", "connections", "--json"]);
    assert!(conns["connections"].is_array());
    let _ = env.run_ok_json(&["net", "connections", "--listening", "--json"]);

    let pid_s = std::process::id().to_string();
    let owners = env.run_ok_json(&["net", "owners", "--pid", &pid_s, "--json"]);
    assert!(owners.is_object());

    // Capture replay & flows (within one process `net ids --replay` exercises capture+detect)
    let ids = env.run_ok_json(&[
        "net", "ids", "--once", "--replay", &cap_s, "--rules", &rules_dir_s, "--json",
    ]);
    assert!(ids["alerts"].is_array());

    // Rules: check (single file AND directory!), load, list, active
    let rc_file = env.run_ok_json(&["net", "rules", "check", "--path", &single_rule_s, "--json"]);
    assert_eq!(rc_file["rule_count"].as_u64(), Some(1));
    assert_eq!(rc_file["is_dir"].as_bool(), Some(false));

    let rc_dir = env.run_ok_json(&["net", "rules", "check", "--path", &rules_dir_s, "--json"]);
    assert_eq!(rc_dir["rule_count"].as_u64(), Some(1));
    assert_eq!(rc_dir["is_dir"].as_bool(), Some(true));

    let rl_dir = env.run_ok_json(&["net", "rules", "load", "--path", &rules_dir_s, "--json"]);
    assert_eq!(rl_dir["rule_count"].as_u64(), Some(1));

    let _ = env.run_ok_json(&["net", "rules", "list", "--json"]);
    let _ = env.run_ok_json(&["net", "rules", "active", "--json"]);

    // Detect (--pcap AND --payload-file), alerts, dig, playbook, pivots
    let det_pcap = env.run_ok_json(&[
        "net", "detect", "--pcap", &cap_s, "--rules", &rules_dir_s, "--json",
    ]);
    assert!(!det_pcap["alerts"].as_array().unwrap().is_empty());

    let det_pay = env.run_ok_json(&[
        "net", "detect", "--payload-file", &payload_s, "--rules", &rules_dir_s, "--json",
    ]);
    assert!(!det_pay["alerts"].as_array().unwrap().is_empty());

    let _ = env.run_ok_json(&["net", "alerts", "--json"]);
    let dig = env.run_ok_json(&["net", "dig", "--path", &pe, "--execute", "--json"]);
    assert!(dig.is_object());
    let pb = env.run_ok_json(&["net", "playbook", "--path", &pe, "--json"]);
    assert!(pb.is_object());
    let piv = env.run_ok_json(&["net", "pivots", "--pcap", &cap_s, "--json"]);
    assert!(piv["http_hosts"].is_array());

    // IPS status / enable (honest privilege_required or unsupported) / disable
    let ips_st = env.run_ok_json(&["net", "ips", "status", "--json"]);
    assert!(ips_st["enabled"].is_boolean());
    let ips_en = env.run_ok_json(&["net", "ips", "enable", "--json"]);
    assert!(ips_en["status"].is_string());
    let ips_dis = env.run_ok_json(&["net", "ips", "disable", "--json"]);
    assert_eq!(ips_dis["enabled"].as_bool(), Some(false));

    // Decision + Allowlist CRUD
    let dec = env.run_ok_json(&["net", "decision", "allow-once", "--json"]);
    assert_eq!(dec["ok"].as_bool(), Some(true));

    let al_add = env.run_ok_json(&["net", "allowlist", "add", "--path", &pe, "--json"]);
    assert_eq!(al_add["ok"].as_bool(), Some(true));
    let al_list = env.run_ok_json(&["net", "allowlist", "list", "--json"]);
    assert!(al_list["count"].as_u64().unwrap_or(0) >= 1);
    let al_chk = env.run_ok_json(&["net", "allowlist", "check", "--path", &pe, "--json"]);
    assert_eq!(al_chk["allowlisted"].as_bool(), Some(true));
    let al_rm = env.run_ok_json(&["net", "allowlist", "remove", "--path", &pe, "--json"]);
    assert_eq!(al_rm["removed"].as_bool(), Some(true));

    // Quarantine full lifecycle: status -> list -> plan -> apply --confirm -> open -> restore -> auto status
    let q_file = env.root.join("q_sample.pe");
    std::fs::copy(&pe, &q_file).unwrap();
    let q_file_s = q_file.display().to_string();

    let _ = env.run_ok_json(&["net", "quarantine", "status", "--json"]);
    let _ = env.run_ok_json(&["net", "quarantine", "list", "--json"]);
    let _ = env.run_ok_json(&["net", "quarantine", "auto", "status", "--json"]);

    let planned = env.run_ok_json(&["net", "quarantine", "plan", "--path", &q_file_s, "--json"]);
    let qid = planned["id"].as_str().expect("quarantine plan id").to_string();

    let applied = env.run_ok_json(&[
        "net", "quarantine", "apply", "--id", &qid, "--confirm", "--json",
    ]);
    assert!(applied.is_object());
    assert!(!q_file.exists(), "quarantined file must be moved out of original path");

    let opened = env.run_ok_json(&["net", "quarantine", "open", "--id", &qid, "--json"]);
    assert!(opened["size"].as_u64().unwrap_or(0) > 0);

    let restored = env.run_ok_json(&["net", "quarantine", "restore", "--id", &qid, "--json"]);
    assert!(restored.is_object());
    assert!(q_file.is_file(), "restored file must exist at original path");

    // Network-to-RE pivot: net decompile-target (stage1 + gpu)
    let dt1 = env.run_ok_json(&["net", "decompile-target", "--path", &pe, "--json"]);
    assert!(dt1.is_object());
    let dt_gpu = env.run_ok_json(&[
        "net", "decompile-target", "--path", &pe, "--engine", "gpu", "--json",
    ]);
    assert!(dt_gpu.is_object());
}
