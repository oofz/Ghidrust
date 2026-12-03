//! Exhaustive MCP full-surface integration test suite.
//!
//! Queries `tools/list` dynamically from the real `ghidrust mcp` stdio server,
//! verifies schemas for every registered tool across Reverse Engineering,
//! Project management, Defend IDS/IPS, and GPU Decompile, and invokes EVERY
//! SINGLE tool listed by `tools/list` via real JSON-RPC `tools/call`.

use ghidrust_core::fixture_path;
use ghidrust_net_capture::write_frames;
use ghidrust_net_flow::Frame;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_temp_dir(tag: &str) -> PathBuf {
    let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "ghidrust_mcp_full_{tag}_{}_{}",
        std::process::id(),
        n
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("create temp dir");
    p
}

struct McpClient {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl McpClient {
    fn spawn(env_dir: &Path) -> Self {
        let ips_dir = env_dir.join("ips");
        let vault_dir = env_dir.join("vault");
        let rules_dir = env_dir.join("rules_home");
        std::fs::create_dir_all(&ips_dir).unwrap();
        std::fs::create_dir_all(&vault_dir).unwrap();
        std::fs::create_dir_all(&rules_dir).unwrap();

        let mut child = Command::new(env!("CARGO_BIN_EXE_ghidrust"))
            .arg("mcp")
            .env("GHIDRUST_IPS_DIR", &ips_dir)
            .env("GHIDRUST_QUARANTINE_DIR", &vault_dir)
            .env(
                "GHIDRUST_QUARANTINE_KEY_HEX",
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            )
            .env("GHIDRUST_RULES_DIR", &rules_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn ghidrust mcp");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        }
    }

    fn rpc(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        writeln!(self.stdin, "{req}").expect("write mcp req");
        self.stdin.flush().expect("flush mcp req");
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).expect("read mcp resp");
        assert!(n > 0, "MCP server closed stdout on method {method}");
        let v: Value = serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("invalid JSON-RPC response for {method}: {e}\nraw={line}"));
        assert_eq!(v["id"].as_u64(), Some(id), "id mismatch for {method}");
        v
    }

    fn call_tool(&mut self, name: &str, arguments: Value) -> (bool, String, Option<Value>) {
        let resp = self.rpc(
            "tools/call",
            json!({
                "name": name,
                "arguments": arguments,
            }),
        );
        assert!(
            resp.get("error").is_none(),
            "JSON-RPC protocol error calling tool `{name}`: {resp}"
        );
        let result = &resp["result"];
        let is_error = result["isError"].as_bool().unwrap_or(false);
        let text = result["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_string();
        assert!(
            !text.to_ascii_lowercase().contains("unknown tool"),
            "tool `{name}` returned unknown tool: {text}"
        );
        let parsed = serde_json::from_str::<Value>(&text).ok();
        (is_error, text, parsed)
    }
}

impl Drop for McpClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn make_test_fixtures(root: &Path) -> BTreeMap<&'static str, PathBuf> {
    let mut map = BTreeMap::new();

    // 1. Rules file + multi-file rules directory (with ghidrust.vars)
    let rules_dir = root.join("et_pack_dir");
    std::fs::create_dir_all(&rules_dir).unwrap();
    let rule_text = concat!(
        "alert tcp any any -> any any (",
        "msg:\"GHIDRUST TEST GATE PHP\"; ",
        "content:\"/gate.php\"; ",
        "sid:9100001; rev:1;)\n"
    );
    let single_rule = root.join("single.rules");
    std::fs::write(&single_rule, rule_text).unwrap();
    std::fs::write(rules_dir.join("emerging-all.rules"), rule_text).unwrap();
    std::fs::write(rules_dir.join("ghidrust.vars"), "HOME_NET=10.0.0.0/8\n").unwrap();

    // 2. Capture file (.grncap) + raw payload file triggering the test rule
    let http_payload = b"GET /gate.php?id=42 HTTP/1.1\r\nHost: beacon.example\r\nUser-Agent: test\r\n\r\n".to_vec();
    let payload_file = root.join("payload.bin");
    std::fs::write(&payload_file, &http_payload).unwrap();

    let cap_file = root.join("sample.grncap");
    let frame = Frame {
        ts_ms: 1_700_000_000_000,
        proto: "tcp".into(),
        src: "10.0.0.5".into(),
        src_port: 51515,
        dst: "198.51.100.77".into(),
        dst_port: 80,
        payload: http_payload,
        tcp_seq: Some(1),
        tcp_ack: Some(1),
        tcp_flags: Some(0x18),
        owner: None,
    };
    write_frames(&cap_file, &[frame]).expect("write .grncap fixture");

    // 3. Disposable quarantine target file (copy of tiny_x64.pe)
    let q_sample = root.join("quarantine_target.pe");
    std::fs::copy(fixture_path("tiny_x64.pe"), &q_sample).unwrap();

    // 4. Temp project dir + gdecomp export path + directory scan root
    let proj_dir = root.join("test_proj");
    let gdecomp_out = root.join("batch_export.gdecomp");
    let single_gdecomp_out = root.join("single_export.gdecomp");
    let scan_dir = root.join("scan_root");
    std::fs::create_dir_all(&scan_dir).unwrap();
    std::fs::copy(fixture_path("tiny_x64.pe"), scan_dir.join("sample.pe")).unwrap();

    map.insert("single_rule", single_rule);
    map.insert("rules_dir", rules_dir);
    map.insert("payload_file", payload_file);
    map.insert("cap_file", cap_file);
    map.insert("q_sample", q_sample);
    map.insert("proj_dir", proj_dir);
    map.insert("gdecomp_out", gdecomp_out);
    map.insert("single_gdecomp_out", single_gdecomp_out);
    map.insert("scan_dir", scan_dir);
    map
}

#[test]
fn mcp_tools_list_schemas_and_every_tool_callable() {
    let root = unique_temp_dir("all_tools");
    let fx = make_test_fixtures(&root);
    let pe = fixture_path("tiny_x64.pe").display().to_string();
    let lab = fixture_path("analysis_lab.pe").display().to_string();

    let mut mcp = McpClient::spawn(&root);
    let init = mcp.rpc(
        "initialize",
        json!({"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}),
    );
    assert!(init["result"]["serverInfo"]["name"].as_str().is_some());

    let listed = mcp.rpc("tools/list", json!({}));
    let tools = listed["result"]["tools"]
        .as_array()
        .expect("tools/list must return array");
    assert!(
        tools.len() >= 100,
        "expected >=100 MCP tools across RE + Defend + GPU Decompile, got {}",
        tools.len()
    );

    // 1. Validate every tool schema & check zero duplicates
    let mut tool_names: Vec<String> = Vec::new();
    let mut seen = BTreeSet::new();
    for t in tools {
        let name = t["name"].as_str().expect("tool name must be string");
        assert!(!name.is_empty(), "empty tool name");
        assert!(
            seen.insert(name.to_string()),
            "duplicate tool in tools/list: {name}"
        );
        let desc = t["description"]
            .as_str()
            .unwrap_or_else(|| panic!("tool `{name}` missing description"));
        assert!(
            !desc.trim().is_empty(),
            "tool `{name}` has blank description"
        );
        let schema = &t["inputSchema"];
        assert_eq!(
            schema["type"].as_str(),
            Some("object"),
            "tool `{name}` inputSchema.type must be 'object'"
        );
        assert!(
            schema["properties"].is_object(),
            "tool `{name}` inputSchema.properties must be an object"
        );
        tool_names.push(name.to_string());
    }

    // 2. Assert required RE, Project, GPU Decompile, and Defend IDS/IPS tools exist
    let required = [
        // RE core & navigation
        "server_info",
        "load",
        "binary_info",
        "list_sections",
        "list_functions",
        "list_symbols",
        "list_imports",
        "list_exports",
        "list_strings",
        "search_strings",
        "binary_entropy",
        "list_relocations",
        "function_cfg",
        "search_memory",
        "disassemble",
        "decode_support",
        "decode_query",
        "read_bytes",
        "rtti",
        "rtti_query",
        "list_analyzers",
        "analyze",
        "get_xrefs_to",
        "get_xrefs_from",
        "get_calls_from",
        "get_string_xrefs",
        "get_import_xrefs",
        "function_at",
        "get_function_by_address",
        "function_create",
        // Crypto / specialty
        "crypt_constants",
        "list_crypt_constants",
        "recover_strings",
        "decode_bake",
        "decode_magic",
        "list_crypto_capabilities",
        // GPU Decompile
        "decompile",
        "gpu_decompile",
        "gpu_info",
        // Project + annotations
        "project_create",
        "project_list",
        "project_import",
        "project_analyze",
        "project_annotate",
        // Defend IDS/IPS
        "net_ifaces",
        "net_connections",
        "net_owners",
        "net_capture_start",
        "net_capture_stop",
        "net_capture_status",
        "net_flows",
        "net_rules_list",
        "net_rules_active",
        "net_rules_check",
        "net_rules_load",
        "net_rules_install",
        "net_rules_update",
        "net_detect",
        "net_ids",
        "net_alerts",
        "net_dig",
        "net_playbook",
        "net_pivots",
        "net_job_get",
        "net_ips_status",
        "net_ips_enable",
        "net_ips_disable",
        "net_ips_list",
        "net_ips_block",
        "net_ips_unblock",
        "net_ips_clear",
        "net_decision",
        "net_allowlist",
        "net_quarantine_list",
        "net_quarantine_status",
        "net_quarantine_plan",
        "net_quarantine_apply",
        "net_quarantine_open",
        "net_quarantine_restore",
        "net_quarantine_auto",
        "net_decompile_target",
    ];
    for req in required {
        assert!(
            seen.contains(req),
            "required MCP tool `{req}` missing from tools/list"
        );
    }

    // State carried across stateful multi-step workflows (capture, project, quarantine, dig)
    let mut capture_sid: Option<String> = None;
    let mut quarantine_id: Option<String> = None;
    let mut project_file_id: Option<String> = None;
    let mut dig_job_id: Option<String> = None;

    // Run prerequisite producers first (project_create -> project_import, net_capture_start, net_quarantine_plan, net_dig)
    // and then invoke EVERY tool in tools/list, tracking coverage so 100% of tools/list is invoked!
    let ordered_priority = [
        "project_create",
        "project_import",
        "project_list",
        "project_analyze",
        "project_annotate",
        "net_capture_start",
        "net_capture_status",
        "net_flows",
        "net_capture_stop",
        "net_rules_install",
        "net_rules_active",
        "net_rules_check",
        "net_rules_load",
        "net_detect",
        "net_alerts",
        "net_dig",
        "net_job_get",
        "net_quarantine_plan",
        "net_quarantine_apply",
        "net_quarantine_open",
        "net_quarantine_list",
        "net_quarantine_status",
        "net_quarantine_restore",
    ];

    let mut run_order: Vec<String> = Vec::with_capacity(tool_names.len());
    for p in ordered_priority {
        if seen.contains(p) {
            run_order.push(p.to_string());
        }
    }
    for name in &tool_names {
        if !run_order.contains(name) {
            run_order.push(name.clone());
        }
    }

    let mut invoked = BTreeSet::new();
    let entry_hex = "0x140001000";

    // Tools allowed to return honest structured error on headless/non-Windows/non-admin hosts
    // (must still be valid JSON-RPC responses and NEVER unknown tool or panic).
    let os_or_priv_or_missing_fixture_tools: BTreeSet<&str> = [
        "artifact_get",
        "artifact_query",
        "il2cpp_meta",
        "il2cpp_map",
        "il2cpp_touch_map",
        "il2cpp_stubs",
        "il2cpp_icalls",
        "process_list",
        "process_attach",
        "process_launch",
        "process_resume",
        "process_detach",
        "process_modules",
        "process_read",
        "process_resolve",
        "process_regions",
        "process_break_set",
        "process_break_clear",
        "process_break_list",
        "process_continue",
        "process_pause",
        "process_wait",
        "process_step_into",
        "process_step_over",
        "process_step_out",
        "process_threads",
        "process_thread_context_get",
        "process_thread_context_set",
        "process_stack",
        "process_scan",
        "process_watch_expr",
        "process_vtable_probe",
        "process_export_snapshot",
        "net_rules_update",
        "net_ips_list",
        "net_ips_block",
        "net_ips_unblock",
        "net_ips_clear",
        "net_quarantine_auto",
    ]
    .into_iter()
    .collect();

    for name in &run_order {
        let args = match name.as_str() {
            "server_info" => json!({}),
            "load" => json!({"path": pe}),
            "binary_info" => json!({"path": pe}),
            "list_sections" => json!({"path": pe}),
            "list_functions" => json!({"path": lab, "analyze": true}),
            "list_symbols" => json!({"path": lab, "analyze": true}),
            "list_imports" => json!({"path": pe}),
            "list_exports" => json!({"path": pe}),
            "list_strings" => json!({"path": pe, "min_len": 4}),
            "search_strings" => json!({"path": pe, "filter": "Widget"}),
            "binary_entropy" => json!({"path": pe, "window": 256}),
            "list_relocations" => json!({"path": pe}),
            "function_cfg" => json!({"path": pe, "va": entry_hex}),
            "search_memory" => json!({"path": pe, "mode": "text", "text": "Widget"}),
            "disassemble" => json!({"path": pe, "count": 8}),
            "decode_support" => json!({}),
            "decode_query" => json!({"query": "reg_name", "arch": "x86", "mode": "64", "id": 1}),
            "read_bytes" => json!({"path": pe, "addr": entry_hex, "len": 16}),
            "rtti" => json!({"path": pe}),
            "rtti_query" => json!({"path": pe, "filter": "Widget"}),
            "list_analyzers" => json!({}),
            "analyze" => json!({"path": pe, "all": true}),
            "list_gpu_strategies" => json!({}),
            "decompile" => json!({"path": pe, "va": entry_hex, "engine": "stage1"}),
            "gpu_decompile" => json!({
                "path": lab,
                "all": true,
                "out_path": fx["gdecomp_out"].display().to_string()
            }),
            "gpu_info" => json!({}),
            "rtti_gpu_bench" => json!({"path": pe}),
            "crypt_constants" => json!({"path": pe}),
            "list_crypt_constants" => json!({"path": pe}),
            "recover_strings" => json!({"path": pe}),
            "decode_bake" => json!({
                "input_hex": "534756736247383d",
                "recipe": [{"op": "FromBase64"}]
            }),
            "decode_magic" => json!({"input_hex": "534756736247383d", "crib": "Hello"}),
            "list_crypto_capabilities" => json!({"path": pe}),
            "get_xrefs_to" => json!({"path": pe, "addr": entry_hex}),
            "get_xrefs_from" => json!({"path": pe, "addr": entry_hex}),
            "get_calls_from" => json!({"path": pe, "addr": entry_hex}),
            "get_string_xrefs" => json!({"path": pe, "filter": "Widget"}),
            "get_import_xrefs" => json!({"path": pe, "name": "ExitProcess"}),
            "function_at" => json!({"path": pe, "addr": entry_hex}),
            "get_function_by_address" => json!({"path": pe, "addr": entry_hex}),
            "function_create" => json!({"path": pe, "addr": entry_hex}),
            "il2cpp_meta" => json!({"path": pe}),
            "il2cpp_map" => json!({"path": pe, "meta": pe}),
            "il2cpp_touch_map" => json!({"path": pe, "meta": pe}),
            "il2cpp_stubs" => json!({"path": pe, "meta": pe}),
            "il2cpp_icalls" => json!({"path": pe}),
            "unity_inventory" => json!({"path": fx["scan_dir"].display().to_string()}),
            "inventory" => json!({"path": fx["scan_dir"].display().to_string()}),
            "list_tree" => json!({"path": fx["scan_dir"].display().to_string()}),
            "artifact_list" => json!({}),
            "artifact_query" => json!({"id": "nonexistent"}),
            "artifact_get" => json!({"id": "nonexistent"}),
            // Project tools
            "project_create" => json!({
                "dir": fx["proj_dir"].display().to_string(),
                "name": "mcp_test_project"
            }),
            "project_import" => json!({
                "dir": fx["proj_dir"].display().to_string(),
                "path": pe
            }),
            "project_list" => json!({"dir": fx["proj_dir"].display().to_string()}),
            "project_analyze" => json!({
                "dir": fx["proj_dir"].display().to_string(),
                "file_id": project_file_id.clone()
            }),
            "project_annotate" => json!({
                "dir": fx["proj_dir"].display().to_string(),
                "file_id": project_file_id.clone(),
                "action": "comment",
                "va": entry_hex,
                "text": "mcp test note",
                "kind": "eol"
            }),
            // Process / live debugging tools (Windows-only live execution; honest errors on Linux)
            "process_list" => json!({}),
            "process_attach" => json!({"pid": 999_999, "mode": "observe"}),
            "process_launch" => json!({"image": "/nonexistent_ghidrust_image"}),
            "process_resume" => json!({"session_id": "nonexistent"}),
            "process_detach" => json!({"session_id": "nonexistent"}),
            "process_modules" => json!({"session_id": "nonexistent"}),
            "process_read" => json!({"session_id": "nonexistent", "addr": "0x1000", "len": 16}),
            "process_resolve" => json!({"session_id": "nonexistent", "module": "kernel32.dll", "rva": "0x0"}),
            "process_regions" => json!({"session_id": "nonexistent"}),
            "process_break_set" => json!({"session_id": "nonexistent", "addr": "0x1000"}),
            "process_break_clear" => json!({"session_id": "nonexistent", "id": 1}),
            "process_break_list" => json!({"session_id": "nonexistent"}),
            "process_continue" => json!({"session_id": "nonexistent"}),
            "process_pause" => json!({"session_id": "nonexistent"}),
            "process_wait" => json!({"session_id": "nonexistent", "timeout_ms": 10}),
            "process_step_into" => json!({"session_id": "nonexistent"}),
            "process_step_over" => json!({"session_id": "nonexistent"}),
            "process_step_out" => json!({"session_id": "nonexistent"}),
            "process_threads" => json!({"session_id": "nonexistent"}),
            "process_thread_context_get" => json!({"session_id": "nonexistent"}),
            "process_thread_context_set" => json!({"session_id": "nonexistent", "reg": "rax", "value": "0x0"}),
            "process_stack" => json!({"session_id": "nonexistent"}),
            "process_scan" => json!({"session_id": "nonexistent", "pattern": "90"}),
            "process_watch_expr" => json!({"session_id": "nonexistent", "expr": "0x1000"}),
            "process_vtable_probe" => json!({"session_id": "nonexistent", "addr": "0x1000"}),
            "process_export_snapshot" => json!({"session_id": "nonexistent", "out_path": root.join("snap.bin").display().to_string()}),
            // Defend IDS/IPS tools
            "net_ifaces" => json!({}),
            "net_connections" => json!({"listening": false}),
            "net_owners" => json!({"pid": std::process::id()}),
            "net_capture_start" => json!({"replay": fx["cap_file"].display().to_string()}),
            "net_capture_status" => json!({"session_id": capture_sid.clone().unwrap_or_else(|| "missing".into())}),
            "net_flows" => json!({"session_id": capture_sid.clone().unwrap_or_else(|| "missing".into())}),
            "net_capture_stop" => json!({"session_id": capture_sid.clone().unwrap_or_else(|| "missing".into())}),
            "net_rules_list" => json!({}),
            "net_rules_install" => json!({"path": fx["rules_dir"].display().to_string()}),
            "net_rules_active" => json!({}),
            "net_rules_check" => json!({"path": fx["rules_dir"].display().to_string()}),
            "net_rules_load" => json!({"path": fx["rules_dir"].display().to_string()}),
            "net_rules_update" => json!({"from_archive": root.join("missing_et.tar.gz").display().to_string()}),
            "net_detect" => json!({
                "pcap": fx["cap_file"].display().to_string(),
                "rules": fx["rules_dir"].display().to_string()
            }),
            "net_ids" => json!({
                "replay": fx["cap_file"].display().to_string(),
                "rules": fx["rules_dir"].display().to_string()
            }),
            "net_alerts" => json!({"max": 20}),
            "net_dig" => json!({"path": pe, "execute": true}),
            "net_playbook" => json!({"path": pe}),
            "net_pivots" => json!({"pcap": fx["cap_file"].display().to_string()}),
            "net_job_get" => json!({"job_id": dig_job_id.clone().unwrap_or_else(|| "job-none".into())}),
            "net_ips_status" => json!({}),
            "net_ips_enable" => json!({}),
            "net_ips_disable" => json!({}),
            "net_ips_list" => json!({}),
            "net_ips_block" => json!({"ip": "198.51.100.77", "port": 80, "proto": "tcp", "confirm": false}),
            "net_ips_unblock" => json!({"id": "nonexistent-filter"}),
            "net_ips_clear" => json!({}),
            "net_decision" => json!({"action": "always_allow", "path": pe}),
            "net_allowlist" => json!({"action": "list"}),
            "net_quarantine_plan" => json!({"path": fx["q_sample"].display().to_string()}),
            "net_quarantine_apply" => json!({
                "id": quarantine_id.clone().unwrap_or_else(|| "missing".into()),
                "confirm": true
            }),
            "net_quarantine_open" => json!({
                "id": quarantine_id.clone().unwrap_or_else(|| "missing".into())
            }),
            "net_quarantine_list" => json!({}),
            "net_quarantine_status" => json!({}),
            "net_quarantine_restore" => json!({
                "id": quarantine_id.clone().unwrap_or_else(|| "missing".into())
            }),
            "net_quarantine_auto" => json!({"enabled": false}),
            "net_decompile_target" => json!({"path": pe, "engine": "gpu"}),
            other => panic!(
                "MCP tool `{other}` is in tools/list but has no test invocation in mcp_full_surface.rs!"
            ),
        };

        let (is_error, text, parsed) = mcp.call_tool(name, args);
        invoked.insert(name.clone());

        // Capture stateful IDs from producer tools
        if name == "project_import" {
            if let Some(v) = &parsed {
                project_file_id = v["file_id"].as_str().map(str::to_string);
            }
        } else if name == "net_capture_start" {
            if let Some(v) = &parsed {
                capture_sid = v["session_id"].as_str().map(str::to_string);
            }
        } else if name == "net_quarantine_plan" {
            if let Some(v) = &parsed {
                quarantine_id = v["id"].as_str().map(str::to_string);
            }
        } else if name == "net_dig" {
            if let Some(v) = &parsed {
                dig_job_id = v["job_id"]
                    .as_str()
                    .or_else(|| v["id"].as_str())
                    .map(str::to_string);
            }
        }

        if !os_or_priv_or_missing_fixture_tools.contains(name.as_str()) {
            assert!(
                !is_error,
                "MCP tool `{name}` unexpectedly failed (isError=true): {text}"
            );
            assert!(
                !text.trim().is_empty(),
                "MCP tool `{name}` returned empty response text"
            );
        }
    }

    assert_eq!(
        invoked, seen,
        "every single tool listed by tools/list must be invoked"
    );
    eprintln!(
        "mcp_full_surface: dynamically verified & invoked {}/{} MCP tools with 0 unknown-tool errors",
        invoked.len(),
        seen.len()
    );

    // 3. Deep GPU Decompile, Decompile Engine, Directory Rules, Payload Detect & Analyze assertions
    let (err, txt, v) = mcp.call_tool("gpu_info", json!({}));
    assert!(!err, "gpu_info error: {txt}");
    let v = v.expect("gpu_info must return JSON");
    assert!(v["mode"].is_string() && v["adapter"].is_string() && v["summary"].is_string());

    let (err, txt, v) = mcp.call_tool(
        "gpu_decompile",
        json!({
            "path": pe,
            "va": entry_hex,
            "out_path": fx["single_gdecomp_out"].display().to_string()
        }),
    );
    assert!(!err, "gpu_decompile single VA error: {txt}");
    let v = v.expect("gpu_decompile single VA JSON");
    assert_eq!(v["scope"].as_str(), Some("single_function"));
    assert_eq!(v["functions_decompiled"].as_u64(), Some(1));
    assert!(v["pseudo_c"].as_str().unwrap_or("").contains("FUN"));
    let dump_bytes = std::fs::read(&fx["single_gdecomp_out"]).expect("read single .gdecomp");
    assert!(dump_bytes.starts_with(b"GDEC"));
    assert!(ghidrust_decomp::decode_gdecomp_pseudo_c(&dump_bytes).is_some());

    // Batch .gdecomp written earlier during main sweep
    let batch_bytes = std::fs::read(&fx["gdecomp_out"]).expect("read batch .gdecomp");
    assert!(batch_bytes.starts_with(b"GDEC"));
    let decoded_batch =
        ghidrust_decomp::decode_gdecomp_pseudo_c(&batch_bytes).expect("decode batch .gdecomp");
    assert!(decoded_batch.contains("Ghidrust GPU Decompile Report"));

    // decompile engine parity: stage0, stage1, gpu (single + all)
    for eng in ["stage0", "stage1", "gpu"] {
        let (err, txt, v) = mcp.call_tool(
            "decompile",
            json!({"path": pe, "va": entry_hex, "engine": eng}),
        );
        assert!(!err, "decompile engine={eng} failed: {txt}");
        assert!(v.is_some(), "decompile engine={eng} must return JSON");
    }
    let (err, txt, v) = mcp.call_tool(
        "decompile",
        json!({"path": lab, "engine": "gpu", "all": true}),
    );
    assert!(!err, "decompile engine=gpu all=true failed: {txt}");
    let v = v.expect("decompile gpu batch JSON");
    assert_eq!(v["scope"].as_str(), Some("batch_all"));
    assert!(v["functions_decompiled"].as_u64().unwrap_or(0) >= 1);

    // analyze returns real counts
    let (err, txt, v) = mcp.call_tool("analyze", json!({"path": lab, "all": true}));
    assert!(!err, "analyze failed: {txt}");
    let v = v.expect("analyze JSON");
    assert!(
        v["counts"]["functions"].as_u64().unwrap_or(0) >= 1,
        "analyze must report real counts.functions: {v}"
    );

    // net_rules_check works on BOTH single file and directory
    let (err, txt, v_file) = mcp.call_tool(
        "net_rules_check",
        json!({"path": fx["single_rule"].display().to_string()}),
    );
    assert!(!err, "net_rules_check file failed: {txt}");
    assert_eq!(v_file.unwrap()["rule_count"].as_u64(), Some(1));

    let (err, txt, v_dir) = mcp.call_tool(
        "net_rules_check",
        json!({"path": fx["rules_dir"].display().to_string()}),
    );
    assert!(!err, "net_rules_check dir failed: {txt}");
    let v_dir = v_dir.unwrap();
    assert_eq!(v_dir["is_dir"].as_bool(), Some(true));
    assert_eq!(v_dir["rule_count"].as_u64(), Some(1));

    // net_detect supports payload_file as well as pcap
    let (err, txt, v_pay) = mcp.call_tool(
        "net_detect",
        json!({
            "payload_file": fx["payload_file"].display().to_string(),
            "rules": fx["rules_dir"].display().to_string()
        }),
    );
    assert!(!err, "net_detect payload_file failed: {txt}");
    assert!(
        !v_pay.unwrap()["alerts"].as_array().unwrap().is_empty(),
        "net_detect payload_file must trigger test rule"
    );

    // net_ips_enable reports honest structured status when unelevated / non-Windows
    let (err, txt, v_ips) = mcp.call_tool("net_ips_enable", json!({}));
    assert!(!err, "net_ips_enable failed: {txt}");
    let v_ips = v_ips.unwrap();
    assert!(v_ips["status"].is_string());
    assert!(v_ips["privilege_ok"].is_boolean());

    // net_allowlist full cycle: add -> check -> remove -> check
    let (_, _, added) = mcp.call_tool("net_allowlist", json!({"action": "add", "path": pe}));
    assert_eq!(added.unwrap()["ok"].as_bool(), Some(true));
    let (_, _, chk) = mcp.call_tool("net_allowlist", json!({"action": "check", "path": pe}));
    assert_eq!(chk.unwrap()["allowlisted"].as_bool(), Some(true));
    let (_, _, rem) = mcp.call_tool("net_allowlist", json!({"action": "remove", "path": pe}));
    assert_eq!(rem.unwrap()["removed"].as_bool(), Some(true));
    let (_, _, chk2) = mcp.call_tool("net_allowlist", json!({"action": "check", "path": pe}));
    assert_eq!(chk2.unwrap()["allowlisted"].as_bool(), Some(false));

    // net_decompile_target with stage1 + gpu
    for eng in ["stage1", "gpu"] {
        let (err, txt, v_dt) =
            mcp.call_tool("net_decompile_target", json!({"path": pe, "engine": eng}));
        assert!(!err, "net_decompile_target engine={eng} failed: {txt}");
        assert!(v_dt.is_some());
    }

    let _ = std::fs::remove_dir_all(&root);
}
