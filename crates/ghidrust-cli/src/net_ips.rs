//! CLI/MCP IPS + quarantine surfaces. Production path: OsRunningCheck + WfpEnforcer + netd pipe.

use ghidrust_net_enforce::{
    apply_confirm, enact_decision, grok_investigate_opt_in, grok_investigate_prompt, ips_enabled,
    list_jobs, load_plan, load_policy, live_engine_available, on_new_alerts, open_bytes, pipe_name,
    restore, send_msg, serve_loop, set_auto_quarantine, set_ips_enabled, vault_root, write_plan,
    Allowlist, DecisionKind, Enforcer, IpcMsg, OsRunningCheck, PendingDecision, QuarantinePlan,
    WfpEnforcer, PIPE_NAME,
};
use ghidrust_net_schema::Alert;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Mutex;

static PENDING: Mutex<Vec<PendingDecision>> = Mutex::new(Vec::new());

fn ips_dir() -> PathBuf {
    ghidrust_net_enforce::policy_dir()
}

fn qroot() -> PathBuf {
    vault_root()
}

fn with_enforcer<R>(f: impl FnOnce(&mut dyn Enforcer) -> R) -> R {
    let mut e = WfpEnforcer::connect();
    f(&mut e)
}

pub fn after_detect(alerts: &[Alert]) {
    if !ips_enabled() {
        return;
    }
    let allow = Allowlist::load(&ips_dir());
    let root = qroot();
    let policy = load_policy(&ips_dir());
    let engine_ok = live_engine_available().is_ok();
    let auto = policy.auto_quarantine && policy.auto_quarantine_confirmed;
    let report = with_enforcer(|enf| {
        on_new_alerts(
            alerts,
            true,
            engine_ok,
            enf,
            &allow,
            &root,
            auto,
            policy.auto_quarantine_confirmed,
            &OsRunningCheck,
            60_000,
        )
    });
    let mut pend = PENDING.lock().unwrap();
    for p in report.pending {
        pend.retain(|x| x.id != p.id);
        pend.push(p);
    }
}

/// Returns the block target only when `--confirm` is present. Does not touch WFP.
pub fn ids_block_preflight(args: &[String]) -> Result<(String, u16, String), String> {
    if !flag(args, "confirm") {
        return Err("net ids block requires --confirm".into());
    }
    let ip = opt(args, "ip").ok_or_else(|| "ip required".to_string())?;
    let port: u16 = opt(args, "port")
        .ok_or_else(|| "port required".to_string())?
        .parse()
        .map_err(|_| "port must be a number".to_string())?;
    let proto = opt(args, "proto").unwrap_or_else(|| "tcp".into());
    Ok((ip, port, proto))
}

pub fn cmd_ids_block(args: &[String], json: bool) -> ExitCode {
    let (ip, port, proto) = match ids_block_preflight(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let sid = opt(args, "sid").and_then(|s| s.parse().ok()).unwrap_or(0);
    match with_enforcer(|e| -> Result<(Vec<String>, bool), ghidrust_net_enforce::EnforceError> {
        let ids = e.block_remote(&proto, &ip, port, sid)?;
        let kernel = match e.list() {
            Ok(fs) => fs.iter().any(|f| f.kernel && ids.iter().any(|id| id == &f.id)),
            Err(_) => false,
        };
        Ok((ids, kernel))
    }) {
        Ok((ids, kernel)) => {
            print_val(&json!({"ids": ids, "kernel": kernel, "ip": ip, "port": port}), json);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn print_val(v: &Value, json: bool) {
    if json {
        println!("{}", serde_json::to_string_pretty(v).unwrap());
    } else {
        println!("{v}");
    }
}

fn flag(args: &[String], name: &str) -> bool {
    args.iter()
        .any(|a| a == name || a == &format!("-{name}") || a == &format!("--{name}"))
}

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

pub fn cmd_ips(args: &[String], json: bool) -> ExitCode {
    if args.is_empty() {
        eprintln!("usage: ghidrust net ips status|enable|disable|list|unblock <id>|clear");
        return ExitCode::from(2);
    }
    match args[0].as_str() {
        "status" => {
            let live = live_engine_available();
            print_val(
                &json!({
                    "enabled": ips_enabled(),
                    "kernel": live.is_ok(),
                    "privilege_ok": live.is_ok(),
                    "error": live.err().map(|e| e.to_string()),
                    "caps": ["ips", "quarantine"],
                    "grok_investigate": grok_investigate_opt_in(),
                }),
                json,
            );
            ExitCode::SUCCESS
        }
        "enable" => {
            let v = ips_enable_json();
            print_val(&v, json);
            ExitCode::SUCCESS
        }
        "disable" => {
            let v = match ips_disable_json() {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            print_val(&v, json);
            ExitCode::SUCCESS
        }
        "list" => match with_enforcer(|e| e.list()) {
            Ok(f) => {
                let kernel = f.iter().any(|x| x.kernel);
                print_val(&json!({"filters": f, "kernel": kernel}), json);
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        },
        "unblock" => {
            let Some(id) = args.get(1).cloned().or_else(|| opt(args, "id")) else {
                eprintln!("usage: ghidrust net ips unblock <id>");
                return ExitCode::from(2);
            };
            match with_enforcer(|e| e.delete(&id)) {
                Ok(()) => {
                    print_val(&json!({"ok": true, "id": id}), json);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "clear" => {
            match with_enforcer(|e| e.clear_sublayer()) {
                Ok(()) => {
                    print_val(&json!({"ok": true}), json);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        other => {
            eprintln!("unknown ips subcommand: {other}");
            ExitCode::from(2)
        }
    }
}

pub fn cmd_quarantine(args: &[String], json: bool) -> ExitCode {
    if args.is_empty() {
        eprintln!(
            "usage: ghidrust net quarantine list|plan|apply --id ID --confirm|restore --id ID|open --id ID|auto on|off|status"
        );
        return ExitCode::from(2);
    }
    let root = qroot();
    match args[0].as_str() {
        "status" => {
            let v = quarantine_status_json();
            print_val(&v, json);
            ExitCode::SUCCESS
        }
        "list" => {
            let pending = PENDING.lock().unwrap().clone();
            let jobs = list_jobs(&root);
            print_val(
                &json!({
                    "pending": pending,
                    "vault": root.display().to_string(),
                    "jobs": jobs,
                }),
                json,
            );
            ExitCode::SUCCESS
        }
        "plan" => {
            let Some(path) = opt(args, "path") else {
                eprintln!("usage: ghidrust net quarantine plan --path FILE [--id ID]");
                return ExitCode::from(2);
            };
            let id = opt(args, "id").unwrap_or_else(|| format!("plan-{}", std::process::id()));
            let bytes = match std::fs::read(&path) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let plan = QuarantinePlan {
                id: id.clone(),
                path,
                hash: ghidrust_net_enforce::aead::sha256_hex(&bytes),
                size: bytes.len() as u64,
                sid: None,
                alert_id: None,
            };
            match write_plan(&root, &plan) {
                Ok(p) => {
                    print_val(&json!({"ok": true, "id": id, "plan": p.display().to_string()}), json);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "apply" => {
            let Some(id) = opt(args, "id").or_else(|| args.get(1).cloned()) else {
                eprintln!("usage: ghidrust net quarantine apply --id ID --confirm");
                return ExitCode::from(2);
            };
            let confirm = flag(args, "confirm");
            match apply_confirm(&root, &id, confirm, &OsRunningCheck) {
                Ok(rep) => {
                    print_val(&serde_json::to_value(&rep).unwrap(), json);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "restore" => {
            let Some(id) = opt(args, "id").or_else(|| args.get(1).cloned()) else {
                eprintln!("usage: ghidrust net quarantine restore --id ID");
                return ExitCode::from(2);
            };
            match restore(&root, &id) {
                Ok(rep) => {
                    print_val(&serde_json::to_value(&rep).unwrap(), json);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "auto" => {
            let sub = args.get(1).map(|s| s.as_str()).unwrap_or("status");
            match sub {
                "on" => match set_auto_quarantine(&ips_dir(), true) {
                    Ok(()) => {
                        let p = load_policy(&ips_dir());
                        print_val(
                            &json!({"auto_quarantine": p.auto_quarantine, "confirmed": p.auto_quarantine_confirmed, "enabled": p.enabled}),
                            json,
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("error: {e}");
                        ExitCode::FAILURE
                    }
                },
                "off" => match set_auto_quarantine(&ips_dir(), false) {
                    Ok(()) => {
                        let p = load_policy(&ips_dir());
                        print_val(
                            &json!({"auto_quarantine": p.auto_quarantine, "confirmed": p.auto_quarantine_confirmed}),
                            json,
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("error: {e}");
                        ExitCode::FAILURE
                    }
                },
                "status" => {
                    let p = load_policy(&ips_dir());
                    print_val(
                        &json!({
                            "auto_quarantine": p.auto_quarantine,
                            "confirmed": p.auto_quarantine_confirmed,
                            "ips": p.enabled || ips_enabled(),
                        }),
                        json,
                    );
                    ExitCode::SUCCESS
                }
                other => {
                    eprintln!("unknown quarantine auto subcommand: {other}");
                    ExitCode::from(2)
                }
            }
        }
        "open" => {
            let Some(id) = opt(args, "id").or_else(|| args.get(1).cloned()) else {
                eprintln!("usage: ghidrust net quarantine open --id ID");
                return ExitCode::from(2);
            };
            match open_bytes(&root, &id) {
                Ok((meta, bytes)) => {
                    print_val(
                        &json!({
                            "id": id,
                            "meta": meta,
                            "size": bytes.len(),
                            "hash": ghidrust_net_enforce::aead::sha256_hex(&bytes),
                            "runnable_restored": false,
                        }),
                        json,
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "allow-once" | "always-allow" | "decide-quarantine" => {
            let Some(id) = opt(args, "id") else {
                eprintln!("usage: ghidrust net quarantine {0} --id ID", args[0]);
                return ExitCode::from(2);
            };
            let kind = match args[0].as_str() {
                "allow-once" => DecisionKind::AllowOnce,
                "always-allow" => DecisionKind::AlwaysAllow,
                _ => DecisionKind::Quarantine,
            };
            let mut pend = PENDING.lock().unwrap();
            let Some(p) = pend.iter_mut().find(|x| x.id == id) else {
                eprintln!("error: pending {id} not found");
                return ExitCode::FAILURE;
            };
            let mut allow = Allowlist::load(&ips_dir());
            match with_enforcer(|enf| enact_decision(p, kind, enf, &mut allow, &ips_dir())) {
                Ok(k) => {
                    if kind == DecisionKind::Quarantine {
                        if let Some(pid) = p.plan_id.clone() {
                            if let Err(e) = apply_confirm(&root, &pid, true, &OsRunningCheck) {
                                p.resolved = DecisionKind::Unresolved;
                                eprintln!("error: {e}");
                                return ExitCode::FAILURE;
                            }
                        }
                    }
                    print_val(&json!({"id": id, "resolved": k}), json);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        other => {
            eprintln!("unknown quarantine subcommand: {other}");
            ExitCode::from(2)
        }
    }
}

fn status_json() -> Value {
    let live = live_engine_available();
    json!({
        "worker": "ghidrust-netd",
        "ips_enabled": ips_enabled(),
        "kernel": live.is_ok(),
        "pipe": pipe_name(),
        "listening": true,
        "note": "fail-open routing: daemon crash does not black-hole the NIC; WFP filters may persist",
    })
}

fn dispatch_ipc(msg: IpcMsg) -> String {
    let root = qroot();
    match msg {
        IpcMsg::Status => status_json().to_string(),
        IpcMsg::AllowOnce { id } => {
            let kind = DecisionKind::AllowOnce;
            let mut pend = PENDING.lock().unwrap();
            let Some(p) = pend.iter_mut().find(|x| x.id == id) else {
                return json!({"error": format!("pending {id} not found")}).to_string();
            };
            let mut allow = Allowlist::load(&ips_dir());
            match with_enforcer(|enf| enact_decision(p, kind, enf, &mut allow, &ips_dir())) {
                Ok(k) => json!({"id": id, "resolved": k}).to_string(),
                Err(e) => json!({"error": e}).to_string(),
            }
        }
        IpcMsg::AlwaysAllow { id } => {
            let kind = DecisionKind::AlwaysAllow;
            let mut pend = PENDING.lock().unwrap();
            let Some(p) = pend.iter_mut().find(|x| x.id == id) else {
                return json!({"error": format!("pending {id} not found")}).to_string();
            };
            let mut allow = Allowlist::load(&ips_dir());
            match with_enforcer(|enf| enact_decision(p, kind, enf, &mut allow, &ips_dir())) {
                Ok(k) => json!({"id": id, "resolved": k}).to_string(),
                Err(e) => json!({"error": e}).to_string(),
            }
        }
        IpcMsg::Quarantine { id } | IpcMsg::Confirm { id } => {
            let plan_id = {
                let pend = PENDING.lock().unwrap();
                pend.iter()
                    .find(|x| x.id == id)
                    .and_then(|p| p.plan_id.clone())
                    .unwrap_or_else(|| id.clone())
            };
            if let Some(p) = PENDING.lock().unwrap().iter_mut().find(|x| x.id == id) {
                let mut allow = Allowlist::load(&ips_dir());
                let _ = with_enforcer(|enf| {
                    enact_decision(p, DecisionKind::Quarantine, enf, &mut allow, &ips_dir())
                });
            }
            match apply_confirm(&root, &plan_id, true, &OsRunningCheck) {
                Ok(rep) => serde_json::to_string(&rep).unwrap_or_else(|_| "{}".into()),
                Err(e) => {
                    if let Some(p) = PENDING.lock().unwrap().iter_mut().find(|x| x.id == id) {
                        p.resolved = DecisionKind::Unresolved;
                    }
                    json!({"error": e}).to_string()
                }
            }
        }
        IpcMsg::Unblock { id } => match with_enforcer(|e| e.delete(&id)) {
            Ok(()) => json!({"ok": true, "id": id}).to_string(),
            Err(e) => json!({"error": e.to_string()}).to_string(),
        },
    }
}

pub fn cmd_netd(args: &[String], json: bool) -> ExitCode {
    if flag(args, "help") || flag(args, "h") {
        eprintln!("usage: ghidrust netd [--once] [--json]\n  default: listen on {PIPE_NAME}\n  --once: print status JSON and exit (eval/smoke)");
        return ExitCode::SUCCESS;
    }
    if flag(args, "once") {
        let mut v = status_json();
        if let Some(obj) = v.as_object_mut() {
            obj.insert("listening".into(), json!(false));
            obj.insert("once".into(), json!(true));
        }
        print_val(&v, json || true);
        return ExitCode::SUCCESS;
    }
    eprintln!(
        "ghidrust-netd listening on {} (fail-open routing; Ctrl+C to stop)",
        pipe_name()
    );
    if let Err(e) = serve_loop(dispatch_ipc) {
        eprintln!("error: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

pub fn ips_enable_json() -> Value {
    match live_engine_available() {
        Ok(()) => match set_ips_enabled(&ips_dir(), true) {
            Ok(()) => json!({
                "enabled": true,
                "kernel": true,
                "privilege_ok": true,
                "status": "enabled",
            }),
            Err(e) => json!({
                "enabled": false,
                "kernel": false,
                "privilege_ok": true,
                "status": "policy_error",
                "error": e,
            }),
        },
        Err(e) => json!({
            "enabled": false,
            "kernel": false,
            "privilege_ok": false,
            "status": e.code,
            "error": e.to_string(),
        }),
    }
}

pub fn ips_disable_json() -> Result<Value, String> {
    match set_ips_enabled(&ips_dir(), false) {
        Ok(()) => Ok(json!({
            "enabled": false,
            "ok": true,
            "status": "disabled",
        })),
        Err(e) if !ips_enabled() => Ok(json!({
            "enabled": false,
            "ok": true,
            "status": "already_disabled",
            "note": format!("IPS is already disabled (policy dir not writable: {e})"),
        })),
        Err(e) => Err(e),
    }
}

pub fn quarantine_status_json() -> Value {
    let root = qroot();
    let pending = PENDING.lock().unwrap().clone();
    let jobs = list_jobs(&root);
    let p = load_policy(&ips_dir());
    json!({
        "vault": root.display().to_string(),
        "pending_count": pending.len(),
        "job_count": jobs.len(),
        "auto_quarantine": p.auto_quarantine,
        "auto_quarantine_confirmed": p.auto_quarantine_confirmed,
        "ips_enabled": p.enabled || ips_enabled(),
        "pending": pending,
        "jobs": jobs,
    })
}

pub fn decision_op(
    action: &str,
    id: Option<&str>,
    path: Option<&str>,
    confirm: bool,
) -> Result<Value, String> {
    let kind = match action.to_ascii_lowercase().as_str() {
        "allow-once" | "allow_once" | "allow" => DecisionKind::AllowOnce,
        "always-allow" | "always_allow" => DecisionKind::AlwaysAllow,
        "quarantine" | "decide-quarantine" | "decide_quarantine" => DecisionKind::Quarantine,
        other => {
            return Err(format!(
                "unknown decision action '{other}' (expected allow-once|always-allow|quarantine)"
            ));
        }
    };
    let root = qroot();
    if let Some(id_val) = id {
        let mut pend = PENDING.lock().unwrap();
        if let Some(p) = pend.iter_mut().find(|x| x.id == id_val) {
            let mut allow = Allowlist::load(&ips_dir());
            let k = with_enforcer(|enf| enact_decision(p, kind, enf, &mut allow, &ips_dir()))?;
            if kind == DecisionKind::Quarantine {
                if let Some(pid) = p.plan_id.clone() {
                    if confirm {
                        if let Err(e) = apply_confirm(&root, &pid, true, &OsRunningCheck) {
                            p.resolved = DecisionKind::Unresolved;
                            return Err(e);
                        }
                    }
                }
            }
            return Ok(json!({
                "ok": true,
                "id": id_val,
                "action": action,
                "resolved": k,
            }));
        }
    }

    // Direct path fallback for always-allow / quarantine when no pending alert matches
    match kind {
        DecisionKind::AlwaysAllow => {
            let target_path = path.ok_or_else(|| {
                format!(
                    "pending decision {} not found (or provide --path to add directly to allowlist)",
                    id.unwrap_or("(none)")
                )
            })?;
            let mut allow = Allowlist::load(&ips_dir());
            allow.add(target_path);
            allow.save(&ips_dir())?;
            Ok(json!({
                "ok": true,
                "action": "always_allow",
                "path": target_path,
                "allowlisted": true,
            }))
        }
        DecisionKind::Quarantine => {
            let target_path = path.ok_or_else(|| {
                format!(
                    "pending decision {} not found (or provide --path to plan quarantine)",
                    id.unwrap_or("(none)")
                )
            })?;
            let plan_id = id
                .map(str::to_string)
                .unwrap_or_else(|| format!("decision-{}", std::process::id()));
            let bytes = std::fs::read(target_path).map_err(|e| e.to_string())?;
            let plan = QuarantinePlan {
                id: plan_id.clone(),
                path: target_path.into(),
                hash: ghidrust_net_enforce::aead::sha256_hex(&bytes),
                size: bytes.len() as u64,
                sid: None,
                alert_id: None,
            };
            let plan_file = write_plan(&root, &plan)?;
            if confirm {
                let rep = apply_confirm(&root, &plan_id, true, &OsRunningCheck)?;
                Ok(json!({
                    "ok": true,
                    "action": "quarantine",
                    "id": plan_id,
                    "applied": true,
                    "report": rep,
                }))
            } else {
                Ok(json!({
                    "ok": true,
                    "action": "quarantine",
                    "id": plan_id,
                    "applied": false,
                    "plan": plan_file.display().to_string(),
                    "note": "quarantine plan staged; pass confirm=true to wrap & move file",
                }))
            }
        }
        DecisionKind::AllowOnce => Ok(json!({
            "ok": true,
            "action": "allow_once",
            "id": id,
            "resolved": "allow_once",
            "pending_found": false,
            "note": "no pending enforcement block matched; traffic remains allowed once",
        })),
        DecisionKind::Unresolved => unreachable!(),
    }
}

pub fn cmd_decision(args: &[String], json: bool) -> ExitCode {
    if args.is_empty() {
        eprintln!(
            "usage: ghidrust net decision allow-once|always-allow|quarantine [--id ID] [--path FILE] [--confirm] [--json]"
        );
        return ExitCode::from(2);
    }
    let action = args[0].as_str();
    let id = opt(args, "id");
    let path = opt(args, "path");
    let confirm = flag(args, "confirm");
    match decision_op(action, id.as_deref(), path.as_deref(), confirm) {
        Ok(v) => {
            print_val(&v, json);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

pub fn allowlist_op(action: &str, path: Option<&str>) -> Result<Value, String> {
    let dir = ips_dir();
    let mut allow = Allowlist::load(&dir);
    match action.to_ascii_lowercase().as_str() {
        "list" | "" => Ok(json!({
            "dir": dir.display().to_string(),
            "count": allow.extra.len(),
            "entries": allow.extra,
            "builtin_note": "System32/SysWOW64 and Ghidrust binaries are always protected",
        })),
        "add" => {
            let p = path.ok_or_else(|| "path required for allowlist add".to_string())?;
            allow.add(p);
            allow.save(&dir)?;
            Ok(json!({
                "ok": true,
                "action": "add",
                "path": p,
                "count": allow.extra.len(),
                "entries": allow.extra,
            }))
        }
        "remove" | "rm" | "delete" => {
            let p = path.ok_or_else(|| "path required for allowlist remove".to_string())?;
            let removed = allow.remove(p);
            allow.save(&dir)?;
            Ok(json!({
                "ok": true,
                "action": "remove",
                "path": p,
                "removed": removed,
                "count": allow.extra.len(),
                "entries": allow.extra,
            }))
        }
        "check" => {
            let p = path.ok_or_else(|| "path required for allowlist check".to_string())?;
            Ok(json!({
                "path": p,
                "allowlisted": allow.contains(p),
                "builtin": ghidrust_net_enforce::allowlist::is_builtin_allowlisted(p),
            }))
        }
        other => Err(format!(
            "unknown allowlist action '{other}' (expected list|add|remove|check)"
        )),
    }
}

pub fn cmd_allowlist(args: &[String], json: bool) -> ExitCode {
    let action = args.first().map(|s| s.as_str()).unwrap_or("list");
    let path = opt(args, "path").or_else(|| args.get(1).cloned());
    match allowlist_op(action, path.as_deref()) {
        Ok(v) => {
            print_val(&v, json);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

pub fn mcp_ips(tool: &str, args: &Value) -> Result<String, String> {
    match tool {
        "net_ips_status" => {
            let live = live_engine_available();
            Ok(serde_json::to_string_pretty(&json!({
                "enabled": ips_enabled(),
                "kernel": live.is_ok(),
                "privilege_ok": live.is_ok(),
                "error": live.err().map(|e| e.to_string()),
                "caps": ["ips", "quarantine"],
                "grok_investigate": grok_investigate_opt_in(),
            }))
            .unwrap())
        }
        "net_ips_enable" => Ok(serde_json::to_string_pretty(&ips_enable_json()).unwrap()),
        "net_ips_disable" => Ok(serde_json::to_string_pretty(&ips_disable_json()?).unwrap()),
        "net_ips_clear" => {
            with_enforcer(|e| e.clear_sublayer()).map_err(|e| e.to_string())?;
            Ok(serde_json::to_string_pretty(&json!({"ok": true})).unwrap())
        }
        "net_decision" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "action required (allow_once|always_allow|quarantine)".to_string())?;
            let id = args.get("id").and_then(|v| v.as_str());
            let path = args.get("path").and_then(|v| v.as_str());
            let confirm = args.get("confirm").and_then(|v| v.as_bool()).unwrap_or(false);
            let v = decision_op(action, id, path, confirm)?;
            Ok(serde_json::to_string_pretty(&v).unwrap())
        }
        "net_allowlist" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("list");
            let path = args.get("path").and_then(|v| v.as_str());
            let v = allowlist_op(action, path)?;
            Ok(serde_json::to_string_pretty(&v).unwrap())
        }
        "net_quarantine_status" => {
            Ok(serde_json::to_string_pretty(&quarantine_status_json()).unwrap())
        }
        "net_quarantine_auto" => {
            if let Some(enable) = args.get("enabled").and_then(|v| v.as_bool()) {
                set_auto_quarantine(&ips_dir(), enable)?;
            }
            let p = load_policy(&ips_dir());
            Ok(serde_json::to_string_pretty(&json!({
                "auto_quarantine": p.auto_quarantine,
                "confirmed": p.auto_quarantine_confirmed,
                "ips_enabled": p.enabled || ips_enabled(),
            }))
            .unwrap())
        }
        "net_ips_list" => {
            let f = with_enforcer(|e| e.list()).map_err(|e| e.to_string())?;
            Ok(serde_json::to_string_pretty(&json!({"filters": f})).unwrap())
        }
        "net_ips_block" => {
            let ip = args
                .get("ip")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "ip required".to_string())?;
            let port = args.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
            let proto = args.get("proto").and_then(|v| v.as_str()).unwrap_or("tcp");
            let sid = args.get("sid").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
            let (ids, kernel) = with_enforcer(|e| {
                let ids = e.block_remote(proto, ip, port, sid)?;
                let kernel = e
                    .list()?
                    .iter()
                    .any(|f| f.kernel && ids.contains(&f.id));
                Ok::<_, ghidrust_net_enforce::EnforceError>((ids, kernel))
            })
            .map_err(|e| e.to_string())?;
            Ok(serde_json::to_string_pretty(&json!({"ids": ids, "kernel": kernel})).unwrap())
        }
        "net_ips_unblock" => {
            let id = args
                .get("id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "id required".to_string())?;
            with_enforcer(|e| e.delete(id)).map_err(|e| e.to_string())?;
            Ok(serde_json::to_string_pretty(&json!({"ok": true, "id": id})).unwrap())
        }
        "net_quarantine_list" => {
            let pending = PENDING.lock().unwrap().clone();
            let jobs = list_jobs(&qroot());
            Ok(serde_json::to_string_pretty(&json!({"pending": pending, "jobs": jobs})).unwrap())
        }
        "net_quarantine_plan" => {
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "path required".to_string())?;
            let id = args
                .get("id")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("plan-{}", std::process::id()));
            let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
            let plan = QuarantinePlan {
                id: id.clone(),
                path: path.into(),
                hash: ghidrust_net_enforce::aead::sha256_hex(&bytes),
                size: bytes.len() as u64,
                sid: None,
                alert_id: None,
            };
            write_plan(&qroot(), &plan)?;
            Ok(serde_json::to_string_pretty(&json!({"ok": true, "id": id})).unwrap())
        }
        "net_quarantine_apply" => {
            let id = args
                .get("id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "id required".to_string())?;
            let confirm = args.get("confirm").and_then(|v| v.as_bool()).unwrap_or(false);
            let rep = apply_confirm(&qroot(), id, confirm, &OsRunningCheck)?;
            Ok(serde_json::to_string_pretty(&rep).unwrap())
        }
        "net_quarantine_restore" => {
            let id = args
                .get("id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "id required".to_string())?;
            let rep = restore(&qroot(), id)?;
            Ok(serde_json::to_string_pretty(&rep).unwrap())
        }
        "net_quarantine_open" => {
            let id = args
                .get("id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "id required".to_string())?;
            let (meta, bytes) = open_bytes(&qroot(), id)?;
            Ok(serde_json::to_string_pretty(&json!({
                "meta": meta,
                "size": bytes.len(),
                "runnable_restored": false,
            }))
            .unwrap())
        }
        _ => Err(format!("unknown ips tool: {tool}")),
    }
}

#[allow(dead_code)]
pub fn pending_timeout_tick(now_ms: u64) {
    let mut pend = PENDING.lock().unwrap();
    let mut allow = Allowlist::load(&ips_dir());
    with_enforcer(|enf| {
        for p in pend.iter_mut() {
            if p.timed_out(now_ms) {
                let _ = enact_decision(p, DecisionKind::AllowOnce, enf, &mut allow, &ips_dir());
            }
        }
    });
}

#[allow(dead_code)]
pub fn _grok_prompt(alert_id: &str, path: Option<&str>, sid: u32) -> Option<String> {
    if grok_investigate_opt_in() {
        Some(grok_investigate_prompt(alert_id, path, sid))
    } else {
        None
    }
}

#[allow(dead_code)]
pub fn load_plan_pub(id: &str) -> Result<QuarantinePlan, String> {
    load_plan(&qroot(), id)
}

#[allow(dead_code)]
pub fn ipc_send_for_tests(msg: &IpcMsg) -> Result<String, String> {
    send_msg(&pipe_name(), msg)
}

#[cfg(test)]
mod tests {
    use super::ids_block_preflight;

    #[test]
    fn block_without_confirm_does_not_become_a_target() {
        let err = ids_block_preflight(&[
            "--ip".into(),
            "1.2.3.4".into(),
            "--port".into(),
            "9".into(),
        ])
        .unwrap_err();
        assert!(err.contains("--confirm"), "{err}");
    }
}
