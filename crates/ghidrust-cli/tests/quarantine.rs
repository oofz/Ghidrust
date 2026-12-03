//! CLI quarantine confirm-gate + restore round-trip.

use std::path::PathBuf;
use std::process::Command;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ghidrust"))
}

fn pe_src() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/tiny_x64.pe")
}

#[test]
fn apply_without_confirm_leaves_file() {
    let root = std::env::temp_dir().join(format!("q-noconfirm-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&root);
    let copy = root.join("victim.exe");
    std::fs::copy(pe_src(), &copy).unwrap();
    let orig = std::fs::read(&copy).unwrap();
    let out = Command::new(bin())
        .args(["net", "quarantine", "plan", "--path", copy.to_str().unwrap(), "--id", "job-nc", "-json"])
        .env("GHIDRUST_QUARANTINE_DIR", root.display().to_string())
        .env("GHIDRUST_QUARANTINE_KEY_HEX", "11".repeat(32))
        .output()
        .unwrap();
    assert!(out.status.success(), "plan stderr={}", String::from_utf8_lossy(&out.stderr));
    let fail = Command::new(bin())
        .args(["net", "quarantine", "apply", "--id", "job-nc", "-json"])
        .env("GHIDRUST_QUARANTINE_DIR", root.display().to_string())
        .env("GHIDRUST_QUARANTINE_KEY_HEX", "11".repeat(32))
        .output()
        .unwrap();
    assert!(!fail.status.success());
    assert!(String::from_utf8_lossy(&fail.stderr).contains("confirm"));
    assert_eq!(std::fs::read(&copy).unwrap(), orig);
}

#[test]
fn apply_confirm_then_restore() {
    let root = std::env::temp_dir().join(format!("q-yes-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&root);
    let copy = root.join("victim.exe");
    std::fs::copy(pe_src(), &copy).unwrap();
    let orig = std::fs::read(&copy).unwrap();
    let plan = Command::new(bin())
        .args(["net", "quarantine", "plan", "--path", copy.to_str().unwrap(), "--id", "job-yes", "-json"])
        .env("GHIDRUST_QUARANTINE_DIR", root.display().to_string())
        .env("GHIDRUST_QUARANTINE_KEY_HEX", "11".repeat(32))
        .output()
        .unwrap();
    assert!(plan.status.success(), "{}", String::from_utf8_lossy(&plan.stderr));
    let apply = Command::new(bin())
        .args(["net", "quarantine", "apply", "--id", "job-yes", "--confirm", "-json"])
        .env("GHIDRUST_QUARANTINE_DIR", root.display().to_string())
        .env("GHIDRUST_QUARANTINE_KEY_HEX", "11".repeat(32))
        .output()
        .unwrap();
    assert!(apply.status.success(), "stderr={}", String::from_utf8_lossy(&apply.stderr));
    assert!(!copy.is_file());
    let vault = root.join("job-yes").join("payload.grnq");
    let magic = std::fs::read(&vault).expect("vault");
    assert_eq!(&magic[..6], b"GRNQ01");
    assert_ne!(&magic[..2], b"MZ");
    let rest = Command::new(bin())
        .args(["net", "quarantine", "restore", "--id", "job-yes", "-json"])
        .env("GHIDRUST_QUARANTINE_DIR", root.display().to_string())
        .env("GHIDRUST_QUARANTINE_KEY_HEX", "11".repeat(32))
        .output()
        .unwrap();
    assert!(rest.status.success(), "{}", String::from_utf8_lossy(&rest.stderr));
    assert_eq!(std::fs::read(&copy).unwrap(), orig);
}

#[test]
fn mcp_apply_without_confirm_does_not_move() {
    use std::io::Write;
    use std::process::Stdio;
    let root = std::env::temp_dir().join(format!("q-mcp-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&root);
    let copy = root.join("victim.exe");
    std::fs::copy(pe_src(), &copy).unwrap();
    let orig = std::fs::read(&copy).unwrap();
    Command::new(bin())
        .args(["net", "quarantine", "plan", "--path", copy.to_str().unwrap(), "--id", "job-mcp"])
        .env("GHIDRUST_QUARANTINE_DIR", root.display().to_string())
        .env("GHIDRUST_QUARANTINE_KEY_HEX", "11".repeat(32))
        .output()
        .unwrap();
    let mut child = Command::new(bin())
        .arg("mcp")
        .env("GHIDRUST_QUARANTINE_DIR", root.display().to_string())
        .env("GHIDRUST_QUARANTINE_KEY_HEX", "11".repeat(32))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let req = format!(
        "{}\n{}\n",
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
            "protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"t","version":"0"}
        }}),
        serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{
            "name":"net_quarantine_apply","arguments":{"id":"job-mcp"}
        }}),
    );
    stdin.write_all(req.as_bytes()).unwrap();
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("confirm") || s.contains("isError"), "{s}");
    assert_eq!(std::fs::read(&copy).unwrap(), orig);
}

#[test]
fn apply_running_image_fails_closed() {
    let root = std::env::temp_dir().join(format!("q-run-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&root);
    let exe = bin();
    let plan = Command::new(&exe)
        .args([
            "net",
            "quarantine",
            "plan",
            "--path",
            exe.to_str().unwrap(),
            "--id",
            "job-run",
            "-json",
        ])
        .env("GHIDRUST_QUARANTINE_DIR", root.display().to_string())
        .env("GHIDRUST_QUARANTINE_KEY_HEX", "11".repeat(32))
        .output()
        .unwrap();
    assert!(
        plan.status.success(),
        "{}",
        String::from_utf8_lossy(&plan.stderr)
    );
    let before = std::fs::metadata(&exe).unwrap().len();
    let apply = Command::new(&exe)
        .args([
            "net",
            "quarantine",
            "apply",
            "--id",
            "job-run",
            "--confirm",
            "-json",
        ])
        .env("GHIDRUST_QUARANTINE_DIR", root.display().to_string())
        .env("GHIDRUST_QUARANTINE_KEY_HEX", "11".repeat(32))
        .output()
        .unwrap();
    assert!(!apply.status.success());
    let err = String::from_utf8_lossy(&apply.stderr);
    assert!(
        err.contains("cannot quarantine while running"),
        "stderr={err}"
    );
    assert!(exe.is_file());
    assert_eq!(std::fs::metadata(&exe).unwrap().len(), before);
}

#[test]
fn netd_once_exits() {
    let out = Command::new(bin())
        .args(["netd", "--once", "-json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["worker"], "ghidrust-netd");
    assert_eq!(v["listening"], false);
    assert_eq!(v["once"], true);
}

#[test]
fn netd_pipe_status_while_up() {
    let pipe = format!(r"\\.\pipe\ghidrust-netd-cli-{}", std::process::id());
    let mut child = Command::new(bin())
        .args(["netd"])
        .env("GHIDRUST_NETD_PIPE", &pipe)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let reply = ghidrust_net_enforce::send_msg(&pipe, &ghidrust_net_enforce::IpcMsg::Status);
    let _ = child.kill();
    let _ = child.wait();
    let reply = reply.expect("netd pipe");
    assert!(reply.contains("ghidrust-netd"), "{reply}");
}
