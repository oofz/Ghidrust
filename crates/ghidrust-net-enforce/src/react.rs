//! Detect `drop` → optional WFP + quarantine *plan* (never apply).

use crate::allowlist::Allowlist;
use crate::apply::{apply_confirm, write_plan, QuarantinePlan, RunningCheck};
use crate::decision::{offer_quarantine, owner_confident, DecisionKind, PendingDecision};
use crate::enforce::Enforcer;
use crate::vault;
use ghidrust_net_schema::{Alert, Confidence};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reaction {
    pub ids_only: bool,
    pub remote_ids: Vec<String>,
    pub app_ids: Vec<String>,
    pub plan_id: Option<String>,
    pub offer_quarantine: bool,
    pub decision_id: Option<String>,
    /// Set when IPS was on but no filter was installed (`privilege_required`, `unsupported`, or no peer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<String>,
}

pub fn react_drop(
    alert: &Alert,
    ips_on: bool,
    enforcer: &mut dyn Enforcer,
    allowlist: &Allowlist,
    vault_root: &Path,
    timeout_ms: u64,
) -> Result<(Reaction, Option<PendingDecision>), String> {
    let mut rx = Reaction {
        ids_only: true,
        remote_ids: Vec::new(),
        app_ids: Vec::new(),
        plan_id: None,
        offer_quarantine: false,
        decision_id: None,
        skipped: None,
    };
    if alert.action.to_ascii_lowercase() != "drop" {
        return Ok((rx, None));
    }
    if !ips_on {
        return Ok((rx, None));
    }
    rx.ids_only = false;
    let (ip, port, proto) = remote_of(alert);
    let mut skip_code: Option<String> = None;
    if let (Some(ip), Some(port)) = (ip, port) {
        match enforcer.block_remote(&proto, &ip, port, alert.sid) {
            Ok(ids) => rx.remote_ids = ids,
            Err(e) if e.code == "privilege_required" || e.code == "unsupported" => {
                skip_code = Some(e.code);
            }
            Err(e) => return Err(e.to_string()),
        }
    } else {
        skip_code = Some("no_peer".into());
    }
    let path = alert
        .owner
        .as_ref()
        .and_then(|o| o.image_path.clone());
    let conf = alert
        .owner
        .as_ref()
        .map(|o| o.image_confidence)
        .unwrap_or(Confidence::Unknown);
    let allowlisted = path.as_deref().map(|p| allowlist.contains(p)).unwrap_or(false);
    if let Some(p) = &path {
        if owner_confident(conf) && !allowlisted {
            match enforcer.block_app(p, alert.sid) {
                Ok(ids) => rx.app_ids = ids,
                Err(e) if e.code == "privilege_required" || e.code == "unsupported" || e.code == "refused" => {
                    if rx.remote_ids.is_empty() {
                        skip_code = Some(e.code);
                    }
                }
                Err(e) => return Err(e.to_string()),
            }
        }
    }
    let blocked = !rx.remote_ids.is_empty() || !rx.app_ids.is_empty();
    if !blocked {
        rx.skipped = Some(skip_code.unwrap_or_else(|| "privilege_required".into()));
        return Ok((rx, None));
    }
    if let Some(p) = &path {
        if Path::new(p).is_file() {
            let bytes = std::fs::read(p).unwrap_or_default();
            let plan = QuarantinePlan {
                id: format!("q-{}", alert.id),
                path: p.clone(),
                hash: crate::aead::sha256_hex(&bytes),
                size: bytes.len() as u64,
                sid: Some(alert.sid),
                alert_id: Some(alert.id.clone()),
            };
            write_plan(vault_root, &plan)?;
            rx.plan_id = Some(plan.id.clone());
        }
    }
    rx.offer_quarantine = offer_quarantine(conf, allowlisted, path.is_some()) && rx.plan_id.is_some();
    let now = now_ms();
    let pending = PendingDecision {
        id: format!("d-{}", alert.id),
        alert_id: alert.id.clone(),
        owner_path: path,
        owner_confidence: conf,
        offer_quarantine: rx.offer_quarantine,
        remote_filter_ids: rx.remote_ids.clone(),
        app_filter_ids: rx.app_ids.clone(),
        plan_id: rx.plan_id.clone(),
        created_ms: now,
        timeout_ms,
        resolved: DecisionKind::Unresolved,
    };
    rx.decision_id = Some(pending.id.clone());
    let _ = vault::vault_root();
    Ok((rx, Some(pending)))
}

#[derive(Debug, Default)]
pub struct AlertReactReport {
    pub pending: Vec<PendingDecision>,
    pub errors: Vec<String>,
    pub quarantined: Vec<String>,
}

/// IPS on: `drop` alerts only. No pending row when the engine is down or no filter was added.
/// Auto-quarantine applies only after a real block, and only when both policy bits are set.
pub fn on_new_alerts(
    alerts: &[Alert],
    ips_on: bool,
    engine_ok: bool,
    enforcer: &mut dyn Enforcer,
    allowlist: &Allowlist,
    vault_root: &Path,
    auto_quarantine: bool,
    auto_quarantine_confirmed: bool,
    running: &dyn RunningCheck,
    timeout_ms: u64,
) -> AlertReactReport {
    let mut report = AlertReactReport::default();
    if !ips_on {
        return report;
    }
    if !engine_ok {
        report.errors.push("privilege_required".into());
        return report;
    }
    for alert in alerts {
        if alert.action.to_ascii_lowercase() != "drop" {
            continue;
        }
        match react_drop(alert, true, enforcer, allowlist, vault_root, timeout_ms) {
            Ok((rx, pending)) => {
                if let Some(skip) = rx.skipped {
                    report.errors.push(skip);
                    continue;
                }
                let Some(p) = pending else { continue };
                let plan_id = p.plan_id.clone();
                let offer = p.offer_quarantine;
                report.pending.push(p);
                if auto_quarantine && auto_quarantine_confirmed && offer {
                    if let Some(id) = plan_id {
                        match apply_confirm(vault_root, &id, true, running) {
                            Ok(_) => report.quarantined.push(id),
                            Err(e) => report.errors.push(e),
                        }
                    }
                }
            }
            Err(e) => report.errors.push(e),
        }
    }
    report
}

fn remote_of(alert: &Alert) -> (Option<String>, Option<u16>, String) {
    if let Some(k) = &alert.flow_key {
        (Some(k.dst.clone()), Some(k.dst_port), k.proto.clone())
    } else {
        (None, None, "tcp".into())
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enforce::MockEnforcer;
    use ghidrust_net_schema::{FlowKey, Owner};
    use std::sync::atomic::{AtomicU64, Ordering};

    static N: AtomicU64 = AtomicU64::new(0);

    fn tmp() -> std::path::PathBuf {
        let n = N.fetch_add(1, Ordering::SeqCst);
        let p = std::env::temp_dir().join(format!("react-{}-{}", std::process::id(), n));
        let _ = std::fs::create_dir_all(&p);
        p
    }

    fn drop_alert(path: Option<&str>, conf: Confidence) -> Alert {
        Alert {
            id: "alert-1".into(),
            sid: 9,
            msg: "drop".into(),
            severity: 1,
            action: "drop".into(),
            flow_key: Some(FlowKey {
                proto: "tcp".into(),
                src: "10.0.0.2".into(),
                dst: "1.2.3.4".into(),
                src_port: 9,
                dst_port: 443,
            }),
            owner: path.map(|p| Owner {
                pid: 4,
                image_path: Some(p.into()),
                image_confidence: conf,
                pid_confidence: conf,
            }),
            timestamp_ms: 1,
            host: None,
            ioc: None,
            summary: None,
        }
    }

    #[test]
    fn ips_off_is_ids_only() {
        std::env::remove_var("GHIDRUST_IPS");
        std::env::remove_var("GHIDRUST_NET_INLINE");
        std::env::remove_var("GHIDRUST_IPS_DIR");
        let mut e = MockEnforcer::new();
        let (rx, p) = react_drop(&drop_alert(None, Confidence::Unknown), false, &mut e, &Allowlist::default(), &tmp(), 1000).unwrap();
        assert!(rx.ids_only);
        assert!(p.is_none());
        assert!(e.list().unwrap().is_empty());
    }

    #[test]
    fn unknown_owner_remote_only() {
        let mut e = MockEnforcer::new();
        let a = drop_alert(Some(r"C:\tmp\mystery.exe"), Confidence::Unknown);
        let (rx, p) = react_drop(&a, true, &mut e, &Allowlist::default(), &tmp(), 1000).unwrap();
        assert!(!rx.ids_only);
        assert!(!rx.remote_ids.is_empty());
        assert!(rx.app_ids.is_empty());
        assert!(!rx.offer_quarantine);
        assert!(!p.unwrap().offer_quarantine);
        assert!(e.list().unwrap().iter().all(|f| f.kind == "remote"));
    }

    #[test]
    fn always_allow_second_drop_no_offer() {
        let dir = tmp();
        let pe = dir.join("sample.exe");
        std::fs::write(&pe, b"MZ....").unwrap();
        let mut allow = Allowlist::default();
        allow.add(&pe.display().to_string());
        let mut e = MockEnforcer::new();
        let a = drop_alert(Some(&pe.display().to_string()), Confidence::Exact);
        let (rx, p) = react_drop(&a, true, &mut e, &allow, &dir, 1000).unwrap();
        assert!(rx.app_ids.is_empty());
        assert!(!p.unwrap().offer_quarantine);
        assert!(!rx.offer_quarantine);
    }

    #[test]
    fn privilege_writes_no_plan_and_no_pending() {
        let dir = tmp();
        let pe = dir.join("sample.exe");
        std::fs::write(&pe, b"MZ....").unwrap();
        let mut e = MockEnforcer::new();
        e.privilege = false;
        let a = drop_alert(Some(&pe.display().to_string()), Confidence::Exact);
        let (rx, p) = react_drop(&a, true, &mut e, &Allowlist::default(), &dir, 1000).unwrap();
        assert!(p.is_none());
        assert_eq!(rx.skipped.as_deref(), Some("privilege_required"));
        assert!(rx.plan_id.is_none());
        assert!(pe.is_file());
        assert!(e.list().unwrap().is_empty());
    }

    #[test]
    fn on_new_alerts_ignores_ips_off_and_alert_action() {
        let dir = tmp();
        let mut e = MockEnforcer::new();
        let mut a = drop_alert(None, Confidence::Unknown);
        let off = on_new_alerts(
            &[a.clone()],
            false,
            true,
            &mut e,
            &Allowlist::default(),
            &dir,
            false,
            false,
            &crate::apply::NeverRunning,
            1000,
        );
        assert!(off.pending.is_empty());
        a.action = "alert".into();
        let alert_only = on_new_alerts(
            &[a],
            true,
            true,
            &mut e,
            &Allowlist::default(),
            &dir,
            true,
            true,
            &crate::apply::NeverRunning,
            1000,
        );
        assert!(alert_only.pending.is_empty());
        assert!(e.list().unwrap().is_empty());
    }

    #[test]
    fn on_new_alerts_engine_down_does_not_seed() {
        let dir = tmp();
        let mut e = MockEnforcer::new();
        let report = on_new_alerts(
            &[drop_alert(None, Confidence::Unknown)],
            true,
            false,
            &mut e,
            &Allowlist::default(),
            &dir,
            false,
            false,
            &crate::apply::NeverRunning,
            1000,
        );
        assert!(report.pending.is_empty());
        assert!(report.errors.iter().any(|e| e == "privilege_required"));
        assert!(e.list().unwrap().is_empty());
    }

    #[test]
    fn auto_quarantine_running_image_keeps_file_and_remote_block() {
        let dir = tmp();
        let pe = dir.join("sample.exe");
        std::fs::write(&pe, b"MZ-still-here").unwrap();
        let mut e = MockEnforcer::new();
        let mut a = drop_alert(Some(&pe.display().to_string()), Confidence::Exact);
        a.id = "run1".into();
        let report = on_new_alerts(
            &[a],
            true,
            true,
            &mut e,
            &Allowlist::default(),
            &dir,
            true,
            true,
            &crate::apply::AlwaysRunning,
            1000,
        );
        assert!(
            report.errors.iter().any(|e| e.contains("cannot quarantine while running")),
            "{:?}",
            report.errors
        );
        assert!(pe.is_file());
        assert!(report.quarantined.is_empty());
        assert!(!report.pending.is_empty());
        assert!(!report.pending[0].remote_filter_ids.is_empty());
    }
}
