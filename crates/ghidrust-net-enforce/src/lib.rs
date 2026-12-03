//! Wave-1 Ghidnet IPS (WFP/ALE descriptors + mock) and user-gated GRNQ quarantine.

pub mod aead;
pub mod allowlist;
pub mod apply;
pub mod decision;
pub mod enforce;
pub mod grnq;
pub mod ipc;
pub mod ips_policy;
pub mod react;
pub mod vault;
pub mod wfp;

pub use allowlist::Allowlist;
pub use apply::{
    apply_confirm, load_plan, open_bytes, restore, write_plan, AlwaysRunning, ApplyReport,
    NeverRunning, OsRunningCheck, QuarantinePlan, RestoreReport, RunningCheck, RUNNING_ERR,
};
pub use decision::{offer_quarantine, owner_confident, DecisionKind, PendingDecision};
pub use enforce::{EnforceError, Enforcer, FilterRec, MockEnforcer};
pub use grnq::{unwrap as grnq_unwrap, wrap as grnq_wrap, GrnqMeta, MAGIC};
pub use ips_policy::{
    auto_drill_enabled, auto_quarantine_enabled, grok_investigate_opt_in, ips_enabled, load_policy,
    policy_dir, set_auto_quarantine, set_ips_enabled, IpsPolicy,
};
pub use react::{on_new_alerts, react_drop, AlertReactReport, Reaction};
pub use vault::{any_grnq_payload, list_jobs, vault_root, VaultEntry};
pub use wfp::{
    descriptors_for_app, descriptors_for_remote, live_engine_available, production_enforcer,
    WfpEnforcer, WfpFilterDesc,
};
pub use ipc::{parse_msg, pipe_name, send_msg, serve_loop, serve_one, IpcMsg, PIPE_NAME};

use crate::decision::DecisionKind as DK;
use std::path::Path;

/// Resolve timeout: if still unresolved past deadline, Allow once.
pub fn settle_timeout(p: &mut PendingDecision, now_ms: u64) -> DK {
    p.apply_timeout(now_ms);
    p.resolved
}

/// Apply a user/tray decision against filters + allowlist. Does not move files
/// except when kind is Quarantine (caller must then `apply_confirm`).
pub fn enact_decision(
    p: &mut PendingDecision,
    kind: DK,
    enforcer: &mut dyn Enforcer,
    allowlist: &mut Allowlist,
    allow_dir: &Path,
) -> Result<DK, String> {
    if p.resolved != DK::Unresolved && kind == DK::Quarantine {
        return Ok(p.resolved);
    }
    match kind {
        DK::AllowOnce => {
            for id in &p.remote_filter_ids {
                let _ = enforcer.delete(id);
            }
            p.allow_once();
        }
        DK::AlwaysAllow => {
            if let Some(path) = &p.owner_path {
                allowlist.add(path);
                let _ = allowlist.save(allow_dir);
            }
            for id in p.app_filter_ids.iter().chain(p.remote_filter_ids.iter()) {
                let _ = enforcer.delete(id);
            }
            p.always_allow();
        }
        DK::Quarantine => {
            p.quarantine()?;
        }
        DK::Unresolved => {}
    }
    Ok(p.resolved)
}

pub fn grok_investigate_prompt(alert_id: &str, path: Option<&str>, sid: u32) -> String {
    format!(
        "IPS hit SID {sid} alert {alert_id} owner {}.\n\
         Use net_dig / load / analyze / search_strings / list_imports / decompile.\n\
         Never invent hosts. Never request file delete or quarantine apply.\n\
         Return: evidence, recommended keep-block or unblock, optional quarantine plan.",
        path.unwrap_or("(unknown)")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghidrust_net_schema::Confidence;

    #[test]
    fn timeout_helper_allow_once() {
        let mut p = PendingDecision {
            id: "d".into(),
            alert_id: "a".into(),
            owner_path: None,
            owner_confidence: Confidence::Unknown,
            offer_quarantine: false,
            remote_filter_ids: vec![],
            app_filter_ids: vec![],
            plan_id: None,
            created_ms: 0,
            timeout_ms: 10,
            resolved: DecisionKind::Unresolved,
        };
        assert_eq!(settle_timeout(&mut p, 11), DecisionKind::AllowOnce);
    }
}
