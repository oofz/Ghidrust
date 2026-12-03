//! Allow once / Always allow / Quarantine / timeout. No disk I/O.

use ghidrust_net_schema::Confidence;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionKind {
    Unresolved,
    AllowOnce,
    AlwaysAllow,
    Quarantine,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingDecision {
    pub id: String,
    pub alert_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_path: Option<String>,
    pub owner_confidence: Confidence,
    pub offer_quarantine: bool,
    #[serde(default)]
    pub remote_filter_ids: Vec<String>,
    #[serde(default)]
    pub app_filter_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_id: Option<String>,
    pub created_ms: u64,
    pub timeout_ms: u64,
    pub resolved: DecisionKind,
}

impl PendingDecision {
    pub fn is_unresolved(&self) -> bool {
        self.resolved == DecisionKind::Unresolved
    }

    pub fn timed_out(&self, now_ms: u64) -> bool {
        self.is_unresolved() && now_ms.saturating_sub(self.created_ms) >= self.timeout_ms
    }

    /// Ignore / Focus Assist / expired toast / timeout → Allow once.
    pub fn apply_timeout(&mut self, now_ms: u64) -> bool {
        if self.timed_out(now_ms) {
            self.resolved = DecisionKind::AllowOnce;
            true
        } else {
            false
        }
    }

    pub fn allow_once(&mut self) {
        if self.is_unresolved() {
            self.resolved = DecisionKind::AllowOnce;
        }
    }

    pub fn always_allow(&mut self) {
        if self.is_unresolved() {
            self.resolved = DecisionKind::AlwaysAllow;
        }
    }

    /// Quarantine only if plan exists, owner confident, offered, not already resolved.
    pub fn quarantine(&mut self) -> Result<(), String> {
        if !self.is_unresolved() {
            return Ok(());
        }
        if !self.offer_quarantine {
            return Err("quarantine not offered".into());
        }
        if self.plan_id.is_none() {
            return Err("no quarantine plan".into());
        }
        if !owner_confident(self.owner_confidence) {
            return Err("owner confidence too low".into());
        }
        self.resolved = DecisionKind::Quarantine;
        Ok(())
    }
}

pub fn owner_confident(c: Confidence) -> bool {
    matches!(c, Confidence::Exact | Confidence::Likely)
}

pub fn offer_quarantine(confidence: Confidence, allowlisted: bool, has_path: bool) -> bool {
    has_path && owner_confident(confidence) && !allowlisted
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending(offer: bool) -> PendingDecision {
        PendingDecision {
            id: "d1".into(),
            alert_id: "a1".into(),
            owner_path: Some("C:\\tmp\\sample.exe".into()),
            owner_confidence: Confidence::Exact,
            offer_quarantine: offer,
            remote_filter_ids: vec!["r1".into()],
            app_filter_ids: vec!["a1".into()],
            plan_id: Some("p1".into()),
            created_ms: 1000,
            timeout_ms: 5000,
            resolved: DecisionKind::Unresolved,
        }
    }

    #[test]
    fn timeout_is_allow_once() {
        let mut p = pending(true);
        assert!(!p.apply_timeout(2000));
        assert!(p.apply_timeout(7000));
        assert_eq!(p.resolved, DecisionKind::AllowOnce);
    }

    #[test]
    fn quarantine_requires_offer() {
        let mut p = pending(false);
        assert!(p.quarantine().is_err());
        assert!(p.is_unresolved());
        p.offer_quarantine = true;
        p.quarantine().unwrap();
        assert_eq!(p.resolved, DecisionKind::Quarantine);
        p.quarantine().unwrap();
        assert_eq!(p.resolved, DecisionKind::Quarantine);
    }

    #[test]
    fn unknown_owner_not_offered() {
        assert!(!offer_quarantine(Confidence::Unknown, false, true));
        assert!(offer_quarantine(Confidence::Exact, false, true));
        assert!(!offer_quarantine(Confidence::Exact, true, true));
    }
}
