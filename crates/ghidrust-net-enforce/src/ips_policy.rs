//! IPS and auto-quarantine flags. Both default OFF.
//! `GHIDRUST_NET_INLINE` / `GHIDRUST_IPS` force IPS on for tests. Nothing forces auto-quarantine on.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// `GHIDRUST_IPS_DIR`, else `%PROGRAMDATA%/ghidrust/ips`, else `/var/lib/ghidrust/ips`.
pub fn policy_dir() -> PathBuf {
    if let Ok(p) = std::env::var("GHIDRUST_IPS_DIR") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    if let Ok(pd) = std::env::var("ProgramData") {
        if !pd.trim().is_empty() {
            return PathBuf::from(pd).join("ghidrust").join("ips");
        }
    }
    PathBuf::from("/var/lib/ghidrust/ips")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpsPolicy {
    pub enabled: bool,
    pub auto_quarantine: bool,
    pub auto_quarantine_confirmed: bool,
}

impl Default for IpsPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            auto_quarantine: false,
            auto_quarantine_confirmed: false,
        }
    }
}

fn flag(v: &Value, key: &str) -> bool {
    v.get(key).and_then(|x| x.as_bool()).unwrap_or(false)
}

/// Missing file or missing keys are false. `auto_drill` is ignored.
pub fn load_policy(dir: &Path) -> IpsPolicy {
    let Ok(t) = std::fs::read_to_string(dir.join("ips.json")) else {
        return IpsPolicy::default();
    };
    let Ok(v) = serde_json::from_str::<Value>(&t) else {
        return IpsPolicy::default();
    };
    let mut p = IpsPolicy {
        enabled: flag(&v, "enabled"),
        auto_quarantine: flag(&v, "auto_quarantine"),
        auto_quarantine_confirmed: flag(&v, "auto_quarantine_confirmed"),
    };
    if !p.enabled {
        p.auto_quarantine = false;
    }
    p
}

pub fn store_policy(dir: &Path, p: &IpsPolicy) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let mut policy = p.clone();
    if !policy.enabled {
        policy.auto_quarantine = false;
    }
    let v = json!({
        "enabled": policy.enabled,
        "auto_quarantine": policy.auto_quarantine,
        "auto_quarantine_confirmed": policy.auto_quarantine_confirmed,
    });
    std::fs::write(dir.join("ips.json"), serde_json::to_vec_pretty(&v).unwrap()).map_err(|e| e.to_string())
}

pub fn ips_enabled() -> bool {
    if env_truthy("GHIDRUST_NET_INLINE") || env_truthy("GHIDRUST_IPS") {
        return true;
    }
    load_policy(&policy_dir()).enabled
}

/// True only when the file has both bits and IPS is on. No environment variable sets this.
pub fn auto_quarantine_enabled() -> bool {
    let p = load_policy(&policy_dir());
    p.auto_quarantine && p.auto_quarantine_confirmed && (p.enabled || ips_enabled())
}

/// Phase 3. A hand-written `auto_drill` key does not turn this on.
pub fn auto_drill_enabled() -> bool {
    false
}

pub fn set_ips_enabled(dir: &Path, on: bool) -> Result<(), String> {
    let mut p = load_policy(dir);
    p.enabled = on;
    if !on {
        p.auto_quarantine = false;
    }
    store_policy(dir, &p)
}

/// `on` sets the confirmed bit (CLI flag or GUI dialog already confirmed).
/// `off` clears only `auto_quarantine`. Requires IPS on in this directory, or the test env force.
pub fn set_auto_quarantine(dir: &Path, on: bool) -> Result<(), String> {
    let mut p = load_policy(dir);
    if on && !p.enabled && !env_truthy("GHIDRUST_NET_INLINE") && !env_truthy("GHIDRUST_IPS") {
        return Err("auto-quarantine requires IPS".into());
    }
    p.auto_quarantine = on;
    if on {
        p.auto_quarantine_confirmed = true;
        if !p.enabled {
            p.enabled = true;
        }
    }
    store_policy(dir, &p)
}

fn env_truthy(name: &str) -> bool {
    std::env::var(name)
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn isolated() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ips-pol-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::create_dir_all(&dir);
        std::env::remove_var("GHIDRUST_NET_INLINE");
        std::env::remove_var("GHIDRUST_IPS");
        std::env::set_var("GHIDRUST_IPS_DIR", dir.display().to_string());
        dir
    }

    #[test]
    fn default_off() {
        let dir = isolated();
        assert!(!ips_enabled());
        assert!(!auto_quarantine_enabled());
        assert!(!auto_drill_enabled());
        assert!(!grok_investigate_opt_in());
        let _ = std::fs::remove_dir_all(dir);
        std::env::remove_var("GHIDRUST_IPS_DIR");
    }

    #[test]
    fn enable_roundtrip_on_policy_dir() {
        let dir = isolated();
        set_ips_enabled(&dir, true).unwrap();
        assert!(load_policy(&dir).enabled);
        set_ips_enabled(&dir, false).unwrap();
        assert!(!load_policy(&dir).enabled);
        let _ = std::fs::remove_dir_all(dir);
        std::env::remove_var("GHIDRUST_IPS_DIR");
    }

    #[test]
    fn rmw_keeps_confirm_bit_and_clears_aq_when_ips_off() {
        let dir = isolated();
        set_ips_enabled(&dir, true).unwrap();
        set_auto_quarantine(&dir, true).unwrap();
        let on = load_policy(&dir);
        assert!(on.enabled && on.auto_quarantine && on.auto_quarantine_confirmed);
        set_ips_enabled(&dir, false).unwrap();
        let off = load_policy(&dir);
        assert!(!off.enabled);
        assert!(!off.auto_quarantine);
        assert!(off.auto_quarantine_confirmed);
        assert!(!auto_quarantine_enabled());
        let _ = std::fs::remove_dir_all(dir);
        std::env::remove_var("GHIDRUST_IPS_DIR");
    }

    #[test]
    fn missing_file_aq_off_and_auto_drill_key_ignored() {
        let dir = isolated();
        assert!(!load_policy(&dir).auto_quarantine);
        std::fs::write(
            dir.join("ips.json"),
            r#"{"enabled":true,"auto_quarantine":false,"auto_drill":true}"#,
        )
        .unwrap();
        assert!(load_policy(&dir).enabled);
        assert!(!auto_quarantine_enabled());
        assert!(!auto_drill_enabled());
        let _ = std::fs::remove_dir_all(dir);
        std::env::remove_var("GHIDRUST_IPS_DIR");
    }

    #[test]
    fn aq_on_requires_ips() {
        let dir = isolated();
        let err = set_auto_quarantine(&dir, false).unwrap();
        let _ = err;
        let err = set_auto_quarantine(&dir, true).unwrap_err();
        assert!(err.contains("requires IPS"));
        let _ = std::fs::remove_dir_all(dir);
        std::env::remove_var("GHIDRUST_IPS_DIR");
    }
}

pub fn grok_investigate_opt_in() -> bool {
    env_truthy("GHIDRUST_IPS_GROK")
}
