//! Paths that must never get an app-block or quarantine offer.

use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct Allowlist {
    pub extra: Vec<String>,
}

impl Allowlist {
    pub fn load(dir: &Path) -> Self {
        let p = dir.join("allowlist.json");
        if let Ok(t) = std::fs::read_to_string(&p) {
            if let Ok(v) = serde_json::from_str::<Vec<String>>(&t) {
                return Self { extra: v };
            }
        }
        Self::default()
    }

    pub fn save(&self, dir: &Path) -> Result<(), String> {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        std::fs::write(
            dir.join("allowlist.json"),
            serde_json::to_vec_pretty(&self.extra).unwrap(),
        )
        .map_err(|e| e.to_string())
    }

    pub fn add(&mut self, path: &str) {
        let n = norm(path);
        if !self.extra.iter().any(|e| norm(e) == n) {
            self.extra.push(path.to_string());
        }
    }

    pub fn remove(&mut self, path: &str) -> bool {
        let n = norm(path);
        let before = self.extra.len();
        self.extra.retain(|e| norm(e) != n);
        self.extra.len() != before
    }

    pub fn contains(&self, path: &str) -> bool {
        is_builtin_allowlisted(path) || self.extra.iter().any(|e| norm(e) == norm(path))
    }
}

fn norm(p: &str) -> String {
    p.replace('/', "\\").to_ascii_lowercase()
}

pub fn is_builtin_allowlisted(path: &str) -> bool {
    let n = norm(path);
    if n.contains("\\windows\\system32\\") || n.contains("\\windows\\syswow64\\") {
        return true;
    }
    let name = n
        .trim_end_matches('\\')
        .rsplit('\\')
        .next()
        .unwrap_or("");
    matches!(
        name,
        "ghidrust.exe" | "ghidrust-gui.exe" | "ghidrust-netd.exe" | "ghidrust" | "ghidrust-gui"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system32_and_ghidrust_bins() {
        assert!(is_builtin_allowlisted(r"C:\Windows\System32\svchost.exe"));
        assert!(is_builtin_allowlisted(r"C:\tools\ghidrust.exe"));
        assert!(!is_builtin_allowlisted(r"C:\tmp\sample.exe"));
    }
}
