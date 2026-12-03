//! IPS enforcer trait + in-memory mock. Live WFP is optional and fail-closed.

use crate::wfp::{descriptors_for_app, descriptors_for_remote, WfpFilterDesc};

#[derive(Debug, Clone)]
pub struct EnforceError {
    pub code: String,
    pub message: String,
}

impl EnforceError {
    pub fn privilege() -> Self {
        Self {
            code: "privilege_required".into(),
            message: "elevated privileges required for WFP IPS".into(),
        }
    }
    pub fn unsupported(msg: &str) -> Self {
        Self {
            code: "unsupported".into(),
            message: msg.into(),
        }
    }
}

impl std::fmt::Display for EnforceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilterRec {
    pub id: String,
    pub kind: String,
    pub desc: WfpFilterDesc,
    /// True only if a live WFP engine accepted the filter. Mock / unelevated = false.
    #[serde(default)]
    pub kernel: bool,
}

pub trait Enforcer {
    fn block_remote(
        &mut self,
        proto: &str,
        ip: &str,
        port: u16,
        sid: u32,
    ) -> Result<Vec<String>, EnforceError>;
    fn block_app(&mut self, image_path: &str, sid: u32) -> Result<Vec<String>, EnforceError>;
    fn delete(&mut self, id: &str) -> Result<(), EnforceError>;
    fn list(&self) -> Result<Vec<FilterRec>, EnforceError>;
    fn clear_sublayer(&mut self) -> Result<(), EnforceError>;
    fn privilege_ok(&self) -> bool;
}

#[derive(Debug, Default)]
pub struct MockEnforcer {
    pub filters: Vec<FilterRec>,
    pub next: u64,
    pub allow_app: bool,
    pub privilege: bool,
}

impl MockEnforcer {
    pub fn new() -> Self {
        Self {
            allow_app: true,
            privilege: true,
            ..Default::default()
        }
    }
}

impl Enforcer for MockEnforcer {
    fn block_remote(
        &mut self,
        proto: &str,
        ip: &str,
        port: u16,
        sid: u32,
    ) -> Result<Vec<String>, EnforceError> {
        if !self.privilege {
            return Err(EnforceError::privilege());
        }
        let mut ids = Vec::new();
        for d in descriptors_for_remote(proto, ip, port, sid) {
            self.next += 1;
            let id = format!("f{}", self.next);
            ids.push(id.clone());
            self.filters.push(FilterRec {
                id,
                kind: "remote".into(),
                desc: d,
                kernel: false,
            });
        }
        Ok(ids)
    }

    fn block_app(&mut self, image_path: &str, sid: u32) -> Result<Vec<String>, EnforceError> {
        if !self.privilege {
            return Err(EnforceError::privilege());
        }
        if !self.allow_app {
            return Err(EnforceError {
                code: "refused".into(),
                message: "app block disabled".into(),
            });
        }
        let mut ids = Vec::new();
        for d in descriptors_for_app(image_path, sid) {
            self.next += 1;
            let id = format!("f{}", self.next);
            ids.push(id.clone());
            self.filters.push(FilterRec {
                id,
                kind: "app".into(),
                desc: d,
                kernel: false,
            });
        }
        Ok(ids)
    }

    fn delete(&mut self, id: &str) -> Result<(), EnforceError> {
        let n = self.filters.len();
        self.filters.retain(|f| f.id != id);
        if self.filters.len() == n {
            return Err(EnforceError {
                code: "not_found".into(),
                message: format!("filter {id}"),
            });
        }
        Ok(())
    }

    fn list(&self) -> Result<Vec<FilterRec>, EnforceError> {
        Ok(self.filters.clone())
    }

    fn clear_sublayer(&mut self) -> Result<(), EnforceError> {
        self.filters.clear();
        Ok(())
    }

    fn privilege_ok(&self) -> bool {
        self.privilege
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_records_remote_not_app() {
        let mut e = MockEnforcer::new();
        let ids = e.block_remote("tcp", "1.2.3.4", 443, 9).unwrap();
        assert!(!ids.is_empty());
        assert!(e.list().unwrap().iter().all(|f| f.kind == "remote"));
    }
}
