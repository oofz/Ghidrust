//! Vault root policy: ProgramData /var/lib — never next to the exe or in Documents.
//! Windows DACL: SYSTEM + Administrators + owner (protected).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub fn vault_root() -> PathBuf {
    if let Ok(p) = std::env::var("GHIDRUST_QUARANTINE_DIR") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    if let Ok(pd) = std::env::var("ProgramData") {
        if !pd.trim().is_empty() {
            return PathBuf::from(pd).join("ghidrust").join("quarantine");
        }
    }
    PathBuf::from("/var/lib/ghidrust/quarantine")
}

pub fn job_dir(root: &Path, job_id: &str) -> PathBuf {
    root.join(sanitize_id(job_id))
}

pub fn payload_path(root: &Path, job_id: &str) -> PathBuf {
    job_dir(root, job_id).join("payload.grnq")
}

pub fn plan_path(root: &Path, job_id: &str) -> PathBuf {
    job_dir(root, job_id).join("plan.json")
}

pub fn sanitize_id(id: &str) -> String {
    id.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub fn is_forbidden_vault(p: &Path) -> bool {
    let s = p.to_string_lossy().to_ascii_lowercase();
    s.contains("documents") || s.contains("my documents")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultEntry {
    pub id: String,
    pub payload: String,
    pub has_plan: bool,
}

/// Scan `root/<job-id>/payload.grnq`.
pub fn list_jobs(root: &Path) -> Vec<VaultEntry> {
    let mut out = Vec::new();
    let rd = match std::fs::read_dir(root) {
        Ok(d) => d,
        Err(_) => return out,
    };
    for e in rd.flatten() {
        let dir = e.path();
        if !dir.is_dir() {
            continue;
        }
        let payload = dir.join("payload.grnq");
        if !payload.is_file() {
            continue;
        }
        let id = e.file_name().to_string_lossy().into_owned();
        out.push(VaultEntry {
            id,
            payload: payload.display().to_string(),
            has_plan: dir.join("plan.json").is_file(),
        });
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

/// True if any file under `root` starts with GRNQ01.
pub fn any_grnq_payload(root: &Path) -> bool {
    list_jobs(root).into_iter().any(|e| {
        std::fs::read(&e.payload)
            .ok()
            .map(|b| b.len() >= 6 && &b[..6] == b"GRNQ01")
            .unwrap_or(false)
    })
}

/// SYSTEM + Administrators + owner, protected DACL. Best-effort.
pub fn restrict_acl(path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        win_set_sddl(
            path,
            "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)",
        )
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let md = std::fs::metadata(path).map_err(|e| e.to_string())?;
        let mut p = md.permissions();
        p.set_mode(0o700);
        std::fs::set_permissions(path, p).map_err(|e| e.to_string())
    }
}

pub fn capture_sddl(path: &Path) -> Option<String> {
    #[cfg(windows)]
    {
        win_get_sddl(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        None
    }
}

pub fn apply_sddl(path: &Path, sddl: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        win_set_sddl(path, sddl)
    }
    #[cfg(not(windows))]
    {
        let _ = (path, sddl);
        Ok(())
    }
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
fn win_set_sddl(path: &Path, sddl: &str) -> Result<(), String> {
    use windows_sys::Win32::Foundation::{FALSE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
        SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PROTECTED_DACL_SECURITY_INFORMATION,
        ACL as WinAcl,
    };
    use windows_sys::Win32::Security::GetSecurityDescriptorDacl;
    let wpath = to_wide(&path.to_string_lossy());
    let wsddl = to_wide(sddl);
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wsddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err("ConvertStringSecurityDescriptor failed".into());
    }
    let mut present = FALSE;
    let mut defaulted = FALSE;
    let mut dacl: *mut WinAcl = std::ptr::null_mut();
    let okd = unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) };
    let info = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
    let err = if okd == 0 {
        1
    } else {
        unsafe {
            SetNamedSecurityInfoW(
                wpath.as_ptr(),
                SE_FILE_OBJECT,
                info,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null(),
            )
        }
    };
    unsafe {
        LocalFree(sd as _);
    }
    if err != 0 {
        Err(format!("SetNamedSecurityInfoW {err}"))
    } else {
        Ok(())
    }
}

#[cfg(windows)]
fn win_get_sddl(path: &Path) -> Option<String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR,
    };
    let wpath = to_wide(&path.to_string_lossy());
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let err = unsafe {
        GetNamedSecurityInfoW(
            wpath.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if err != 0 || sd.is_null() {
        return None;
    }
    let mut out: windows_sys::core::PWSTR = std::ptr::null_mut();
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut out,
            std::ptr::null_mut(),
        )
    };
    let s = if ok != 0 && !out.is_null() {
        let mut len = 0usize;
        unsafe {
            while *out.add(len) != 0 {
                len += 1;
            }
        }
        let slice = unsafe { std::slice::from_raw_parts(out, len) };
        let t = String::from_utf16_lossy(slice);
        unsafe {
            LocalFree(out as _);
        }
        Some(t)
    } else {
        None
    };
    unsafe {
        LocalFree(sd as _);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_override() {
        std::env::set_var("GHIDRUST_QUARANTINE_DIR", "Z:\\vault-test");
        let r = vault_root();
        std::env::remove_var("GHIDRUST_QUARANTINE_DIR");
        assert_eq!(r, PathBuf::from("Z:\\vault-test"));
    }

    #[test]
    fn default_not_documents() {
        std::env::remove_var("GHIDRUST_QUARANTINE_DIR");
        let r = vault_root();
        assert!(!is_forbidden_vault(&r));
        let s = r.to_string_lossy().to_ascii_lowercase();
        assert!(!s.contains("documents"));
    }

    #[test]
    fn restrict_acl_roundtrip_owner_keeps_access() {
        let p = std::env::temp_dir().join(format!("grnq-acl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        restrict_acl(&p).expect("restrict");
        std::fs::write(p.join("x"), b"ok").expect("owner still writes");
        #[cfg(windows)]
        {
            let sddl = capture_sddl(&p).unwrap_or_default();
            assert!(
                sddl.contains("SY") && sddl.contains("BA"),
                "sddl={sddl}"
            );
        }
        let _ = std::fs::remove_dir_all(&p);
    }
}
