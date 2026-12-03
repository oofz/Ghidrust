//! Confirm-gated quarantine apply / restore / open. Never deletes without a vault copy.

use crate::aead::sha256_hex;
use crate::grnq::{self, GrnqMeta};
use crate::vault::{self, job_dir, payload_path};
#[cfg(windows)]
use std::os::windows::fs::FileTimesExt;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const RUNNING_ERR: &str = "cannot quarantine while running; network remains blocked";

pub trait RunningCheck {
    fn image_in_use(&self, path: &Path) -> bool;
}

#[derive(Debug, Default, Clone)]
pub struct NeverRunning;

impl RunningCheck for NeverRunning {
    fn image_in_use(&self, _path: &Path) -> bool {
        false
    }
}

#[derive(Debug, Clone)]
pub struct AlwaysRunning;

impl RunningCheck for AlwaysRunning {
    fn image_in_use(&self, _path: &Path) -> bool {
        true
    }
}

/// Process image still mapped / file sharing-locked. Used on the shipped apply path.
#[derive(Debug, Default, Clone)]
pub struct OsRunningCheck;

impl RunningCheck for OsRunningCheck {
    fn image_in_use(&self, path: &Path) -> bool {
        if !path.exists() {
            return false;
        }
        if same_path(path, &std::env::current_exe().unwrap_or_default()) {
            return true;
        }
        #[cfg(windows)]
        {
            win_image_mapped(path) || win_share_locked(path)
        }
        #[cfg(unix)]
        {
            unix_image_mapped(path)
        }
        #[cfg(not(any(windows, unix)))]
        {
            false
        }
    }
}

fn same_path(a: &Path, b: &Path) -> bool {
    let ca = fs::canonicalize(a).unwrap_or_else(|_| a.to_path_buf());
    let cb = fs::canonicalize(b).unwrap_or_else(|_| b.to_path_buf());
    #[cfg(windows)]
    {
        ca.to_string_lossy().eq_ignore_ascii_case(&cb.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        ca == cb
    }
}

#[cfg(windows)]
fn win_image_mapped(path: &Path) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    let want = fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .to_ascii_lowercase();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap.is_null() || snap == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snap, &mut pe);
        while ok != 0 {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pe.th32ProcessID);
            if !h.is_null() && h != INVALID_HANDLE_VALUE {
                let mut buf = [0u16; 1024];
                let mut n = buf.len() as u32;
                if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut n) != 0 {
                    let s = String::from_utf16_lossy(&buf[..n as usize]).to_ascii_lowercase();
                    let _ = CloseHandle(h);
                    if !s.is_empty() && (s == want || same_path(Path::new(&s), path)) {
                        let _ = CloseHandle(snap);
                        return true;
                    }
                } else {
                    let _ = CloseHandle(h);
                }
            }
            ok = Process32NextW(snap, &mut pe);
        }
        let _ = CloseHandle(snap);
    }
    false
}

#[cfg(windows)]
fn win_share_locked(path: &Path) -> bool {
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_SHARING_VIOLATION, GENERIC_READ, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, OPEN_EXISTING,
    };
    let w: Vec<u16> = {
        use std::os::windows::ffi::OsStrExt;
        std::ffi::OsStr::new(&*path.to_string_lossy())
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    };
    unsafe {
        let h = CreateFileW(
            w.as_ptr(),
            GENERIC_READ,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        );
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return GetLastError() == ERROR_SHARING_VIOLATION;
        }
        let _ = CloseHandle(h);
        false
    }
}

#[cfg(unix)]
fn unix_image_mapped(path: &Path) -> bool {
    let want = fs::canonicalize(path).ok();
    let want_s = want
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string_lossy().into_owned());
    let rd = match fs::read_dir("/proc") {
        Ok(d) => d,
        Err(_) => return false,
    };
    for e in rd.flatten() {
        let name = e.file_name();
        if !name.to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let base = e.path();
        if let Ok(link) = fs::read_link(base.join("exe")) {
            if same_path(&link, path) {
                return true;
            }
            if let Ok(c) = fs::canonicalize(&link) {
                if c.to_string_lossy() == want_s {
                    return true;
                }
            }
        }
        if let Ok(maps) = fs::read_to_string(base.join("maps")) {
            if maps.contains(&want_s) {
                return true;
            }
        }
    }
    false
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantinePlan {
    pub id: String,
    pub path: String,
    pub hash: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyReport {
    pub id: String,
    pub vault: String,
    pub original: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreReport {
    pub id: String,
    pub restored_to: String,
    pub beside: bool,
    #[serde(default)]
    pub timestamps_restored: bool,
    #[serde(default)]
    pub acl_restored: bool,
}

pub fn wrapping_key() -> Result<[u8; 32], String> {
    if let Ok(h) = std::env::var("GHIDRUST_QUARANTINE_KEY_HEX") {
        return parse_key_hex(&h);
    }
    let dir = policy_dir();
    let kp = dir.join("wrap.key");
    if kp.is_file() {
        let b = fs::read(&kp).map_err(|e| e.to_string())?;
        if b.len() == 32 {
            let mut k = [0u8; 32];
            k.copy_from_slice(&b);
            return Ok(k);
        }
    }
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let mut k = [0u8; 32];
    fill_nonce(&mut k);
    fs::write(&kp, k).map_err(|e| e.to_string())?;
    let _ = vault::restrict_acl(&dir);
    let _ = vault::restrict_acl(&kp);
    Ok(k)
}

fn parse_key_hex(h: &str) -> Result<[u8; 32], String> {
    let clean: String = h.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if clean.len() != 64 {
        return Err("GHIDRUST_QUARANTINE_KEY_HEX must be 32 bytes hex".into());
    }
    let mut k = [0u8; 32];
    for i in 0..32 {
        k[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(k)
}

fn policy_dir() -> PathBuf {
    if let Ok(p) = std::env::var("GHIDRUST_IPS_DIR") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    vault::vault_root()
        .parent()
        .unwrap_or(Path::new("."))
        .join("ips")
}

fn fill_nonce(buf: &mut [u8]) {
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(1);
    for (i, b) in buf.iter_mut().enumerate() {
        *b = ((t >> ((i % 8) * 8)) as u8)
            .wrapping_add(i as u8)
            .wrapping_mul(17);
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn write_plan(root: &Path, plan: &QuarantinePlan) -> Result<PathBuf, String> {
    let dir = job_dir(root, &plan.id);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let _ = vault::restrict_acl(root);
    let _ = vault::restrict_acl(&dir);
    let p = vault::plan_path(root, &plan.id);
    fs::write(&p, serde_json::to_vec_pretty(plan).unwrap()).map_err(|e| e.to_string())?;
    Ok(p)
}

pub fn load_plan(root: &Path, id: &str) -> Result<QuarantinePlan, String> {
    let t = fs::read_to_string(vault::plan_path(root, id)).map_err(|e| e.to_string())?;
    serde_json::from_str(&t).map_err(|e| e.to_string())
}

/// Apply only after explicit confirm. `confirm` must be true.
pub fn apply_confirm(
    root: &Path,
    id: &str,
    confirm: bool,
    running: &dyn RunningCheck,
) -> Result<ApplyReport, String> {
    if !confirm {
        return Err("apply requires --confirm / confirm:true".into());
    }
    let plan = load_plan(root, id)?;
    let src = PathBuf::from(&plan.path);
    if !src.is_file() {
        return Err(format!("original missing: {}", plan.path));
    }
    if running.image_in_use(&src) {
        return Err(RUNNING_ERR.into());
    }
    let bytes = fs::read(&src).map_err(|e| e.to_string())?;
    let hash = sha256_hex(&bytes);
    if hash != plan.hash {
        return Err("original hash changed; refusing apply".into());
    }
    let key = wrapping_key()?;
    let mut nonce = [0u8; 16];
    fill_nonce(&mut nonce);
    let meta = GrnqMeta {
        path: plan.path.clone(),
        hash: plan.hash.clone(),
        size: plan.size,
        created: file_ctime_secs(&src),
        modified: file_mtime_secs(&src),
        acl: vault::capture_sddl(&src),
        sid: plan.sid,
        alert_id: plan.alert_id.clone(),
        ts: now_ms(),
    };
    let blob = grnq::wrap(&bytes, &meta, &key, &nonce);
    if &blob[..6] != grnq::MAGIC {
        return Err("internal: wrap missing magic".into());
    }
    if grnq::looks_like_mz(&blob) {
        return Err("internal: wrap still looks like MZ".into());
    }
    let dest = payload_path(root, id);
    fs::create_dir_all(dest.parent().unwrap()).map_err(|e| e.to_string())?;
    fs::write(&dest, &blob).map_err(|e| e.to_string())?;
    let _ = vault::restrict_acl(root);
    if let Some(parent) = dest.parent() {
        let _ = vault::restrict_acl(parent);
    }
    let _ = vault::restrict_acl(&dest);
    fs::remove_file(&src).map_err(|e| {
        let _ = fs::remove_file(&dest);
        format!("could not remove original after vault write: {e}")
    })?;
    Ok(ApplyReport {
        id: id.into(),
        vault: dest.display().to_string(),
        original: plan.path,
    })
}

pub fn restore(root: &Path, id: &str) -> Result<RestoreReport, String> {
    let dest_blob = payload_path(root, id);
    let blob = fs::read(&dest_blob).map_err(|e| e.to_string())?;
    let key = wrapping_key()?;
    let (meta, plain) = match grnq::unwrap(&blob, &key) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let mut target = PathBuf::from(&meta.path);
    let mut beside = false;
    if target.exists() {
        beside = true;
        target = beside_path(&target);
    }
    if let Some(parent) = target.parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(&target, &plain).map_err(|e| e.to_string())?;
    let got = sha256_hex(&fs::read(&target).map_err(|e| e.to_string())?);
    if got != meta.hash {
        let _ = fs::remove_file(&target);
        return Err("restore hash mismatch; vault left intact".into());
    }
    let timestamps_restored = restore_times(&target, &meta);
    let acl_restored = if let Some(sddl) = &meta.acl {
        vault::apply_sddl(&target, sddl).is_ok()
    } else {
        false
    };
    fs::remove_file(&dest_blob).map_err(|e| e.to_string())?;
    Ok(RestoreReport {
        id: id.into(),
        restored_to: target.display().to_string(),
        beside,
        timestamps_restored,
        acl_restored,
    })
}

pub fn open_bytes(root: &Path, id: &str) -> Result<(GrnqMeta, Vec<u8>), String> {
    let blob = fs::read(payload_path(root, id)).map_err(|e| e.to_string())?;
    let key = wrapping_key()?;
    grnq::unwrap(&blob, &key)
}

fn beside_path(p: &Path) -> PathBuf {
    let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("restored");
    let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
    let parent = p.parent().unwrap_or(Path::new("."));
    for i in 1..1000 {
        let name = if ext.is_empty() {
            format!("{stem}.restored-{i}")
        } else {
            format!("{stem}.restored-{i}.{ext}")
        };
        let cand = parent.join(name);
        if !cand.exists() {
            return cand;
        }
    }
    parent.join(format!("{stem}.restored"))
}

fn file_mtime_secs(p: &Path) -> Option<u64> {
    fs::metadata(p)
        .ok()?
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

fn file_ctime_secs(p: &Path) -> Option<u64> {
    fs::metadata(p)
        .ok()?
        .created()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

fn restore_times(p: &Path, meta: &GrnqMeta) -> bool {
    let f = match fs::File::options().write(true).open(p) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let mut times = fs::FileTimes::new();
    let mut any = false;
    if let Some(m) = meta.modified {
        times = times.set_modified(UNIX_EPOCH + Duration::from_secs(m));
        any = true;
    }
    #[cfg(windows)]
    if let Some(c) = meta.created {
        times = times.set_created(UNIX_EPOCH + Duration::from_secs(c));
        any = true;
    }
    if !any {
        return false;
    }
    f.set_times(times).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static N: AtomicU64 = AtomicU64::new(0);

    fn tmp_root() -> PathBuf {
        let n = N.fetch_add(1, Ordering::SeqCst);
        let p = std::env::temp_dir().join(format!("grnq-apply-{}-{}", std::process::id(), n));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn setup_pe(root: &Path) -> (PathBuf, QuarantinePlan) {
        std::env::set_var("GHIDRUST_QUARANTINE_KEY_HEX", "11".repeat(32));
        let src = root.join("orig.exe");
        let mut pe = b"MZ".to_vec();
        pe.extend_from_slice(&[0u8; 64]);
        pe.extend_from_slice(b"payload-body");
        fs::write(&src, &pe).unwrap();
        let plan = QuarantinePlan {
            id: "job1".into(),
            path: src.display().to_string(),
            hash: sha256_hex(&pe),
            size: pe.len() as u64,
            sid: Some(1),
            alert_id: Some("a".into()),
        };
        write_plan(root, &plan).unwrap();
        (src, plan)
    }

    #[test]
    fn apply_without_confirm_leaves_file() {
        let root = tmp_root();
        let (src, _) = setup_pe(&root);
        let hash = sha256_hex(&fs::read(&src).unwrap());
        let err = apply_confirm(&root, "job1", false, &NeverRunning).unwrap_err();
        assert!(err.contains("confirm"), "{err}");
        assert!(src.is_file());
        assert_eq!(sha256_hex(&fs::read(&src).unwrap()), hash);
        assert!(!payload_path(&root, "job1").is_file());
    }

    #[test]
    fn apply_confirm_wraps_and_restore() {
        let root = tmp_root();
        let (src, plan) = setup_pe(&root);
        let orig_hash = plan.hash.clone();
        let orig_mtime = file_mtime_secs(&src);
        let rep = apply_confirm(&root, "job1", true, &NeverRunning).unwrap();
        assert!(!src.is_file());
        let vault = PathBuf::from(&rep.vault);
        let magic = fs::read(&vault).unwrap();
        assert_eq!(&magic[..6], b"GRNQ01");
        assert_ne!(&magic[..2], b"MZ");
        let r = restore(&root, "job1").unwrap();
        assert!(!r.beside);
        let back = fs::read(&r.restored_to).unwrap();
        assert_eq!(sha256_hex(&back), orig_hash);
        assert!(!vault.is_file());
        assert!(r.timestamps_restored);
        if let (Some(want), Some(got)) = (orig_mtime, file_mtime_secs(Path::new(&r.restored_to))) {
            assert_eq!(want, got);
        }
    }

    #[test]
    fn in_use_refuses() {
        let root = tmp_root();
        let (src, _) = setup_pe(&root);
        let err = apply_confirm(&root, "job1", true, &AlwaysRunning).unwrap_err();
        assert_eq!(err, RUNNING_ERR);
        assert!(src.is_file());
    }

    #[test]
    fn os_running_sees_current_exe() {
        let exe = std::env::current_exe().unwrap();
        assert!(
            OsRunningCheck.image_in_use(&exe),
            "current_exe must be in use: {}",
            exe.display()
        );
        let root = tmp_root();
        let bytes = fs::read(&exe).unwrap();
        let plan = QuarantinePlan {
            id: "job-self".into(),
            path: exe.display().to_string(),
            hash: sha256_hex(&bytes),
            size: bytes.len() as u64,
            sid: None,
            alert_id: None,
        };
        std::env::set_var("GHIDRUST_QUARANTINE_KEY_HEX", "11".repeat(32));
        write_plan(&root, &plan).unwrap();
        let err = apply_confirm(&root, "job-self", true, &OsRunningCheck).unwrap_err();
        assert_eq!(err, RUNNING_ERR);
        assert!(exe.is_file());
    }

    #[test]
    fn os_running_idle_temp_file_is_free() {
        let root = tmp_root();
        let (src, _) = setup_pe(&root);
        assert!(!OsRunningCheck.image_in_use(&src));
        apply_confirm(&root, "job1", true, &OsRunningCheck).unwrap();
        assert!(!src.is_file());
    }

    #[test]
    fn restore_occupied_writes_beside() {
        let root = tmp_root();
        let (src, _) = setup_pe(&root);
        apply_confirm(&root, "job1", true, &NeverRunning).unwrap();
        fs::write(&src, b"occupied").unwrap();
        let r = restore(&root, "job1").unwrap();
        assert!(r.beside);
        assert_ne!(r.restored_to, src.display().to_string());
        assert!(PathBuf::from(&r.restored_to).is_file());
        assert_eq!(fs::read(&src).unwrap(), b"occupied");
    }
}
