//! Tray ↔ netd JSON over `\\.\pipe\ghidrust-netd`.
//! Unauthenticated TCP is forbidden. Pipe DACL: SYSTEM + Administrators + owner.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcMsg {
    AllowOnce { id: String },
    AlwaysAllow { id: String },
    Quarantine { id: String },
    Confirm { id: String },
    Unblock { id: String },
    Status,
}

pub fn parse_msg(s: &str) -> Result<IpcMsg, String> {
    serde_json::from_str(s.trim()).map_err(|e| e.to_string())
}

pub const PIPE_NAME: &str = r"\\.\pipe\ghidrust-netd";

pub fn pipe_name() -> String {
    std::env::var("GHIDRUST_NETD_PIPE")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| PIPE_NAME.to_string())
}

/// Serve until the process exits. Each connected client: one JSON request → one JSON reply.
pub fn serve_loop(on_msg: impl FnMut(IpcMsg) -> String) -> Result<(), String> {
    serve_named(&pipe_name(), on_msg)
}

pub fn serve_named(name: &str, mut on_msg: impl FnMut(IpcMsg) -> String) -> Result<(), String> {
    #[cfg(windows)]
    {
        win_serve(name, &mut on_msg)
    }
    #[cfg(not(windows))]
    {
        unix_serve(name, &mut on_msg)
    }
}

/// Handle a single client then return (tests).
pub fn serve_one(name: &str, mut on_msg: impl FnMut(IpcMsg) -> String) -> Result<(), String> {
    #[cfg(windows)]
    {
        win_serve_n(name, &mut on_msg, 1)
    }
    #[cfg(not(windows))]
    {
        unix_serve_n(name, &mut on_msg, 1)
    }
}

pub fn send_msg(name: &str, msg: &IpcMsg) -> Result<String, String> {
    let body = serde_json::to_string(msg).map_err(|e| e.to_string())?;
    #[cfg(windows)]
    {
        win_send(name, &body)
    }
    #[cfg(not(windows))]
    {
        unix_send(name, &body)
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
fn win_pipe_sd() -> (*mut core::ffi::c_void, windows_sys::Win32::Security::SECURITY_ATTRIBUTES) {
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    let sddl: Vec<u16> = "D:(A;;GA;;;BA)(A;;GA;;;SY)(A;;GA;;;OW)\0".encode_utf16().collect();
    let mut sd = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: if ok != 0 { sd } else { std::ptr::null_mut() },
        bInheritHandle: 0,
    };
    (sd, sa)
}

#[cfg(windows)]
fn win_serve(name: &str, on_msg: &mut dyn FnMut(IpcMsg) -> String) -> Result<(), String> {
    win_serve_n(name, on_msg, u32::MAX)
}

#[cfg(windows)]
fn win_serve_n(
    name: &str,
    on_msg: &mut dyn FnMut(IpcMsg) -> String,
    max_clients: u32,
) -> Result<(), String> {
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_PIPE_CONNECTED, GetLastError, INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FlushFileBuffers, ReadFile, WriteFile, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_MESSAGE,
        PIPE_TYPE_MESSAGE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    let wname = to_wide(name);
    let (sd, mut sa) = win_pipe_sd();
    let h = unsafe {
        CreateNamedPipeW(
            wname.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            4096,
            4096,
            0,
            if sa.lpSecurityDescriptor.is_null() {
                std::ptr::null()
            } else {
                &sa
            },
        )
    };
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        if !sd.is_null() {
            unsafe {
                LocalFree(sd as _);
            }
        }
        return Err(format!("CreateNamedPipeW {}", unsafe { GetLastError() }));
    }
    let mut served = 0u32;
    while served < max_clients {
        let ok = unsafe { ConnectNamedPipe(h, std::ptr::null_mut()) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err != ERROR_PIPE_CONNECTED {
                unsafe {
                    DisconnectNamedPipe(h);
                }
                continue;
            }
        }
        let mut buf = [0u8; 4096];
        let mut nread = 0u32;
        let rok = unsafe {
            ReadFile(
                h,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut nread,
                std::ptr::null_mut(),
            )
        };
        if rok != 0 && nread > 0 {
            let s = String::from_utf8_lossy(&buf[..nread as usize]);
            let reply = match parse_msg(&s) {
                Ok(m) => on_msg(m),
                Err(e) => format!("{{\"error\":\"{e}\"}}"),
            };
            let bytes = reply.into_bytes();
            let mut nw = 0u32;
            let _ = unsafe {
                WriteFile(
                    h,
                    bytes.as_ptr(),
                    bytes.len() as u32,
                    &mut nw,
                    std::ptr::null_mut(),
                )
            };
            let _ = unsafe { FlushFileBuffers(h) };
        }
        unsafe {
            DisconnectNamedPipe(h);
        }
        served += 1;
    }
    unsafe {
        CloseHandle(h);
        if !sd.is_null() {
            LocalFree(sd as _);
        }
    }
    let _ = &mut sa;
    Ok(())
}

#[cfg(windows)]
fn win_send(name: &str, body: &str) -> Result<String, String> {
    use windows_sys::Win32::Foundation::{
        CloseHandle, GENERIC_READ, GENERIC_WRITE, GetLastError, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, OPEN_EXISTING, ReadFile, WriteFile,
    };
    let wname = to_wide(name);
    let mut last = 0u32;
    for _ in 0..50 {
        let h = unsafe {
            CreateFileW(
                wname.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if !h.is_null() && h != INVALID_HANDLE_VALUE {
            let mut nw = 0u32;
            let w = unsafe {
                WriteFile(
                    h,
                    body.as_ptr(),
                    body.len() as u32,
                    &mut nw,
                    std::ptr::null_mut(),
                )
            };
            if w == 0 {
                let err = unsafe { GetLastError() };
                unsafe {
                    CloseHandle(h);
                }
                return Err(format!("WriteFile {err}"));
            }
            let mut buf = [0u8; 8192];
            let mut nr = 0u32;
            let r = unsafe {
                ReadFile(
                    h,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut nr,
                    std::ptr::null_mut(),
                )
            };
            let err = if r == 0 { unsafe { GetLastError() } } else { 0 };
            unsafe {
                CloseHandle(h);
            }
            if r == 0 {
                return Err(format!("ReadFile {err}"));
            }
            return Ok(String::from_utf8_lossy(&buf[..nr as usize]).into_owned());
        }
        last = unsafe { GetLastError() };
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    Err(format!("CreateFileW pipe {last}"))
}

#[cfg(unix)]
fn unix_path(name: &str) -> std::path::PathBuf {
    if name.starts_with('/') {
        std::path::PathBuf::from(name)
    } else {
        let trimmed = name
            .strip_prefix(r"\\.\pipe\")
            .unwrap_or(name)
            .trim_start_matches(['\\', '/']);
        std::env::temp_dir().join(trimmed.replace(['\\', '/', ':'], "_"))
    }
}

#[cfg(unix)]
fn unix_serve(name: &str, on_msg: &mut dyn FnMut(IpcMsg) -> String) -> Result<(), String> {
    unix_serve_n(name, on_msg, u32::MAX)
}

#[cfg(unix)]
fn unix_serve_n(
    name: &str,
    on_msg: &mut dyn FnMut(IpcMsg) -> String,
    max_clients: u32,
) -> Result<(), String> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    let p = unix_path(name);
    let _ = std::fs::remove_file(&p);
    let listener = UnixListener::bind(&p).map_err(|e| e.to_string())?;
    let mut served = 0u32;
    while served < max_clients {
        let (mut s, _) = listener.accept().map_err(|e| e.to_string())?;
        let mut buf = [0u8; 4096];
        let n = s.read(&mut buf).unwrap_or(0);
        if n > 0 {
            let txt = String::from_utf8_lossy(&buf[..n]);
            let reply = match parse_msg(&txt) {
                Ok(m) => on_msg(m),
                Err(e) => format!("{{\"error\":\"{e}\"}}"),
            };
            let _ = s.write_all(reply.as_bytes());
        }
        served += 1;
    }
    drop(listener);
    let _ = std::fs::remove_file(&p);
    Ok(())
}

#[cfg(unix)]
fn unix_send(name: &str, body: &str) -> Result<String, String> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    let p = unix_path(name);
    let mut last = String::new();
    for _ in 0..50 {
        match UnixStream::connect(&p) {
            Ok(mut s) => {
                s.write_all(body.as_bytes()).map_err(|e| e.to_string())?;
                let mut buf = String::new();
                s.read_to_string(&mut buf).map_err(|e| e.to_string())?;
                return Ok(buf);
            }
            Err(e) => last = e.to_string(),
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_quarantine() {
        let m = IpcMsg::Quarantine { id: "d1".into() };
        let s = serde_json::to_string(&m).unwrap();
        assert_eq!(parse_msg(&s).unwrap(), m);
        assert!(!PIPE_NAME.starts_with("tcp"));
        assert!(matches!(
            parse_msg(r#"{"op":"confirm","id":"x"}"#).unwrap(),
            IpcMsg::Confirm { .. }
        ));
        assert!(matches!(
            parse_msg(r#"{"op":"unblock","id":"f1"}"#).unwrap(),
            IpcMsg::Unblock { .. }
        ));
    }

    #[test]
    fn serve_one_status() {
        let name = format!(
            r"\\.\pipe\ghidrust-netd-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let n2 = name.clone();
        let t = std::thread::spawn(move || {
            serve_one(&n2, |m| match m {
                IpcMsg::Status => r#"{"worker":"ghidrust-netd","ok":true}"#.into(),
                _ => r#"{"error":"unexpected"}"#.into(),
            })
        });
        let reply = send_msg(&name, &IpcMsg::Status).expect("client");
        assert!(reply.contains("ghidrust-netd"), "{reply}");
        t.join().unwrap().unwrap();
    }
}
