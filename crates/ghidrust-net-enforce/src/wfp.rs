//! WFP ALE descriptors (tests) + live `fwpuclnt` Enforcer (Windows).
//! `kernel: true` only after `FwpmFilterAdd0` succeeds. Never faked.

use crate::enforce::{EnforceError, Enforcer, FilterRec};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WfpLayer {
    AleAuthConnectV4,
    AleAuthConnectV6,
    AleAuthRecvAcceptV4,
    AleAuthRecvAcceptV6,
}

impl WfpLayer {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AleAuthConnectV4 => "FWPM_LAYER_ALE_AUTH_CONNECT_V4",
            Self::AleAuthConnectV6 => "FWPM_LAYER_ALE_AUTH_CONNECT_V6",
            Self::AleAuthRecvAcceptV4 => "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4",
            Self::AleAuthRecvAcceptV6 => "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6",
        }
    }

    pub fn is_v6(self) -> bool {
        matches!(self, Self::AleAuthConnectV6 | Self::AleAuthRecvAcceptV6)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WfpFilterDesc {
    pub name: String,
    pub layer: WfpLayer,
    pub action_block: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proto: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_path: Option<String>,
    pub sid: u32,
}

pub fn descriptors_for_remote(proto: &str, ip: &str, port: u16, sid: u32) -> Vec<WfpFilterDesc> {
    let layers = [
        WfpLayer::AleAuthConnectV4,
        WfpLayer::AleAuthConnectV6,
        WfpLayer::AleAuthRecvAcceptV4,
        WfpLayer::AleAuthRecvAcceptV6,
    ];
    layers
        .into_iter()
        .map(|layer| WfpFilterDesc {
            name: format!("ghidnet-sid{sid}-{}-{}", ip, layer.as_str()),
            layer,
            action_block: true,
            remote_ip: Some(ip.into()),
            remote_port: Some(port),
            proto: Some(proto.into()),
            app_path: None,
            sid,
        })
        .collect()
}

pub fn descriptors_for_app(image_path: &str, sid: u32) -> Vec<WfpFilterDesc> {
    let layers = [
        WfpLayer::AleAuthConnectV4,
        WfpLayer::AleAuthConnectV6,
        WfpLayer::AleAuthRecvAcceptV4,
        WfpLayer::AleAuthRecvAcceptV6,
    ];
    layers
        .into_iter()
        .map(|layer| WfpFilterDesc {
            name: format!("ghidnet-app-sid{sid}-{}", layer.as_str()),
            layer,
            action_block: true,
            remote_ip: None,
            remote_port: None,
            proto: None,
            app_path: Some(image_path.into()),
            sid,
        })
        .collect()
}

/// Live WFP add. Windows: `FwpmEngineOpen0`. Linux: unsupported. Never honors
/// `GHIDRUST_IPS_LIVE` as a fake success.
pub fn live_engine_available() -> Result<(), EnforceError> {
    #[cfg(windows)]
    {
        let h = open_engine()?;
        close_engine(h);
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Err(EnforceError::unsupported(
            "WFP ALE IPS is Windows-only; Linux nft/ipset not implemented",
        ))
    }
}

/// Production Windows enforcer. `kernel` is true only after FilterAdd succeeds.
pub struct WfpEnforcer {
    #[cfg(windows)]
    engine: Option<windows_sys::Win32::Foundation::HANDLE>,
    filters: Vec<FilterRec>,
    next: u64,
    open_err: Option<EnforceError>,
}

impl Default for WfpEnforcer {
    fn default() -> Self {
        Self::connect()
    }
}

impl WfpEnforcer {
    pub fn connect() -> Self {
        #[cfg(windows)]
        {
            match open_engine() {
                Ok(h) => {
                    let _ = ensure_sublayer(h);
                    Self {
                        engine: Some(h),
                        filters: Vec::new(),
                        next: 0,
                        open_err: None,
                    }
                }
                Err(e) => Self {
                    engine: None,
                    filters: Vec::new(),
                    next: 0,
                    open_err: Some(e),
                },
            }
        }
        #[cfg(not(windows))]
        {
            Self {
                filters: Vec::new(),
                next: 0,
                open_err: Some(EnforceError::unsupported(
                    "WFP ALE IPS is Windows-only; Linux nft/ipset not implemented",
                )),
            }
        }
    }

    fn fail_open(&self) -> EnforceError {
        self.open_err
            .clone()
            .unwrap_or_else(EnforceError::privilege)
    }
}

impl Enforcer for WfpEnforcer {
    fn block_remote(
        &mut self,
        proto: &str,
        ip: &str,
        port: u16,
        sid: u32,
    ) -> Result<Vec<String>, EnforceError> {
        #[cfg(windows)]
        {
            let Some(engine) = self.engine else {
                return Err(self.fail_open());
            };
            let mut ids = Vec::new();
            for d in descriptors_for_remote(proto, ip, port, sid) {
                if d.layer.is_v6() != ip.contains(':') {
                    continue;
                }
                self.next += 1;
                match add_filter(engine, &d, self.next) {
                    Ok(id) => {
                        ids.push(id.clone());
                        self.filters.push(FilterRec {
                            id,
                            kind: "remote".into(),
                            desc: d,
                            kernel: true,
                        });
                    }
                    Err(e) => return Err(e),
                }
            }
            if ids.is_empty() {
                return Err(EnforceError {
                    code: "invalid".into(),
                    message: format!("no ALE layer for {ip}"),
                });
            }
            Ok(ids)
        }
        #[cfg(not(windows))]
        {
            let _ = (proto, ip, port, sid);
            Err(self.fail_open())
        }
    }

    fn block_app(&mut self, image_path: &str, sid: u32) -> Result<Vec<String>, EnforceError> {
        #[cfg(windows)]
        {
            let Some(engine) = self.engine else {
                return Err(self.fail_open());
            };
            let mut ids = Vec::new();
            for d in descriptors_for_app(image_path, sid) {
                self.next += 1;
                match add_filter(engine, &d, self.next) {
                    Ok(id) => {
                        ids.push(id.clone());
                        self.filters.push(FilterRec {
                            id,
                            kind: "app".into(),
                            desc: d,
                            kernel: true,
                        });
                    }
                    Err(e) => return Err(e),
                }
            }
            Ok(ids)
        }
        #[cfg(not(windows))]
        {
            let _ = (image_path, sid);
            Err(self.fail_open())
        }
    }

    fn delete(&mut self, id: &str) -> Result<(), EnforceError> {
        #[cfg(windows)]
        {
            let Some(engine) = self.engine else {
                return Err(self.fail_open());
            };
            let Some(key) = parse_filter_key(id) else {
                return Err(EnforceError {
                    code: "not_found".into(),
                    message: format!("filter {id}"),
                });
            };
            let st = unsafe {
                windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FwpmFilterDeleteByKey0(
                    engine, &key,
                )
            };
            if st == 0x80320016 {
                return Err(EnforceError {
                    code: "not_found".into(),
                    message: format!("filter {id}"),
                });
            }
            if st != 0 {
                return Err(map_wfp(st, "FwpmFilterDeleteByKey0"));
            }
            self.filters.retain(|f| f.id != id);
            return Ok(());
        }
        #[cfg(not(windows))]
        {
            let _ = id;
            Err(self.fail_open())
        }
    }

    fn list(&self) -> Result<Vec<FilterRec>, EnforceError> {
        #[cfg(windows)]
        {
            let Some(engine) = self.engine else {
                return Err(self.fail_open());
            };
            enum_sublayer(engine)
        }
        #[cfg(not(windows))]
        {
            let _ = self;
            Err(EnforceError::unsupported(
                "WFP ALE IPS is Windows-only; Linux nft/ipset not implemented",
            ))
        }
    }

    fn clear_sublayer(&mut self) -> Result<(), EnforceError> {
        #[cfg(windows)]
        {
            let Some(engine) = self.engine else {
                return Err(self.fail_open());
            };
            let recs = enum_sublayer(engine)?;
            for rec in recs {
                if let Some(key) = parse_filter_key(&rec.id) {
                    unsafe {
                        windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FwpmFilterDeleteByKey0(
                            engine, &key,
                        );
                    }
                }
            }
            self.filters.clear();
            Ok(())
        }
        #[cfg(not(windows))]
        {
            Err(self.fail_open())
        }
    }

    fn privilege_ok(&self) -> bool {
        #[cfg(windows)]
        {
            self.engine.is_some()
        }
        #[cfg(not(windows))]
        {
            false
        }
    }
}

impl Drop for WfpEnforcer {
    fn drop(&mut self) {
        #[cfg(windows)]
        if let Some(h) = self.engine.take() {
            close_engine(h);
        }
    }
}

#[cfg(windows)]
const SUBLAYER: windows_sys::core::GUID =
    windows_sys::core::GUID::from_u128(0x8f3a1c2e_7b4d_4e91_9a12_c0ffee00c0de);

#[cfg(windows)]
fn layer_guid(layer: WfpLayer) -> windows_sys::core::GUID {
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    };
    match layer {
        WfpLayer::AleAuthConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        WfpLayer::AleAuthConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        WfpLayer::AleAuthRecvAcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        WfpLayer::AleAuthRecvAcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    }
}

#[cfg(windows)]
fn open_engine() -> Result<windows_sys::Win32::Foundation::HANDLE, EnforceError> {
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FwpmEngineOpen0;
    use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
    let mut h: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
    let st = unsafe {
        FwpmEngineOpen0(
            std::ptr::null(),
            RPC_C_AUTHN_WINNT,
            std::ptr::null(),
            std::ptr::null(),
            &mut h,
        )
    };
    if st != 0 {
        return Err(map_wfp(st, "FwpmEngineOpen0"));
    }
    if h.is_null() {
        return Err(EnforceError::privilege());
    }
    Ok(h)
}

#[cfg(windows)]
fn close_engine(h: windows_sys::Win32::Foundation::HANDLE) {
    unsafe {
        windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FwpmEngineClose0(h);
    }
}

#[cfg(windows)]
fn ensure_sublayer(engine: windows_sys::Win32::Foundation::HANDLE) -> Result<(), EnforceError> {
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmSubLayerAdd0, FWPM_DISPLAY_DATA0, FWPM_SUBLAYER0, FWP_BYTE_BLOB,
    };
    let mut name: Vec<u16> = "ghidrust-ale\0".encode_utf16().collect();
    let mut sl: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
    sl.subLayerKey = SUBLAYER;
    sl.displayData = FWPM_DISPLAY_DATA0 {
        name: name.as_mut_ptr(),
        description: std::ptr::null_mut(),
    };
    sl.weight = 0x100;
    sl.providerData = FWP_BYTE_BLOB {
        size: 0,
        data: std::ptr::null_mut(),
    };
    let st = unsafe { FwpmSubLayerAdd0(engine, &sl, std::ptr::null_mut()) };
    if st != 0 && st != 0x80320009 {
        return Err(map_wfp(st, "FwpmSubLayerAdd0"));
    }
    Ok(())
}

#[cfg(windows)]
fn add_filter(
    engine: windows_sys::Win32::Foundation::HANDLE,
    desc: &WfpFilterDesc,
    n: u64,
) -> Result<String, EnforceError> {
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmFilterAdd0, FwpmGetAppIdFromFileName0, FwpmFreeMemory0, FWPM_ACTION0, FWPM_DISPLAY_DATA0,
        FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWP_ACTION_BLOCK, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
        FWP_EMPTY, FWP_MATCH_EQUAL, FWP_UINT16, FWP_UINT32, FWP_UINT8,
        FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_IP_PROTOCOL,
        FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT,
    };
    let key = filter_guid(n);
    let mut name: Vec<u16> = format!("{}\0", desc.name).encode_utf16().collect();
    let mut conds: Vec<FWPM_FILTER_CONDITION0> = Vec::new();
    let mut app_blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
    let mut app_wide: Vec<u16> = Vec::new();

    if let Some(port) = desc.remote_port {
        let mut c: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
        c.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
        c.matchType = FWP_MATCH_EQUAL;
        c.conditionValue.r#type = FWP_UINT16;
        c.conditionValue.Anonymous.uint16 = port;
        conds.push(c);
    }
    if let Some(proto) = &desc.proto {
        let p = match proto.to_ascii_lowercase().as_str() {
            "tcp" => 6u8,
            "udp" => 17u8,
            "icmp" => 1u8,
            _ => 0u8,
        };
        if p != 0 {
            let mut c: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
            c.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
            c.matchType = FWP_MATCH_EQUAL;
            c.conditionValue.r#type = FWP_UINT8;
            c.conditionValue.Anonymous.uint8 = p;
            conds.push(c);
        }
    }
    if let Some(ip) = &desc.remote_ip {
        if let Some(v4) = parse_v4_host(ip) {
            let mut c: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
            c.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            c.matchType = FWP_MATCH_EQUAL;
            c.conditionValue.r#type = FWP_UINT32;
            c.conditionValue.Anonymous.uint32 = v4;
            conds.push(c);
        }
    }
    if let Some(app) = &desc.app_path {
        app_wide = {
            use std::os::windows::ffi::OsStrExt;
            std::ffi::OsStr::new(app)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect()
        };
        let st = unsafe { FwpmGetAppIdFromFileName0(app_wide.as_ptr(), &mut app_blob) };
        if st == 0 && !app_blob.is_null() {
            let mut c: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
            c.fieldKey = FWPM_CONDITION_ALE_APP_ID;
            c.matchType = FWP_MATCH_EQUAL;
            c.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
            c.conditionValue.Anonymous.byteBlob = app_blob;
            conds.push(c);
        }
    }

    let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
    filter.filterKey = key;
    filter.displayData = FWPM_DISPLAY_DATA0 {
        name: name.as_mut_ptr(),
        description: std::ptr::null_mut(),
    };
    filter.layerKey = layer_guid(desc.layer);
    filter.subLayerKey = SUBLAYER;
    filter.weight.r#type = FWP_EMPTY;
    filter.numFilterConditions = conds.len() as u32;
    filter.filterCondition = if conds.is_empty() {
        std::ptr::null_mut()
    } else {
        conds.as_mut_ptr()
    };
    filter.action = FWPM_ACTION0 {
        r#type: FWP_ACTION_BLOCK,
        Anonymous: unsafe { std::mem::zeroed() },
    };
    filter.providerData = FWP_BYTE_BLOB {
        size: 0,
        data: std::ptr::null_mut(),
    };
    let mut fid = 0u64;
    let st = unsafe { FwpmFilterAdd0(engine, &filter, std::ptr::null_mut(), &mut fid) };
    if !app_blob.is_null() {
        let mut p = app_blob as *mut core::ffi::c_void;
        unsafe {
            FwpmFreeMemory0(&mut p);
        }
    }
    if st != 0 {
        return Err(map_wfp(st, "FwpmFilterAdd0"));
    }
    let _ = &app_wide;
    Ok(format_filter_key(&key))
}

#[cfg(windows)]
fn filter_guid(n: u64) -> windows_sys::core::GUID {
    windows_sys::core::GUID::from_u128(0x8f3a1c2e_7b4d_4e91_9a12_c0ffee000000u128 | (n as u128 & 0xffff))
}

#[cfg(windows)]
fn format_filter_key(g: &windows_sys::core::GUID) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g.data1, g.data2, g.data3, g.data4[0], g.data4[1], g.data4[2], g.data4[3], g.data4[4],
        g.data4[5], g.data4[6], g.data4[7]
    )
}

#[cfg(windows)]
fn parse_filter_key(s: &str) -> Option<windows_sys::core::GUID> {
    let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 32 {
        return None;
    }
    let mut b = [0u8; 16];
    for i in 0..16 {
        b[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(windows_sys::core::GUID {
        data1: u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
        data2: u16::from_be_bytes([b[4], b[5]]),
        data3: u16::from_be_bytes([b[6], b[7]]),
        data4: [b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]],
    })
}

#[cfg(windows)]
fn parse_v4_host(s: &str) -> Option<u32> {
    let p: Vec<u8> = s.split('.').filter_map(|x| x.parse().ok()).collect();
    if p.len() != 4 {
        return None;
    }
    Some(((p[0] as u32) << 24) | ((p[1] as u32) << 16) | ((p[2] as u32) << 8) | (p[3] as u32))
}

#[cfg(windows)]
fn guid_eq(a: &windows_sys::core::GUID, b: &windows_sys::core::GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

#[cfg(windows)]
fn layer_from_guid(g: windows_sys::core::GUID) -> WfpLayer {
    if guid_eq(&g, &layer_guid(WfpLayer::AleAuthConnectV6)) {
        WfpLayer::AleAuthConnectV6
    } else if guid_eq(&g, &layer_guid(WfpLayer::AleAuthRecvAcceptV4)) {
        WfpLayer::AleAuthRecvAcceptV4
    } else if guid_eq(&g, &layer_guid(WfpLayer::AleAuthRecvAcceptV6)) {
        WfpLayer::AleAuthRecvAcceptV6
    } else {
        WfpLayer::AleAuthConnectV4
    }
}

#[cfg(windows)]
fn format_v4(v: u32) -> String {
    format!("{}.{}.{}.{}", v >> 24, (v >> 16) & 0xff, (v >> 8) & 0xff, v & 0xff)
}

#[cfg(windows)]
fn wide_cstr(p: windows_sys::core::PWSTR) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe {
        let mut n = 0usize;
        while *p.add(n) != 0 && n < 512 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }
}

/// Filters on the `ghidrust-ale` sublayer. Enum failure is an error, never an empty success.
#[cfg(windows)]
fn enum_sublayer(
    engine: windows_sys::Win32::Foundation::HANDLE,
) -> Result<Vec<FilterRec>, EnforceError> {
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmFilterCreateEnumHandle0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0,
        FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS,
        FWPM_CONDITION_IP_REMOTE_PORT, FWPM_FILTER0,
    };
    let mut eh: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
    let st = unsafe { FwpmFilterCreateEnumHandle0(engine, std::ptr::null(), &mut eh) };
    if st != 0 {
        return Err(map_wfp(st, "FwpmFilterCreateEnumHandle0"));
    }
    let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
    let mut num = 0u32;
    let st = unsafe { FwpmFilterEnum0(engine, eh, 8192, &mut entries, &mut num) };
    let mut out = Vec::new();
    if st == 0 && !entries.is_null() {
        for i in 0..num as isize {
            let f = unsafe { &**entries.offset(i) };
            if !guid_eq(&f.subLayerKey, &SUBLAYER) {
                continue;
            }
            let mut desc = WfpFilterDesc {
                name: wide_cstr(f.displayData.name),
                layer: layer_from_guid(f.layerKey),
                action_block: true,
                remote_ip: None,
                remote_port: None,
                proto: None,
                app_path: None,
                sid: 0,
            };
            let mut kind = "remote".to_string();
            if !f.filterCondition.is_null() && f.numFilterConditions > 0 {
                let conds = unsafe {
                    std::slice::from_raw_parts(f.filterCondition, f.numFilterConditions as usize)
                };
                for c in conds {
                    if guid_eq(&c.fieldKey, &FWPM_CONDITION_IP_REMOTE_PORT) {
                        desc.remote_port = Some(unsafe { c.conditionValue.Anonymous.uint16 });
                    } else if guid_eq(&c.fieldKey, &FWPM_CONDITION_IP_PROTOCOL) {
                        let p = unsafe { c.conditionValue.Anonymous.uint8 };
                        desc.proto = Some(
                            match p {
                                6 => "tcp",
                                17 => "udp",
                                1 => "icmp",
                                _ => "ip",
                            }
                            .into(),
                        );
                    } else if guid_eq(&c.fieldKey, &FWPM_CONDITION_IP_REMOTE_ADDRESS) {
                        desc.remote_ip = Some(format_v4(unsafe { c.conditionValue.Anonymous.uint32 }));
                    } else if guid_eq(&c.fieldKey, &FWPM_CONDITION_ALE_APP_ID) {
                        kind = "app".into();
                    }
                }
            }
            if kind == "app" {
                desc.app_path = Some(desc.name.clone());
            }
            out.push(FilterRec {
                id: format_filter_key(&f.filterKey),
                kind,
                desc,
                kernel: true,
            });
        }
        let mut p = entries as *mut core::ffi::c_void;
        unsafe { FwpmFreeMemory0(&mut p) };
    }
    unsafe { FwpmFilterDestroyEnumHandle0(engine, eh) };
    if st != 0 {
        return Err(map_wfp(st, "FwpmFilterEnum0"));
    }
    Ok(out)
}

#[cfg(windows)]
fn map_wfp(st: u32, what: &str) -> EnforceError {
    if st == 5 || st == 0x80070005 || st == 0x80320006 {
        EnforceError::privilege()
    } else {
        EnforceError {
            code: "wfp".into(),
            message: format!("{what} 0x{st:08x}"),
        }
    }
}

pub fn production_enforcer() -> Box<dyn Enforcer> {
    Box::new(WfpEnforcer::connect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_descriptors_cover_ale_v4_v6() {
        let d = descriptors_for_remote("tcp", "8.8.8.8", 53, 42);
        assert_eq!(d.len(), 4);
        assert!(d.iter().all(|x| x.action_block && x.remote_port == Some(53)));
        assert!(d.iter().any(|x| x.layer == WfpLayer::AleAuthConnectV4));
        assert!(d.iter().any(|x| x.layer == WfpLayer::AleAuthRecvAcceptV6));
        assert!(d.iter().all(|x| x.app_path.is_none()));
    }

    #[test]
    fn app_descriptors_have_path() {
        let d = descriptors_for_app(r"C:\tmp\sample.exe", 7);
        assert_eq!(d.len(), 4);
        assert!(d.iter().all(|x| x.app_path.as_deref() == Some(r"C:\tmp\sample.exe")));
        assert!(d.iter().all(|x| x.remote_ip.is_none()));
    }

    #[test]
    fn live_probe_ignores_ips_live_env() {
        std::env::set_var("GHIDRUST_IPS_LIVE", "1");
        let r = live_engine_available();
        std::env::remove_var("GHIDRUST_IPS_LIVE");
        #[cfg(windows)]
        if let Err(e) = r {
            assert_eq!(e.code, "privilege_required", "{e}");
        }
        #[cfg(not(windows))]
        {
            let e = r.expect_err("non-Windows live_engine_available must not fake success");
            assert_eq!(e.code, "unsupported", "{e}");
        }
    }

    #[test]
    fn wfp_enforcer_never_fakes_kernel() {
        let mut e = WfpEnforcer::connect();
        match e.block_remote("tcp", "203.0.113.9", 9, 1) {
            Ok(_) => {
                let listed = e.list().expect("enum after add");
                assert!(listed.iter().all(|f| f.kernel));
                e.clear_sublayer().expect("clear enumerated sublayer");
            }
            Err(err) => {
                assert!(
                    err.code == "privilege_required" || err.code == "unsupported" || err.code == "wfp",
                    "{err}"
                );
                match e.list() {
                    Ok(fs) => assert!(fs.iter().all(|f| f.kernel)),
                    Err(le) => assert!(
                        le.code == "privilege_required" || le.code == "unsupported" || le.code == "wfp",
                        "{le}"
                    ),
                }
            }
        }
    }
}
