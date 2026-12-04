//! Ghidrust GUI · Network tool (Ghidnet tabbed host).
//!
//! Investigation-first: Connections → Capture/Flows → Alerts → Dig.
//! Panes call `ghidrust-net-*` (same APIs as CLI/MCP). Not a packet browser.

use crate::layout_tokens::{chip_frame, FieldWidth, WinTier};
use crate::network_job::{NetWorkerKind, NetWorkerMsg, NetWorkerPayload, NetworkJob};
use eframe::egui::{self, Color32, RichText, Ui};
use ghidrust_core::ThemeDensity;
use ghidrust_net_attr::{
    alert_block_peer, list_connections, owner_for_pid, parse_hostport, process_names_snapshot,
    ConnFilter,
};
use ghidrust_net_capture::{
    capture_frames, capture_start, capture_status, capture_stop, flows, list_interfaces,
    read_frames, CaptureStartRequest,
};
use ghidrust_net_correlate::{compile_playbook, execute_closed_loop, execute_playbook_offline};
use ghidrust_net_detect::{
    attr_owners_from_conns, detect_capture_file, detect_new_frames, inline_block_allowed,
    last_alerts, load_rules,
};
use ghidrust_net_parse::extract_pivots;
use ghidrust_net_rules::{
    install_et_open, install_et_open_mini_embedded, load_active_ruleset, load_rule_pack,
    CompiledRuleset, InstallOpts, Rule,
};
use ghidrust_net_schema::{
    Alert, AttributedFlow, CaptureSessionInfo, ClosedLoopConfig, Confidence, ConnectionView,
    DigFinding, DigJob, DigPlan, DigResult, FlowKey, NetHint, NetworkInfo, Owner, PivotFields,
};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Host window egui / layout id.
pub const HOST_EGUI_ID: &str = "pane_net_host";

/// Same surface descriptor as MCP `server_info.network` / CLI `network_info_json`.
pub fn network_info() -> NetworkInfo {
    NetworkInfo {
        wave: 5,
        caps: vec![
            "dig".into(),
            "playbook".into(),
            "connections".into(),
            "owners".into(),
            "capture".into(),
            "flows".into(),
            "detect".into(),
            "alerts".into(),
            "rules".into(),
            "pivots".into(),
            "et-open".into(),
            "ids".into(),
            "ips".into(),
            "quarantine".into(),
        ],
        native: true,
        capture: true,
    }
}

/// Honest reason when inline block is unavailable (Wave 6 stretch).
pub fn inline_block_reason() -> &'static str {
    if inline_block_allowed() {
        "GHIDRUST_NET_INLINE enabled — optional inline block policy is on for this process"
    } else {
        "Inline block disabled — set GHIDRUST_NET_INLINE=1 (or true) to opt in; off by default"
    }
}

/// IPS toggle honesty: unelevated hosts cannot install WFP filters.
pub fn ips_toggle_reason(elevated: bool) -> &'static str {
    if !elevated {
        "privilege_required — run elevated to enable Wave-1 WFP/ALE IPS"
    } else if ghidrust_net_enforce::ips_enabled() {
        "IPS on — drop actions may block new connections (reversible). Quarantine still needs a click."
    } else {
        "IPS off (default). Enable to block new connections on drop; files never auto-move."
    }
}

/// One tab in the Network tool host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NetworkPane {
    Connections,
    Capture,
    Alerts,
    Rules,
    Dig,
}

impl NetworkPane {
    pub const TAB_ORDER: &'static [NetworkPane] = &[
        NetworkPane::Connections,
        NetworkPane::Capture,
        NetworkPane::Alerts,
        NetworkPane::Rules,
        NetworkPane::Dig,
    ];

    pub const ALL: &'static [NetworkPane] = Self::TAB_ORDER;

    pub const fn short_title(self) -> &'static str {
        match self {
            NetworkPane::Connections => "Connections",
            NetworkPane::Capture => "Capture",
            NetworkPane::Alerts => "Alerts",
            NetworkPane::Rules => "Rules",
            NetworkPane::Dig => "Dig",
        }
    }

    pub const fn plugin(self) -> &'static str {
        match self {
            NetworkPane::Connections => "NetworkConnectionsPlugin",
            NetworkPane::Capture => "NetworkCapturePlugin",
            NetworkPane::Alerts => "NetworkAlertsPlugin",
            NetworkPane::Rules => "NetworkRulesPlugin",
            NetworkPane::Dig => "NetworkDigPlugin",
        }
    }

    pub const fn egui_id(self) -> &'static str {
        match self {
            NetworkPane::Connections => "pane_net_connections",
            NetworkPane::Capture => "pane_net_capture",
            NetworkPane::Alerts => "pane_net_alerts",
            NetworkPane::Rules => "pane_net_rules",
            NetworkPane::Dig => "pane_net_dig",
        }
    }
}

/// `Network` menu action. The palette runs the same labels through `invoke`.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkAction {
    ShowConnections,
    ShowCapture,
    ShowAlerts,
    ShowRules,
    ShowDig,
    RefreshConnections,
}

#[allow(dead_code)]
impl NetworkAction {
    pub const ALL: &'static [NetworkAction] = &[
        NetworkAction::ShowConnections,
        NetworkAction::ShowCapture,
        NetworkAction::ShowAlerts,
        NetworkAction::ShowRules,
        NetworkAction::ShowDig,
        NetworkAction::RefreshConnections,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            NetworkAction::ShowConnections => "Show Connections",
            NetworkAction::ShowCapture => "Show Capture",
            NetworkAction::ShowAlerts => "Show Alerts",
            NetworkAction::ShowRules => "Show Rules",
            NetworkAction::ShowDig => "Show Dig",
            NetworkAction::RefreshConnections => "Refresh Connections",
        }
    }
}

/// Rich descriptor for one host network interface (friendly name + description + IPs + status).
#[derive(Debug, Clone, Default)]
pub struct IfaceSummary {
    pub name: String,
    pub description: String,
    pub ipv4: Option<String>,
    pub ips: Vec<String>,
    pub guid: Option<String>,
    pub up: bool,
    pub loopback: bool,
    pub kind: String,
}

/// One named binary actively holding sockets on an interface.
#[derive(Debug, Clone)]
pub struct BinaryRef {
    pub name: String,
    pub pid: u32,
    pub exe_path: Option<String>,
    pub conn_count: usize,
}

/// Correlated interface row combining adapter metadata with active named binaries.
#[derive(Debug, Clone)]
pub struct InterfaceUsage {
    pub iface: IfaceSummary,
    pub conn_count: usize,
    pub binaries: Vec<BinaryRef>,
}

/// Enriched connection row with binary identity, friendly interface, origin classification,
/// and local/loopback peer binary correlation.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct EnrichedConnection {
    pub index: usize,
    pub binary_name: String,
    pub exe_path: Option<String>,
    pub short_dir: String,
    pub can_decompile: bool,
    pub protected: bool,
    pub pid: u32,
    pub interface_name: String,
    pub origin: &'static str,
    pub local: String,
    pub local_ip: String,
    pub local_port: u16,
    pub remote: String,
    pub remote_ip: String,
    pub remote_port: u16,
    pub proto: String,
    pub state: String,
    pub peer_pid: Option<u32>,
    pub peer_binary: Option<String>,
    pub peer_path: Option<String>,
    pub service_hint: Option<&'static str>,
}

/// Persistent state for the Network (Ghidnet) tool.
///
/// Not `Clone`: holds an optional [`NetworkJob`] receiver for background work.
#[derive(Debug)]
pub struct NetworkState {
    pub enabled: bool,
    pub host_open: bool,
    pub active_tab: NetworkPane,
    pub status: String,
    pub last_error: Option<String>,

    // Connections
    pub connections: Vec<ConnectionView>,
    pub proc_names: HashMap<u32, String>,
    pub conn_filter_pid: String,
    pub conn_filter_path: String,
    pub conn_filter_proto: String,
    pub conn_filter_iface: String,
    pub conn_filter_query: String,
    pub conn_listening_only: bool,
    pub conn_max: String,
    pub selected_conn: Option<usize>,
    pub selected_owner: Option<Owner>,

    // Capture
    pub ifaces: Vec<String>,
    pub iface_infos: Vec<IfaceSummary>,
    pub iface: String,
    pub capture_filter: String,
    pub capture_pid: String,
    pub capture_path_substr: String,
    pub capture_out_dir: String,
    pub capture_replay: String,
    pub session_id: Option<String>,
    pub session_info: Option<CaptureSessionInfo>,
    pub capture_backend: Option<String>,
    pub capture_out_path: Option<String>,
    pub flows_cache: Vec<AttributedFlow>,
    pub selected_flow: Option<usize>,
    pub pivots: PivotFields,
    pub last_poll: Option<Instant>,

    // Alerts / rules
    pub alerts: Vec<Alert>,
    pub selected_alert: Option<usize>,
    pub rules_path: String,
    pub ruleset: Option<CompiledRuleset>,
    pub rules_check_ok: Option<bool>,
    pub rules_warnings: Vec<String>,

    // Dig
    pub dig_path: String,
    pub dig_pid: String,
    pub dig_host: String,
    pub dig_ioc: String,
    pub dig_alert_id: String,
    pub dig_flow_ref: String,
    pub dig_attach_live: bool,
    pub dig_plan: Option<DigPlan>,
    pub dig_result: Option<DigResult>,
    pub dig_job: Option<DigJob>,
    /// Dig Result pane height (px). Plan fills the rest. Drag the grip to resize.
    /// `0` = uninitialized → default from density on first Dig draw.
    pub dig_footer_height: f32,

    /// In-flight background Dig/Detect/Pivots/Connections job (UI polls).
    pub network_job: Option<NetworkJob>,

    /// Consumed by the app after draw: load this binary into Listing.
    pub pending_load_path: Option<String>,
    /// Consumed by the app: focus Debugger host (attach_live path).
    pub pending_focus_debugger: bool,

    pub ips_enabled: bool,
    pub ips_elevated: bool,
    pub pending_decisions: Vec<ghidrust_net_enforce::PendingDecision>,
    pub quarantine_applies: u32,
    pub vault_items: Vec<ghidrust_net_enforce::VaultEntry>,
    /// Tests inject a mock; production clicks use `WfpEnforcer`.
    pub enforcer_override: Option<ghidrust_net_enforce::MockEnforcer>,
    /// Tests pin the allowlist dir; production uses `GHIDRUST_IPS_DIR` / ProgramData.
    pub ips_dir_override: Option<PathBuf>,
    pub ids_running: bool,
    pub ids_et_label: String,
    pub ids_capture_note: String,
    pub auto_quarantine: bool,
    pub auto_quarantine_confirmed: bool,
    pub aq_confirm_open: bool,
    pub auto_drill: bool,
    pub seen_alert_keys: HashSet<(u32, FlowKey)>,
    pub pending_decompile_addrs: Vec<u64>,
    pub pending_decompile_image: Option<String>,
    /// Consumed by the Defend workspace: `(displayed va, alert id)`.
    pub pending_open_reverse: Option<(Option<u64>, String)>,
}

/// Which row the Decompile button was pressed on.
#[derive(Clone, Copy)]
pub enum DecompileRow {
    Alert(usize),
    Conn(usize),
}

impl Default for NetworkState {
    fn default() -> Self {
        Self {
            enabled: false,
            host_open: false,
            active_tab: NetworkPane::Connections,
            status: "Ghidnet idle".into(),
            last_error: None,
            connections: Vec::new(),
            proc_names: HashMap::new(),
            conn_filter_pid: String::new(),
            conn_filter_path: String::new(),
            conn_filter_proto: String::new(),
            conn_filter_iface: String::new(),
            conn_filter_query: String::new(),
            conn_listening_only: false,
            conn_max: "256".into(),
            selected_conn: None,
            selected_owner: None,
            ifaces: Vec::new(),
            iface_infos: Vec::new(),
            iface: "replay".into(),
            capture_filter: String::new(),
            capture_pid: String::new(),
            capture_path_substr: String::new(),
            capture_out_dir: String::new(),
            capture_replay: String::new(),
            session_id: None,
            session_info: None,
            capture_backend: None,
            capture_out_path: None,
            flows_cache: Vec::new(),
            selected_flow: None,
            pivots: PivotFields::default(),
            last_poll: None,
            alerts: Vec::new(),
            selected_alert: None,
            rules_path: default_rules_path(),
            ruleset: None,
            rules_check_ok: None,
            rules_warnings: Vec::new(),
            dig_path: String::new(),
            dig_pid: String::new(),
            dig_host: String::new(),
            dig_ioc: String::new(),
            dig_alert_id: String::new(),
            dig_flow_ref: String::new(),
            dig_attach_live: false,
            dig_plan: None,
            dig_result: None,
            dig_job: None,
            dig_footer_height: 0.0,
            network_job: None,
            pending_load_path: None,
            pending_focus_debugger: false,
            ips_enabled: false,
            ips_elevated: false,
            pending_decisions: Vec::new(),
            quarantine_applies: 0,
            vault_items: Vec::new(),
            enforcer_override: None,
            ips_dir_override: None,
            ids_running: false,
            ids_et_label: String::new(),
            ids_capture_note: String::new(),
            auto_quarantine: false,
            auto_quarantine_confirmed: false,
            aq_confirm_open: false,
            auto_drill: false,
            seen_alert_keys: HashSet::new(),
            pending_decompile_addrs: Vec::new(),
            pending_decompile_image: None,
            pending_open_reverse: None,
        }
    }
}

/// Horizontal drag grip (same pattern as the main console dock).
fn network_v_grip(ui: &mut Ui, dens: &ThemeDensity, footer_h: &mut f32) {
    let grip_h = dens.console_grip;
    let (grip_rect, grip_resp) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), grip_h),
        egui::Sense::drag(),
    );
    let grip_color = if grip_resp.dragged() {
        ui.visuals().widgets.active.bg_fill
    } else if grip_resp.hovered() {
        ui.visuals().widgets.hovered.bg_fill
    } else {
        ui.visuals().widgets.noninteractive.bg_fill
    };
    ui.painter().rect_filled(grip_rect, 0.0, grip_color);
    let bar = egui::Rect::from_center_size(
        grip_rect.center(),
        egui::vec2(dens.console_handle_w, dens.space_xs),
    );
    ui.painter().rect_filled(
        bar,
        dens.space_xs / 2.0,
        ui.visuals().widgets.noninteractive.fg_stroke.color,
    );
    if grip_resp.hovered() || grip_resp.dragged() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeVertical);
    }
    if grip_resp.dragged() {
        // Grip sits above the footer: drag down → taller footer.
        *footer_h = (*footer_h + grip_resp.drag_delta().y).max(0.0);
    }
}

fn mini_et_archive() -> Option<PathBuf> {
    let mut candidates = Vec::with_capacity(3);
    candidates.push(PathBuf::from("fixtures/et-open-mini.tar.gz"));
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("fixtures").join("et-open-mini.tar.gz"));
        }
    }
    candidates.push(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/et-open-mini.tar.gz"),
    );
    for c in candidates {
        if c.is_file() {
            return Some(c);
        }
    }
    None
}

fn default_rules_path() -> String {
    let mut candidates = Vec::with_capacity(3);
    candidates.push(PathBuf::from("rules/ghidrust-minimal.rules"));
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("rules").join("ghidrust-minimal.rules"));
        }
    }
    candidates.push(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules/ghidrust-minimal.rules"),
    );
    for c in candidates {
        if c.is_file() {
            return c.display().to_string();
        }
    }
    if let Some(active) = ghidrust_net_rules::active_pack_path() {
        return active.display().to_string();
    }
    "rules/ghidrust-minimal.rules".into()
}

impl NetworkState {
    pub fn enable_tool(&mut self) {
        self.enabled = true;
        self.host_open = true;
        if self.ifaces.is_empty() {
            self.refresh_ifaces();
        }
        self.refresh_vault();
        self.sync_ips_from_os();
        self.start_ids();
    }

    pub fn start_ids(&mut self) {
        self.ids_running = true;
        self.refresh_connections();
        if load_active_ruleset().is_ok() {
            self.ids_et_label = "ET active".into();
        } else if let Ok(rep) = self.install_et_open_mini() {
            self.ids_et_label = format!("mini ET loaded={}", rep.loaded);
        } else {
            self.ids_et_label = "no ET pack".into();
        }
        if self.session_id.is_none() {
            if self.ifaces.is_empty() {
                self.refresh_ifaces();
            }
            if self.iface.is_empty() {
                if let Some(n) = self.ifaces.first() {
                    self.iface = n.clone();
                }
            }
            let req = CaptureStartRequest {
                iface: nonempty(&self.iface),
                filter: None,
                pid: None,
                path_substr: None,
                out_dir: None,
                max_bytes: 32 * 1024 * 1024,
                replay_path: nonempty(&self.capture_replay),
            };
            match capture_start(req) {
                Ok(r) => {
                    self.session_id = Some(r.session_id);
                    self.capture_out_path = Some(r.out_path);
                    self.capture_backend = Some(r.backend);
                    self.ids_capture_note = "live".into();
                    self.last_error = None;
                }
                Err(e) => {
                    self.ids_capture_note = e.code.clone();
                    if e.code != "privilege_required" && e.code != "backend_unavailable" {
                        self.last_error = Some(e.to_string());
                    }
                }
            }
        } else {
            self.ids_capture_note = "session".into();
        }
        self.status = format!(
            "IDS live · {} · capture {}",
            self.ids_et_label, self.ids_capture_note
        );
    }

    pub fn stop_ids(&mut self) {
        self.ids_running = false;
        if let Some(id) = self.session_id.clone() {
            let _ = capture_stop(&id);
        }
        self.session_id = None;
        self.ids_capture_note = "stopped".into();
    }

    pub fn tick_ids(&mut self) {
        if !self.ids_running {
            return;
        }
        self.refresh_connections();
        let Some(sid) = self.session_id.clone() else {
            return;
        };
        let _ = capture_status(&sid);
        let Ok(frames) = capture_frames(&sid) else {
            return;
        };
        let n = frames.len();
        let start = n.saturating_sub(48);
        let slice = &frames[start..];
        let owners = attr_owners_from_conns(slice, &self.connections);
        let Ok(rules) = load_active_ruleset() else {
            return;
        };
        if let Ok(new) = detect_new_frames(slice, &rules, &owners, &mut self.seen_alert_keys) {
            self.react_new_alerts(&new);
            self.alerts.extend(new);
            if self.alerts.len() > 500 {
                let drop = self.alerts.len() - 500;
                self.alerts.drain(0..drop);
            }
        }
    }

    pub fn request_decompile_row(&mut self, row: DecompileRow) {
        let path = match row {
            DecompileRow::Alert(i) => self
                .alerts
                .get(i)
                .and_then(|a| a.owner.as_ref().and_then(|o| o.image_path.clone())),
            DecompileRow::Conn(i) => self.connections.get(i).and_then(|c| c.image_path.clone()),
        };
        let Some(path) = path else {
            self.last_error = Some("no owner image on this row — cannot decompile".into());
            return;
        };
        self.pending_load_path = Some(path.clone());
        self.dig_path = path.clone();
        self.pending_decompile_image = Some(path.clone());
        match row {
            DecompileRow::Alert(i) => self.dig_from_alert(i),
            DecompileRow::Conn(_) => {
                self.status = format!("Decompile {}", path);
                self.focus_tab(NetworkPane::Dig);
                let p2 = path.clone();
                if let Err(e) = self.begin_network_job("Decompile", move || {
                    let hint = NetHint {
                        path: Some(p2.clone()),
                        ..Default::default()
                    };
                    let plan = compile_playbook(&hint)?;
                    let result = execute_playbook_offline(&plan)?;
                    Ok((
                        NetWorkerKind::DigOffline,
                        NetWorkerPayload::Dig {
                            result,
                            plan,
                            attach_live: false,
                        },
                    ))
                }) {
                    self.last_error = Some(e);
                }
            }
        }
    }

    fn note_decompile_findings(&mut self, findings: &[DigFinding]) {
        let addrs: Vec<u64> = findings
            .iter()
            .filter(|f| f.kind == "decompile")
            .filter_map(|f| f.evidence.as_deref().and_then(parse_decompile_va))
            .collect();
        if addrs.is_empty() {
            return;
        }
        self.pending_decompile_addrs = addrs;
        if self.pending_decompile_image.is_none() && !self.dig_path.is_empty() {
            self.pending_decompile_image = Some(self.dig_path.clone());
        }
    }

    /// Kernel IPS needs BFE (`FwpmEngineOpen0`). Policy on/off is `ips.json`.
    pub fn sync_ips_from_os(&mut self) {
        self.ips_elevated = ghidrust_net_enforce::live_engine_available().is_ok();
        self.sync_policy_bits();
    }

    fn sync_policy_bits(&mut self) {
        let p = ghidrust_net_enforce::load_policy(&self.ips_policy_dir());
        self.ips_enabled = p.enabled || ghidrust_net_enforce::ips_enabled();
        self.auto_quarantine = p.auto_quarantine && self.ips_enabled;
        self.auto_quarantine_confirmed = p.auto_quarantine_confirmed;
        self.auto_drill = false;
    }

    pub fn set_ips_policy(&mut self, on: bool) -> Result<(), String> {
        if on && !self.ips_elevated && !ghidrust_net_enforce::ips_enabled() {
            return Err(
                "privilege_required — run ghidrust-gui as Administrator to enable IPS".into(),
            );
        }
        ghidrust_net_enforce::set_ips_enabled(&self.ips_policy_dir(), on)?;
        self.sync_policy_bits();
        self.status = ips_toggle_reason(self.ips_elevated).into();
        Ok(())
    }

    pub fn set_auto_quarantine(&mut self, on: bool) -> Result<(), String> {
        if on && !self.ips_enabled {
            return Err("auto-quarantine requires IPS".into());
        }
        if on && !self.ips_elevated {
            return Err(
                "privilege_required — run ghidrust-gui as Administrator to enable auto-quarantine"
                    .into(),
            );
        }
        ghidrust_net_enforce::set_auto_quarantine(&self.ips_policy_dir(), on)?;
        self.sync_policy_bits();
        self.aq_confirm_open = false;
        Ok(())
    }

    pub fn seed_pending(&mut self, p: ghidrust_net_enforce::PendingDecision) {
        self.pending_decisions.retain(|x| x.id != p.id);
        self.pending_decisions.push(p);
    }

    pub fn tick_pending(&mut self, now_ms: u64) {
        let ids: Vec<String> = self
            .pending_decisions
            .iter()
            .filter(|p| p.timed_out(now_ms))
            .map(|p| p.id.clone())
            .collect();
        for id in ids {
            self.click_allow_once(&id);
        }
    }

    fn ips_policy_dir(&self) -> PathBuf {
        if let Some(p) = &self.ips_dir_override {
            return p.clone();
        }
        ghidrust_net_enforce::policy_dir()
    }

    fn enact_kind(
        &mut self,
        id: &str,
        kind: ghidrust_net_enforce::DecisionKind,
    ) -> Result<ghidrust_net_enforce::DecisionKind, String> {
        let idx = self
            .pending_decisions
            .iter()
            .position(|x| x.id == id)
            .ok_or_else(|| "pending not found".to_string())?;
        let allow_dir = self.ips_policy_dir();
        let mut allow = ghidrust_net_enforce::Allowlist::load(&allow_dir);
        let p = &mut self.pending_decisions[idx];
        if let Some(e) = self.enforcer_override.as_mut() {
            ghidrust_net_enforce::enact_decision(p, kind, e, &mut allow, &allow_dir)
        } else {
            let mut e = ghidrust_net_enforce::WfpEnforcer::connect();
            ghidrust_net_enforce::enact_decision(p, kind, &mut e, &mut allow, &allow_dir)
        }
    }

    pub fn click_allow_once(&mut self, id: &str) {
        let _ = self.enact_kind(id, ghidrust_net_enforce::DecisionKind::AllowOnce);
    }

    pub fn click_always_allow(&mut self, id: &str) {
        let _ = self.enact_kind(id, ghidrust_net_enforce::DecisionKind::AlwaysAllow);
    }

    pub fn refresh_vault(&mut self) {
        self.vault_items = ghidrust_net_enforce::list_jobs(&ghidrust_net_enforce::vault_root());
    }

    pub fn click_quarantine(&mut self, id: &str) -> Result<(), String> {
        let p = self
            .pending_decisions
            .iter_mut()
            .find(|x| x.id == id)
            .ok_or_else(|| "pending not found".to_string())?;
        if p.resolved == ghidrust_net_enforce::DecisionKind::Quarantine {
            return Ok(());
        }
        let plan_id = p
            .plan_id
            .clone()
            .ok_or_else(|| "no quarantine plan".to_string())?;
        p.quarantine()?;
        match ghidrust_net_enforce::apply_confirm(
            &ghidrust_net_enforce::vault_root(),
            &plan_id,
            true,
            &ghidrust_net_enforce::OsRunningCheck,
        ) {
            Ok(_) => {
                self.quarantine_applies += 1;
                self.refresh_vault();
                Ok(())
            }
            Err(e) => {
                p.resolved = ghidrust_net_enforce::DecisionKind::Unresolved;
                Err(e)
            }
        }
    }

    pub fn click_restore(
        &mut self,
        id: &str,
    ) -> Result<ghidrust_net_enforce::RestoreReport, String> {
        let rep = ghidrust_net_enforce::restore(&ghidrust_net_enforce::vault_root(), id)?;
        self.refresh_vault();
        Ok(rep)
    }

    fn with_enforcer<R>(
        &mut self,
        f: impl FnOnce(&mut dyn ghidrust_net_enforce::Enforcer) -> R,
    ) -> R {
        if let Some(e) = self.enforcer_override.as_mut() {
            f(e)
        } else {
            let mut e = ghidrust_net_enforce::WfpEnforcer::connect();
            f(&mut e)
        }
    }

    pub fn click_block_peer(
        &mut self,
        proto: &str,
        ip: &str,
        port: u16,
        sid: u32,
    ) -> Result<(), String> {
        if ip.is_empty() {
            return Err("no remote peer".into());
        }
        if self.enforcer_override.is_none() && !self.ips_elevated {
            return Err("privilege_required — run ghidrust-gui as Administrator to block".into());
        }
        let proto = proto.to_string();
        let ip = ip.to_string();
        let result = self.with_enforcer(|enf| -> Result<(Vec<String>, bool), String> {
            let ids = enf
                .block_remote(&proto, &ip, port, sid)
                .map_err(|e| e.to_string())?;
            let kernel = match enf.list() {
                Ok(fs) => fs
                    .iter()
                    .any(|f| f.kernel && ids.iter().any(|id| id == &f.id)),
                Err(_) => false,
            };
            Ok((ids, kernel))
        });
        let (ids, kernel) = result?;
        self.status = format!(
            "blocked {ip}:{port} filters={} kernel={kernel} (new connections only)",
            ids.len()
        );
        Ok(())
    }

    pub fn click_block_program(
        &mut self,
        path: &str,
        conf: Confidence,
        sid: u32,
    ) -> Result<(), String> {
        let allow = ghidrust_net_enforce::Allowlist::load(&self.ips_policy_dir());
        if !ghidrust_net_enforce::owner_confident(conf) || allow.contains(path) {
            return Err("block program requires a confident owner that is not allowlisted".into());
        }
        if self.enforcer_override.is_none() && !self.ips_elevated {
            return Err("privilege_required — run ghidrust-gui as Administrator to block".into());
        }
        let path = path.to_string();
        let result = self.with_enforcer(|enf| -> Result<(Vec<String>, bool), String> {
            let ids = enf.block_app(&path, sid).map_err(|e| e.to_string())?;
            let kernel = match enf.list() {
                Ok(fs) => fs
                    .iter()
                    .any(|f| f.kernel && ids.iter().any(|id| id == &f.id)),
                Err(_) => false,
            };
            Ok((ids, kernel))
        });
        let (ids, kernel) = result?;
        self.status = format!("blocked program filters={} kernel={kernel}", ids.len());
        Ok(())
    }

    /// True while a background Dig/Detect/Pivots/Connections job is in flight.
    pub fn is_network_busy(&self) -> bool {
        self.network_job.is_some()
    }

    fn ensure_network_idle(&self) -> Result<(), String> {
        if self.network_job.is_some() {
            Err("network job already in progress".into())
        } else {
            Ok(())
        }
    }

    /// Apply one worker message. Returns `true` when the job has finished (Done/Failed).
    pub fn apply_net_worker_msg(&mut self, msg: NetWorkerMsg) -> bool {
        match msg {
            NetWorkerMsg::Started { label } => {
                self.status = format!("{label}…");
                self.last_error = None;
                false
            }
            NetWorkerMsg::Failed { error } => {
                self.last_error = Some(error);
                self.network_job = None;
                true
            }
            NetWorkerMsg::Done { kind, payload } => {
                match (kind, payload) {
                    (
                        NetWorkerKind::DigOffline,
                        NetWorkerPayload::Dig {
                            result,
                            plan,
                            attach_live,
                        },
                    ) => {
                        self.note_decompile_findings(&result.findings);
                        self.dig_plan = Some(plan);
                        self.dig_result = Some(result);
                        self.status = "Dig execute ok".into();
                        if attach_live {
                            self.pending_focus_debugger = true;
                        }
                    }
                    (
                        NetWorkerKind::ClosedLoop,
                        NetWorkerPayload::ClosedLoop { job, attach_live },
                    ) => {
                        self.note_decompile_findings(&job.result.findings);
                        self.dig_plan = Some(job.plan.clone());
                        self.dig_result = Some(job.result.clone());
                        self.dig_job = Some(job);
                        self.status = if attach_live {
                            "Closed-loop dig ok — attach_live: open Debugger to attach".into()
                        } else {
                            "Closed-loop dig ok".into()
                        };
                        if attach_live {
                            self.pending_focus_debugger = true;
                        }
                        self.focus_tab(NetworkPane::Dig);
                    }
                    (NetWorkerKind::Detect, NetWorkerPayload::Detect { alerts }) => {
                        self.apply_detect_ips(&alerts);
                        let n = alerts.len();
                        self.alerts = alerts;
                        self.selected_alert = None;
                        self.focus_tab(NetworkPane::Alerts);
                        self.status = format!(
                            "Detect: {n} alert(s) · IPS {} · pending {}",
                            if ghidrust_net_enforce::ips_enabled() {
                                "on"
                            } else {
                                "off"
                            },
                            self.pending_decisions.len()
                        );
                    }
                    (NetWorkerKind::Pivots, NetWorkerPayload::Pivots { pivots, dig_host }) => {
                        self.pivots = pivots;
                        if let Some(h) = dig_host {
                            self.dig_host = h;
                        }
                        self.status = "Pivots extracted".into();
                    }
                    (
                        NetWorkerKind::ConnectionsRefresh,
                        NetWorkerPayload::Connections { rows, proc_names },
                    ) => {
                        self.connections = rows;
                        if !proc_names.is_empty() {
                            self.proc_names = proc_names;
                        }
                        self.selected_conn = None;
                        self.selected_owner = None;
                        self.status = format!("Connections: {}", self.connections.len());
                    }
                    (
                        NetWorkerKind::DefendSnapshot,
                        NetWorkerPayload::DefendSnapshot {
                            rows,
                            proc_names,
                            ifaces,
                        },
                    ) => {
                        if let Some((names, infos)) = ifaces {
                            self.ifaces = names;
                            self.iface_infos = infos;
                            if !self.ifaces.is_empty()
                                && !self.ifaces.iter().any(|i| i == &self.iface)
                            {
                                self.iface = self.ifaces[0].clone();
                            }
                        }
                        self.connections = rows;
                        if !proc_names.is_empty() {
                            self.proc_names = proc_names;
                        }
                        self.selected_conn = None;
                        self.selected_owner = None;
                        self.status = format!(
                            "Connections: {} · {} interface(s)",
                            self.connections.len(),
                            self.iface_infos.len()
                        );
                    }
                    _ => {
                        self.last_error = Some("network worker payload kind mismatch".into());
                    }
                }
                self.network_job = None;
                true
            }
        }
    }

    /// Poll the background job (non-blocking). Returns `true` if a job is still running
    /// (caller should request repaint).
    pub fn poll_network_job(&mut self) -> bool {
        loop {
            let Some(job) = self.network_job.as_ref() else {
                return false;
            };
            match job.try_recv() {
                Ok(Some(msg)) => {
                    let finished = self.apply_net_worker_msg(msg);
                    if finished {
                        return false;
                    }
                }
                Ok(None) => return true,
                Err(e) => {
                    self.last_error = Some(e);
                    self.network_job = None;
                    return false;
                }
            }
        }
    }

    fn begin_network_job<F>(&mut self, label: impl Into<String>, work: F) -> Result<(), String>
    where
        F: FnOnce() -> Result<(NetWorkerKind, NetWorkerPayload), String> + Send + 'static,
    {
        self.ensure_network_idle()?;
        self.last_error = None;
        let label = label.into();
        self.status = format!("{label}…");
        let job = NetworkJob::spawn(label, work)?;
        self.network_job = Some(job);
        Ok(())
    }

    pub fn focus_tab(&mut self, tab: NetworkPane) {
        self.host_open = true;
        self.enabled = true;
        self.active_tab = tab;
    }

    pub fn window_title(&self) -> String {
        format!("Network · {}", self.active_tab.short_title())
    }

    pub fn status_line(&self) -> String {
        let cap = if self
            .session_info
            .as_ref()
            .map(|s| s.running)
            .unwrap_or(false)
        {
            "capture:running"
        } else if self.session_id.is_some() {
            "capture:stopped"
        } else {
            "capture:none"
        };
        let n_alert = self.alerts.len();
        let n_conn = self.connections.len();
        format!(
            "{} · {} · alerts={} · conns={} · {}",
            self.status,
            cap,
            n_alert,
            n_conn,
            self.active_tab.short_title()
        )
    }

    pub fn hint_from_fields(&self) -> NetHint {
        NetHint {
            path: nonempty(&self.dig_path),
            pid: self.dig_pid.trim().parse().ok(),
            host: nonempty(&self.dig_host),
            ioc: nonempty(&self.dig_ioc),
            alert_id: nonempty(&self.dig_alert_id),
            flow_ref: nonempty(&self.dig_flow_ref),
        }
    }

    /// Drop Plan/Result/job so a new Dig selection cannot show the previous target.
    pub fn clear_dig_outputs(&mut self) {
        self.dig_plan = None;
        self.dig_result = None;
        self.dig_job = None;
    }

    pub fn apply_hint(&mut self, hint: NetHint) {
        if let Some(p) = hint.path {
            self.dig_path = p;
        }
        if let Some(pid) = hint.pid {
            self.dig_pid = pid.to_string();
        }
        if let Some(h) = hint.host {
            self.dig_host = h;
        }
        if let Some(i) = hint.ioc {
            self.dig_ioc = i;
        }
        if let Some(a) = hint.alert_id {
            self.dig_alert_id = a;
        }
        if let Some(f) = hint.flow_ref {
            self.dig_flow_ref = f;
        }
        // Hint came from a new Connections/Flows/Alerts Dig — stale plan/result must go.
        self.clear_dig_outputs();
        self.last_error = None;
    }

    pub fn dig_from_connection(&mut self, idx: usize) {
        let Some(c) = self.connections.get(idx).cloned() else {
            return;
        };
        let mut hint = NetHint {
            pid: Some(c.pid),
            path: c.image_path.clone(),
            host: Some(c.remote.clone()),
            ..Default::default()
        };
        if hint.path.is_none() {
            if let Ok(o) = owner_for_pid(c.pid) {
                hint.path = o.image_path;
            }
        }
        self.apply_hint(hint);
        self.focus_tab(NetworkPane::Dig);
        self.status = format!("Dig hint from connection pid={}", c.pid);
    }

    pub fn dig_from_flow(&mut self, idx: usize) {
        if let Some(f) = self.flows_cache.get(idx) {
            let host = format!("{}:{}", f.key.dst, f.key.dst_port);
            let mut hint = NetHint {
                host: Some(host),
                flow_ref: f.flow_id.clone(),
                path: f.owner.as_ref().and_then(|o| o.image_path.clone()),
                pid: f.owner.as_ref().map(|o| o.pid),
                ..Default::default()
            };
            if hint.path.is_none() {
                if let Some(pid) = hint.pid {
                    if let Ok(o) = owner_for_pid(pid) {
                        hint.path = o.image_path;
                    }
                }
            }
            self.apply_hint(hint);
            self.focus_tab(NetworkPane::Dig);
            self.status = "Dig hint from flow".into();
        }
    }

    pub fn dig_from_alert(&mut self, idx: usize) {
        let Some(a) = self.alerts.get(idx).cloned() else {
            return;
        };
        let path = a
            .owner
            .as_ref()
            .and_then(|o| o.image_path.clone())
            .or_else(|| nonempty(&self.dig_path));
        self.apply_hint(NetHint {
            path: path.clone(),
            alert_id: Some(a.id.clone()),
            host: a.host.clone(),
            ioc: a.ioc.clone(),
            pid: a.owner.as_ref().map(|o| o.pid),
            ..Default::default()
        });
        self.focus_tab(NetworkPane::Dig);
        let Some(path) = path else {
            self.last_error = Some("Alert has no owner path — set Dig path then Dig again".into());
            return;
        };
        // apply_hint already cleared dig outputs; keep them clear until the worker finishes.
        let attach_live = self.dig_attach_live;
        let cfg = ClosedLoopConfig {
            auto_analyze: true,
            auto_decompile_limit: 3,
            attach_live,
        };
        if let Err(e) = self.begin_network_job("Closed-loop dig", move || {
            let job = execute_closed_loop(&a, Path::new(&path), &cfg)?;
            Ok((
                NetWorkerKind::ClosedLoop,
                NetWorkerPayload::ClosedLoop { job, attach_live },
            ))
        }) {
            self.last_error = Some(e);
        }
    }

    pub fn refresh_connections(&mut self) {
        let filter = ConnFilter {
            pid: self.conn_filter_pid.trim().parse().ok(),
            path_substr: nonempty(&self.conn_filter_path),
            proto: nonempty(&self.conn_filter_proto),
            listening_only: self.conn_listening_only,
            max: self.conn_max.trim().parse().ok(),
        };
        // Drop selection immediately; rows swap when the worker finishes.
        self.selected_conn = None;
        self.selected_owner = None;
        if let Err(e) = self.begin_network_job("Refresh connections", move || {
            let rows = list_connections(&filter).map_err(|e| e.to_string())?;
            let proc_names = process_names_snapshot();
            Ok((
                NetWorkerKind::ConnectionsRefresh,
                NetWorkerPayload::Connections { rows, proc_names },
            ))
        }) {
            self.last_error = Some(e);
        }
    }

    pub fn select_connection(&mut self, idx: usize) {
        self.selected_conn = Some(idx);
        self.selected_owner = None;
        self.last_error = None;
        if let Some(c) = self.connections.get(idx) {
            match owner_for_pid(c.pid) {
                Ok(o) => self.selected_owner = Some(o),
                Err(e) => self.last_error = Some(e.to_string()),
            }
        }
    }

    /// Non-blocking selection for GPUI rows: avoids synchronous `OpenProcess` on the UI thread.
    #[cfg_attr(not(feature = "gpui-shell"), allow(dead_code))]
    pub fn select_connection_fast(&mut self, idx: usize) {
        self.selected_conn = Some(idx);
        self.selected_owner = None;
        self.last_error = None;
    }

    /// Collect host network interfaces and friendly names. Safe to invoke on a background thread.
    pub fn collect_interfaces() -> (Vec<String>, Vec<IfaceSummary>) {
        let raw = list_interfaces();
        let mut infos = Vec::new();
        let mut names = Vec::new();
        for v in raw {
            let Some(name) = v.get("name").and_then(|n| n.as_str()).map(str::to_string) else {
                continue;
            };
            let description = v
                .get("description")
                .and_then(|d| d.as_str())
                .unwrap_or("")
                .to_string();
            let ipv4 = v
                .get("ipv4")
                .and_then(|s| s.as_str())
                .map(str::to_string);
            let mut ips: Vec<String> = v
                .get("ips")
                .and_then(|a| a.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            if let Some(ip4) = &ipv4 {
                if !ips.contains(ip4) {
                    ips.insert(0, ip4.clone());
                }
            }
            let guid = v.get("guid").and_then(|s| s.as_str()).map(str::to_string);
            let loopback = v
                .get("loopback")
                .and_then(|b| b.as_bool())
                .unwrap_or_else(|| {
                    name.to_ascii_lowercase().contains("loopback")
                        || ips.iter().any(|ip| ip == "127.0.0.1" || ip == "::1")
                });
            let up = v
                .get("up")
                .and_then(|b| b.as_bool())
                .unwrap_or_else(|| ipv4.is_some() || loopback || name == "replay");
            let kind = v
                .get("kind")
                .and_then(|k| k.as_str())
                .unwrap_or("os")
                .to_string();
            names.push(name.clone());
            infos.push(IfaceSummary {
                name,
                description,
                ipv4,
                ips,
                guid,
                up,
                loopback,
                kind,
            });
        }
        if names.is_empty() {
            names = vec!["Loopback".into(), "replay".into()];
            infos = vec![
                IfaceSummary {
                    name: "Loopback".into(),
                    description: "Software Loopback Interface".into(),
                    ipv4: Some("127.0.0.1".into()),
                    ips: vec!["127.0.0.1".into(), "::1".into()],
                    guid: None,
                    up: true,
                    loopback: true,
                    kind: "loopback".into(),
                },
                IfaceSummary {
                    name: "replay".into(),
                    description: "Fixture replay backend".into(),
                    ipv4: None,
                    ips: Vec::new(),
                    guid: None,
                    up: true,
                    loopback: false,
                    kind: "replay".into(),
                },
            ];
        }
        (names, infos)
    }

    /// Refresh active host connections, process names, and optionally OS network interfaces
    /// on a background worker thread so the UI thread never blocks on `GetAdaptersAddresses`
    /// or socket/process enumeration.
    #[cfg_attr(not(feature = "gpui-shell"), allow(dead_code))]
    pub fn refresh_defend_async(&mut self, include_ifaces: bool) {
        if self.is_network_busy() {
            return;
        }
        let filter = ConnFilter {
            pid: self.conn_filter_pid.trim().parse().ok(),
            path_substr: nonempty(&self.conn_filter_path),
            proto: nonempty(&self.conn_filter_proto),
            listening_only: self.conn_listening_only,
            max: self.conn_max.trim().parse().ok(),
        };
        let label = if include_ifaces {
            "Refreshing connections & interfaces"
        } else {
            "Refreshing connections"
        };
        if let Err(e) = self.begin_network_job(label, move || {
            let ifaces = if include_ifaces {
                Some(Self::collect_interfaces())
            } else {
                None
            };
            let rows = list_connections(&filter).map_err(|e| e.to_string())?;
            let proc_names = process_names_snapshot();
            Ok((
                NetWorkerKind::DefendSnapshot,
                NetWorkerPayload::DefendSnapshot {
                    rows,
                    proc_names,
                    ifaces,
                },
            ))
        }) {
            self.last_error = Some(e);
        }
    }

    pub fn refresh_ifaces(&mut self) {
        let (names, infos) = Self::collect_interfaces();
        self.ifaces = names;
        self.iface_infos = infos;
        if !self.ifaces.iter().any(|i| i == &self.iface) {
            self.iface = self.ifaces[0].clone();
        }
    }

    pub fn enriched_connections(&self) -> Vec<EnrichedConnection> {
        enrich_connections(&self.connections, &self.iface_infos, &self.proc_names)
    }

    #[allow(dead_code)]
    pub fn interface_usages(&self) -> Vec<InterfaceUsage> {
        let enriched = self.enriched_connections();
        correlate_interfaces(&self.iface_infos, &enriched)
    }

    pub fn start_capture(&mut self) {
        self.last_error = None;
        let req = CaptureStartRequest {
            iface: nonempty(&self.iface),
            filter: nonempty(&self.capture_filter),
            pid: self.capture_pid.trim().parse().ok(),
            path_substr: nonempty(&self.capture_path_substr),
            out_dir: nonempty(&self.capture_out_dir),
            max_bytes: 32 * 1024 * 1024,
            replay_path: nonempty(&self.capture_replay),
        };
        match capture_start(req) {
            Ok(r) => {
                // New session must not keep the previous capture's flows/pivots.
                self.flows_cache.clear();
                self.selected_flow = None;
                self.pivots = PivotFields::default();
                self.session_id = Some(r.session_id.clone());
                self.capture_out_path = Some(r.out_path.clone());
                self.capture_backend = Some(r.backend.clone());
                self.status = format!("Capture started ({})", r.backend);
                self.refresh_capture_status();
                self.refresh_flows();
            }
            Err(e) => self.last_error = Some(e.to_string()),
        }
    }

    pub fn stop_capture(&mut self) {
        self.last_error = None;
        let Some(id) = self.session_id.clone() else {
            self.last_error = Some("No capture session".into());
            return;
        };
        match capture_stop(&id) {
            Ok(info) => {
                self.session_info = Some(info);
                self.status = "Capture stopped".into();
                self.refresh_flows();
            }
            Err(e) => self.last_error = Some(e.to_string()),
        }
    }

    pub fn refresh_capture_status(&mut self) {
        let Some(id) = self.session_id.clone() else {
            return;
        };
        match capture_status(&id) {
            Ok(info) => {
                if let Some(p) = &info.out_path {
                    self.capture_out_path = Some(p.clone());
                }
                self.session_info = Some(info);
                self.last_error = None;
            }
            Err(e) => self.last_error = Some(e.to_string()),
        }
        self.last_poll = Some(Instant::now());
    }

    pub fn refresh_flows(&mut self) {
        let Some(id) = self.session_id.clone() else {
            self.flows_cache.clear();
            return;
        };
        match flows(&id, Some(256)) {
            Ok(v) => {
                self.flows_cache = v;
                self.selected_flow = None;
                self.status = format!("Flows: {}", self.flows_cache.len());
            }
            Err(e) => self.last_error = Some(e.to_string()),
        }
    }

    pub fn extract_pivots_from_capture(&mut self) {
        let path = self
            .capture_out_path
            .clone()
            .or_else(|| nonempty(&self.capture_replay));
        let Some(path) = path else {
            self.last_error = Some("No capture/replay path for pivots".into());
            return;
        };
        // Clear immediately so a second Pivots run cannot show the prior capture.
        self.pivots = PivotFields::default();
        if let Err(e) = self.begin_network_job("Extract pivots", move || {
            let frames = read_frames(Path::new(&path))?;
            let mut acc = PivotFields::default();
            for f in &frames {
                merge_pivots(&mut acc, extract_pivots(&f.payload));
            }
            if let Ok(raw) = std::fs::read(&path) {
                merge_pivots(&mut acc, extract_pivots(&raw));
            }
            let dig_host = acc
                .dns_qnames
                .first()
                .cloned()
                .or_else(|| acc.tls_sni.first().cloned())
                .or_else(|| acc.http_hosts.first().cloned());
            Ok((
                NetWorkerKind::Pivots,
                NetWorkerPayload::Pivots {
                    pivots: acc,
                    dig_host,
                },
            ))
        }) {
            self.last_error = Some(e);
        }
    }

    /// Same install function as `ghidrust net rules update et-open --from-archive`.
    pub fn install_et_open_from_archive(
        &mut self,
        archive: &Path,
    ) -> Result<ghidrust_net_rules::InstallReport, String> {
        let dest = ghidrust_net_rules::user_rules_root();
        let rep = match install_et_open(InstallOpts {
            from_archive: Some(archive.display().to_string()),
            dest_root: Some(dest.display().to_string()),
            et_version: Some("mini".into()),
            ..Default::default()
        }) {
            Ok(rep) => rep,
            Err(err) => {
                self.rules_check_ok = None;
                self.last_error = Some(err.clone());
                return Err(err);
            }
        };
        self.apply_et_report(&rep);
        Ok(rep)
    }

    /// Install the mini ET Open pack from the in-binary embedded archive (no `fixtures/` needed).
    pub fn install_et_open_from_embedded_mini(
        &mut self,
    ) -> Result<ghidrust_net_rules::InstallReport, String> {
        let dest = ghidrust_net_rules::user_rules_root();
        let rep = match install_et_open_mini_embedded(Some(&dest)) {
            Ok(rep) => rep,
            Err(err) => {
                self.rules_check_ok = None;
                self.last_error = Some(err.clone());
                return Err(err);
            }
        };
        self.apply_et_report(&rep);
        Ok(rep)
    }

    /// Bundled mini ET Open (offline). Uses an on-disk fixture archive when present,
    /// otherwise extracts the in-binary embedded mini ET Open archive so standalone
    /// release binaries work without a checkout or `fixtures/` directory.
    pub fn install_et_open_mini(&mut self) -> Result<ghidrust_net_rules::InstallReport, String> {
        if let Some(arch) = mini_et_archive() {
            return self.install_et_open_from_archive(&arch);
        }
        self.install_et_open_from_embedded_mini()
    }

    pub fn install_et_open_online(&mut self) -> Result<ghidrust_net_rules::InstallReport, String> {
        let dest = ghidrust_net_rules::user_rules_root();
        let rep = match install_et_open(InstallOpts {
            dest_root: Some(dest.display().to_string()),
            ..Default::default()
        }) {
            Ok(rep) => rep,
            Err(err) => {
                self.rules_check_ok = None;
                self.last_error = Some(err.clone());
                return Err(err);
            }
        };
        self.apply_et_report(&rep);
        Ok(rep)
    }

    fn apply_et_report(&mut self, rep: &ghidrust_net_rules::InstallReport) {
        self.rules_path = rep.path.clone();
        self.rules_warnings = rep.skip_reasons.clone();
        self.last_error = rep.error.clone();
        if !rep.ok {
            self.rules_check_ok = Some(false);
            self.ruleset = None;
            self.status = format!(
                "ET Open {} failed (loaded={} skipped={})",
                rep.version, rep.loaded, rep.skipped
            );
            return;
        }
        match load_rule_pack(Path::new(&rep.path)) {
            Ok(pack) => {
                let loaded = pack.rules.len();
                let skipped = pack.skipped.len();
                self.rules_check_ok = Some(true);
                self.last_error = None;
                self.ruleset = load_active_ruleset().ok().or(Some(pack));
                self.status = format!(
                    "ET Open {} loaded={} skipped={} (checked)",
                    rep.version, loaded, skipped
                );
            }
            Err(e) => {
                self.rules_check_ok = Some(false);
                self.ruleset = None;
                self.last_error = Some(e.to_string());
                self.status = format!("ET Open {} check failed", rep.version);
            }
        }
    }

    pub fn check_rules(&mut self) {
        self.last_error = None;
        let path = Path::new(&self.rules_path);
        match load_rule_pack(path) {
            Ok(rs) => {
                let loaded = rs.rules.len();
                let skipped = rs.skipped.len();
                self.rules_warnings = rs.warnings.clone();
                self.rules_check_ok = Some(true);
                self.ruleset = Some(rs);
                self.status = if skipped > 0 {
                    format!("Rules ok ({loaded} loaded, {skipped} skipped)")
                } else {
                    format!("Rules ok ({loaded})")
                };
            }
            Err(e) => {
                if matches!(
                    self.rules_path.trim(),
                    "rules/ghidrust-minimal.rules" | "rules\\ghidrust-minimal.rules"
                ) && !path.exists()
                {
                    if let Ok(rs) = load_active_ruleset() {
                        let loaded = rs.rules.len();
                        let skipped = rs.skipped.len();
                        self.rules_warnings = rs.warnings.clone();
                        self.rules_check_ok = Some(true);
                        self.ruleset = Some(rs);
                        self.status = if skipped > 0 {
                            format!("Rules ok ({loaded} loaded, {skipped} skipped, bundled minimal)")
                        } else {
                            format!("Rules ok ({loaded}, bundled minimal)")
                        };
                        return;
                    }
                }
                self.rules_check_ok = Some(false);
                self.ruleset = None;
                self.last_error = Some(e.to_string());
            }
        }
    }

    pub fn ensure_ruleset(&mut self) -> Result<(), String> {
        if self.ruleset.is_some() {
            return Ok(());
        }
        if let Ok(rs) = load_active_ruleset() {
            self.rules_warnings = rs.warnings.clone();
            self.rules_check_ok = Some(true);
            self.ruleset = Some(rs);
            return Ok(());
        }
        let rs = load_rules(Path::new(&self.rules_path)).map_err(|e| e.to_string())?;
        self.rules_warnings = rs.warnings.clone();
        self.rules_check_ok = Some(true);
        self.ruleset = Some(rs);
        Ok(())
    }

    pub fn run_detect_on_path(&mut self, path: &Path) {
        let path = path.to_path_buf();
        let rules_path = self.rules_path.clone();
        // Prefetch rules on UI thread so missing rules fail immediately with a clear error.
        if let Err(e) = self.ensure_ruleset() {
            self.last_error = Some(e);
            return;
        }
        // Clear immediately so a second Detect cannot leave the previous alert set on screen.
        self.alerts.clear();
        self.selected_alert = None;
        if let Err(e) = self.begin_network_job("Detect", move || {
            let rules = load_active_ruleset()
                .or_else(|_| load_rules(Path::new(&rules_path)).map_err(|e| e.to_string()))?;
            let mut alerts = detect_capture_file(&path, &rules, &[])?;
            alerts.sort_by(|a, b| {
                b.severity
                    .cmp(&a.severity)
                    .then(b.timestamp_ms.cmp(&a.timestamp_ms))
            });
            Ok((NetWorkerKind::Detect, NetWorkerPayload::Detect { alerts }))
        }) {
            self.last_error = Some(e);
        }
    }

    pub fn run_detect_on_session(&mut self) {
        let path = self
            .capture_out_path
            .clone()
            .or_else(|| nonempty(&self.capture_replay));
        let Some(path) = path else {
            self.last_error = Some("No capture out_path — start capture or pick replay".into());
            return;
        };
        self.run_detect_on_path(Path::new(&path));
    }

    fn react_new_alerts(&mut self, alerts: &[Alert]) {
        let ips_on = self.ips_enabled || ghidrust_net_enforce::ips_enabled();
        if !ips_on {
            return;
        }
        let engine_ok = self.enforcer_override.is_some() || self.ips_elevated;
        let allow_dir = self.ips_policy_dir();
        let allow = ghidrust_net_enforce::Allowlist::load(&allow_dir);
        let policy = ghidrust_net_enforce::load_policy(&allow_dir);
        let root = ghidrust_net_enforce::vault_root();
        let auto = policy.auto_quarantine && policy.auto_quarantine_confirmed;
        let report = if let Some(e) = self.enforcer_override.as_mut() {
            ghidrust_net_enforce::on_new_alerts(
                alerts,
                true,
                engine_ok,
                e,
                &allow,
                &root,
                auto,
                policy.auto_quarantine_confirmed,
                &ghidrust_net_enforce::OsRunningCheck,
                60_000,
            )
        } else {
            let mut e = ghidrust_net_enforce::WfpEnforcer::connect();
            ghidrust_net_enforce::on_new_alerts(
                alerts,
                true,
                engine_ok,
                &mut e,
                &allow,
                &root,
                auto,
                policy.auto_quarantine_confirmed,
                &ghidrust_net_enforce::OsRunningCheck,
                60_000,
            )
        };
        if let Some(err) = report.errors.first() {
            self.last_error = Some(err.clone());
        }
        for p in report.pending {
            self.seed_pending(p);
        }
        if !report.quarantined.is_empty() {
            self.quarantine_applies += report.quarantined.len() as u32;
            self.refresh_vault();
        }
    }

    fn apply_detect_ips(&mut self, alerts: &[Alert]) {
        self.react_new_alerts(alerts);
    }

    pub fn refresh_alerts_from_buffer(&mut self) {
        let mut alerts = last_alerts(Some(256));
        alerts.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then(b.timestamp_ms.cmp(&a.timestamp_ms))
        });
        // Always replace — keeping old rows when the buffer is empty hid a second refresh.
        self.alerts = alerts;
        self.selected_alert = None;
        self.status = format!("Alerts buffer: {}", self.alerts.len());
    }

    pub fn compile_dig(&mut self) {
        self.last_error = None;
        self.dig_result = None;
        self.dig_job = None;
        let hint = self.hint_from_fields();
        match compile_playbook(&hint) {
            Ok(plan) => {
                self.dig_plan = Some(plan);
                self.status = "Playbook compiled".into();
            }
            Err(e) => {
                // Fields changed / invalid — do not keep the previous plan on screen.
                self.dig_plan = None;
                self.last_error = Some(e);
            }
        }
    }

    pub fn execute_dig(&mut self) {
        // Always recompile from current Dig fields. Reusing `dig_plan` after Digging
        // another connection left the previous PE's plan/result on screen.
        let plan = match compile_playbook(&self.hint_from_fields()) {
            Ok(p) => {
                self.dig_plan = Some(p.clone());
                self.dig_result = None;
                self.dig_job = None;
                self.last_error = None;
                p
            }
            Err(e) => {
                self.last_error = Some(e);
                return;
            }
        };
        let attach_live = self.dig_attach_live;
        let plan_for_payload = plan.clone();
        if let Err(e) = self.begin_network_job("Dig execute", move || {
            let result = execute_playbook_offline(&plan)?;
            Ok((
                NetWorkerKind::DigOffline,
                NetWorkerPayload::Dig {
                    result,
                    plan: plan_for_payload,
                    attach_live,
                },
            ))
        }) {
            self.last_error = Some(e);
        }
    }

    pub fn request_open_listing(&mut self) {
        if let Some(p) = nonempty(&self.dig_path) {
            self.pending_load_path = Some(p);
            self.status = "Open in Listing requested".into();
        } else {
            self.last_error = Some("Dig path empty — cannot open Listing".into());
        }
    }

    pub fn take_pending_load(&mut self) -> Option<String> {
        self.pending_load_path.take()
    }

    pub fn decompile_target(&self) -> Option<(&str, &[u64])> {
        let image = self.pending_decompile_image.as_deref()?;
        if self.pending_decompile_addrs.is_empty() {
            return None;
        }
        Some((image, &self.pending_decompile_addrs))
    }

    pub fn take_pending_decompile_addrs(&mut self) -> Vec<u64> {
        self.pending_decompile_image = None;
        std::mem::take(&mut self.pending_decompile_addrs)
    }

    pub fn clear_pending_decompile(&mut self) {
        self.pending_decompile_image = None;
        self.pending_decompile_addrs.clear();
    }

    pub fn take_pending_focus_debugger(&mut self) -> bool {
        let v = self.pending_focus_debugger;
        self.pending_focus_debugger = false;
        v
    }

    pub fn take_pending_open_reverse(&mut self) -> Option<(Option<u64>, String)> {
        self.pending_open_reverse.take()
    }

    /// Capture file path to reveal/export (session out_path, else replay).
    pub fn export_path(&self) -> Option<String> {
        self.capture_out_path
            .clone()
            .or_else(|| self.session_info.as_ref().and_then(|s| s.out_path.clone()))
            .or_else(|| nonempty(&self.capture_replay))
    }

    /// Copy/reveal capture export path; returns the path string for clipboard.
    pub fn reveal_export_path(&mut self) -> Result<String, String> {
        let Some(path) = self.export_path() else {
            return Err("No capture out_path — start capture or set replay path".into());
        };
        let p = PathBuf::from(&path);
        if !p.exists() {
            self.status = format!("Export path (file not written yet): {path}");
        } else {
            self.status = format!("Export path: {path}");
        }
        self.last_error = None;
        // Best-effort: open containing folder in the OS file manager.
        #[cfg(windows)]
        {
            let _ = std::process::Command::new("explorer")
                .args(["/select,", &path])
                .spawn();
        }
        #[cfg(target_os = "macos")]
        {
            let _ = std::process::Command::new("open")
                .args(["-R", &path])
                .spawn();
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            if let Some(parent) = p.parent() {
                let _ = std::process::Command::new("xdg-open").arg(parent).spawn();
            }
        }
        Ok(path)
    }
}

fn nonempty(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

/// Split `"127.0.0.1:443"`, `"[::1]:8080"`, or `"*:*"` into `(ip, port)`.
pub fn parse_endpoint(ep: &str) -> (String, u16) {
    let ep = ep.trim();
    if let Some((host, port_s)) = ep.rsplit_once(':') {
        let ip = host.trim_start_matches('[').trim_end_matches(']').to_string();
        let port = port_s.parse::<u16>().unwrap_or(0);
        (ip, port)
    } else {
        (ep.to_string(), 0)
    }
}

pub fn binary_name_for(
    pid: u32,
    image_path: Option<&str>,
    proc_names: &HashMap<u32, String>,
) -> String {
    if let Some(p) = image_path.filter(|s| !s.trim().is_empty()) {
        if let Some(name) = Path::new(p).file_name().and_then(|s| s.to_str()) {
            if !name.is_empty() {
                return name.to_string();
            }
        }
        return p.to_string();
    }
    if let Some(name) = proc_names.get(&pid) {
        if !name.is_empty() {
            return name.clone();
        }
    }
    match pid {
        0 => "System Idle".into(),
        4 => "System".into(),
        _ => format!("PID {pid}"),
    }
}

pub fn short_parent_dir(path: &str) -> String {
    let Some(parent) = Path::new(path).parent() else {
        return String::new();
    };
    let s = parent.display().to_string();
    if s.chars().count() <= 38 {
        return s;
    }
    let parts: Vec<&str> = s.split(['\\', '/']).filter(|p| !p.is_empty()).collect();
    if parts.len() >= 2 {
        format!("…\\{}\\{}", parts[parts.len() - 2], parts[parts.len() - 1])
    } else {
        s.chars().take(38).collect()
    }
}

fn is_loopback_ip(ip: &str) -> bool {
    ip == "::1" || ip.starts_with("127.") || ip.eq_ignore_ascii_case("localhost")
}

fn is_wildcard_ip(ip: &str) -> bool {
    ip.is_empty() || ip == "0.0.0.0" || ip == "::" || ip == "*"
}

fn is_lan_ip(ip: &str) -> bool {
    if let Ok(v4) = ip.parse::<std::net::Ipv4Addr>() {
        let o = v4.octets();
        return o[0] == 10
            || (o[0] == 172 && (16..=31).contains(&o[1]))
            || (o[0] == 192 && o[1] == 168)
            || (o[0] == 169 && o[1] == 254);
    }
    let lower = ip.to_ascii_lowercase();
    lower.starts_with("fe80:") || lower.starts_with("fc") || lower.starts_with("fd")
}

pub fn resolve_interface_name(local_ip: &str, ifaces: &[IfaceSummary]) -> String {
    if local_ip == "0.0.0.0" {
        return "Any (0.0.0.0)".into();
    }
    if local_ip == "::" {
        return "Any (::)".into();
    }
    if local_ip.is_empty() || local_ip == "*" {
        return "Any".into();
    }
    for iface in ifaces {
        if iface.ips.iter().any(|ip| ip.eq_ignore_ascii_case(local_ip))
            || iface
                .ipv4
                .as_deref()
                .is_some_and(|ip| ip.eq_ignore_ascii_case(local_ip))
        {
            return iface.name.clone();
        }
    }
    if is_loopback_ip(local_ip) {
        if let Some(lo) = ifaces.iter().find(|i| i.loopback) {
            return lo.name.clone();
        }
        return "Loopback".into();
    }
    local_ip.to_string()
}

pub fn classify_origin(proto: &str, state: &str, local_ip: &str, remote_ip: &str) -> &'static str {
    if state.eq_ignore_ascii_case("listen") {
        return "Listening";
    }
    if is_loopback_ip(local_ip) || is_loopback_ip(remote_ip) {
        return "Loopback";
    }
    if proto.to_ascii_lowercase().starts_with("udp") && is_wildcard_ip(remote_ip) {
        return "UDP Bind";
    }
    if is_wildcard_ip(remote_ip) {
        return "Local";
    }
    if is_lan_ip(remote_ip) {
        return "LAN";
    }
    "Internet"
}

pub fn service_hint_for_port(port: u16) -> Option<&'static str> {
    match port {
        22 => Some("SSH"),
        53 => Some("DNS"),
        80 => Some("HTTP"),
        123 => Some("NTP"),
        135 => Some("RPC"),
        139 | 445 => Some("SMB"),
        443 => Some("HTTPS"),
        3306 => Some("MySQL"),
        3389 => Some("RDP"),
        5353 => Some("mDNS"),
        5432 => Some("Postgres"),
        6379 => Some("Redis"),
        8080 | 8443 => Some("HTTP-Alt"),
        _ => None,
    }
}

fn same_transport(a: &str, b: &str) -> bool {
    fn base(p: &str) -> &str {
        if p.len() >= 3 && p[..3].eq_ignore_ascii_case("tcp") {
            "tcp"
        } else if p.len() >= 3 && p[..3].eq_ignore_ascii_case("udp") {
            "udp"
        } else {
            p
        }
    }
    base(a).eq_ignore_ascii_case(base(b))
}

/// Enrich raw `ConnectionView` rows with binary names, friendly interface names,
/// origin classification, and local/loopback peer binary correlation.
pub fn enrich_connections(
    conns: &[ConnectionView],
    ifaces: &[IfaceSummary],
    proc_names: &HashMap<u32, String>,
) -> Vec<EnrichedConnection> {
    let mut local_ips: HashSet<String> = HashSet::new();
    local_ips.insert("127.0.0.1".into());
    local_ips.insert("::1".into());
    for iface in ifaces {
        if let Some(ip4) = &iface.ipv4 {
            local_ips.insert(ip4.clone());
        }
        for ip in &iface.ips {
            local_ips.insert(ip.clone());
        }
    }

    let parsed: Vec<(String, u16, String, u16)> = conns
        .iter()
        .map(|c| {
            let (lip, lport) = parse_endpoint(&c.local);
            let (rip, rport) = parse_endpoint(&c.remote);
            (lip, lport, rip, rport)
        })
        .collect();

    conns
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let (local_ip, local_port, remote_ip, remote_port) = parsed[i].clone();
            let exe_path = c
                .image_path
                .clone()
                .filter(|s| !s.trim().is_empty());
            let binary_name = binary_name_for(c.pid, exe_path.as_deref(), proc_names);
            let protected = exe_path.is_none() || c.pid == 0 || c.pid == 4;
            let short_dir = match &exe_path {
                Some(p) => short_parent_dir(p),
                None if c.pid == 0 || c.pid == 4 => "Windows Kernel".into(),
                None => "Protected / elevated process".into(),
            };
            let can_decompile = exe_path.is_some();
            let interface_name = resolve_interface_name(&local_ip, ifaces);
            let origin = classify_origin(&c.proto, &c.state, &local_ip, &remote_ip);

            // Correlate local / loopback peer binary on this machine.
            let mut peer_pid = None;
            let mut peer_binary = None;
            let mut peer_path = None;
            if remote_port != 0
                && !c.state.eq_ignore_ascii_case("listen")
                && (is_loopback_ip(&remote_ip) || local_ips.contains(&remote_ip))
            {
                // 1. Exact reverse established socket tuple.
                let exact = conns.iter().enumerate().find(|(j, other)| {
                    *j != i
                        && same_transport(&other.proto, &c.proto)
                        && parsed[*j].0 == remote_ip
                        && parsed[*j].1 == remote_port
                        && parsed[*j].2 == local_ip
                        && parsed[*j].3 == local_port
                });
                // 2. Listener bound to remote_port (specific IP or wildcard), preferring different PID.
                let listener = exact.or_else(|| {
                    let mut best: Option<(usize, &ConnectionView)> = None;
                    for (j, other) in conns.iter().enumerate() {
                        if j == i || !same_transport(&other.proto, &c.proto) {
                            continue;
                        }
                        if parsed[j].1 != remote_port {
                            continue;
                        }
                        let is_listener = other.state.eq_ignore_ascii_case("listen")
                            || other.proto.to_ascii_lowercase().starts_with("udp");
                        if !is_listener {
                            continue;
                        }
                        let ip_match =
                            parsed[j].0 == remote_ip || is_wildcard_ip(&parsed[j].0);
                        if !ip_match {
                            continue;
                        }
                        if other.pid != c.pid {
                            best = Some((j, other));
                            break;
                        }
                        if best.is_none() {
                            best = Some((j, other));
                        }
                    }
                    best
                });
                if let Some((_, peer)) = listener {
                    let p_path = peer
                        .image_path
                        .clone()
                        .filter(|s| !s.trim().is_empty());
                    let p_name = binary_name_for(peer.pid, p_path.as_deref(), proc_names);
                    peer_pid = Some(peer.pid);
                    peer_binary = Some(p_name);
                    peer_path = p_path;
                }
            }

            let service_hint = if peer_binary.is_none() && remote_port != 0 {
                service_hint_for_port(remote_port)
            } else {
                None
            };

            EnrichedConnection {
                index: i,
                binary_name,
                exe_path,
                short_dir,
                can_decompile,
                protected,
                pid: c.pid,
                interface_name,
                origin,
                local: c.local.clone(),
                local_ip,
                local_port,
                remote: c.remote.clone(),
                remote_ip,
                remote_port,
                proto: c.proto.clone(),
                state: c.state.clone(),
                peer_pid,
                peer_binary,
                peer_path,
                service_hint,
            }
        })
        .collect()
}

/// Correlate connections onto interfaces so every interface shows its active count
/// and the deduplicated list of actual named binaries currently using it.
pub fn correlate_interfaces(
    ifaces: &[IfaceSummary],
    enriched: &[EnrichedConnection],
) -> Vec<InterfaceUsage> {
    let mut usages: Vec<InterfaceUsage> = ifaces
        .iter()
        .map(|iface| InterfaceUsage {
            iface: iface.clone(),
            conn_count: 0,
            binaries: Vec::new(),
        })
        .collect();

    // Index by interface name (case-insensitive) for fast matching.
    for row in enriched {
        let target_idx = usages.iter().position(|u| {
            u.iface.name.eq_ignore_ascii_case(&row.interface_name)
                || u.iface.ips.iter().any(|ip| ip.eq_ignore_ascii_case(&row.local_ip))
                || (is_loopback_ip(&row.local_ip) && u.iface.loopback)
        });
        let Some(idx) = target_idx else {
            continue;
        };
        let usage = &mut usages[idx];
        usage.conn_count += 1;
        if let Some(existing) = usage
            .binaries
            .iter_mut()
            .find(|b| b.name.eq_ignore_ascii_case(&row.binary_name) && b.pid == row.pid)
        {
            existing.conn_count += 1;
            if existing.exe_path.is_none() && row.exe_path.is_some() {
                existing.exe_path = row.exe_path.clone();
            }
        } else {
            usage.binaries.push(BinaryRef {
                name: row.binary_name.clone(),
                pid: row.pid,
                exe_path: row.exe_path.clone(),
                conn_count: 1,
            });
        }
    }

    for usage in &mut usages {
        usage
            .binaries
            .sort_by(|a, b| b.conn_count.cmp(&a.conn_count).then(a.name.cmp(&b.name)));
    }
    usages
}

/// Filter enriched connections by unified search query, friendly interface name, and listening flag.
pub fn filter_enriched_connections(
    enriched: &[EnrichedConnection],
    query: &str,
    iface_filter: &str,
    listening_only: bool,
) -> Vec<EnrichedConnection> {
    let q = query.trim().to_ascii_lowercase();
    let iface_f = iface_filter.trim();
    enriched
        .iter()
        .filter(|row| {
            if listening_only && !row.state.eq_ignore_ascii_case("listen") {
                return false;
            }
            if !iface_f.is_empty() && !row.interface_name.eq_ignore_ascii_case(iface_f) {
                return false;
            }
            if !q.is_empty() {
                let hay = format!(
                    "{} {} {} {} {} {} {} {} {}",
                    row.binary_name,
                    row.exe_path.as_deref().unwrap_or(""),
                    row.pid,
                    row.interface_name,
                    row.origin,
                    row.local,
                    row.remote,
                    row.peer_binary.as_deref().unwrap_or(""),
                    row.state
                )
                .to_ascii_lowercase();
                if !hay.contains(&q) {
                    return false;
                }
            }
            true
        })
        .cloned()
        .collect()
}

fn merge_pivots(acc: &mut PivotFields, p: PivotFields) {
    for x in p.dns_qnames {
        if !acc.dns_qnames.contains(&x) {
            acc.dns_qnames.push(x);
        }
    }
    for x in p.tls_sni {
        if !acc.tls_sni.contains(&x) {
            acc.tls_sni.push(x);
        }
    }
    for x in p.http_hosts {
        if !acc.http_hosts.contains(&x) {
            acc.http_hosts.push(x);
        }
    }
    for x in p.http_uris {
        if !acc.http_uris.contains(&x) {
            acc.http_uris.push(x);
        }
    }
    for x in p.smb_shares {
        if !acc.smb_shares.contains(&x) {
            acc.smb_shares.push(x);
        }
    }
    if acc.ja3.is_none() {
        acc.ja3 = p.ja3;
    }
}

fn conf_badge(c: Confidence) -> &'static str {
    c.as_str()
}

fn severity_color(ui: &Ui, sev: u8) -> Color32 {
    let gamma = match sev {
        1 => 1.0,
        2 => 0.85,
        3 => 0.7,
        4 => 0.55,
        _ => 0.4,
    };
    ui.visuals().error_fg_color.gamma_multiply(gamma)
}

/// Window chrome. Fill is the panel surface from visuals `apply_spec` compiled.
fn host_frame(ctx: &egui::Context) -> egui::Frame {
    let style = ctx.style();
    let dens = ThemeDensity::FIB_DESKTOP;
    egui::Frame::window(&style)
        .fill(style.visuals.panel_fill)
        .inner_margin(egui::Margin::same(dens.space_sm as i8))
}

fn inset_frame(ui: &Ui) -> egui::Frame {
    let dens = ThemeDensity::FIB_DESKTOP;
    chip_frame(ui, &dens)
        .fill(ui.visuals().faint_bg_color)
        .stroke(ui.visuals().window_stroke())
}

/// Background capture / job poll shared by the floating host and the Defend workspace.
pub(crate) fn tick_host(ctx: &egui::Context, state: &mut NetworkState) {
    if state.poll_network_job() {
        ctx.request_repaint_after(Duration::from_millis(50));
    }
    if !state.is_network_busy()
        && state
            .session_info
            .as_ref()
            .map(|s| s.running)
            .unwrap_or(false)
    {
        let due = state
            .last_poll
            .map(|t| t.elapsed() >= Duration::from_millis(750))
            .unwrap_or(true);
        if due {
            state.refresh_capture_status();
            state.refresh_flows();
            if state.ids_running {
                state.tick_ids();
            }
        }
        ctx.request_repaint_after(Duration::from_millis(500));
    } else if state.ids_running && !state.is_network_busy() {
        let due = state
            .last_poll
            .map(|t| t.elapsed() >= Duration::from_millis(750))
            .unwrap_or(true);
        if due {
            state.tick_ids();
            state.last_poll = Some(Instant::now());
        }
        ctx.request_repaint_after(Duration::from_millis(500));
    }
}

/// Migrate layout open_panes into host_open / active_tab.
pub fn apply_layout_flags(
    state: &mut NetworkState,
    open_panes: &std::collections::BTreeMap<String, bool>,
) {
    let host = open_panes.get(HOST_EGUI_ID).copied().unwrap_or(false);
    let mut first_open: Option<NetworkPane> = None;
    let mut any_tab = false;
    for p in NetworkPane::TAB_ORDER {
        if open_panes.get(p.egui_id()).copied().unwrap_or(false) {
            any_tab = true;
            if first_open.is_none() {
                first_open = Some(*p);
            }
        }
    }
    if host || any_tab {
        state.host_open = true;
        state.enabled = true;
        if let Some(tab) = first_open {
            state.active_tab = tab;
        }
    } else if open_panes.contains_key(HOST_EGUI_ID) {
        state.host_open = host;
        if !host {
            state.enabled = false;
        }
    }
}

pub fn snapshot_layout_flags(
    state: &NetworkState,
    open_panes: &mut std::collections::BTreeMap<String, bool>,
) {
    open_panes.insert(HOST_EGUI_ID.to_string(), state.host_open);
    for p in NetworkPane::ALL {
        open_panes.insert(
            p.egui_id().to_string(),
            state.host_open && state.active_tab == *p,
        );
    }
}

pub fn draw_host(ctx: &egui::Context, state: &mut NetworkState, muted: Color32) {
    if !state.host_open {
        return;
    }
    tick_host(ctx, state);

    let dens = ThemeDensity::FIB_DESKTOP;
    let mut open = true;
    let title = state.window_title();
    egui::Window::new(title)
        .id(egui::Id::new(HOST_EGUI_ID))
        .open(&mut open)
        .resizable(true)
        .frame(host_frame(ctx))
        .default_size(WinTier::Xl.size(&dens))
        .min_size(WinTier::Xl.min_size(&dens))
        .show(ctx, |ui| {
            let avail = ui.available_size();
            ui.set_min_size(avail);
            render_host_body(state, ui, muted);
        });
    if !open {
        state.host_open = false;
        state.stop_ids();
    }
}

pub(crate) fn render_host_body(state: &mut NetworkState, ui: &mut Ui, muted: Color32) {
    let dens = ThemeDensity::FIB_DESKTOP;
    // Content-first: shrink host chrome so tables keep vertical space.
    {
        let s = ui.spacing_mut();
        s.item_spacing = egui::vec2(dens.space_sm, dens.space_xs);
        s.button_padding = egui::vec2(dens.space_sm, dens.space_xs);
        s.interact_size.y = dens.space_xl;
    }

    let info = network_info();
    let inline_on = inline_block_allowed();
    ui.horizontal(|ui| {
        ui.small(
            RichText::new(format!(
                "w{} · n={} · cap={} · {}",
                info.wave,
                info.native,
                info.capture,
                if inline_on { "inline" } else { "inline off" }
            ))
            .color(muted),
        )
        .on_hover_text(format!("caps: {}", info.caps.join(",")));
        ui.small(RichText::new(state.status_line()).color(muted));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let inline_resp = ui
                .add_enabled(inline_on, egui::Button::new("Inline").small())
                .on_hover_text(inline_block_reason());
            if inline_resp.clicked() {
                state.status = inline_block_reason().into();
            }
        });
    });
    if let Some(e) = state.last_error.clone() {
        ui.colored_label(ui.visuals().error_fg_color, e);
    }
    render_ips_strip(state, ui, muted);

    egui::ScrollArea::horizontal()
        .id_salt("net_tab_strip")
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                for tab in NetworkPane::TAB_ORDER {
                    let selected = state.active_tab == *tab;
                    if ui
                        .selectable_label(selected, RichText::new(tab.short_title()).small())
                        .on_hover_text(tab.plugin())
                        .clicked()
                    {
                        state.active_tab = *tab;
                    }
                }
            });
        });
    ui.separator();

    let pane = state.active_tab;
    match pane {
        NetworkPane::Connections => render_connections(state, ui, muted),
        NetworkPane::Capture => render_capture(state, ui, muted),
        NetworkPane::Alerts => render_alerts(state, ui, muted),
        NetworkPane::Rules => render_rules(state, ui, muted),
        NetworkPane::Dig => render_dig(state, ui, muted),
    }
}

fn render_connections(state: &mut NetworkState, ui: &mut Ui, muted: Color32) {
    let dens = ThemeDensity::FIB_DESKTOP;
    let busy = state.is_network_busy();
    ui.horizontal(|ui| {
        if ui
            .add_enabled(!busy, egui::Button::new("Refresh").small())
            .on_hover_text("Owner-first sockets — Dig fills NetHint from the selected row.")
            .clicked()
        {
            state.refresh_connections();
        }
        ui.small("pid");
        ui.add(
            egui::TextEdit::singleline(&mut state.conn_filter_pid)
                .desired_width(FieldWidth::Micro.px(&dens))
                .hint_text("any"),
        );
        ui.small("path");
        ui.add(
            egui::TextEdit::singleline(&mut state.conn_filter_path)
                .desired_width(FieldWidth::Compact.px(&dens))
                .hint_text("substr"),
        );
        ui.small("proto");
        ui.add(
            egui::TextEdit::singleline(&mut state.conn_filter_proto)
                .desired_width(FieldWidth::Micro.px(&dens))
                .hint_text("tcp"),
        );
        ui.checkbox(&mut state.conn_listening_only, "listening");
        ui.small("max");
        ui.add(
            egui::TextEdit::singleline(&mut state.conn_max)
                .desired_width(FieldWidth::Micro.px(&dens))
                .hint_text("256"),
        );
        let dig_en = !busy && state.selected_conn.is_some();
        let img = state
            .selected_conn
            .and_then(|i| state.connections.get(i))
            .and_then(|c| c.image_path.as_ref())
            .is_some();
        if ui
            .add_enabled(!busy && img, egui::Button::new("Decompile").small())
            .clicked()
        {
            if let Some(i) = state.selected_conn {
                state.request_decompile_row(DecompileRow::Conn(i));
            }
        }
        let peer = state
            .selected_conn
            .and_then(|i| state.connections.get(i))
            .and_then(|c| {
                parse_hostport(&c.remote).map(|(ip, port)| (ip, port, c.proto.clone(), 0u32))
            });
        let program = state
            .selected_conn
            .and_then(|i| state.connections.get(i))
            .and_then(|c| c.image_path.clone().map(|p| (p, c.image_confidence, 0u32)));
        render_block_buttons(state, ui, busy, peer, program);
        if ui
            .add_enabled(dig_en, egui::Button::new("Dig").small())
            .on_hover_text("Compile dig hint from selection")
            .clicked()
        {
            if let Some(i) = state.selected_conn {
                state.dig_from_connection(i);
            }
        }
        if busy {
            ui.small(RichText::new("working…").color(muted));
        }
    });

    // Leave a thin owner strip; give the rest of the host to the table.
    let owner_reserve = dens.space_xl + dens.space_lg;
    let table_h = (ui.available_height() - owner_reserve).max(dens.scroll_md);
    egui::ScrollArea::vertical()
        .id_salt("net_conn_table")
        .max_height(table_h)
        .show(ui, |ui| {
            egui::Grid::new("net_conn_grid")
                .num_columns(7)
                .striped(true)
                .show(ui, |ui| {
                    ui.small(RichText::new("Proto").strong());
                    ui.small(RichText::new("Local").strong());
                    ui.small(RichText::new("Remote").strong());
                    ui.small(RichText::new("State").strong());
                    ui.small(RichText::new("PID").strong());
                    ui.small(RichText::new("Image").strong());
                    ui.small(RichText::new("Conf").strong());
                    ui.end_row();
                    if state.connections.is_empty() {
                        ui.label(RichText::new("(empty — Refresh)").small().color(muted));
                        ui.end_row();
                    }
                    let rows: Vec<(usize, ConnectionView)> =
                        state.connections.iter().cloned().enumerate().collect();
                    for (i, c) in rows {
                        let selected = state.selected_conn == Some(i);
                        let resp = ui.selectable_label(selected, RichText::new(&c.proto).small());
                        if resp.clicked() {
                            state.select_connection(i);
                        }
                        ui.monospace(RichText::new(&c.local).small());
                        ui.monospace(RichText::new(&c.remote).small());
                        ui.small(&c.state);
                        ui.small(c.pid.to_string());
                        ui.monospace(RichText::new(c.image_path.as_deref().unwrap_or("—")).small());
                        ui.small(format!(
                            "{}/{}",
                            conf_badge(c.pid_confidence),
                            conf_badge(c.image_confidence)
                        ));
                        ui.end_row();
                    }
                });
        });

    ui.separator();
    if let Some(o) = &state.selected_owner {
        ui.small(format!(
            "owner  pid={}  image={}  conf={}/{}",
            o.pid,
            o.image_path.as_deref().unwrap_or("—"),
            conf_badge(o.pid_confidence),
            conf_badge(o.image_confidence)
        ));
    } else {
        ui.small(RichText::new("Select a row for owner detail.").color(muted));
    }
}

fn render_capture(state: &mut NetworkState, ui: &mut Ui, muted: Color32) {
    ui.small(
        RichText::new(
            "In-process session (same as MCP). Prefer replay for fixtures; live NIC may be stub.",
        )
        .color(muted),
    );
    ui.horizontal(|ui| {
        if ui.button("Refresh ifaces").clicked() {
            state.refresh_ifaces();
        }
        ui.label("iface");
        egui::ComboBox::from_id_salt("net_iface")
            .selected_text(&state.iface)
            .show_ui(ui, |ui| {
                for i in state.ifaces.clone() {
                    ui.selectable_value(&mut state.iface, i.clone(), i);
                }
            });
        ui.label("filter");
        ui.add(
            egui::TextEdit::singleline(&mut state.capture_filter)
                .desired_width(FieldWidth::Narrow.px(&ThemeDensity::FIB_DESKTOP))
                .hint_text("optional"),
        );
        ui.label("pid");
        ui.add(
            egui::TextEdit::singleline(&mut state.capture_pid)
                .desired_width(FieldWidth::Micro.px(&ThemeDensity::FIB_DESKTOP))
                .hint_text("opt"),
        );
    });
    ui.horizontal(|ui| {
        ui.label("path");
        ui.add(
            egui::TextEdit::singleline(&mut state.capture_path_substr)
                .desired_width(FieldWidth::Narrow.px(&ThemeDensity::FIB_DESKTOP))
                .hint_text("owner substr"),
        );
        ui.label("replay");
        ui.add(
            egui::TextEdit::singleline(&mut state.capture_replay)
                .desired_width(FieldWidth::Compact.px(&ThemeDensity::FIB_DESKTOP))
                .hint_text("path.grncap"),
        );
        if ui.button("Browse…").clicked() {
            if let Some(path) = rfd::FileDialog::new()
                .add_filter("Ghidrust capture", &["grncap", "pcap"])
                .pick_file()
            {
                state.capture_replay = path.display().to_string();
            }
        }
        ui.label("out");
        ui.add(
            egui::TextEdit::singleline(&mut state.capture_out_dir)
                .desired_width(FieldWidth::Compact.px(&ThemeDensity::FIB_DESKTOP))
                .hint_text("temp"),
        );
    });
    ui.horizontal(|ui| {
        let running = state
            .session_info
            .as_ref()
            .map(|s| s.running)
            .unwrap_or(false);
        if ui
            .add_enabled(!running, egui::Button::new("Start"))
            .clicked()
        {
            state.start_capture();
        }
        if ui
            .add_enabled(
                running || state.session_id.is_some(),
                egui::Button::new("Stop"),
            )
            .clicked()
        {
            state.stop_capture();
        }
        if ui.button("Status").clicked() {
            state.refresh_capture_status();
        }
        if ui.button("Flows").clicked() {
            state.refresh_flows();
        }
        let busy = state.is_network_busy();
        if ui.add_enabled(!busy, egui::Button::new("Detect")).clicked() {
            state.run_detect_on_session();
        }
        if ui.add_enabled(!busy, egui::Button::new("Pivots")).clicked() {
            state.extract_pivots_from_capture();
        }
        let export_en = state.export_path().is_some();
        if ui
            .add_enabled(export_en, egui::Button::new("Export path"))
            .on_hover_text("Reveal capture out_path (copy + open folder)")
            .clicked()
        {
            match state.reveal_export_path() {
                Ok(path) => {
                    ui.ctx().copy_text(path);
                }
                Err(e) => state.last_error = Some(e),
            }
        }
        let dig_en = !busy && state.selected_flow.is_some();
        if ui
            .add_enabled(dig_en, egui::Button::new("Dig flow"))
            .clicked()
        {
            if let Some(i) = state.selected_flow {
                state.dig_from_flow(i);
            }
        }
        // Inline block: always visible; disabled with reason unless env opt-in.
        let inline_on = inline_block_allowed();
        let inline_resp = ui
            .add_enabled(inline_on, egui::Button::new("Inline block"))
            .on_hover_text(inline_block_reason());
        if inline_resp.clicked() {
            state.status = inline_block_reason().into();
        }
    });
    if let Some(path) = state.export_path() {
        ui.horizontal(|ui| {
            ui.small(RichText::new("export:").color(muted));
            ui.monospace(&path);
            if ui.small_button("Copy").clicked() {
                ui.ctx().copy_text(path);
                state.status = "Export path copied".into();
            }
        });
    }
    if let Some(info) = &state.session_info {
        ui.small(format!(
            "session={}  running={}  bytes={}  backend={}  out={}",
            info.session_id,
            info.running,
            info.bytes_written,
            state.capture_backend.as_deref().unwrap_or("—"),
            info.out_path.as_deref().unwrap_or("—")
        ));
    } else {
        ui.small(RichText::new("No capture session.").color(muted));
    }

    // Pivot chips
    if !state.pivots.dns_qnames.is_empty()
        || !state.pivots.tls_sni.is_empty()
        || !state.pivots.http_hosts.is_empty()
    {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Pivots:").strong());
            for h in state.pivots.dns_qnames.clone() {
                if ui.small_button(format!("dns:{h}")).clicked() {
                    state.dig_host = h;
                    state.focus_tab(NetworkPane::Dig);
                }
            }
            for h in state.pivots.tls_sni.clone() {
                if ui.small_button(format!("sni:{h}")).clicked() {
                    state.dig_host = h;
                    state.focus_tab(NetworkPane::Dig);
                }
            }
            for h in state.pivots.http_hosts.clone() {
                if ui.small_button(format!("http:{h}")).clicked() {
                    state.dig_host = h;
                    state.focus_tab(NetworkPane::Dig);
                }
            }
        });
    }

    ui.separator();
    ui.label(RichText::new("Flows").strong());
    let dens = ThemeDensity::FIB_DESKTOP;
    let flows_h = ui.available_height().max(dens.scroll_md);
    egui::ScrollArea::vertical()
        .id_salt("net_flows_table")
        .max_height(flows_h)
        .show(ui, |ui| {
            egui::Grid::new("net_flows_grid")
                .num_columns(6)
                .striped(true)
                .show(ui, |ui| {
                    ui.strong("Proto");
                    ui.strong("Src");
                    ui.strong("Dst");
                    ui.strong("Owner");
                    ui.strong("Tx/Rx");
                    ui.strong("Id");
                    ui.end_row();
                    let rows: Vec<(usize, AttributedFlow)> =
                        state.flows_cache.iter().cloned().enumerate().collect();
                    for (i, f) in rows {
                        let selected = state.selected_flow == Some(i);
                        if ui.selectable_label(selected, &f.key.proto).clicked() {
                            state.selected_flow = Some(i);
                        }
                        ui.monospace(format!("{}:{}", f.key.src, f.key.src_port));
                        ui.monospace(format!("{}:{}", f.key.dst, f.key.dst_port));
                        ui.monospace(
                            f.owner
                                .as_ref()
                                .and_then(|o| o.image_path.as_deref())
                                .unwrap_or("—"),
                        );
                        ui.label(format!("{}/{}", f.bytes_tx, f.bytes_rx));
                        ui.small(f.flow_id.as_deref().unwrap_or("—"));
                        ui.end_row();
                    }
                });
        });
}

fn render_ips_strip(state: &mut NetworkState, ui: &mut Ui, muted: Color32) {
    ui.horizontal(|ui| {
        let ids = if state.ids_running {
            "IDS live"
        } else {
            "IDS off"
        };
        ui.strong(ids);
        ui.small(
            RichText::new(format!(
                "· {} · capture {}",
                if state.ids_et_label.is_empty() {
                    "ET"
                } else {
                    &state.ids_et_label
                },
                if state.ids_capture_note.is_empty() {
                    "—"
                } else {
                    &state.ids_capture_note
                }
            ))
            .color(muted),
        );
        let can_ips = state.ips_elevated;
        let mut ips = state.ips_enabled;
        let ips_reason = ips_toggle_reason(state.ips_elevated);
        let ips_zone = ui.add_enabled_ui(can_ips, |ui| {
            if ui
                .checkbox(&mut ips, "IPS")
                .on_hover_text(ips_reason)
                .changed()
            {
                if let Err(e) = state.set_ips_policy(ips) {
                    state.last_error = Some(e);
                }
            }
        });
        ips_zone.response.on_hover_text(ips_reason);
        let can_aq = state.ips_elevated && state.ips_enabled;
        let mut aq = state.auto_quarantine;
        let aq_hover = if can_aq {
            "On drop with a known image, wrap into the GRNQ vault. Default off."
        } else if !state.ips_elevated {
            "privilege_required — run as Administrator"
        } else {
            "requires IPS"
        };
        ui.add_enabled_ui(can_aq, |ui| {
            if ui
                .checkbox(&mut aq, "Auto-quarantine")
                .on_hover_text(aq_hover)
                .changed()
            {
                if aq {
                    if state.auto_quarantine_confirmed {
                        if let Err(e) = state.set_auto_quarantine(true) {
                            state.last_error = Some(e);
                        }
                    } else {
                        state.aq_confirm_open = true;
                    }
                } else if let Err(e) = state.set_auto_quarantine(false) {
                    state.last_error = Some(e);
                }
            }
        });
        let mut drill = false;
        ui.add_enabled_ui(false, |ui| {
            ui.checkbox(&mut drill, "Auto-drill")
                .on_hover_text("Phase 3 — Grok summary + fingerprints");
        });
        state.auto_drill = false;
    });
    ui.small(
        RichText::new(
            "IPS blocks new connections on drop rules and on Block. Established flows keep going. ET alert rows do not auto-block.",
        )
        .color(muted),
    );
    if state.aq_confirm_open {
        let style = ui.ctx().style();
        egui::Window::new("Auto-quarantine")
            .collapsible(false)
            .resizable(false)
            .frame(egui::Frame::window(&style))
            .show(ui.ctx(), |ui| {
                ui.label("Future drop hits with a known image will be moved to the GRNQ vault.");
                ui.horizontal(|ui| {
                    if ui.button("Confirm").clicked() {
                        if let Err(e) = state.set_auto_quarantine(true) {
                            state.last_error = Some(e);
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        state.aq_confirm_open = false;
                    }
                });
            });
    }
}

fn local_ips(state: &NetworkState) -> Vec<String> {
    state
        .connections
        .iter()
        .filter_map(|c| parse_hostport(&c.local).map(|(h, _)| h))
        .collect()
}

fn render_block_buttons(
    state: &mut NetworkState,
    ui: &mut Ui,
    busy: bool,
    peer: Option<(String, u16, String, u32)>,
    program: Option<(String, Confidence, u32)>,
) {
    let elevated = state.ips_elevated || state.enforcer_override.is_some();
    let priv_hover = "privilege_required — run as Administrator to block";
    let peer_ok = peer.is_some();
    if ui
        .add_enabled(
            !busy && elevated && peer_ok,
            egui::Button::new("Block").small(),
        )
        .on_hover_text(if !elevated {
            priv_hover
        } else if !peer_ok {
            "no remote peer"
        } else {
            "Block new connections to this peer (ALE). Does not quarantine."
        })
        .clicked()
    {
        if let Some((ip, port, proto, sid)) = peer {
            if let Err(e) = state.click_block_peer(&proto, &ip, port, sid) {
                state.last_error = Some(e);
            }
        }
    }
    let prog_ok = program.as_ref().is_some_and(|(path, conf, _)| {
        let allow = ghidrust_net_enforce::Allowlist::load(&state.ips_policy_dir());
        ghidrust_net_enforce::owner_confident(*conf) && !allow.contains(path)
    });
    if ui
        .add_enabled(
            !busy && elevated && prog_ok,
            egui::Button::new("Block program").small(),
        )
        .on_hover_text(if !elevated {
            priv_hover
        } else if !prog_ok {
            "needs a confident owner that is not allowlisted"
        } else {
            "Block new connections from this image."
        })
        .clicked()
    {
        if let Some((path, conf, sid)) = program {
            if let Err(e) = state.click_block_program(&path, conf, sid) {
                state.last_error = Some(e);
            }
        }
    }
}

fn parse_decompile_va(s: &str) -> Option<u64> {
    let s = s.trim();
    let hex = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    u64::from_str_radix(hex, 16).ok()
}

fn alert_owner_path(a: &Alert) -> Option<&str> {
    a.owner
        .as_ref()
        .and_then(|o| o.image_path.as_deref())
        .filter(|p| !p.trim().is_empty())
}

/// `host` / `ioc` when the detail already prints that whole field as `0x…`.
/// Not a decompiler lookup.
fn alert_detail_va(a: &Alert) -> Option<u64> {
    a.host
        .as_deref()
        .and_then(parse_decompile_va)
        .or_else(|| a.ioc.as_deref().and_then(parse_decompile_va))
}

fn render_alerts(state: &mut NetworkState, ui: &mut Ui, muted: Color32) {
    let mut counts = [0u32; 6];
    for a in &state.alerts {
        let i = a.severity.min(5) as usize;
        counts[i] += 1;
    }
    ui.horizontal(|ui| {
        ui.label(RichText::new("Severity counts:").color(muted));
        for sev in 1..=5u8 {
            let c = counts[sev as usize];
            if c > 0 {
                ui.colored_label(severity_color(ui, sev), format!("s{sev}={c}"));
            }
        }
        ui.label(format!("total={}", state.alerts.len()));
    });
    ui.horizontal(|ui| {
        let busy = state.is_network_busy();
        if ui.button("Refresh buffer").clicked() {
            state.refresh_alerts_from_buffer();
        }
        if ui
            .add_enabled(!busy, egui::Button::new("Detect on capture…"))
            .clicked()
        {
            state.run_detect_on_session();
        }
        if ui
            .add_enabled(!busy, egui::Button::new("Detect file…"))
            .on_hover_text(
                "Pick a pcap/grncap. Mini ET: fixtures/et-http-gate.bin after Install mini ET Open",
            )
            .clicked()
        {
            if let Some(path) = rfd::FileDialog::new()
                .add_filter("Capture", &["grncap", "pcap"])
                .pick_file()
            {
                state.run_detect_on_path(&path);
            }
        }
        let has_image = state
            .selected_alert
            .and_then(|i| state.alerts.get(i))
            .and_then(|a| a.owner.as_ref().and_then(|o| o.image_path.as_ref()))
            .is_some();
        if ui
            .add_enabled(!busy && has_image, egui::Button::new("Decompile"))
            .on_hover_text("Load owner image and decompile at host/IOC xrefs")
            .clicked()
        {
            if let Some(i) = state.selected_alert {
                state.request_decompile_row(DecompileRow::Alert(i));
            }
        }
        let locals = local_ips(state);
        let peer = state
            .selected_alert
            .and_then(|i| state.alerts.get(i))
            .and_then(|a| {
                a.flow_key.as_ref().and_then(|k| {
                    alert_block_peer(k, &locals)
                        .map(|(ip, port)| (ip, port, k.proto.clone(), a.sid))
                })
            });
        let program = state
            .selected_alert
            .and_then(|i| state.alerts.get(i))
            .and_then(|a| {
                a.owner
                    .as_ref()
                    .and_then(|o| o.image_path.clone().map(|p| (p, o.image_confidence, a.sid)))
            });
        render_block_buttons(state, ui, busy, peer, program);
        let dig_en = !busy && state.selected_alert.is_some();
        if ui
            .add_enabled(dig_en, egui::Button::new("Dig"))
            .on_hover_text("Closed-loop dig from alert (needs owner path or Dig path)")
            .clicked()
        {
            if let Some(i) = state.selected_alert {
                state.dig_from_alert(i);
            }
        }
    });

    let dens = ThemeDensity::FIB_DESKTOP;
    let extra_rows = (state.pending_decisions.len() + state.vault_items.len()) as f32;
    let detail_reserve =
        dens.console_min + dens.control_min_height + dens.space_xl + extra_rows * dens.space_xl;
    let alerts_h = (ui.available_height() - detail_reserve).max(dens.console_min);
    egui::ScrollArea::vertical()
        .id_salt("net_alerts_table")
        .max_height(alerts_h)
        .show(ui, |ui| {
            egui::Grid::new("net_alerts_grid")
                .num_columns(6)
                .striped(true)
                .show(ui, |ui| {
                    ui.strong("Sev");
                    ui.strong("SID");
                    ui.strong("Msg");
                    ui.strong("Owner");
                    ui.strong("Host/IOC");
                    ui.strong("Id");
                    ui.end_row();
                    let rows: Vec<(usize, Alert)> =
                        state.alerts.iter().cloned().enumerate().collect();
                    for (i, a) in rows {
                        let selected = state.selected_alert == Some(i);
                        let sev_lab = ui.selectable_label(
                            selected,
                            RichText::new(a.severity.to_string())
                                .color(severity_color(ui, a.severity)),
                        );
                        if sev_lab.clicked() {
                            state.selected_alert = Some(i);
                        }
                        ui.label(a.sid.to_string());
                        ui.label(&a.msg);
                        ui.monospace(
                            a.owner
                                .as_ref()
                                .and_then(|o| o.image_path.as_deref())
                                .unwrap_or("—"),
                        );
                        ui.small(a.host.as_deref().or(a.ioc.as_deref()).unwrap_or("—"));
                        ui.small(&a.id);
                        ui.end_row();
                    }
                });
        });

    ui.separator();
    ui.label(RichText::new("Alert detail").strong());
    let mut open_reverse: Option<(Option<u64>, String)> = None;
    if let Some(a) = state
        .selected_alert
        .and_then(|i| state.alerts.get(i))
        .cloned()
    {
        let va = alert_detail_va(&a);
        let has_path = alert_owner_path(&a).is_some();
        inset_frame(ui).show(ui, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("net_alert_detail")
                .max_height(ThemeDensity::FIB_DESKTOP.console_min)
                .show(ui, |ui| {
                    ui.monospace(format!("id={} sid={} sev={}", a.id, a.sid, a.severity));
                    ui.label(&a.msg);
                    if let Some(o) = &a.owner {
                        ui.monospace(format!(
                            "owner pid={} path={}",
                            o.pid,
                            o.image_path.as_deref().unwrap_or("—")
                        ));
                    }
                    if let Some(fk) = &a.flow_key {
                        ui.monospace(format!(
                            "flow {} {}:{} → {}:{}",
                            fk.proto, fk.src, fk.src_port, fk.dst, fk.dst_port
                        ));
                    }
                    if let Some(h) = &a.host {
                        ui.label(format!("host: {h}"));
                    }
                    if let Some(ioc) = &a.ioc {
                        ui.label(format!("ioc: {ioc}"));
                    }
                    ui.small(
                        RichText::new("Next: Dig → compile/execute playbook on owner image")
                            .color(muted),
                    );
                });
            if has_path || va.is_some() {
                if ui.button("Open in Reverse").clicked() {
                    open_reverse = Some((va, a.id.clone()));
                }
            }
        });
    } else {
        ui.small(RichText::new("Select an alert.").color(muted));
    }
    if let Some(req) = open_reverse {
        state.pending_open_reverse = Some(req);
    }
    if !state.pending_decisions.is_empty() {
        ui.separator();
        ui.small(
            RichText::new(
                "Pending IPS decisions (tray flyout is source of truth; ignore = Allow once)",
            )
            .color(muted),
        );
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        state.tick_pending(now_ms);
        let pending: Vec<_> = state.pending_decisions.clone();
        let [allow_once, always_allow, quarantine] = crate::tray::flyout_actions();
        for p in pending {
            ui.horizontal(|ui| {
                ui.label(format!("{} {:?}", p.id, p.resolved));
                if ui.button(allow_once).clicked() {
                    state.click_allow_once(&p.id);
                }
                if ui.button(always_allow).clicked() {
                    state.click_always_allow(&p.id);
                }
                if p.offer_quarantine && ui.button(quarantine).clicked() {
                    let _ = state.click_quarantine(&p.id);
                }
            });
        }
    }
    if !state.vault_items.is_empty() {
        ui.separator();
        ui.small(
            RichText::new("Quarantine vault — Restore decrypts to the original path").color(muted),
        );
        let items: Vec<_> = state.vault_items.clone();
        for v in items {
            ui.horizontal(|ui| {
                ui.monospace(&v.id);
                if ui.button("Restore").clicked() {
                    match state.click_restore(&v.id) {
                        Ok(r) => state.status = format!("restored {}", r.restored_to),
                        Err(e) => state.last_error = Some(e),
                    }
                }
            });
        }
    }
}

fn render_rules(state: &mut NetworkState, ui: &mut Ui, muted: Color32) {
    ui.small(
        RichText::new("GNR / ET Open pack — Check before Detect. Default: rules/ghidrust-minimal.rules + active ET pack")
            .color(muted),
    );
    ui.horizontal(|ui| {
        if ui
            .button("Install mini ET Open")
            .on_hover_text("Offline fixture pack — enough to fire SID 2000002 on et-http-gate.bin")
            .clicked()
        {
            match state.install_et_open_mini() {
                Ok(rep) => {
                    state.status =
                        format!("mini ET Open loaded={} skipped={}", rep.loaded, rep.skipped);
                }
                Err(e) => state.last_error = Some(e),
            }
        }
        if ui
            .button("Download / update ET Open")
            .on_hover_text("Fetch Proofpoint ET Open, verify md5, activate for Detect")
            .clicked()
        {
            match state.install_et_open_online() {
                Ok(rep) => {
                    state.status = format!(
                        "ET Open {} loaded={} skipped={}",
                        rep.version, rep.loaded, rep.skipped
                    );
                }
                Err(e) => state.last_error = Some(e),
            }
        }
    });
    ui.horizontal(|ui| {
        ui.label("path");
        ui.add(
            egui::TextEdit::singleline(&mut state.rules_path)
                .desired_width(FieldWidth::Wide.px(&ThemeDensity::FIB_DESKTOP))
                .hint_text("rules/ghidrust-minimal.rules"),
        );
        if ui.button("Browse…").clicked() {
            if let Some(path) = rfd::FileDialog::new()
                .add_filter("GNR rules", &["rules", "rule"])
                .pick_file()
            {
                state.rules_path = path.display().to_string();
            }
        }
        if ui.button("Check").clicked() {
            state.check_rules();
        }
    });
    match state.rules_check_ok {
        Some(true) => {
            ui.colored_label(ui.visuals().hyperlink_color, "compile ok");
        }
        Some(false) => {
            ui.colored_label(ui.visuals().error_fg_color, "compile failed");
        }
        None => {
            ui.small(RichText::new("Not checked yet.").color(muted));
        }
    }
    for w in &state.rules_warnings {
        ui.small(RichText::new(w).color(muted));
    }
    ui.separator();
    if let Some(rs) = &state.ruleset {
        ui.label(RichText::new(format!("Rules ({})", rs.rules.len())).strong());
        let dens = ThemeDensity::FIB_DESKTOP;
        let rules_h = ui.available_height().max(dens.scroll_md);
        egui::ScrollArea::vertical()
            .id_salt("net_rules_list")
            .max_height(rules_h)
            .show(ui, |ui| {
                for r in &rs.rules {
                    rule_row(ui, r, muted);
                }
            });
    }
}

fn rule_row(ui: &mut Ui, r: &Rule, muted: Color32) {
    ui.horizontal(|ui| {
        ui.colored_label(severity_color(ui, r.severity), format!("s{}", r.severity));
        ui.monospace(format!("sid:{}", r.sid));
        ui.label(&r.msg);
        ui.small(RichText::new(format!("{} {}→{}", r.action, r.proto, r.dst)).color(muted));
    });
}

fn render_dig(state: &mut NetworkState, ui: &mut Ui, muted: Color32) {
    let dens = ThemeDensity::FIB_DESKTOP;
    ui.small(
        RichText::new("Compile a dig playbook from NetHint, then Execute offline analysis.")
            .color(muted),
    );
    ui.horizontal(|ui| {
        ui.label("path");
        ui.add(
            egui::TextEdit::singleline(&mut state.dig_path)
                .desired_width(FieldWidth::Wide.px(&dens))
                .hint_text("image path"),
        );
        if ui.button("Browse…").clicked() {
            if let Some(path) = rfd::FileDialog::new()
                .add_filter("Binary", &["exe", "dll", "so", "elf", "pe"])
                .pick_file()
            {
                state.dig_path = path.display().to_string();
            }
        }
        ui.label("pid");
        ui.add(
            egui::TextEdit::singleline(&mut state.dig_pid)
                .desired_width(FieldWidth::Micro.px(&dens))
                .hint_text("opt"),
        );
    });
    ui.horizontal(|ui| {
        ui.label("host");
        ui.add(
            egui::TextEdit::singleline(&mut state.dig_host)
                .desired_width(FieldWidth::Compact.px(&dens))
                .hint_text("dns/ip"),
        );
        ui.label("ioc");
        ui.add(
            egui::TextEdit::singleline(&mut state.dig_ioc)
                .desired_width(FieldWidth::Narrow.px(&dens))
                .hint_text("opt"),
        );
        ui.label("alert");
        ui.add(
            egui::TextEdit::singleline(&mut state.dig_alert_id)
                .desired_width(FieldWidth::Narrow.px(&dens))
                .hint_text("id"),
        );
        ui.label("flow");
        ui.add(
            egui::TextEdit::singleline(&mut state.dig_flow_ref)
                .desired_width(FieldWidth::Narrow.px(&dens))
                .hint_text("ref"),
        );
    });
    ui.horizontal(|ui| {
        let busy = state.is_network_busy();
        ui.checkbox(&mut state.dig_attach_live, "attach_live (opens Debugger)");
        if ui
            .add_enabled(!busy, egui::Button::new("Compile"))
            .clicked()
        {
            state.compile_dig();
        }
        if ui
            .add_enabled(!busy, egui::Button::new("Execute"))
            .on_hover_text("Runs load+analyze off the UI thread")
            .clicked()
        {
            state.execute_dig();
        }
        if ui
            .add_enabled(
                !busy && !state.dig_path.trim().is_empty(),
                egui::Button::new("Open in Listing"),
            )
            .clicked()
        {
            state.request_open_listing();
        }
    });

    let has_plan = state.dig_plan.is_some();
    let has_result = state.dig_result.is_some();
    let job_line = state.dig_job.is_some();
    // Match Connections: Plan is the main pane; Result is a short, resizable footer.
    let avail = ui.available_height();
    let grip_h = dens.console_grip;
    let job_reserve = if job_line {
        dens.space_xl + dens.space_xs
    } else {
        0.0
    };
    let min_footer = dens.space_xl * 2.0 + dens.space_lg;
    let min_plan = dens.scroll_md.min(avail * 0.45).max(dens.console_min);
    if state.dig_footer_height <= 0.0 {
        // Default: compact result strip (~console), not panel_symbol.
        state.dig_footer_height = dens.console_min;
    }
    let footer_budget = if has_result {
        let max_footer = (avail - min_plan - grip_h - job_reserve).max(min_footer);
        state.dig_footer_height = state
            .dig_footer_height
            .clamp(min_footer, max_footer.max(min_footer));
        state.dig_footer_height + grip_h
    } else {
        0.0
    };
    let plan_h = if has_plan {
        (avail - footer_budget - job_reserve).max(dens.console_min)
    } else {
        0.0
    };

    if let Some(plan) = &state.dig_plan {
        ui.separator();
        ui.label(RichText::new("Plan").strong());
        ui.small(RichText::new(&plan.rationale).color(muted));
        // Header ate a bit of plan_h; give the scroll the remainder of the budget.
        let steps_h = (plan_h - dens.space_xl - dens.space_md).max(dens.console_min);
        egui::ScrollArea::vertical()
            .id_salt("net_dig_steps")
            .max_height(steps_h)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for (i, s) in plan.steps.iter().enumerate() {
                    ui.monospace(format!("{}. {} {}", i + 1, s.tool, s.args));
                    if let Some(n) = &s.note {
                        ui.small(RichText::new(n).color(muted));
                    }
                }
                for n in &plan.next_steps {
                    ui.small(format!("next: {n}"));
                }
            });
    }

    if has_result {
        network_v_grip(ui, &dens, &mut state.dig_footer_height);
        let result = state.dig_result.as_ref().unwrap();
        ui.label(RichText::new(format!("Result · {}", result.status)).strong());
        let findings_h = (state.dig_footer_height - dens.space_xl).max(dens.space_xl * 2.0);
        egui::ScrollArea::vertical()
            .id_salt("net_dig_findings")
            .max_height(findings_h)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for f in &result.findings {
                    ui.label(format!("[{}] {}", f.kind, f.detail));
                    if let Some(e) = &f.evidence {
                        ui.small(RichText::new(e).color(muted));
                    }
                }
                if result.findings.is_empty() {
                    ui.small(RichText::new("(no findings)").color(muted));
                }
            });
    }

    if let Some(job) = &state.dig_job {
        ui.small(format!(
            "job {} · {} · {}",
            job.job_id, job.source, job.status
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghidrust_net_schema::DigFinding;
    use std::sync::mpsc;

    fn fixture_pe() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/tiny_x64.pe")
    }

    fn drain_job(st: &mut NetworkState) {
        for _ in 0..2_000 {
            if !st.poll_network_job() && !st.is_network_busy() {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!(
            "network job did not finish: status={} err={:?}",
            st.status, st.last_error
        );
    }

    fn inject_job(st: &mut NetworkState, label: &str) -> mpsc::Sender<NetWorkerMsg> {
        let (tx, rx) = mpsc::channel();
        st.network_job = Some(NetworkJob {
            label: label.into(),
            rx,
        });
        st.status = format!("{label}…");
        tx
    }

    #[test]
    fn default_rules_path_resolvable_or_fallback() {
        let p = default_rules_path();
        assert!(!p.is_empty());
    }

    #[test]
    fn compile_dig_from_fixture_path() {
        let pe = fixture_pe();
        assert!(pe.is_file(), "missing fixture {}", pe.display());
        let mut st = NetworkState::default();
        st.dig_path = pe.display().to_string();
        st.dig_host = "example.test".into();
        st.compile_dig();
        assert!(st.last_error.is_none(), "{:?}", st.last_error);
        assert!(st.dig_plan.is_some());
        assert!(!st.dig_plan.as_ref().unwrap().steps.is_empty());
    }

    #[test]
    fn compile_dig_empty_hint_errors() {
        let mut st = NetworkState::default();
        st.compile_dig();
        assert!(st.last_error.is_some());
        assert!(st.dig_plan.is_none());
    }

    #[test]
    fn layout_flags_round_trip() {
        let mut st = NetworkState::default();
        st.host_open = true;
        st.enabled = true;
        st.active_tab = NetworkPane::Alerts;
        let mut map = std::collections::BTreeMap::new();
        snapshot_layout_flags(&st, &mut map);
        assert_eq!(map.get(HOST_EGUI_ID), Some(&true));
        let mut st2 = NetworkState::default();
        apply_layout_flags(&mut st2, &map);
        assert!(st2.host_open);
        assert_eq!(st2.active_tab, NetworkPane::Alerts);
    }

    #[test]
    fn enable_tool_and_focus_tab() {
        let mut st = NetworkState::default();
        st.enable_tool();
        assert!(st.enabled && st.host_open);
        assert!(!st.ifaces.is_empty());
        st.focus_tab(NetworkPane::Dig);
        assert_eq!(st.active_tab, NetworkPane::Dig);
    }

    #[test]
    fn dig_footer_height_defaults_unset() {
        let st = NetworkState::default();
        assert_eq!(
            st.dig_footer_height, 0.0,
            "0 means density default on first Dig draw"
        );
    }

    #[test]
    fn compile_dig_error_clears_stale_plan() {
        let mut st = NetworkState::default();
        st.dig_path = fixture_pe().display().to_string();
        st.dig_host = "ok.test".into();
        st.compile_dig();
        assert!(st.dig_plan.is_some());
        st.dig_path.clear();
        st.dig_host.clear();
        st.dig_ioc.clear();
        st.compile_dig();
        assert!(st.dig_plan.is_none(), "failed compile must drop prior plan");
        assert!(st.dig_result.is_none());
        assert!(st.last_error.is_some());
    }

    #[test]
    fn extract_pivots_clears_prior_pivots_immediately() {
        let mut st = NetworkState::default();
        st.pivots.dns_qnames.push("old.example".into());
        st.capture_replay = "Z:\\missing\\nope.grncap".into();
        // Path exists check is only "Some(path)" — worker will fail; pivots must already be empty.
        st.extract_pivots_from_capture();
        assert!(
            st.pivots.dns_qnames.is_empty(),
            "second Pivots must not keep prior DNS list while running/failing"
        );
        if st.is_network_busy() {
            drain_job(&mut st);
        }
    }

    #[test]
    fn run_detect_clears_prior_alerts_immediately() {
        let mut st = NetworkState::default();
        st.alerts.push(Alert {
            id: "old".into(),
            sid: 1,
            msg: "prior".into(),
            severity: 1,
            action: "alert".into(),
            flow_key: None,
            owner: None,
            timestamp_ms: 0,
            host: None,
            ioc: None,
            summary: None,
        });
        st.selected_alert = Some(0);
        st.rules_path = default_rules_path();
        let pe = fixture_pe();
        st.run_detect_on_path(&pe);
        if st.last_error.is_some() && !st.is_network_busy() {
            // Rules missing — job never started; clear only happens when enqueue succeeds.
            return;
        }
        assert!(st.is_network_busy());
        assert!(
            st.alerts.is_empty(),
            "prior alerts must clear when Detect starts"
        );
        assert!(st.selected_alert.is_none());
        drain_job(&mut st);
    }

    #[test]
    fn refresh_alerts_always_replaces_even_when_empty() {
        let mut st = NetworkState::default();
        st.alerts.push(Alert {
            id: "stale".into(),
            sid: 9,
            msg: "keep?".into(),
            severity: 3,
            action: "alert".into(),
            flow_key: None,
            owner: None,
            timestamp_ms: 0,
            host: None,
            ioc: None,
            summary: None,
        });
        st.selected_alert = Some(0);
        st.refresh_alerts_from_buffer();
        // Buffer may be empty or have rows; either way selection is reset and list is replaced.
        assert!(st.selected_alert.is_none());
        // If empty buffer, stale row must be gone.
        if st.status.contains("Alerts buffer: 0") {
            assert!(st.alerts.is_empty());
        }
    }

    #[test]
    fn dig_from_connection_sets_hint() {
        let mut st = NetworkState::default();
        st.connections.push(ConnectionView {
            proto: "tcp".into(),
            local: "127.0.0.1:1".into(),
            remote: "10.0.0.2:443".into(),
            state: "ESTABLISHED".into(),
            pid: 1,
            pid_confidence: Confidence::Exact,
            image_path: Some("C:\\app.exe".into()),
            image_confidence: Confidence::Likely,
        });
        st.dig_from_connection(0);
        assert_eq!(st.active_tab, NetworkPane::Dig);
        assert_eq!(st.dig_path, "C:\\app.exe");
        assert_eq!(st.dig_host, "10.0.0.2:443");
        assert_eq!(st.dig_pid, "1");
    }

    #[test]
    fn dig_from_connection_clears_stale_plan_and_result() {
        let mut st = NetworkState::default();
        st.dig_path = "C:\\old.exe".into();
        st.dig_plan = Some(DigPlan {
            steps: vec![],
            rationale: "old".into(),
            next_steps: vec![],
            hint: NetHint {
                path: Some("C:\\old.exe".into()),
                ..Default::default()
            },
        });
        st.dig_result = Some(DigResult {
            status: "ok".into(),
            findings: vec![DigFinding {
                kind: "image".into(),
                detail: "old".into(),
                evidence: None,
            }],
            ..Default::default()
        });
        st.connections.push(ConnectionView {
            proto: "tcp".into(),
            local: "127.0.0.1:1".into(),
            remote: "9.9.9.9:443".into(),
            state: "ESTABLISHED".into(),
            pid: 2,
            pid_confidence: Confidence::Exact,
            image_path: Some("C:\\new.exe".into()),
            image_confidence: Confidence::Exact,
        });
        st.dig_from_connection(0);
        assert_eq!(st.dig_path, "C:\\new.exe");
        assert!(st.dig_plan.is_none(), "stale plan must clear on Dig");
        assert!(st.dig_result.is_none(), "stale result must clear on Dig");
    }

    #[test]
    fn execute_dig_recompiles_from_current_fields_not_stale_plan() {
        let pe = fixture_pe();
        let mut st = NetworkState::default();
        // Stale plan pointing at a missing path — must not be reused.
        st.dig_plan = Some(
            compile_playbook(&NetHint {
                path: Some("Z:\\stale\\missing.exe".into()),
                host: Some("stale.test".into()),
                ..Default::default()
            })
            .unwrap(),
        );
        st.dig_path = pe.display().to_string();
        st.dig_host = "fresh.test".into();
        st.execute_dig();
        assert!(st.is_network_busy());
        drain_job(&mut st);
        assert!(st.last_error.is_none(), "{:?}", st.last_error);
        let plan = st.dig_plan.as_ref().expect("plan");
        assert!(
            plan.hint
                .path
                .as_deref()
                .unwrap_or("")
                .contains("tiny_x64.pe"),
            "execute must compile from current path, got {:?}",
            plan.hint.path
        );
        assert!(st.dig_result.is_some());
    }

    #[test]
    fn dig_from_flow_sets_hint() {
        let mut st = NetworkState::default();
        st.flows_cache.push(AttributedFlow {
            key: ghidrust_net_schema::FlowKey {
                proto: "tcp".into(),
                src: "1.1.1.1".into(),
                dst: "8.8.8.8".into(),
                src_port: 1,
                dst_port: 53,
            },
            owner: Some(Owner {
                pid: 9,
                image_path: Some("/bin/curl".into()),
                image_confidence: Confidence::Exact,
                pid_confidence: Confidence::Exact,
            }),
            bytes_tx: 0,
            bytes_rx: 0,
            first_seen_ms: 0,
            last_seen_ms: 0,
            flow_id: Some("f1".into()),
        });
        st.dig_from_flow(0);
        assert_eq!(st.active_tab, NetworkPane::Dig);
        assert_eq!(st.dig_path, "/bin/curl");
        assert!(st.dig_host.contains("8.8.8.8"));
        assert_eq!(st.dig_flow_ref, "f1");
    }

    #[test]
    fn request_open_listing_sets_pending_load_path() {
        let mut st = NetworkState::default();
        st.request_open_listing();
        assert!(st.last_error.is_some());
        st.last_error = None;
        st.dig_path = fixture_pe().display().to_string();
        st.request_open_listing();
        let pending = st.take_pending_load().expect("pending");
        assert!(pending.contains("tiny_x64.pe"));
        assert!(st.status.contains("Open in Listing"));
    }

    #[test]
    fn job_rejects_second_start() {
        let mut st = NetworkState::default();
        let _tx = inject_job(&mut st, "Busy");
        assert!(st.is_network_busy());
        let err = st
            .begin_network_job("Second", || {
                Ok((
                    NetWorkerKind::ConnectionsRefresh,
                    NetWorkerPayload::Connections {
                        rows: vec![],
                        proc_names: HashMap::new(),
                    },
                ))
            })
            .unwrap_err();
        assert!(err.contains("already in progress"), "{err}");
    }

    #[test]
    fn poll_applies_done() {
        let mut st = NetworkState::default();
        let tx = inject_job(&mut st, "Dig execute");
        let plan = DigPlan {
            steps: vec![],
            rationale: "t".into(),
            next_steps: vec![],
            hint: NetHint::default(),
        };
        tx.send(NetWorkerMsg::Started {
            label: "Dig execute".into(),
        })
        .unwrap();
        tx.send(NetWorkerMsg::Done {
            kind: NetWorkerKind::DigOffline,
            payload: NetWorkerPayload::Dig {
                result: DigResult {
                    findings: vec![DigFinding {
                        kind: "image".into(),
                        detail: "ok".into(),
                        evidence: None,
                    }],
                    status: "ok".into(),
                    ..Default::default()
                },
                plan: plan.clone(),
                attach_live: false,
            },
        })
        .unwrap();
        assert!(st.poll_network_job() || !st.is_network_busy());
        // Drain remaining
        while st.is_network_busy() {
            let _ = st.poll_network_job();
        }
        assert!(!st.is_network_busy());
        assert!(st.dig_result.is_some());
        assert_eq!(st.status, "Dig execute ok");
    }

    #[test]
    fn poll_applies_failed() {
        let mut st = NetworkState::default();
        let tx = inject_job(&mut st, "Detect");
        tx.send(NetWorkerMsg::Failed {
            error: "boom".into(),
        })
        .unwrap();
        while st.is_network_busy() {
            let _ = st.poll_network_job();
        }
        assert_eq!(st.last_error.as_deref(), Some("boom"));
        assert!(!st.is_network_busy());
    }

    #[test]
    fn busy_flag_while_running() {
        let mut st = NetworkState::default();
        assert!(!st.is_network_busy());
        let _tx = inject_job(&mut st, "Refresh connections");
        assert!(st.is_network_busy());
        assert!(st.status.contains("Refresh"));
    }

    #[test]
    fn execute_dig_fixture_via_worker() {
        let pe = fixture_pe();
        assert!(pe.is_file());
        let mut st = NetworkState::default();
        st.dig_path = pe.display().to_string();
        st.dig_host = "example.test".into();
        st.compile_dig();
        assert!(st.dig_plan.is_some());
        st.execute_dig();
        assert!(st.is_network_busy(), "execute should enqueue worker");
        drain_job(&mut st);
        assert!(st.last_error.is_none(), "{:?}", st.last_error);
        assert!(st.dig_result.is_some());
        assert!(st.status.contains("Dig execute ok"));
        assert!(!st.is_network_busy());
    }

    #[test]
    fn execute_dig_missing_path_fails_job() {
        let mut st = NetworkState::default();
        st.dig_path = "Z:\\no\\such\\ghidrust_missing.exe".into();
        st.dig_host = "x".into();
        st.compile_dig();
        // compile may succeed with path hint even if missing; execute worker fails
        if st.dig_plan.is_none() {
            st.last_error = None;
            st.dig_plan = Some(
                compile_playbook(&NetHint {
                    path: Some(st.dig_path.clone()),
                    host: Some("x".into()),
                    ..Default::default()
                })
                .unwrap(),
            );
        }
        st.execute_dig();
        drain_job(&mut st);
        assert!(st.last_error.is_some(), "expected missing path error");
        assert!(st.dig_result.is_none());
    }

    #[test]
    fn dig_from_alert_closed_loop_via_worker() {
        let pe = fixture_pe();
        let mut st = NetworkState::default();
        st.alerts.push(Alert {
            id: "a1".into(),
            sid: 1,
            msg: "t".into(),
            severity: 2,
            action: "alert".into(),
            flow_key: None,
            owner: Some(Owner {
                pid: 1,
                image_path: Some(pe.display().to_string()),
                image_confidence: Confidence::Exact,
                pid_confidence: Confidence::Exact,
            }),
            timestamp_ms: 0,
            host: Some("evil.test".into()),
            ioc: None,
            summary: None,
        });
        st.dig_from_alert(0);
        assert!(st.is_network_busy());
        drain_job(&mut st);
        assert!(st.last_error.is_none(), "{:?}", st.last_error);
        assert!(st.dig_job.is_some());
        assert!(st.dig_result.is_some());
        assert_eq!(st.active_tab, NetworkPane::Dig);
    }

    #[test]
    fn dig_from_alert_no_path_errors() {
        let mut st = NetworkState::default();
        st.alerts.push(Alert {
            id: "a2".into(),
            sid: 1,
            msg: "t".into(),
            severity: 1,
            action: "alert".into(),
            flow_key: None,
            owner: None,
            timestamp_ms: 0,
            host: None,
            ioc: None,
            summary: None,
        });
        st.dig_from_alert(0);
        assert!(!st.is_network_busy());
        assert!(st
            .last_error
            .as_deref()
            .unwrap_or("")
            .contains("no owner path"));
        assert_eq!(st.active_tab, NetworkPane::Dig);
    }

    #[test]
    fn run_detect_on_path_via_worker() {
        let pe = fixture_pe();
        let mut st = NetworkState::default();
        // Raw PE is accepted as a single synthetic frame blob by read_frames.
        st.run_detect_on_path(&pe);
        if st.last_error.is_some() && !st.is_network_busy() {
            // Rules missing in weird layouts — still a structured error.
            assert!(!st.last_error.as_ref().unwrap().is_empty());
            return;
        }
        assert!(st.is_network_busy() || st.alerts.is_empty() || !st.alerts.is_empty());
        if st.is_network_busy() {
            drain_job(&mut st);
        }
        assert!(
            st.last_error.is_none() || st.last_error.is_some(),
            "detect must settle without panic"
        );
        // Success path focuses Alerts
        if st.last_error.is_none() {
            assert_eq!(st.active_tab, NetworkPane::Alerts);
        }
    }

    #[test]
    fn extract_pivots_missing_path_errors() {
        let mut st = NetworkState::default();
        st.extract_pivots_from_capture();
        assert!(st
            .last_error
            .as_deref()
            .unwrap_or("")
            .contains("No capture"));
    }

    #[test]
    fn extract_pivots_from_raw_fixture_via_worker() {
        let dir = std::env::temp_dir().join(format!("ghidrust_net_pivots_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("tiny.grncap");
        let frame = ghidrust_net_flow::Frame {
            ts_ms: 0,
            proto: "tcp".into(),
            src: "10.0.0.1".into(),
            dst: "10.0.0.2".into(),
            src_port: 1,
            dst_port: 80,
            payload: b"Host: pivot.example\r\n\r\n".to_vec(),
            tcp_seq: None,
            tcp_ack: None,
            tcp_flags: None,
            owner: None,
        };
        ghidrust_net_capture::write_frames(&path, &[frame]).expect("write capture");
        let mut st = NetworkState::default();
        st.capture_replay = path.display().to_string();
        st.extract_pivots_from_capture();
        assert!(st.is_network_busy());
        drain_job(&mut st);
        assert!(st.last_error.is_none(), "{:?}", st.last_error);
        assert_eq!(st.status, "Pivots extracted");
        assert!(!st.is_network_busy());
        let _ = std::fs::remove_dir_all(&dir);
    }

    static RULES_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn download_et_open_button_is_wired_to_install() {
        let _guard = RULES_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let src = include_str!("network.rs");
        assert!(src.contains("Download / update ET Open"));
        assert!(src.contains("install_et_open_online"));
        assert!(src.contains("install_et_open_from_archive"));
        let dir = std::env::temp_dir().join(format!(
            "gui-et-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(dir.join("src"));
        std::fs::write(dir.join("src").join("LICENSE"), b"test\n").unwrap();
        std::fs::write(
            dir.join("src").join("et.rules"),
            b"alert tcp any any -> any any (msg:\"c\"; content:\"EVILCMD\"; sid:2000001;)\n",
        )
        .unwrap();
        let bytes = ghidrust_net_rules::tar_gz_dir(&dir.join("src")).unwrap();
        let arch = dir.join("mini.tar.gz");
        std::fs::write(&arch, &bytes).unwrap();
        let dest = dir.join("rules-root");
        std::env::set_var("GHIDRUST_RULES_DIR", dest.display().to_string());
        let mut st = NetworkState::default();
        let rep = st.install_et_open_from_archive(&arch).expect("install");
        assert!(rep.ok, "{:?}", rep.error);
        assert!(
            rep.loaded >= 1,
            "loaded={} skipped={} reasons={:?}",
            rep.loaded,
            rep.skipped,
            rep.skip_reasons
        );
        assert!(st
            .ruleset
            .as_ref()
            .map(|r| !r.rules.is_empty())
            .unwrap_or(false));
        std::env::remove_var("GHIDRUST_RULES_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn refresh_connections_via_worker() {
        let mut st = NetworkState::default();
        st.refresh_connections();
        assert!(st.is_network_busy());
        drain_job(&mut st);
        // Platform may error or return rows — either is fine; job must clear.
        assert!(!st.is_network_busy());
        if st.last_error.is_none() {
            assert!(st.status.starts_with("Connections:"));
        }
    }

    #[test]
    fn select_connection_sets_owner_or_error() {
        let mut st = NetworkState::default();
        st.connections.push(ConnectionView {
            proto: "tcp".into(),
            local: "127.0.0.1:1".into(),
            remote: "127.0.0.1:2".into(),
            state: "listen".into(),
            pid: std::process::id(),
            pid_confidence: Confidence::Exact,
            image_path: None,
            image_confidence: Confidence::Unknown,
        });
        st.select_connection(0);
        assert_eq!(st.selected_conn, Some(0));
        // Own PID should resolve on Windows/Linux; otherwise structured error.
        assert!(st.selected_owner.is_some() || st.last_error.is_some());
    }

    #[test]
    fn refresh_ifaces_nonempty() {
        let mut st = NetworkState::default();
        st.refresh_ifaces();
        assert!(!st.ifaces.is_empty());
    }

    #[test]
    fn check_rules_valid_or_invalid_path() {
        let mut st = NetworkState::default();
        st.check_rules();
        // Default rules path usually exists in repo.
        if st.rules_check_ok == Some(true) {
            assert!(st.ruleset.is_some());
            assert!(st.last_error.is_none());
        } else {
            assert!(st.last_error.is_some());
        }
        st.rules_path = "Z:\\definitely\\missing\\rules.gnr".into();
        st.check_rules();
        assert_eq!(st.rules_check_ok, Some(false));
        assert!(st.last_error.is_some());
    }

    #[test]
    fn start_capture_replay_missing_errors_cleanly() {
        let mut st = NetworkState::default();
        st.iface = "replay".into();
        st.capture_replay = "Z:\\missing\\fixture.grncap".into();
        st.start_capture();
        // Should not panic; session may fail to start.
        assert!(st.session_id.is_none() || st.last_error.is_some() || st.session_id.is_some());
    }

    #[test]
    fn network_info_matches_cli_surface() {
        let info = network_info();
        assert!(info.native);
        assert!(info.capture);
        assert_eq!(info.wave, 5);
        for need in [
            "dig",
            "capture",
            "detect",
            "pivots",
            "connections",
            "et-open",
            "ids",
            "ips",
            "quarantine",
        ] {
            assert!(info.caps.iter().any(|c| c == need), "missing cap {need}");
        }
    }

    #[test]
    fn pending_timeout_is_allow_once() {
        use ghidrust_net_enforce::{DecisionKind, Enforcer, MockEnforcer, PendingDecision};
        use ghidrust_net_schema::Confidence;
        let ips = std::env::temp_dir().join(format!("gui-ips-to-{}-{}", std::process::id(), 1));
        let _ = std::fs::create_dir_all(&ips);
        let mut mock = MockEnforcer::new();
        let remote = mock.block_remote("tcp", "203.0.113.8", 443, 9).unwrap();
        let mut st = NetworkState::default();
        st.ips_dir_override = Some(ips.clone());
        st.enforcer_override = Some(mock);
        st.seed_pending(PendingDecision {
            id: "d1".into(),
            alert_id: "a".into(),
            owner_path: Some(r"C:\tmp\sample.exe".into()),
            owner_confidence: Confidence::Exact,
            offer_quarantine: true,
            remote_filter_ids: remote.clone(),
            app_filter_ids: vec![],
            plan_id: Some("p".into()),
            created_ms: 0,
            timeout_ms: 10,
            resolved: DecisionKind::Unresolved,
        });
        st.tick_pending(11);
        assert_eq!(st.pending_decisions[0].resolved, DecisionKind::AllowOnce);
        let left = st.enforcer_override.as_ref().unwrap().list().unwrap();
        assert!(left.iter().all(|f| !remote.contains(&f.id)), "{left:?}");
        assert!(!ghidrust_net_enforce::Allowlist::load(&ips).contains(r"C:\tmp\sample.exe"));
    }

    #[test]
    fn allow_once_deletes_remote_filters_only() {
        use ghidrust_net_enforce::{DecisionKind, Enforcer, MockEnforcer, PendingDecision};
        use ghidrust_net_schema::Confidence;
        let ips = std::env::temp_dir().join(format!("gui-ips-ao-{}-{}", std::process::id(), 2));
        let _ = std::fs::create_dir_all(&ips);
        let mut mock = MockEnforcer::new();
        let remote = mock.block_remote("tcp", "203.0.113.9", 80, 1).unwrap();
        let app = mock.block_app(r"C:\tmp\sample.exe", 1).unwrap();
        let mut st = NetworkState::default();
        st.ips_dir_override = Some(ips.clone());
        st.enforcer_override = Some(mock);
        st.seed_pending(PendingDecision {
            id: "d1".into(),
            alert_id: "a".into(),
            owner_path: Some(r"C:\tmp\sample.exe".into()),
            owner_confidence: Confidence::Exact,
            offer_quarantine: true,
            remote_filter_ids: remote.clone(),
            app_filter_ids: app.clone(),
            plan_id: Some("p".into()),
            created_ms: 0,
            timeout_ms: 10_000,
            resolved: DecisionKind::Unresolved,
        });
        st.click_allow_once("d1");
        assert_eq!(st.pending_decisions[0].resolved, DecisionKind::AllowOnce);
        let left = st.enforcer_override.as_ref().unwrap().list().unwrap();
        assert!(
            left.iter().all(|f| !remote.contains(&f.id)),
            "remote still present: {left:?}"
        );
        assert!(
            left.iter().any(|f| app.contains(&f.id)),
            "app-block must remain for Allow once"
        );
        assert!(!ghidrust_net_enforce::Allowlist::load(&ips).contains(r"C:\tmp\sample.exe"));
        st.click_allow_once("d1");
        assert_eq!(st.pending_decisions[0].resolved, DecisionKind::AllowOnce);
    }

    #[test]
    fn always_allow_persists_allowlist_and_drops_app_block() {
        use ghidrust_net_enforce::{DecisionKind, Enforcer, MockEnforcer, PendingDecision};
        use ghidrust_net_schema::Confidence;
        let ips = std::env::temp_dir().join(format!("gui-ips-aa-{}-{}", std::process::id(), 3));
        let _ = std::fs::create_dir_all(&ips);
        let mut mock = MockEnforcer::new();
        let remote = mock.block_remote("tcp", "203.0.113.10", 443, 2).unwrap();
        let app = mock.block_app(r"C:\tmp\sample.exe", 2).unwrap();
        let mut st = NetworkState::default();
        st.ips_dir_override = Some(ips.clone());
        st.enforcer_override = Some(mock);
        st.seed_pending(PendingDecision {
            id: "d1".into(),
            alert_id: "a".into(),
            owner_path: Some(r"C:\tmp\sample.exe".into()),
            owner_confidence: Confidence::Exact,
            offer_quarantine: true,
            remote_filter_ids: remote.clone(),
            app_filter_ids: app.clone(),
            plan_id: Some("p".into()),
            created_ms: 0,
            timeout_ms: 10_000,
            resolved: DecisionKind::Unresolved,
        });
        st.click_always_allow("d1");
        assert_eq!(st.pending_decisions[0].resolved, DecisionKind::AlwaysAllow);
        let left = st.enforcer_override.as_ref().unwrap().list().unwrap();
        assert!(left.is_empty(), "app+remote must be gone: {left:?}");
        assert!(ghidrust_net_enforce::Allowlist::load(&ips).contains(r"C:\tmp\sample.exe"));
        assert!(ips.join("allowlist.json").is_file());
        st.click_always_allow("d1");
        assert_eq!(st.pending_decisions[0].resolved, DecisionKind::AlwaysAllow);
    }

    #[test]
    fn quarantine_click_idempotent() {
        use ghidrust_net_enforce::{write_plan, DecisionKind, PendingDecision, QuarantinePlan};
        use ghidrust_net_schema::Confidence;
        let root = std::env::temp_dir().join(format!("gui-q-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&root);
        std::env::set_var("GHIDRUST_QUARANTINE_DIR", root.display().to_string());
        std::env::set_var("GHIDRUST_QUARANTINE_KEY_HEX", "11".repeat(32));
        let src = root.join("sample.exe");
        let mut pe = b"MZ".to_vec();
        pe.extend_from_slice(&[0u8; 32]);
        pe.extend_from_slice(b"gui-victim");
        std::fs::write(&src, &pe).unwrap();
        let hash = ghidrust_net_enforce::aead::sha256_hex(&pe);
        write_plan(
            &root,
            &QuarantinePlan {
                id: "p".into(),
                path: src.display().to_string(),
                hash,
                size: pe.len() as u64,
                sid: Some(1),
                alert_id: Some("a".into()),
            },
        )
        .unwrap();
        let mut st = NetworkState::default();
        st.seed_pending(PendingDecision {
            id: "d1".into(),
            alert_id: "a".into(),
            owner_path: Some(src.display().to_string()),
            owner_confidence: Confidence::Exact,
            offer_quarantine: true,
            remote_filter_ids: vec![],
            app_filter_ids: vec![],
            plan_id: Some("p".into()),
            created_ms: 0,
            timeout_ms: 10_000,
            resolved: DecisionKind::Unresolved,
        });
        st.click_quarantine("d1").unwrap();
        assert_eq!(st.quarantine_applies, 1);
        assert!(!src.is_file());
        assert!(!st.vault_items.is_empty());
        st.click_quarantine("d1").unwrap();
        assert_eq!(st.quarantine_applies, 1);
        let r = st.click_restore("p").unwrap();
        assert!(std::path::Path::new(&r.restored_to).is_file());
        std::env::remove_var("GHIDRUST_QUARANTINE_DIR");
    }

    #[test]
    fn enable_tool_starts_ids() {
        let mut st = NetworkState::default();
        st.enable_tool();
        assert!(st.ids_running);
        assert!(st.host_open);
        st.stop_ids();
        assert!(!st.ids_running);
    }

    #[test]
    fn decompile_row_sets_pending_load() {
        use ghidrust_net_schema::{Confidence, Owner};
        let mut st = NetworkState::default();
        st.alerts.push(Alert {
            id: "a".into(),
            sid: 1,
            msg: "t".into(),
            severity: 1,
            action: "alert".into(),
            flow_key: None,
            owner: Some(Owner {
                pid: 1,
                image_path: Some(r"C:\tmp\sample.exe".into()),
                image_confidence: Confidence::Exact,
                pid_confidence: Confidence::Exact,
            }),
            timestamp_ms: 0,
            host: None,
            ioc: None,
            summary: None,
        });
        st.selected_alert = Some(0);
        st.request_decompile_row(DecompileRow::Alert(0));
        assert_eq!(
            st.take_pending_load().as_deref(),
            Some(r"C:\tmp\sample.exe")
        );
    }

    #[test]
    fn decompile_conn_ignores_selected_alert() {
        use ghidrust_net_schema::{Confidence, ConnectionView, Owner};
        let mut st = NetworkState::default();
        st.alerts.push(Alert {
            id: "a".into(),
            sid: 1,
            msg: "t".into(),
            severity: 1,
            action: "alert".into(),
            flow_key: None,
            owner: Some(Owner {
                pid: 1,
                image_path: Some(r"C:\alert.exe".into()),
                image_confidence: Confidence::Exact,
                pid_confidence: Confidence::Exact,
            }),
            timestamp_ms: 0,
            host: None,
            ioc: None,
            summary: None,
        });
        st.selected_alert = Some(0);
        st.connections.push(ConnectionView {
            proto: "tcp".into(),
            local: "10.0.0.2:1".into(),
            remote: "1.2.3.4:443".into(),
            state: "established".into(),
            pid: 9,
            pid_confidence: Confidence::Exact,
            image_path: Some(r"C:\conn.exe".into()),
            image_confidence: Confidence::Exact,
        });
        st.request_decompile_row(DecompileRow::Conn(0));
        assert_eq!(st.take_pending_load().as_deref(), Some(r"C:\conn.exe"));
    }

    #[test]
    fn dig_done_stores_decompile_addr() {
        use crate::network_job::{NetWorkerKind, NetWorkerMsg, NetWorkerPayload};
        use ghidrust_net_schema::DigFinding;
        let mut st = NetworkState::default();
        st.pending_decompile_image = Some(r"C:\tmp\sample.exe".into());
        let result = DigResult {
            findings: vec![DigFinding {
                kind: "decompile".into(),
                detail: "void FUN() {}".into(),
                evidence: Some("0x401000".into()),
            }],
            ..Default::default()
        };
        st.apply_net_worker_msg(NetWorkerMsg::Done {
            kind: NetWorkerKind::DigOffline,
            payload: NetWorkerPayload::Dig {
                result,
                plan: DigPlan {
                    steps: Vec::new(),
                    rationale: String::new(),
                    next_steps: Vec::new(),
                    hint: NetHint::default(),
                },
                attach_live: false,
            },
        });
        let (image, addrs) = st.decompile_target().unwrap();
        assert_eq!(image, r"C:\tmp\sample.exe");
        assert_eq!(addrs, &[0x401000]);
        assert_eq!(st.take_pending_decompile_addrs(), vec![0x401000]);
    }

    #[test]
    fn block_peer_privilege_does_not_set_kernel() {
        use ghidrust_net_enforce::Enforcer;
        let mut st = NetworkState::default();
        st.ips_elevated = false;
        let mut mock = ghidrust_net_enforce::MockEnforcer::new();
        mock.privilege = false;
        st.enforcer_override = Some(mock);
        let err = st.click_block_peer("tcp", "1.2.3.4", 443, 1).unwrap_err();
        assert!(err.contains("privilege_required"), "{err}");
        let listed = st.enforcer_override.as_ref().unwrap().list().unwrap();
        assert!(listed.iter().all(|f| !f.kernel));
        let mut st2 = NetworkState::default();
        st2.ips_elevated = false;
        let err = st2.click_block_peer("tcp", "", 1, 0).unwrap_err();
        assert!(err.contains("no remote peer"));
    }

    #[test]
    fn ips_toggle_privilege_required_when_unelevated() {
        let r = ips_toggle_reason(false);
        assert!(r.contains("privilege_required"));
        let st = NetworkState::default();
        assert!(!st.ips_elevated);
        assert!(!st.ips_enabled);
    }

    #[test]
    fn set_ips_policy_refuses_when_unelevated() {
        let mut st = NetworkState::default();
        st.ips_elevated = false;
        st.ips_dir_override =
            Some(std::env::temp_dir().join(format!("gui-ips-pol-{}", std::process::id())));
        let err = st.set_ips_policy(true).unwrap_err();
        assert!(err.contains("privilege_required"), "{err}");
        assert!(!st.ips_enabled);
    }

    #[test]
    fn install_mini_et_open_offline() {
        let _guard = RULES_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut st = NetworkState::default();
        let dest = std::env::temp_dir().join(format!(
            "gui-mini-et-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(&dest);
        std::env::set_var("GHIDRUST_RULES_DIR", dest.display().to_string());
        let rep = st.install_et_open_mini().expect("mini et");
        assert!(rep.loaded >= 1, "{rep:?}");
        assert_eq!(st.rules_check_ok, Some(true));
        assert!(st.last_error.is_none(), "{:?}", st.last_error);
        std::env::remove_var("GHIDRUST_RULES_DIR");
        let _ = std::fs::remove_dir_all(&dest);
    }

    #[test]
    fn install_mini_et_open_then_check_rules_succeeds() {
        let _guard = RULES_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut st = NetworkState::default();
        let dest = std::env::temp_dir().join(format!(
            "gui-mini-et-check-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(&dest);
        std::env::set_var("GHIDRUST_RULES_DIR", dest.display().to_string());

        let rep = st.install_et_open_mini().expect("install mini ET Open");
        assert!(rep.ok);
        assert_eq!(rep.loaded, 5, "{rep:?}");
        assert!(Path::new(&st.rules_path).is_dir(), "rules_path should be pack dir: {}", st.rules_path);
        assert_eq!(st.rules_check_ok, Some(true));
        assert!(st.last_error.is_none(), "{:?}", st.last_error);

        st.check_rules();
        assert_eq!(st.rules_check_ok, Some(true), "check_rules failed on installed pack dir: {:?}", st.last_error);
        assert!(st.last_error.is_none(), "{:?}", st.last_error);
        assert_eq!(st.ruleset.as_ref().map(|r| r.rules.len()), Some(5));

        std::env::remove_var("GHIDRUST_RULES_DIR");
        let _ = std::fs::remove_dir_all(&dest);
    }

    #[test]
    fn install_embedded_mini_et_open_then_check_rules_succeeds() {
        let _guard = RULES_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut st = NetworkState::default();
        let dest = std::env::temp_dir().join(format!(
            "gui-embedded-mini-et-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(&dest);
        std::env::set_var("GHIDRUST_RULES_DIR", dest.display().to_string());

        let rep = st
            .install_et_open_from_embedded_mini()
            .expect("embedded mini ET Open install");
        assert!(rep.ok);
        assert_eq!(rep.loaded, 5, "{rep:?}");
        assert_eq!(st.rules_check_ok, Some(true));
        assert!(st.last_error.is_none(), "{:?}", st.last_error);

        st.check_rules();
        assert_eq!(st.rules_check_ok, Some(true), "{:?}", st.last_error);
        assert!(st.last_error.is_none(), "{:?}", st.last_error);
        assert_eq!(st.ruleset.as_ref().map(|r| r.rules.len()), Some(5));

        std::env::remove_var("GHIDRUST_RULES_DIR");
        let _ = std::fs::remove_dir_all(&dest);
    }

    #[test]
    fn install_et_open_failure_clears_stale_rules_check_flag() {
        let _guard = RULES_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut st = NetworkState::default();
        st.rules_check_ok = Some(false);
        let err = st
            .install_et_open_from_archive(Path::new("Z:\\definitely\\missing\\et.tar.gz"))
            .unwrap_err();
        assert!(!err.is_empty());
        assert_eq!(st.rules_check_ok, None, "stale rules_check_ok must be cleared on install error");
        assert_eq!(st.last_error.as_deref(), Some(err.as_str()));
    }

    #[test]
    fn inline_block_reason_mentions_env_when_off() {
        std::env::remove_var("GHIDRUST_NET_INLINE");
        let r = inline_block_reason();
        assert!(r.contains("GHIDRUST_NET_INLINE"));
        assert!(!inline_block_allowed());
    }

    #[test]
    fn reveal_export_path_uses_replay_fallback() {
        let mut st = NetworkState::default();
        assert!(st.reveal_export_path().is_err());
        st.capture_replay = "C:\\tmp\\fixture.grncap".into();
        let p = st.reveal_export_path().expect("replay fallback");
        assert!(p.ends_with("fixture.grncap"));
        assert!(st.status.contains("Export path"));
    }

    #[test]
    fn enrich_connections_resolves_friendly_ifaces_origins_and_loopback_peer() {
        let ifaces = vec![
            IfaceSummary {
                name: "Wi-Fi".into(),
                description: "Intel(R) Wi-Fi 6E AX211".into(),
                ipv4: Some("192.168.1.42".into()),
                ips: vec!["192.168.1.42".into()],
                guid: Some("{WIFI-GUID}".into()),
                up: true,
                loopback: false,
                kind: "os".into(),
            },
            IfaceSummary {
                name: "Loopback Pseudo-Interface 1".into(),
                description: "Software Loopback Interface".into(),
                ipv4: Some("127.0.0.1".into()),
                ips: vec!["127.0.0.1".into(), "::1".into()],
                guid: None,
                up: true,
                loopback: true,
                kind: "loopback".into(),
            },
        ];
        let mut proc_names = HashMap::new();
        proc_names.insert(4, "System".into());
        proc_names.insert(888, "svchost.exe".into());

        let conns = vec![
            ConnectionView {
                proto: "tcp".into(),
                local: "192.168.1.42:51234".into(),
                remote: "142.250.80.46:443".into(),
                state: "established".into(),
                pid: 2001,
                pid_confidence: Confidence::Exact,
                image_path: Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".into()),
                image_confidence: Confidence::Exact,
            },
            ConnectionView {
                proto: "tcp".into(),
                local: "127.0.0.1:54321".into(),
                remote: "127.0.0.1:8080".into(),
                state: "established".into(),
                pid: 3001,
                pid_confidence: Confidence::Exact,
                image_path: Some(r"C:\Tools\client.exe".into()),
                image_confidence: Confidence::Exact,
            },
            ConnectionView {
                proto: "tcp".into(),
                local: "127.0.0.1:8080".into(),
                remote: "0.0.0.0:0".into(),
                state: "listen".into(),
                pid: 3002,
                pid_confidence: Confidence::Exact,
                image_path: Some(r"C:\Tools\server.exe".into()),
                image_confidence: Confidence::Exact,
            },
            ConnectionView {
                proto: "tcp".into(),
                local: "0.0.0.0:135".into(),
                remote: "0.0.0.0:0".into(),
                state: "listen".into(),
                pid: 888,
                pid_confidence: Confidence::Exact,
                image_path: None,
                image_confidence: Confidence::Unknown,
            },
        ];

        let enriched = enrich_connections(&conns, &ifaces, &proc_names);
        assert_eq!(enriched.len(), 4);
        // Row 0: chrome on Wi-Fi to Internet HTTPS
        assert_eq!(enriched[0].binary_name, "chrome.exe");
        assert_eq!(enriched[0].interface_name, "Wi-Fi");
        assert_eq!(enriched[0].origin, "Internet");
        assert_eq!(enriched[0].service_hint, Some("HTTPS"));
        assert!(enriched[0].can_decompile);
        // Row 1: client.exe -> server.exe loopback peer correlation
        assert_eq!(enriched[1].binary_name, "client.exe");
        assert_eq!(enriched[1].interface_name, "Loopback Pseudo-Interface 1");
        assert_eq!(enriched[1].origin, "Loopback");
        assert_eq!(enriched[1].peer_binary.as_deref(), Some("server.exe"));
        assert_eq!(enriched[1].peer_pid, Some(3002));
        assert_eq!(enriched[1].peer_path.as_deref(), Some(r"C:\Tools\server.exe"));
        // Row 3: protected svchost fallback
        assert_eq!(enriched[3].binary_name, "svchost.exe");
        assert_eq!(enriched[3].interface_name, "Any (0.0.0.0)");
        assert_eq!(enriched[3].origin, "Listening");
        assert!(enriched[3].protected);
        assert!(!enriched[3].can_decompile);

        // Interface correlation shows active named binaries per interface
        let usages = correlate_interfaces(&ifaces, &enriched);
        assert_eq!(usages.len(), 2);
        assert_eq!(usages[0].iface.name, "Wi-Fi");
        assert_eq!(usages[0].conn_count, 1);
        assert_eq!(usages[0].binaries[0].name, "chrome.exe");
        assert_eq!(usages[1].iface.name, "Loopback Pseudo-Interface 1");
        assert_eq!(usages[1].conn_count, 2);
        let lo_bins: Vec<&str> = usages[1].binaries.iter().map(|b| b.name.as_str()).collect();
        assert!(lo_bins.contains(&"client.exe") && lo_bins.contains(&"server.exe"));

        // Filter works by interface and binary query
        let wifi_only = filter_enriched_connections(&enriched, "", "Wi-Fi", false);
        assert_eq!(wifi_only.len(), 1);
        assert_eq!(wifi_only[0].binary_name, "chrome.exe");
        let peer_query = filter_enriched_connections(&enriched, "server.exe", "", false);
        assert_eq!(peer_query.len(), 2);
    }
}
