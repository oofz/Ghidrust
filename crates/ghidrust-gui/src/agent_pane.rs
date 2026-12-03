//! Grok Build pane — hosts the real Grok TUI via an in-tree PTY (`grok_term`).
//!
//! Thin glue only: find/install `grok`, write MCP + skill + context files, then
//! spawn the binary in the project directory. Slash commands, models, /goal,
//! sessions — all come from Grok itself.

use crate::grok_term::{self, GrokTermSession};
use eframe::egui::{self, Color32, RichText, Ui};
use ghidrust_agent::{
    ensure_project_skill, grok_binary_path, install_command_for_platform,
    register_mcp_with_grok_cli, start_checklist, write_project_mcp_config, ProgramFacts,
    SystemPromptBuilder,
};
use std::path::{Path, PathBuf};

/// Which tab of the bottom dock is currently active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BottomTab {
    /// Embedded Grok Build TUI (default).
    #[default]
    Grok,
    /// Plain analyzer / script Console.
    Console,
}

/// Per-project Grok pane state.
pub struct GrokPaneState {
    pub tab: BottomTab,
    /// Live PTY session running `grok`.
    pub session: Option<GrokTermSession>,
    pub grok_bin: Option<PathBuf>,
    pub last_error: Option<String>,
    pub install_status: Option<String>,
    pub version_probe: Option<String>,
    /// Status line under the toolbar (e.g. "session ended").
    pub status: Option<String>,
    /// True while the embedded TUI owns the keyboard — listing hotkeys (G, L, …)
    /// must not fire.
    pub keyboard_captured: bool,
    /// Set after Start/Restart so the next paint focuses the terminal.
    pub request_term_focus: bool,
    /// Project root we last attempted to auto-wire skill for (avoids per-frame retries).
    pub skill_wired_root: Option<PathBuf>,
    /// Fail-loud skill wire error. Shown as the one status sentence when set.
    pub skill_wire_error: Option<String>,
}

impl GrokPaneState {
    pub fn new() -> Self {
        Self {
            tab: BottomTab::Grok,
            session: None,
            grok_bin: grok_binary_path(),
            last_error: None,
            install_status: None,
            version_probe: None,
            status: None,
            keyboard_captured: false,
            request_term_focus: false,
            skill_wired_root: None,
            skill_wire_error: None,
        }
    }

    pub fn refresh_grok_binary(&mut self) {
        self.grok_bin = grok_binary_path();
    }

    pub fn stop_session(&mut self) {
        self.session = None;
        self.keyboard_captured = false;
        self.request_term_focus = false;
        self.status = Some("Grok session stopped.".into());
    }

    /// Poll child exit each frame.
    pub fn poll(&mut self) {
        if let Some(sess) = &mut self.session {
            if sess.poll_exited() {
                self.session = None;
                self.status = Some("Grok exited. Start Grok opens a new session.".into());
            }
        }
    }
}

impl Default for GrokPaneState {
    fn default() -> Self {
        Self::new()
    }
}

/// Write MCP + skill + Ghidrust context, then spawn the Grok TUI in a PTY.
pub fn start_pty_session(
    grok_bin: &Path,
    project_root: &Path,
    ghidrust_bin: &Path,
    skill_source: Option<&Path>,
    facts: &ProgramFacts,
    ctx: egui::Context,
    cols: u16,
    rows: u16,
) -> Result<GrokTermSession, String> {
    prepare_grok_project(grok_bin, project_root, ghidrust_bin, skill_source, facts)?;
    GrokTermSession::start(
        grok_bin.to_path_buf(),
        project_root.to_path_buf(),
        cols,
        rows,
        ctx,
    )
}

/// Same project wiring as [`start_pty_session`]. `repaint` is invoked from the PTY reader thread.
#[cfg_attr(not(feature = "gpui-shell"), allow(dead_code))]
pub fn start_pty_session_with_repaint(
    grok_bin: &Path,
    project_root: &Path,
    ghidrust_bin: &Path,
    skill_source: Option<&Path>,
    facts: &ProgramFacts,
    cols: u16,
    rows: u16,
    repaint: impl Fn() + Send + 'static,
) -> Result<GrokTermSession, String> {
    prepare_grok_project(grok_bin, project_root, ghidrust_bin, skill_source, facts)?;
    GrokTermSession::start_with_repaint(
        grok_bin.to_path_buf(),
        project_root.to_path_buf(),
        cols,
        rows,
        repaint,
    )
}

fn prepare_grok_project(
    grok_bin: &Path,
    project_root: &Path,
    ghidrust_bin: &Path,
    skill_source: Option<&Path>,
    facts: &ProgramFacts,
) -> Result<(), String> {
    write_project_mcp_config(project_root, ghidrust_bin).map_err(|e| e.to_string())?;
    // Best-effort CLI registry sync (files above are the source of truth).
    let _ = register_mcp_with_grok_cli(grok_bin, project_root, ghidrust_bin);
    // Fail-loud skill: prefer disk source, else embedded SKILL.md (release installs).
    ensure_project_skill(project_root, skill_source).map_err(|e| {
        let dest = ghidrust_agent::project_skill_path(project_root);
        format!(
            "skill write failed ({e}); expected destination {}",
            dest.display()
        )
    })?;
    write_ghidrust_agent_files(project_root, facts)?;
    // Checklist is fail-loud in the Grok pane UI (red rows); do not abort Start
    // after files were written — agents still need the TUI.
    let _ = start_checklist(project_root);
    Ok(())
}

/// Persist identity + live program facts for the Grok TUI to load from disk.
fn write_ghidrust_agent_files(project_root: &Path, facts: &ProgramFacts) -> Result<(), String> {
    let grok_dir = project_root.join(".grok");
    std::fs::create_dir_all(&grok_dir).map_err(|e| e.to_string())?;

    let context = SystemPromptBuilder::new("")
        .facts(facts)
        .read_only_note(false)
        .airgap_note(false)
        .build();
    std::fs::write(grok_dir.join("ghidrust-context.md"), &context).map_err(|e| e.to_string())?;

    // AGENTS.md — Grok Build reads this on session start in the project cwd.
    let agents = format!(
        "# Ghidrust agent\n\n\
         You are Ghidrust's in-GUI reverse-engineering copilot.\n\
         The user is running Ghidrust with a project open at this working directory.\n\
         Use the `ghidrust` MCP server (see `.grok/mcp.json`) for all analysis — \
         never invent addresses, symbols, or decompile output.\n\
         Read `.grok/ghidrust-context.md` for live program facts and \
         `.grok/skills/ghidrust/SKILL.md` for the full tool catalog.\n\n\
         If a project file has saved analysis but nothing is loaded in the GUI, \
         say so and use MCP `load` with `project` + `file_id` (or absolute `path`) \
         from the facts JSON — never invent addresses.\n"
    );
    std::fs::write(project_root.join("AGENTS.md"), agents).map_err(|e| e.to_string())?;
    Ok(())
}

/// One status sentence for the bar. Not a checklist.
struct GrokStatusLine {
    text: String,
    alert: bool,
}

impl GrokStatusLine {
    fn quiet(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            alert: false,
        }
    }

    fn alert(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            alert: true,
        }
    }
}

fn first_line(text: &str) -> &str {
    text.lines().next().unwrap_or(text).trim()
}

/// Status for the pre-session bar.
///
/// "Grok ready" (plus a probed version) or "Grok not found". A real blocker
/// — missing binary, skill write failure, or the last start error — is one
/// sentence. MCP / AGENTS.md / context rows are written by Start and are not
/// listed.
fn grok_status_line(state: &GrokPaneState) -> GrokStatusLine {
    if let Some(err) = state.last_error.as_deref() {
        return GrokStatusLine::alert(first_line(err));
    }
    if let Some(msg) = state.install_status.as_deref() {
        return GrokStatusLine::quiet(first_line(msg));
    }
    if let Some(status) = state.status.as_deref() {
        return GrokStatusLine::quiet(first_line(status));
    }
    if state.grok_bin.is_none() {
        return GrokStatusLine::alert("Grok not found");
    }
    if let Some(err) = state.skill_wire_error.as_deref() {
        return GrokStatusLine::alert(first_line(err));
    }
    if let Some(raw) = state.version_probe.as_deref() {
        let raw = raw.trim();
        if let Some(rest) = raw.strip_prefix("(error)") {
            let rest = rest.trim().trim_start_matches(':').trim();
            if rest.is_empty() {
                return GrokStatusLine::alert("Version probe failed");
            }
            return GrokStatusLine::alert(format!("Version probe failed: {}", first_line(rest)));
        }
        let version = first_line(raw);
        if version.is_empty() {
            return GrokStatusLine::quiet("Grok ready");
        }
        return GrokStatusLine::quiet(format!("Grok ready · {version}"));
    }
    GrokStatusLine::quiet("Grok ready")
}

fn filled_button<'a>(
    ui: &Ui,
    label: &'a str,
    primary: Color32,
    on_primary: Color32,
    tall: bool,
) -> egui::Button<'a> {
    let mut text = RichText::new(label).color(on_primary).strong();
    if tall {
        text = text.size(crate::theme::TYPE_BODY_MEDIUM);
    }
    let mut button = egui::Button::new(text)
        .fill(primary)
        .stroke(egui::Stroke::NONE)
        .corner_radius(ui.visuals().widgets.inactive.corner_radius);
    if tall {
        let h = crate::theme::TOUCH_TARGET;
        button = button.min_size(egui::vec2(h, h));
    } else {
        button = button.small();
    }
    button
}

fn quiet_button(label: &str, muted: Color32, tall: bool) -> egui::Button<'_> {
    let mut button = egui::Button::new(
        RichText::new(label)
            .color(muted)
            .size(crate::theme::TYPE_LABEL_MEDIUM),
    )
    .fill(Color32::TRANSPARENT)
    .stroke(egui::Stroke::NONE)
    .frame(false);
    if tall {
        let h = crate::theme::TOUCH_TARGET;
        button = button.min_size(egui::vec2(h, h));
    } else {
        button = button.small();
    }
    button
}

fn setup_menu(
    ui: &mut Ui,
    state: &GrokPaneState,
    muted: Color32,
    on_install: &mut dyn FnMut(),
    on_rescan: &mut dyn FnMut(),
    on_probe: &mut dyn FnMut(),
) {
    let setup = quiet_button("Setup", muted, true);
    egui::menu::menu_custom_button(ui, setup, |ui| {
        if ui.button("Install Grok Build…").clicked() {
            on_install();
            ui.close_menu();
        }
        if ui.button("Re-scan for grok").clicked() {
            on_rescan();
            ui.close_menu();
        }
        if ui
            .add_enabled(state.grok_bin.is_some(), egui::Button::new("Probe version"))
            .clicked()
        {
            on_probe();
            ui.close_menu();
        }
    });
}

fn begin_session(
    state: &mut GrokPaneState,
    on_start: &mut dyn FnMut(u16, u16) -> Result<(), String>,
) {
    let (cols, rows) = (100u16, 28u16);
    match on_start(cols, rows) {
        Ok(()) => {
            state.last_error = None;
            state.status = None;
        }
        Err(e) => state.last_error = Some(e),
    }
}

/// Render the Grok surface: one bar, then the embedded TUI.
///
/// Before a session the bar is a status sentence, a quiet Setup menu
/// (Install / Re-scan / Probe), and a filled Start Grok button. After Start
/// the rest of the region is the PTY. Stop is the only primary control then;
/// Restart stays a small text button.
pub fn render_grok_pane(
    ui: &mut Ui,
    state: &mut GrokPaneState,
    project_root: Option<&Path>,
    primary: Color32,
    on_primary: Color32,
    on_surface: Color32,
    muted: Color32,
    error: Color32,
    on_start: &mut dyn FnMut(u16, u16) -> Result<(), String>,
    on_install: &mut dyn FnMut(),
    on_rescan: &mut dyn FnMut(),
    on_probe: &mut dyn FnMut(),
) {
    if let Some(root) = project_root {
        if state.session.is_none() {
            ensure_skill_for_project(state, root, None);
        }
    }

    let running = state.session.is_some();
    let status = grok_status_line(state);
    ui.horizontal(|ui| {
        if !running {
            let color = if status.alert { error } else { on_surface };
            let reserve = crate::theme::TOUCH_TARGET * 5.0;
            let status_w = (ui.available_width() - reserve).max(crate::theme::TOUCH_TARGET);
            ui.allocate_ui_with_layout(
                egui::vec2(status_w, crate::theme::TOUCH_TARGET),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    let resp = ui.add(
                        egui::Label::new(
                            RichText::new(&status.text)
                                .color(color)
                                .size(crate::theme::TYPE_BODY_MEDIUM),
                        )
                        .truncate(),
                    );
                    if let Some(err) = &state.last_error {
                        resp.on_hover_text(err);
                    } else if let Some(err) = &state.skill_wire_error {
                        resp.on_hover_text(err);
                    } else if let Some(bin) = &state.grok_bin {
                        resp.on_hover_text(bin.display().to_string());
                    }
                },
            );
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if running {
                if ui
                    .add(filled_button(ui, "Stop", primary, on_primary, false))
                    .clicked()
                {
                    state.stop_session();
                }
                if ui.add(quiet_button("Restart", muted, false)).clicked() {
                    state.stop_session();
                    begin_session(state, on_start);
                }
            } else {
                if ui
                    .add(filled_button(ui, "Start Grok", primary, on_primary, true))
                    .clicked()
                {
                    begin_session(state, on_start);
                }
                setup_menu(ui, state, muted, on_install, on_rescan, on_probe);
            }
        });
    });

    if state.session.is_none() {
        state.keyboard_captured = false;
        ui.allocate_space(ui.available_size());
        return;
    }

    let want_focus = state.request_term_focus;
    let sticky = state.keyboard_captured;
    if let Some(sess) = state.session.as_mut() {
        let capturing = grok_term::show_terminal(ui, sess, want_focus, sticky);
        // Sticky while the TUI session lives: once Start focuses the terminal,
        // keep Ctrl+C / keys routed here until Stop or Console tab.
        state.keyboard_captured = capturing || sticky || want_focus;
        if want_focus {
            state.request_term_focus = false;
        }
    }
}

/// On-disk Start wiring row (mcp / skill / agents / context).
/// Tests assert these. The bar does not paint them.
#[cfg(test)]
pub struct StartChecklistRow {
    pub label: String,
    pub ok: bool,
    pub detail: String,
}

#[cfg(test)]
fn checklist_label(id: &str) -> &'static str {
    match id {
        "mcp" => "MCP config",
        "mcp_grok" => "MCP config (.grok)",
        "skill" => "Skill",
        "skill_hash" => "Skill hash",
        "agents" => "Agents (AGENTS.md)",
        "context" => "Context",
        _ => "Check",
    }
}

/// Verify the on-disk artifacts project-open / Start write actually exist.
/// Tests use this. The bar does not paint the rows.
#[cfg(test)]
pub fn pane_start_checklist(project_root: &Path) -> Vec<StartChecklistRow> {
    start_checklist(project_root)
        .into_iter()
        // Hash is included in the Skill detail string; skip the extra row.
        .filter(|item| item.id != "skill_hash")
        .map(|item| StartChecklistRow {
            label: checklist_label(item.id).into(),
            ok: item.ok,
            detail: item.detail,
        })
        .collect()
}

/// Ensure `.grok/skills/ghidrust/SKILL.md` exists for `project_root`.
///
/// Called on project open and again from the Grok pane (once per root) so the
/// skill file exists before Start.
pub fn ensure_skill_for_project(
    state: &mut GrokPaneState,
    project_root: &Path,
    skill_source: Option<&Path>,
) {
    // One attempt per project root (success or fail-loud). Re-open clears this.
    if state.skill_wired_root.as_deref() == Some(project_root) {
        return;
    }
    match ensure_project_skill(project_root, skill_source) {
        Ok(path) => {
            state.skill_wired_root = Some(project_root.to_path_buf());
            state.skill_wire_error = None;
            let _ = path;
        }
        Err(e) => {
            state.skill_wired_root = Some(project_root.to_path_buf());
            let dest = ghidrust_agent::project_skill_path(project_root);
            state.skill_wire_error = Some(format!(
                "Skill auto-install failed ({e}); looked/wrote {}",
                dest.display()
            ));
        }
    }
}

/// Attempt to spawn the platform's official Grok Build installer.
pub fn spawn_install_grok() -> String {
    install_grok_status(true)
}

/// Installer status. `spawn` is false for tests so `cargo test` does not launch the installer.
pub fn install_grok_status(spawn: bool) -> String {
    let Some(cmd) = install_command_for_platform() else {
        return "Install: unsupported platform. See https://github.com/xai-org/grok-build".into();
    };
    if !spawn {
        return format!("Install ready: {}", cmd.display);
    }
    match std::process::Command::new(&cmd.program)
        .args(&cmd.args)
        .spawn()
    {
        Ok(_child) => format!(
            "Started installer: {}\nWhen it finishes, open Setup and choose Re-scan for grok.",
            cmd.display
        ),
        Err(e) => format!(
            "Failed to spawn installer ({e}).\nRun manually: {}\nDocs: {}",
            cmd.display, cmd.docs_url
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn default_tab_is_grok() {
        assert_eq!(BottomTab::default(), BottomTab::Grok);
    }

    #[test]
    fn pane_starts_without_session() {
        let s = GrokPaneState::new();
        assert!(s.session.is_none());
        assert_eq!(s.tab, BottomTab::Grok);
    }

    #[test]
    fn bar_paints_before_session() {
        let mut state = GrokPaneState::new();
        state.grok_bin = None;
        state.version_probe = None;
        state.status = None;
        state.last_error = None;
        state.install_status = None;
        state.skill_wire_error = None;
        let ctx = egui::Context::default();
        let mut raw = egui::RawInput::default();
        raw.screen_rect = Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(1280.0, 800.0),
        ));
        let _ = ctx.run(raw, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                render_grok_pane(
                    ui,
                    &mut state,
                    None,
                    Color32::from_rgb(0x4C, 0x63, 0xE0),
                    Color32::WHITE,
                    Color32::WHITE,
                    Color32::GRAY,
                    Color32::RED,
                    &mut |_cols, _rows| Ok(()),
                    &mut || {},
                    &mut || {},
                    &mut || {},
                );
            });
        });
        assert!(state.session.is_none());
        assert!(!state.keyboard_captured);
    }

    #[test]
    fn ensure_skill_turns_checklist_skill_green() {
        let dir = std::env::temp_dir().join(format!("ghidrust-gui-skill-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut state = GrokPaneState::new();
        ensure_skill_for_project(&mut state, &dir, None);
        assert!(
            state.skill_wire_error.is_none(),
            "{:?}",
            state.skill_wire_error
        );
        let skill = pane_start_checklist(&dir)
            .into_iter()
            .find(|r| r.label == "Skill")
            .expect("Skill row");
        assert!(skill.ok, "detail={}", skill.detail);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_line_is_one_sentence_not_the_checklist() {
        let dir = std::env::temp_dir().join(format!("ghidrust-gui-status-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut state = GrokPaneState::new();
        state.grok_bin = Some(PathBuf::from("grok"));
        state.version_probe = None;
        state.status = None;
        state.last_error = None;
        state.install_status = None;
        state.skill_wire_error = None;
        let rows = pane_start_checklist(&dir);
        assert!(
            rows.iter().any(|r| !r.ok),
            "an empty project still fails file checks that Start writes"
        );
        let ready = grok_status_line(&state);
        assert_eq!(ready.text, "Grok ready");
        assert!(!ready.alert);
        assert!(!ready.text.contains('\n'));

        state.version_probe = Some("0.1.0\nextra".into());
        assert_eq!(grok_status_line(&state).text, "Grok ready · 0.1.0");

        state.version_probe = None;
        state.grok_bin = None;
        let missing = grok_status_line(&state);
        assert_eq!(missing.text, "Grok not found");
        assert!(missing.alert);

        state.last_error = Some("boom\nsecond".into());
        assert_eq!(grok_status_line(&state).text, "boom");

        state.last_error = None;
        state.install_status = Some(
            "Started installer: winget\nWhen it finishes, open Setup and choose Re-scan for grok."
                .into(),
        );
        assert_eq!(grok_status_line(&state).text, "Started installer: winget");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
