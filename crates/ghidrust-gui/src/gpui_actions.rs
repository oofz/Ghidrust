//! Click handlers shared by the GPUI window and tests.
//! Missing project, program, session, or alert becomes a status string.

use crate::app::{load_recent_projects, save_recent_projects};
use crate::menu_actions::{parse_hex_pattern, search_memory, search_program_text};
use crate::network::NetworkState;
use ghidrust_core::{Instruction, Program, Project};
use std::path::Path;

pub fn load_recent() -> Vec<String> {
    load_recent_projects()
}

pub fn remember_recent(recent: &mut Vec<String>, dir: &str) {
    let dir = dir.trim().to_string();
    if dir.is_empty() {
        return;
    }
    recent.retain(|p| p != &dir);
    recent.insert(0, dir);
    recent.truncate(12);
    save_recent_projects(recent);
}

pub fn open_project_dir(path: &Path) -> Result<Project, String> {
    if path.as_os_str().is_empty() {
        return Err("Open project cancelled".into());
    }
    if !path.is_dir() {
        return Err(format!("error: not a project folder: {}", path.display()));
    }
    Project::open(path).map_err(|e| format!("error: {e}"))
}

pub fn create_project_dir(path: &Path) -> Result<Project, String> {
    if path.as_os_str().is_empty() {
        return Err("Create project cancelled".into());
    }
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "project".into());
    Project::create(path, name).map_err(|e| format!("error: {e}"))
}

pub fn search_memory_lines(
    program: Option<&Program>,
    line: &str,
) -> Result<(Vec<String>, String), String> {
    let Some(prog) = program else {
        return Err("No program open".into());
    };
    let pat = parse_hex_pattern(line)?;
    let found = search_memory(prog, &pat, 500);
    let n = found.len();
    let lines = found
        .iter()
        .take(80)
        .map(|hit| format!("{:#x} {} +{}", hit.va, hit.block, hit.offset_in_block))
        .collect();
    Ok((
        lines,
        format!("Memory search: {n} hit(s) for '{}'", line.trim()),
    ))
}

pub fn search_text_lines(
    program: Option<&Program>,
    listing: &[Instruction],
    query: &str,
    case_insensitive: bool,
) -> Result<(Vec<String>, String), String> {
    let Some(prog) = program else {
        return Err("No program open".into());
    };
    let query = query.trim();
    if query.is_empty() {
        return Err("Search: empty query".into());
    }
    let found = search_program_text(prog, listing, query, case_insensitive, 500);
    let n = found.len();
    let lines = found
        .iter()
        .take(80)
        .map(|hit| {
            let va = hit.va.map(|v| format!("{v:#x} ")).unwrap_or_default();
            format!("{va}{} {}", hit.kind, hit.text)
        })
        .collect();
    Ok((lines, format!("Text search: {n} hit(s) for '{query}'")))
}

pub fn enable_ips(network: &mut NetworkState) -> String {
    match network.set_ips_policy(true) {
        Ok(()) => crate::network::ips_toggle_reason(network.ips_elevated).into(),
        Err(e) => e,
    }
}

pub fn quarantine_click(network: &mut NetworkState, id: &str) -> String {
    let id = id.trim();
    if id.is_empty() {
        return "no quarantine plan — nothing was moved".into();
    }
    match network.click_quarantine(id) {
        Ok(()) => format!("Quarantine applied for {id}"),
        Err(e) => e,
    }
}

pub fn grok_blockers(bin_exists: bool, cli_exists: bool) -> Option<String> {
    if !bin_exists {
        return Some(
            "Grok not found. Open Setup in the egui GUI or install grok.exe.".into(),
        );
    }
    if !cli_exists {
        return Some("ghidrust CLI not found next to the GUI or on PATH".into());
    }
    None
}

pub fn save_blockers(has_project: bool, has_program: bool, active_id: Option<&str>) -> Option<String> {
    if !has_project || active_id.is_none() {
        return Some("no active project file — import a binary into a project".into());
    }
    if !has_program {
        return Some("no program loaded".into());
    }
    None
}

pub fn select_blockers(has_va: bool) -> Option<String> {
    if has_va {
        None
    } else {
        Some("Select a listing address first".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn open_project_cancel_and_missing_folder_set_status() {
        let missing = open_project_dir(Path::new(""));
        assert_eq!(missing.unwrap_err(), "Open project cancelled");
        let absent = open_project_dir(Path::new("Z:\\no-such-ghidrust-project"));
        let err = absent.unwrap_err();
        assert!(err.contains("error"), "{err}");
    }

    #[test]
    fn create_project_cancel_sets_status() {
        let err = create_project_dir(Path::new("")).unwrap_err();
        assert_eq!(err, "Create project cancelled");
    }

    #[test]
    fn create_and_open_project_round_trip() {
        let dir = std::env::temp_dir().join(format!(
            "ghidrust-gpui-proj-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let created = create_project_dir(&dir).unwrap();
        assert_eq!(created.root, dir);
        let opened = open_project_dir(&dir).unwrap();
        assert_eq!(opened.meta.name, created.meta.name);
        let mut recent = Vec::new();
        remember_recent(&mut recent, &dir.display().to_string());
        assert_eq!(recent[0], dir.display().to_string());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn search_without_program_sets_status() {
        let err = search_memory_lines(None, "90").unwrap_err();
        assert_eq!(err, "No program open");
        let err = search_text_lines(None, &[], "main", true).unwrap_err();
        assert_eq!(err, "No program open");
    }

    #[test]
    fn search_memory_bad_pattern_sets_status() {
        let prog = Program::new("t".into(), "raw");
        let err = search_memory_lines(Some(&prog), "zz").unwrap_err();
        assert!(!err.is_empty());
    }

    #[test]
    fn enable_ips_without_session_does_not_panic() {
        let mut network = NetworkState::default();
        assert!(!network.ips_enabled);
        let status = enable_ips(&mut network);
        assert!(!status.is_empty(), "{status}");
        assert!(
            status.contains("privilege_required") || status.contains("IPS"),
            "{status}"
        );
        if status.contains("privilege_required") {
            assert!(!network.ips_enabled);
        }
    }

    #[test]
    fn quarantine_without_alert_sets_status() {
        let mut network = NetworkState::default();
        let status = quarantine_click(&mut network, "");
        assert_eq!(status, "no quarantine plan — nothing was moved");
        let status = quarantine_click(&mut network, "missing-alert");
        assert!(
            status.contains("pending") || status.contains("plan") || status.contains("not found"),
            "{status}"
        );
    }

    #[test]
    fn grok_without_binary_or_cli_sets_status() {
        let msg = grok_blockers(false, false).unwrap();
        assert!(msg.contains("Grok not found"));
        let msg = grok_blockers(true, false).unwrap();
        assert!(msg.contains("CLI"));
        assert!(grok_blockers(true, true).is_none());
    }

    #[test]
    fn save_and_select_without_state_set_status() {
        let msg = save_blockers(false, false, None).unwrap();
        assert!(msg.contains("no active project"));
        let msg = save_blockers(true, false, Some("a")).unwrap();
        assert!(msg.contains("no program"));
        assert!(save_blockers(true, true, Some("a")).is_none());
        let msg = select_blockers(false).unwrap();
        assert!(msg.contains("listing address"));
        assert!(select_blockers(true).is_none());
    }

    #[test]
    fn recent_list_round_trip_uses_existing_store() {
        let before = load_recent();
        struct PutBack(Vec<String>);
        impl Drop for PutBack {
            fn drop(&mut self) {
                save_recent_projects(&self.0);
            }
        }
        let _restore = PutBack(before);
        let dir = PathBuf::from("C:\\ghidrust-recent-test");
        let mut recent = Vec::new();
        remember_recent(&mut recent, &dir.display().to_string());
        assert_eq!(
            recent.first().map(String::as_str),
            Some(dir.to_str().unwrap())
        );
    }
}
