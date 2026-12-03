//! Which surface the GPUI window paints.
//!
//! The decisions are pure so tests can lock the CodeBrowser information
//! architecture without opening a window. Clicks still go through
//! `gpui_click::perform`.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Body {
    Start,
    ProjectFiles,
    CodeBrowser,
    Defend,
    Debug,
    Agent,
    Settings,
    Palette,
    Tool,
}

/// Program tree and symbol tree stay in the left dock. Every other tool is one
/// inspector that replaces the listing split until it is closed.
pub fn is_inspector(tool: &str) -> bool {
    !tool.is_empty() && tool != "program" && tool != "symbol"
}

pub fn body(ready: bool, program: bool, workspace: &str, palette: bool, tool: &str) -> Body {
    if (tool == "program" || tool == "symbol") && program {
        return Body::CodeBrowser;
    }
    if is_inspector(tool) {
        return Body::Tool;
    }
    if palette || workspace == "Search" {
        return Body::Palette;
    }
    match workspace {
        "Defend" => return Body::Defend,
        "Debug" => return Body::Debug,
        "Agent" => return Body::Agent,
        "Settings" => return Body::Settings,
        "Reverse" => return Body::CodeBrowser,
        _ => {}
    }
    if ready {
        return Body::ProjectFiles;
    }
    Body::Start
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Frame {
    pub trees: bool,
    pub listing_split: bool,
    pub inspector: bool,
    pub bottom: bool,
    pub bottom_expanded: bool,
}

pub fn frame(kind: Body, program: bool, bottom_focus: bool) -> Frame {
    match kind {
        Body::CodeBrowser if !program => Frame {
            trees: false,
            listing_split: false,
            inspector: false,
            bottom: false,
            bottom_expanded: false,
        },
        Body::CodeBrowser => Frame {
            trees: true,
            listing_split: true,
            inspector: false,
            bottom: true,
            bottom_expanded: bottom_focus,
        },
        Body::Tool if program => Frame {
            trees: true,
            listing_split: false,
            inspector: true,
            bottom: true,
            bottom_expanded: bottom_focus,
        },
        Body::Tool => Frame {
            trees: false,
            listing_split: false,
            inspector: true,
            bottom: false,
            bottom_expanded: false,
        },
        Body::Agent => Frame {
            trees: false,
            listing_split: false,
            inspector: false,
            bottom: true,
            bottom_expanded: true,
        },
        _ => Frame {
            trees: false,
            listing_split: false,
            inspector: false,
            bottom: false,
            bottom_expanded: false,
        },
    }
}

/// Recent-project row: file name, then the full path.
pub fn recent_row(path: &str) -> (String, String) {
    let name = std::path::Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(path)
        .to_string();
    (name, path.to_string())
}

#[allow(dead_code)]
pub fn start_actions() -> &'static [&'static str] {
    &["Open project", "Create project"]
}

/// Opening a tool replaces the previous one. The two names are never combined.
#[allow(dead_code)]
pub fn replace_tool(next: &str) -> String {
    next.to_string()
}

/// Desktop window chrome. These are px, not phone dp.
/// The whole top bar is 40. Menu and list rows stay in the 32–40 range.
/// Icon glyphs are 20 inside a 32 hit target. Body is 14, labels 12, code 13.
pub const DESKTOP_BAR_H: f32 = 40.0;
pub const DESKTOP_MENU_ROW_H: f32 = 32.0;
pub const DESKTOP_LIST_ROW_H: f32 = 36.0;
pub const DESKTOP_TWO_LINE: f32 = 40.0;
pub const DESKTOP_RAIL_W: f32 = 80.0;
pub const DESKTOP_ICON: f32 = 20.0;
pub const DESKTOP_HIT: f32 = 32.0;
pub const DESKTOP_BODY: f32 = 14.0;
pub const DESKTOP_LABEL: f32 = 12.0;
pub const DESKTOP_MENU: f32 = 13.0;
pub const DESKTOP_CODE: f32 = 13.0;
pub const DESKTOP_TITLE: f32 = 16.0;
pub const DESKTOP_RADIUS: f32 = 8.0;
pub const DESKTOP_CARD_RADIUS: f32 = 16.0;
pub const DESKTOP_DIALOG_RADIUS: f32 = 28.0;
pub const DESKTOP_INSET: f32 = 16.0;
pub const DESKTOP_SPACE: f32 = 8.0;
pub const DESKTOP_DIALOG_W: f32 = 560.0;

/// One command in a menu. Labels are the ledger labels.
pub struct MenuItem {
    pub id: &'static str,
    pub label: &'static str,
}

pub struct Menu {
    pub name: &'static str,
    pub items: &'static [MenuItem],
}

const fn item(id: &'static str, label: &'static str) -> MenuItem {
    MenuItem { id, label }
}

/// Menu bar order. Each list is only that menu's commands.
pub const MENUS: &[Menu] = &[
    Menu {
        name: "File",
        items: &[
            item("file.new_project", "New Project…"),
            item("file.open_project", "Open Project…"),
            item("file.load", "Open / Load binary…"),
            item("file.import", "Import binary into project…"),
            item("file.add_to_program", "Add To Program…"),
            item("file.batch_import", "Batch Import…"),
            item("file.save", "Save analysis results…"),
            item("file.save_as", "Save As…"),
            item("file.export", "Export Program…"),
            item("file.load_pdb", "Load PDB File…"),
            item("file.parse_c", "Parse C Source…"),
            item("file.print", "Print…"),
            item("file.close", "Close program"),
            item("file.exit", "Exit"),
        ],
    },
    Menu {
        name: "Edit",
        items: &[
            item("edit.undo", "Undo"),
            item("edit.redo", "Redo"),
            item("edit.clear_selection", "Clear selection"),
            item("edit.tool_options", "Tool Options…"),
            item("edit.program_options", "Options for program…"),
            item("edit.plugin_path", "Plugin Path…"),
            item("edit.key_bindings", "Key Bindings…"),
        ],
    },
    Menu {
        name: "Analysis",
        items: &[
            item("analysis.auto", "Auto Analyze…"),
            item("analysis.run_selected", "Run selected analyzers"),
            item("analysis.analyze_all", "Analyze All Open…"),
            item("analysis.one_shot", "One Shot Analysis"),
            item("analysis.gpu_decompile", "GPU Decompile…"),
        ],
    },
    Menu {
        name: "Navigation",
        items: &[
            item("nav.back", "Back"),
            item("nav.forward", "Forward"),
            item("nav.address", "Go to address…"),
            item("nav.entry", "Go to entry"),
            item("nav.next_fn", "Next Function (Ctrl+Down)"),
            item("nav.prev_fn", "Previous Function (Ctrl+Up)"),
            item("nav.next_data", "Next Data"),
            item("nav.next_undef", "Next Undefined"),
            item("nav.next_bookmark", "Next Bookmark"),
            item("nav.prev_bookmark", "Previous Bookmark"),
        ],
    },
    Menu {
        name: "Search",
        items: &[
            item("search.memory", "Search memory…"),
            item("search.text", "Search program text…"),
            item("search.strings", "For Strings…"),
            item("search.crypto_constants", "For Crypto Constants…"),
            item("search.recovered_strings", "For Recovered Strings…"),
            item("search.crypto_caps", "For Crypto Capabilities…"),
            item("search.decrypt", "Decrypt…"),
            item("search.scalars", "For Scalars…"),
            item("search.addr_tables", "For Address Tables…"),
            item("search.insn_patterns", "Instruction Patterns…"),
            item("search.direct_refs", "For Direct References…"),
            item("search.match_insn", "For Matching Instructions…"),
            item("search.repeat", "Repeat Search"),
            item("search.results", "Search Results"),
        ],
    },
    Menu {
        name: "Select",
        items: &[
            item("select.all", "All"),
            item("select.all_in_view", "All in View"),
            item("select.clear", "Clear"),
            item("select.complement", "Complement"),
            item("select.bytes", "Bytes"),
            item("select.instructions", "Instructions"),
            item("select.data", "Data"),
            item("select.undefined", "Undefined"),
            item("select.function", "Function"),
            item("select.subroutine", "Subroutine"),
            item("select.fwd_refs", "Forward Refs"),
            item("select.back_refs", "Backward Refs"),
            item("select.table", "Create Table From Selection"),
        ],
    },
    Menu {
        name: "Tools",
        items: &[
            item("tools.create_fn", "Create Function"),
            item("tools.vtable", "VTable Probe"),
            item("tools.diff", "Program Differences…"),
            item("tools.compare", "Compare Program…"),
            item("tools.checksum", "Generate Checksum…"),
            item("tools.processor", "Processor options…"),
            item("tools.manual", "Processor Manual…"),
            item("tools.insn_table", "Instruction Table"),
            item("tools.bit_patterns", "Function Bit Patterns Explorer"),
            item("tools.benchmarks", "Benchmarks"),
            item("tools.decode", "Decode Support"),
            item("analysis.gpu_decompile", "GPU Decompile…"),
        ],
    },
    Menu {
        name: "Graph",
        items: &[
            item("graph.fn", "Function Graph"),
            item("graph.call", "Function Call Graph"),
            item("graph.trees", "Function Call Trees"),
            item("graph.block", "Block Flow"),
            item("graph.code", "Code Flow"),
            item("graph.calls", "Calls"),
            item("graph.data", "Data Flow"),
        ],
    },
    Menu {
        name: "Window",
        items: &[
            item("window.dock.project", "Project Tree (dock)"),
            item("window.dock.program", "Program Tree (dock)"),
            item("window.dock.symbol", "Symbol Tree (dock)"),
            item("window.dock.console", "Console (dock)"),
            item("window.center.overview", "Overview"),
            item("window.center.listing", "Listing"),
            item("window.center.decompiler", "Decompiler"),
            item("window.center.datatypes", "Data Type Manager"),
            item("window.providers", "Providers"),
            item("window.debugger", "Debugger"),
            item("window.network", "Network"),
            item("window.plugins", "Configure plugins…"),
            item("window.layouts", "Save Tool Layout…"),
        ],
    },
    Menu {
        name: "Debugger",
        items: &[
            item("dbg.launch", "Launch…"),
            item("dbg.attach", "Attach…"),
            item("dbg.disconnect", "Disconnect"),
            item("dbg.continue", "Continue (F5)"),
            item("dbg.interrupt", "Interrupt"),
            item("dbg.step_into", "Step Into (F7)"),
            item("dbg.step_over", "Step Over (F8)"),
            item("dbg.step_out", "Step Out (Shift+F8)"),
            item("dbg.breakpoint", "Toggle Breakpoint (F3)"),
            item("dbg.watches", "Show Watches Pane"),
            item("dbg.resume", "Resume"),
            item("dbg.detach", "Detach"),
            item("dbg.refresh_debug", "Refresh debug"),
            item("dbg.follow_pc", "Follow PC"),
        ],
    },
    Menu {
        name: "Network",
        items: &[
            item("net.show_connections", "Show Connections"),
            item("net.show_capture", "Show Capture"),
            item("net.show_alerts", "Show Alerts"),
            item("net.show_rules", "Show Rules"),
            item("net.show_dig", "Show Dig"),
            item("net.refresh_connections", "Refresh Connections"),
            item("net.tool_mode", "Network tool mode"),
        ],
    },
    Menu {
        name: "Help",
        items: &[
            item("help.contents", "Contents (F1)"),
            item("help.on", "Help On…"),
            item("help.api", "API Help"),
            item("help.prefs", "User Preferences"),
            item("help.log", "Show Log"),
            item("help.about", "About Ghidrust"),
            item("help.roadmap", "Roadmap…"),
        ],
    },
];

pub fn menu_named(name: &str) -> Option<&'static Menu> {
    MENUS.iter().find(|menu| menu.name == name)
}

/// Where a menu list is drawn.
///
/// `x` is the clicked label's left edge. `y` is the bottom of the menu bar.
/// The list starts at that point, so it cannot cover the labels in the bar.
pub fn menu_popup_origin(label_left: f32, bar_bottom: f32) -> (f32, f32) {
    let y = if bar_bottom < DESKTOP_BAR_H {
        DESKTOP_BAR_H
    } else {
        bar_bottom
    };
    (label_left, y)
}

/// Label, then a shortcut hint when the ledger label already includes one.
pub fn menu_label_parts(label: &str) -> (&str, Option<&str>) {
    if let Some((name, hint)) = label.rsplit_once(" (") {
        if let Some(hint) = hint.strip_suffix(')') {
            if !hint.is_empty() {
                return (name, Some(hint));
            }
        }
    }
    (label, None)
}

/// Visual separator lines inside dropdown menus between logical groups.
pub fn menu_separator_before(menu: &str, item_id: &str) -> bool {
    matches!(
        (menu, item_id),
        ("File", "file.load")
            | ("File", "file.save")
            | ("File", "file.load_pdb")
            | ("File", "file.close")
            | ("File", "file.exit")
            | ("Edit", "edit.tool_options")
            | ("Analysis", "analysis.gpu_decompile")
            | ("Navigation", "nav.address")
            | ("Navigation", "nav.next_fn")
            | ("Navigation", "nav.next_bookmark")
            | ("Search", "search.strings")
            | ("Search", "search.scalars")
            | ("Search", "search.repeat")
            | ("Select", "select.bytes")
            | ("Select", "select.fwd_refs")
            | ("Select", "select.table")
            | ("Tools", "tools.diff")
            | ("Tools", "tools.processor")
            | ("Graph", "graph.block")
            | ("Window", "window.center.overview")
            | ("Window", "window.providers")
            | ("Window", "window.plugins")
            | ("Debugger", "dbg.continue")
            | ("Debugger", "dbg.breakpoint")
            | ("Debugger", "dbg.resume")
            | ("Network", "net.refresh_connections")
            | ("Help", "help.prefs")
            | ("Help", "help.about")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpui_click::{perform, show_tool, ClickState};

    #[test]
    fn gpui_start_screen_is_only_the_empty_window() {
        assert_eq!(body(false, false, "Project", false, ""), Body::Start);
        assert_eq!(start_actions(), ["Open project", "Create project"]);
        let (name, path) = recent_row(r"C:\work\Case");
        assert_eq!(name, "Case");
        assert_eq!(path, r"C:\work\Case");
    }

    #[test]
    fn gpui_project_without_a_binary_is_the_file_tree() {
        assert_eq!(body(true, false, "Project", false, ""), Body::ProjectFiles);
        assert_eq!(body(true, false, "Reverse", false, ""), Body::CodeBrowser);
        let frame_proj = frame(Body::ProjectFiles, false, false);
        assert!(!frame_proj.trees);
        assert!(!frame_proj.listing_split);
        assert!(!frame_proj.bottom);
        let frame_rev_empty = frame(Body::CodeBrowser, false, false);
        assert!(!frame_rev_empty.trees);
        assert!(!frame_rev_empty.listing_split);
        assert!(!frame_rev_empty.bottom);
    }

    #[test]
    fn gpui_reverse_with_a_program_is_the_codebrowser() {
        let kind = body(true, true, "Reverse", false, "");
        assert_eq!(kind, Body::CodeBrowser);
        let slots = frame(kind, true, false);
        assert!(slots.trees);
        assert!(slots.listing_split);
        assert!(slots.bottom);
        assert!(!slots.bottom_expanded);
        assert!(frame(kind, true, true).bottom_expanded);
    }

    #[test]
    fn gpui_open_tool_from_search_replaces_the_center() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/tiny_x64.pe");
        let mut st = ClickState::default();
        st.picked = Some(path);
        perform("file.load", &mut st);
        assert!(st.program.is_some(), "{}", st.status);
        perform("pane.pane_entropy", &mut st);
        assert_eq!(st.tool, "entropy");
        assert_eq!(st.workspace, "Search");
        assert!(is_inspector(&st.tool));
        perform("pane.pane_defined_strings", &mut st);
        assert_eq!(st.tool, replace_tool("strings"));
        assert_ne!(st.tool, "entropy");
        let kind = body(true, true, &st.workspace, false, &st.tool);
        assert_eq!(kind, Body::Tool);
        let frame = frame(kind, true, false);
        assert!(frame.inspector);
        assert!(!frame.listing_split);
        assert!(frame.trees);
    }

    #[test]
    fn gpui_program_and_symbol_trees_stay_in_the_left_dock() {
        assert!(!is_inspector("program"));
        assert!(!is_inspector("symbol"));
        assert_eq!(body(true, true, "Search", false, "program"), Body::CodeBrowser);
        assert_eq!(body(true, true, "Search", false, "symbol"), Body::CodeBrowser);
    }

    #[test]
    fn gpui_empty_program_handlers_set_a_status_line() {
        for id in [
            "pane.pane_program_tree_win",
            "pane.pane_symbol_tree_win",
            "pane.pane_entropy",
            "pane.pane_defined_strings",
            "graph.fn",
        ] {
            let mut st = ClickState::default();
            perform(id, &mut st);
            assert!(
                st.status.contains("No program"),
                "{id} {:?}",
                st.status
            );
            assert!(st.tool.is_empty(), "{id} opened a tool with no program");
        }
        let mut st = ClickState::default();
        show_tool(&mut st, "editor");
        show_tool(&mut st, "python");
        assert_eq!(st.tool, "python");
        assert_eq!(body(false, false, &st.workspace, false, &st.tool), Body::Tool);
    }

    #[test]
    fn gpui_agent_expands_the_bottom_dock() {
        let frame = frame(Body::Agent, true, false);
        assert!(frame.bottom && frame.bottom_expanded);
        assert!(!frame.listing_split);
    }

    #[test]
    fn gpui_menu_bar_lists_each_group_alone() {
        let names: Vec<_> = MENUS.iter().map(|menu| menu.name).collect();
        assert_eq!(MENUS.len(), 12);
        assert_eq!(
            names,
            [
                "File", "Edit", "Analysis", "Navigation", "Search", "Select", "Tools", "Graph",
                "Window", "Debugger", "Network", "Help",
            ]
        );
        assert_eq!(DESKTOP_BAR_H, 40.0);
        assert_eq!(DESKTOP_MENU_ROW_H, 32.0);
        assert!(DESKTOP_LIST_ROW_H <= 40.0 && DESKTOP_LIST_ROW_H >= 32.0);
        assert!(DESKTOP_ICON <= 24.0 && DESKTOP_ICON >= 20.0);
        assert_eq!(DESKTOP_RAIL_W, 80.0);
        let file = menu_named("File").unwrap();
        assert!(file.items.iter().any(|item| item.id == "file.new_project"));
        assert!(file.items.iter().any(|item| item.id == "file.exit"));
        assert!(file.items.iter().all(|item| item.id.starts_with("file.")));
        assert!(file.items.iter().all(|item| {
            !item.label.contains("Defend")
                && !item.label.contains("Debug")
                && !item.id.starts_with("net.")
                && !item.id.starts_with("dbg.")
        }));
        assert!(menu_named("Search")
            .unwrap()
            .items
            .iter()
            .all(|item| item.id.starts_with("search.")));
        assert!(menu_named("Debugger")
            .unwrap()
            .items
            .iter()
            .all(|item| item.id.starts_with("dbg.")));
        assert!(menu_named("Network")
            .unwrap()
            .items
            .iter()
            .all(|item| item.id.starts_with("net.")));
        let (name, hint) = menu_label_parts("Continue (F5)");
        assert_eq!(name, "Continue");
        assert_eq!(hint, Some("F5"));
    }

    #[test]
    fn gpui_file_and_help_menus_open_under_their_labels() {
        let file_left = 96.0;
        let help_left = 712.0;
        let file = menu_popup_origin(file_left, DESKTOP_BAR_H);
        let help = menu_popup_origin(help_left, DESKTOP_BAR_H);
        assert_eq!(file.0, file_left);
        assert_eq!(help.0, help_left);
        assert_ne!(file.0, help.0);
        assert_ne!(file.0, 0.0);
        assert_ne!(help.0, 0.0);
        assert!(file.1 >= DESKTOP_BAR_H);
        assert!(help.1 >= DESKTOP_BAR_H);
        assert_eq!(file.1, DESKTOP_BAR_H);
        assert_eq!(help.1, DESKTOP_BAR_H);
        let too_high = menu_popup_origin(file_left, 0.0);
        assert!(too_high.1 >= DESKTOP_BAR_H);
    }

    #[test]
    fn gpui_start_commands_set_status_without_a_program() {
        for id in ["start.open", "start.create", "start.recent"] {
            let mut st = ClickState::default();
            perform(id, &mut st);
            assert!(!st.status.is_empty(), "{id}");
            assert!(st.program.is_none());
        }
    }
}
