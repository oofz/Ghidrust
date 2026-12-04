//! Ghidrust shell - Material 3 Dark/Light, menus/panes.
//! Icons: Google Material 3 geometry (see `icons.rs`); no emoji in the UI.
//!
//! Library surface for the CodeBrowser GUI. The binary entry is `main.rs`.

mod agent_pane;
mod branding;
mod checksum;
mod debugger;
mod decomp_tokens;
mod decrypt_ui;
mod dock_tabs;
mod entropy;
mod events;
mod gpui_actions;
mod gpui_click;
mod gpui_icons;
mod gpui_jobs;
mod gpui_layout;
mod gpui_panes;
mod graphs;
mod grok_term;
mod icons;
mod layout_tokens;
mod layouts;
mod listing;
mod mcp_host;
mod menu_actions;
mod nav;
mod network;
mod network_job;
mod panes;
mod register_manager;
mod relocations;
mod scripts;
mod theme;
mod tool_panes;
mod tray;
mod wire_dialogs;

mod app;

#[cfg(feature = "gpui-shell")]
mod gpui_shell;

#[cfg(all(test, windows))]
mod ui_review_png;

pub use app::run;
#[cfg(feature = "gpui-shell")]
pub use gpui_shell::run as run_gpui;
