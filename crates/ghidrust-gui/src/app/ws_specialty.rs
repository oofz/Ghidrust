//! Specialty panes (IL2CPP, Unity, inventory, filesystem, artifacts).
//!
//! Draw functions stay in [`crate::tool_panes`]: provider windows already call
//! `ui_il2cpp_metadata`, `ui_il2cpp_methods`, `ui_il2cpp_icalls`,
//! `ui_il2cpp_touch_map`, `ui_il2cpp_stubs`, `ui_unity_inventory`,
//! `ui_install_inventory`, `ui_file_system_browser`, `ui_analysis_artifacts`,
//! `ui_gpu_decompile_dialog_header`, and `ui_gpu_decompile_dialog_result`.
//!
//! Quiet frames are applied inside those functions from egui visuals
//! (`apply_spec`). This is a Reverse provider group, not a rail mode, so
//! `mod.rs` does not need a new draw hook.
