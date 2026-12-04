//! Optional naming / OO hints for Stage-1 emit (R2 / R6).
//!
//! Built from a [`ghidrust_core::Program`] when available: imports, function
//! names, and RTTI class names. Never invents callees that are not in the program.

use ghidrust_core::{rtti_catalog, rtti_catalog_cached, Program};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Automatic RTTI scan cap for unanalyzed binaries during hint generation (16 MiB).
/// Larger binaries use already-recovered `prog.rtti` or cached RTTI so single-function
/// and GPU decompile stay fast without triggering a whole-binary RTTI scan.
const AUTO_RTTI_SCAN_MAX_BYTES: usize = 16 * 1024 * 1024;

/// Extra context Stage-1 uses when pretty-printing calls and methods.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EmitHints {
    /// Absolute call target VA → display name (import or function).
    pub call_names: BTreeMap<u64, String>,
    /// When true, first recovered param is rendered as `this`.
    pub method_this: bool,
    /// Optional class name for `this` (`ClassName *this`).
    pub this_class: Option<String>,
    /// Known vtable base VA → class name (for virtual-call comments).
    pub vtable_classes: BTreeMap<u64, String>,
}

impl EmitHints {
    /// Collect call-site names from functions + imports + RTTI on `prog`.
    pub fn from_program(prog: &Program) -> Self {
        let mut hints = EmitHints::default();
        for f in &prog.analysis.functions {
            if !f.name.is_empty() {
                hints.call_names.insert(f.entry, f.name.clone());
            }
        }
        // User renames win over analyzer names.
        for (entry, name) in &prog.edits.renames {
            hints.call_names.insert(*entry, name.clone());
        }
        for imp in &prog.imports {
            let sym = match &imp.name {
                Some(n) if !n.is_empty() => n.clone(),
                _ => match imp.ordinal {
                    Some(o) => format!("ord_{o}"),
                    None => continue,
                },
            };
            let name = if imp.dll.is_empty() {
                sym
            } else {
                format!("{}!{sym}", imp.dll)
            };
            if imp.iat_va != 0 {
                hints.call_names.insert(imp.iat_va, name);
            }
        }
        if !prog.rtti.classes.is_empty() {
            for c in &prog.rtti.classes {
                if c.name.is_empty() {
                    continue;
                }
                if let Some(va) = c.vtable_va {
                    hints.vtable_classes.insert(va, c.name.clone());
                }
            }
        } else if let Some(entries) = rtti_catalog_cached(prog) {
            for c in entries {
                if c.name.is_empty() {
                    continue;
                }
                for &va in &c.vtable_vas {
                    hints.vtable_classes.insert(va, c.name.clone());
                }
                if let Some(va) = c.vtable_va {
                    hints.vtable_classes.insert(va, c.name.clone());
                }
            }
        } else {
            let total_bytes: usize = prog.blocks.iter().map(|b| b.bytes.len()).sum();
            if total_bytes <= AUTO_RTTI_SCAN_MAX_BYTES {
                if let Ok((entries, _, _)) = rtti_catalog(prog) {
                    for c in entries {
                        if c.name.is_empty() {
                            continue;
                        }
                        for &va in &c.vtable_vas {
                            hints.vtable_classes.insert(va, c.name.clone());
                        }
                        if let Some(va) = c.vtable_va {
                            hints.vtable_classes.insert(va, c.name.clone());
                        }
                    }
                }
            }
        }
        hints
    }

    pub fn name_for_call(&self, target: u64) -> Option<&str> {
        self.call_names.get(&target).map(|s| s.as_str())
    }

    pub fn class_for_vtable(&self, va: u64) -> Option<&str> {
        self.vtable_classes.get(&va).map(|s| s.as_str())
    }

    /// Enable `this` rendering when `entry` looks like a method on `class`.
    pub fn with_method_this(mut self, class: impl Into<String>) -> Self {
        self.method_this = true;
        self.this_class = Some(class.into());
        self
    }
}
