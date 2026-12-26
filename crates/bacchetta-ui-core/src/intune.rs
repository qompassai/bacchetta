//! The Intune section's view model: what the CLI/TUI/GUI show
//! for the Intune-for-Apple module — the device table, the
//! policy list, and the action palette. Non-rendering, like the
//! rest of ui-core: the front ends render these rows; execution
//! happens only through the MCP server, which re-runs the gate.
//!
//! The palette encodes the module's safety design in the view:
//! destructive actions (retire / wipe / delete) are born with
//! the dry-run switch ON, and the row names the serial-retype
//! confirmation the server will demand — a UI cannot pre-arm
//! them, here or anywhere else (PLAN §4.3).

use serde_json::Value;

/// One row of the Intune device table, projected from the
/// server's `bacchetta_intune_device_list` payload.
#[derive(Clone, Debug, PartialEq)]
pub struct IntuneDeviceRow {
    pub id: String,
    pub name: String,
    pub serial: String,
    pub model: String,
    pub os_version: String,
    pub compliance: String,
    pub supervised: bool,
    pub capabilities: Vec<String>,
}

impl IntuneDeviceRow {
    pub fn from_json(v: &Value) -> Option<IntuneDeviceRow> {
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let id = s("id");
        if id.is_empty() {
            return None;
        }
        Some(IntuneDeviceRow {
            id,
            name: s("name"),
            serial: s("serial"),
            model: s("model"),
            os_version: s("os_version"),
            compliance: s("compliance"),
            supervised: v
                .get("is_supervised")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            capabilities: v
                .get("capabilities")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|c| c.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default(),
        })
    }

    pub fn table_line(&self) -> String {
        format!(
            "{}  {}  {}  iOS {}  {}  {}",
            self.serial,
            self.name,
            self.model,
            self.os_version,
            self.compliance,
            if self.supervised {
                "supervised"
            } else {
                "unsupervised"
            },
        )
    }
}

/// One entry of the Intune action palette.
#[derive(Clone, Debug, PartialEq)]
pub struct IntuneActionEntry {
    /// The MCP tool that performs it.
    pub tool: &'static str,
    /// The gate action name.
    pub gate_action: &'static str,
    pub label: &'static str,
    pub destructive: bool,
    /// The dry-run switch's initial state in every surface:
    /// destructive entries are born dry-run.
    pub dry_run_default: bool,
    /// The device capability the server will require, if any.
    pub capability: Option<&'static str>,
}

/// The palette, in presentation order. Mirrors the server tools
/// one for one; a drift between this table and the catalog is a
/// bug the tests below pin against the tool names.
pub fn action_palette() -> Vec<IntuneActionEntry> {
    vec![
        IntuneActionEntry {
            tool: "bacchetta_intune_sync",
            gate_action: "intune_sync",
            label: "Sync (check in now)",
            destructive: false,
            dry_run_default: false,
            capability: Some("intune_sync"),
        },
        IntuneActionEntry {
            tool: "bacchetta_intune_lock",
            gate_action: "intune_lock",
            label: "Remote lock",
            destructive: false,
            dry_run_default: false,
            capability: Some("intune_lock"),
        },
        IntuneActionEntry {
            tool: "bacchetta_intune_reboot",
            gate_action: "intune_reboot",
            label: "Reboot / shutdown (supervised)",
            destructive: false,
            dry_run_default: false,
            capability: Some("intune_reboot"),
        },
        IntuneActionEntry {
            tool: "bacchetta_intune_locate",
            gate_action: "intune_locate",
            label: "Locate (supervised; coordinates never persisted)",
            destructive: false,
            dry_run_default: false,
            capability: Some("intune_locate"),
        },
        IntuneActionEntry {
            tool: "bacchetta_intune_lost_mode",
            gate_action: "intune_lost_mode",
            label: "Lost mode enable/disable (supervised)",
            destructive: false,
            dry_run_default: false,
            capability: Some("intune_lost_mode"),
        },
        IntuneActionEntry {
            tool: "bacchetta_intune_retire",
            gate_action: "intune_retire",
            label: "Retire — DESTRUCTIVE (serial re-type required)",
            destructive: true,
            dry_run_default: true,
            capability: Some("intune_retire"),
        },
        IntuneActionEntry {
            tool: "bacchetta_intune_wipe",
            gate_action: "intune_wipe",
            label: "Wipe — DESTRUCTIVE (serial re-type required)",
            destructive: true,
            dry_run_default: true,
            capability: Some("intune_wipe"),
        },
        IntuneActionEntry {
            tool: "bacchetta_intune_delete",
            gate_action: "intune_delete",
            label: "Delete record — DESTRUCTIVE (serial re-type required)",
            destructive: true,
            dry_run_default: true,
            capability: Some("intune_delete"),
        },
    ]
}

/// Whether a palette entry may fire against a device row: the
/// row must declare the entry's capability. The server re-checks
/// regardless — this is presentation honesty, not enforcement.
pub fn entry_allowed(entry: &IntuneActionEntry, row: &IntuneDeviceRow) -> bool {
    match entry.capability {
        None => true,
        Some(cap) => row.capabilities.iter().any(|c| c == cap),
    }
}

/// One palette line for the list surfaces: the entry's label,
/// the dry-run state it is born with, and whether the selected
/// row's capabilities allow it. Presentation only — the server
/// re-checks capability and runs the gate on every call.
pub fn palette_line(entry: &IntuneActionEntry, row: &IntuneDeviceRow) -> String {
    let verdict = if entry_allowed(entry, row) {
        "allowed"
    } else {
        "refused — capability not declared"
    };
    if entry.dry_run_default {
        format!("{} · dry-run born on · {verdict}", entry.label)
    } else {
        format!("{} · {verdict}", entry.label)
    }
}

/// Load the device rows the front ends render, through the same
/// configuration resolution the server runs at startup: the file
/// config's `[intune]` slot resolved into a service, then the
/// device list projected into rows. The transport is the mock
/// unless a complete live slot is configured — resolution fails
/// closed, exactly as the server's does, and a failure surfaces
/// here as the page's error string, never a silent fallback.
/// Returns the rows and the serving transport's kind.
pub fn load_rows() -> Result<(Vec<IntuneDeviceRow>, &'static str), String> {
    let file =
        bacchetta::config::file_config().map_err(|e| format!("{}: {}", e.code, e.message))?;
    let config = bacchetta::intune::IntuneConfig::resolve(&file.intune)
        .map_err(|e| format!("{}: {}", e.code, e.message))?;
    let service = bacchetta::intune::IntuneService::from_config(config)
        .map_err(|e| format!("{}: {}", e.code, e.message))?;
    let kind = service.transport_kind();
    let devices = service
        .list_devices(&serde_json::json!({}))
        .map_err(|e| format!("{}: {}", e.code, e.message))?;
    let rows = devices
        .iter()
        .filter_map(|d| IntuneDeviceRow::from_json(&d.to_json()))
        .collect();
    Ok((rows, kind))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn destructive_entries_are_born_dry_run() {
        for entry in action_palette() {
            assert_eq!(
                entry.destructive, entry.dry_run_default,
                "{}: destructive entries must default to dry-run",
                entry.tool
            );
        }
    }

    #[test]
    fn palette_covers_the_server_mutation_tools() {
        let tools: Vec<&str> = action_palette().iter().map(|e| e.tool).collect();
        for want in [
            "bacchetta_intune_sync",
            "bacchetta_intune_lock",
            "bacchetta_intune_reboot",
            "bacchetta_intune_locate",
            "bacchetta_intune_lost_mode",
            "bacchetta_intune_retire",
            "bacchetta_intune_wipe",
            "bacchetta_intune_delete",
        ] {
            assert!(tools.contains(&want), "palette missing {want}");
        }
    }

    #[test]
    fn rows_project_and_gate_by_capability() {
        let row = IntuneDeviceRow::from_json(&json!({
            "id": "md-unsupervised-002",
            "name": "iPad — Reception",
            "serial": "DMPR0002K4T1",
            "model": "iPad14,5",
            "os_version": "26.0",
            "compliance": "noncompliant",
            "is_supervised": false,
            "capabilities": ["intune_read", "intune_sync", "intune_lock", "intune_wipe"],
        }))
        .expect("row parses");
        let palette = action_palette();
        let locate = palette
            .iter()
            .find(|e| e.gate_action == "intune_locate")
            .expect("locate entry");
        assert!(!entry_allowed(locate, &row));
        let wipe = palette
            .iter()
            .find(|e| e.gate_action == "intune_wipe")
            .expect("wipe entry");
        assert!(entry_allowed(wipe, &row));
        assert!(row.table_line().contains("unsupervised"));
    }

    #[test]
    fn palette_line_names_the_verdict_and_the_born_dry_run() {
        let row = IntuneDeviceRow::from_json(&json!({
            "id": "md-unsupervised-002",
            "name": "iPad — Reception",
            "serial": "DMPR0002K4T1",
            "model": "iPad14,5",
            "os_version": "26.0",
            "compliance": "noncompliant",
            "is_supervised": false,
            "capabilities": ["intune_read", "intune_sync", "intune_lock", "intune_wipe"],
        }))
        .expect("row parses");
        let palette = action_palette();
        let wipe = palette
            .iter()
            .find(|e| e.gate_action == "intune_wipe")
            .expect("wipe entry");
        let line = palette_line(wipe, &row);
        assert!(line.contains("dry-run born on"), "{line}");
        assert!(line.contains("allowed"), "{line}");
        let locate = palette
            .iter()
            .find(|e| e.gate_action == "intune_locate")
            .expect("locate entry");
        let line = palette_line(locate, &row);
        assert!(line.contains("refused"), "{line}");
        assert!(!line.contains("dry-run"), "{line}");
    }
}
