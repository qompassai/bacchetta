//! The data model both front ends render: the device inventory
//! read from the server's store, read-only backend queries
//! (diagnostics, package list), and the pending-action queue.
//!
//! The pending-action queue is the approvals surface. A pending
//! action is an *intended* mutation composed in a UI; its state is
//! the server gate's own verdict, computed by calling
//! `bacchetta::gate::decide` — the same pure function the MCP server
//! dispatches through. The UIs hold no execution path: no function
//! in this crate calls a mutation backend. An action the gate
//! allows on a presented approval is still only *shown* as
//! allowed; execution happens through the server, which verifies
//! the approval token against its key channel-side.

use std::path::{Path, PathBuf};

use bacchetta::backend::{BackendError, Backends};
use bacchetta::capability::DeviceRecord;
use bacchetta::gate::{Action, Approval, Decision};
use bacchetta::store::Store;
use serde_json::Value;

/// The bacchetta home directory (inventory, settings, MDM state),
/// resolved by the server store's own environment contract
/// (`$BACCHETTA_HOME`, default `~/.local/share/bacchetta`).
pub fn home_dir() -> Result<PathBuf, String> {
    let path = Store::path_from_env().map_err(|e| format!("{}: {}", e.code, e.message))?;
    Ok(path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(".")))
}

/// Load the inventory from the store under `home`. Read-only: the
/// store is opened and listed, never written.
pub fn load_devices(home: &Path) -> Result<Vec<DeviceRecord>, String> {
    let store = Store::load(home.join("inventory.json"))
        .map_err(|e| format!("{}: {}", e.code, e.message))?;
    Ok(store.list().to_vec())
}

/// Run the read-only diagnostics query for one device through the
/// server's own backend dispatch.
pub async fn diagnostics(home: &Path, device: &DeviceRecord) -> Result<Value, BackendError> {
    Backends::new(home.to_path_buf()).diagnostics(device).await
}

/// Run the read-only package-list query for one device.
pub async fn package_list(home: &Path, device: &DeviceRecord) -> Result<Value, BackendError> {
    Backends::new(home.to_path_buf()).package_list(device).await
}

/// One intended mutation, composed in a front end and awaiting the
/// operator's approval. Session state only: the queue is not
/// persisted, because an approval is an act of the moment — a
/// queue that survived a restart would invite stale approvals.
#[derive(Clone, Debug)]
pub struct PendingAction {
    /// Session sequence number, from 1.
    pub seq: u64,
    pub action: Action,
    pub device_id: String,
    /// Package id for install/update actions; ignored otherwise.
    pub package: Option<String>,
}

impl PendingAction {
    /// The gate's verdict for this action, exactly as the server
    /// would decide it: capability first, then approval. With no
    /// approval this is the pending state
    /// (`operator_approval_required`); a capability refusal shows
    /// even with an approval attached, because the gate checks
    /// capability before approval.
    pub fn evaluate(&self, devices: &[DeviceRecord], approval: Option<&Approval>) -> Decision {
        let device = devices.iter().find(|d| d.id == self.device_id);
        bacchetta::gate::decide(self.action, device, approval)
    }

    /// A one-line rendering of the verdict for list surfaces:
    /// `PENDING operator_approval_required`, `REFUSED <code>`, or
    /// `ALLOWED (presented approval — server executes, not the UI)`.
    pub fn verdict_line(&self, devices: &[DeviceRecord], approval: Option<&Approval>) -> String {
        match self.evaluate(devices, approval) {
            Decision::Allow => {
                "ALLOWED (presented approval — execution is the server's, not the UI's)".to_string()
            }
            Decision::Deny { code, .. } if code == "operator_approval_required" => {
                format!("PENDING {code}")
            }
            Decision::Deny { code, .. } => format!("REFUSED {code}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bacchetta::capability::{Enrollment, Platform};

    fn fleet() -> Vec<DeviceRecord> {
        vec![
            DeviceRecord {
                id: "pixel".to_string(),
                label: "Pixel (ADB)".to_string(),
                platform: Platform::Android,
                transport: "192.0.2.10:5555".to_string(),
                enrollment: Enrollment::NotApplicable,
                usb: None,
            },
            DeviceRecord {
                id: "iphone".to_string(),
                label: "iPhone (unsupervised)".to_string(),
                platform: Platform::Ios,
                transport: "00008110-0000000000000000".to_string(),
                enrollment: Enrollment::EnrolledUnsupervised,
                usb: None,
            },
        ]
    }

    #[test]
    fn unapproved_mutation_is_pending() {
        let pending = PendingAction {
            seq: 1,
            action: Action::PackageInstall,
            device_id: "pixel".to_string(),
            package: Some("org.example.app".to_string()),
        };
        assert_eq!(
            pending.verdict_line(&fleet(), None),
            "PENDING operator_approval_required"
        );
    }

    #[test]
    fn capability_refusal_shows_even_with_an_approval() {
        // An unsupervised iPhone declares no package_install
        // capability; the gate refuses structurally, approval or
        // not — the approvals surface must show exactly that.
        let pending = PendingAction {
            seq: 2,
            action: Action::PackageInstall,
            device_id: "iphone".to_string(),
            package: Some("org.example.app".to_string()),
        };
        let approval = Approval {
            approved_by: "operator".to_string(),
            note: None,
            proof: None,
            verified: false,
        };
        assert_eq!(
            pending.verdict_line(&fleet(), Some(&approval)),
            "REFUSED capability_not_declared"
        );
    }

    #[test]
    fn presented_approval_allows_but_the_ui_executes_nothing() {
        let pending = PendingAction {
            seq: 3,
            action: Action::Reboot,
            device_id: "pixel".to_string(),
            package: None,
        };
        let approval = Approval {
            approved_by: "operator".to_string(),
            note: None,
            proof: None,
            verified: false,
        };
        let line = pending.verdict_line(&fleet(), Some(&approval));
        assert!(line.starts_with("ALLOWED"), "{line}");
    }
}
