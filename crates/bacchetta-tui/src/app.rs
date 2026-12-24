//! TUI application state and logic. Rendering lives in `ui`;
//! this module owns the fleet view, the read-only query results,
//! and the pending-action queue, and it is where the gate is
//! consulted. No mutation path exists here: the strongest thing
//! this app can do to a device is ask it questions.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, channel};

use bacchetta::capability::{DeviceRecord, Enrollment, Platform};
use bacchetta::gate::{Action, Approval};
use bacchetta_ui_core::model::{self, PendingAction};

/// The three surfaces, mirroring the GUI's.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum View {
    Inventory,
    Diagnostics,
    Approvals,
}

impl View {
    pub const ALL: [View; 3] = [View::Inventory, View::Diagnostics, View::Approvals];

    pub fn title(&self) -> &'static str {
        match self {
            View::Inventory => "Inventory",
            View::Diagnostics => "Diagnostics",
            View::Approvals => "Approvals",
        }
    }

    pub fn next(&self) -> View {
        match self {
            View::Inventory => View::Diagnostics,
            View::Diagnostics => View::Approvals,
            View::Approvals => View::Inventory,
        }
    }
}

/// The gated actions an operator can compose into the queue, in
/// display order. The USB entries (Phase 2) evaluate against the
/// device record's USB state block exactly as the server would;
/// execution is always the server's, never the UI's.
pub const COMPOSABLE_ACTIONS: [Action; 7] = [
    Action::PackageInstall,
    Action::PackageUpdate,
    Action::Reboot,
    Action::PushWake,
    Action::UsbPair,
    Action::UsbBackup,
    Action::UsbErase,
];

/// State of one read-only query (diagnostics or package list).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum QueryState {
    Running,
    Done(String),
    Failed(String),
}

/// A finished background query, delivered to the event loop.
pub struct QueryDone {
    pub key: String,
    pub result: Result<String, String>,
}

/// Which single-line input is being edited, if any.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Editing {
    Package,
    Approver,
}

pub struct App {
    pub home: PathBuf,
    pub devices: Vec<DeviceRecord>,
    pub selected: usize,
    pub view: View,
    pub queries: HashMap<String, QueryState>,
    query_tx: Sender<QueryDone>,
    query_rx: Receiver<QueryDone>,
    pub pending: Vec<PendingAction>,
    next_seq: u64,
    pub compose_action: usize,
    pub compose_selected: usize,
    /// The presented approver name for verdict display. Setting a
    /// name shows what the gate would decide on a presented
    /// approval; the server still verifies the approval token
    /// channel-side before anything executes, and this app never
    /// executes.
    pub approver: String,
    /// The package id staged for the next composed install/update.
    pub package_text: String,
    pub editing: Option<Editing>,
    pub edit_buffer: String,
    pub status: String,
}

impl App {
    /// Load the real inventory from the store under `home`.
    pub fn load(home: PathBuf) -> App {
        let (devices, status) = match model::load_devices(&home) {
            Ok(devices) => {
                let status = format!("{} device(s) in inventory", devices.len());
                (devices, status)
            }
            Err(e) => (Vec::new(), format!("inventory load failed: {e}")),
        };
        let (query_tx, query_rx) = channel();
        App {
            home,
            devices,
            selected: 0,
            view: View::Inventory,
            queries: HashMap::new(),
            query_tx,
            query_rx,
            pending: Vec::new(),
            next_seq: 1,
            compose_action: 0,
            compose_selected: 0,
            approver: String::new(),
            package_text: String::new(),
            editing: None,
            edit_buffer: String::new(),
            status,
        }
    }

    /// A fixed demonstration fleet for captures and tests. Not a
    /// real inventory: transports are documentation-range
    /// addresses and the iOS UDID is all zeroes.
    pub fn fixture() -> App {
        let (query_tx, query_rx) = channel();
        App {
            home: PathBuf::from("(fixture)"),
            devices: vec![
                DeviceRecord {
                    id: "pixel-8".to_string(),
                    label: "Pixel 8 (kitchen)".to_string(),
                    platform: Platform::Android,
                    transport: "192.0.2.10:5555".to_string(),
                    enrollment: Enrollment::NotApplicable,
                    usb: None,
                },
                DeviceRecord {
                    id: "desk-win".to_string(),
                    label: "Desk PC (Windows)".to_string(),
                    platform: Platform::Windows,
                    transport: "desk-win.tailnet".to_string(),
                    enrollment: Enrollment::NotApplicable,
                    usb: None,
                },
                DeviceRecord {
                    id: "iphone-15".to_string(),
                    label: "iPhone 15 (supervised)".to_string(),
                    platform: Platform::Ios,
                    transport: "00008110-0000000000000000".to_string(),
                    enrollment: Enrollment::EnrolledSupervised,
                    usb: None,
                },
                DeviceRecord {
                    id: "iphone-se".to_string(),
                    label: "iPhone SE (unenrolled)".to_string(),
                    platform: Platform::Ios,
                    transport: "00008110-1111111111111111".to_string(),
                    enrollment: Enrollment::Unenrolled,
                    usb: None,
                },
            ],
            selected: 0,
            view: View::Inventory,
            queries: HashMap::new(),
            query_tx,
            query_rx,
            pending: Vec::new(),
            next_seq: 1,
            compose_action: 0,
            compose_selected: 0,
            approver: String::new(),
            package_text: String::new(),
            editing: None,
            edit_buffer: String::new(),
            status: "fixture fleet (captures/tests)".to_string(),
        }
    }

    pub fn selected_device(&self) -> Option<&DeviceRecord> {
        self.devices.get(self.selected)
    }

    pub fn move_selection(&mut self, delta: i32) {
        if self.devices.is_empty() {
            return;
        }
        let len = self.devices.len() as i32;
        let next = (self.selected as i32 + delta).rem_euclid(len);
        self.selected = next as usize;
    }

    /// The approval object the verdict display uses: a presented
    /// approval when an approver name is set, else none.
    pub fn presented_approval(&self) -> Option<Approval> {
        let by = self.approver.trim();
        if by.is_empty() {
            None
        } else {
            Some(Approval {
                approved_by: by.to_string(),
                note: None,
                proof: None,
                verified: false,
            })
        }
    }

    fn query_key(device_id: &str, kind: &str) -> String {
        format!("{device_id}:{kind}")
    }

    /// Kick off a read-only query for the selected device on a
    /// worker thread (the backend bounds it at 20 s). `kind` is
    /// "diagnostics" or "packages".
    pub fn start_query(&mut self, kind: &'static str) {
        let Some(device) = self.selected_device().cloned() else {
            self.status = "no device selected".to_string();
            return;
        };
        let key = Self::query_key(&device.id, kind);
        if self.queries.get(&key) == Some(&QueryState::Running) {
            return;
        }
        self.queries.insert(key.clone(), QueryState::Running);
        self.status = format!("{kind} for {}: running…", device.id);
        let tx = self.query_tx.clone();
        let home = self.home.clone();
        std::thread::spawn(move || {
            let result = run_query(&home, &device, kind);
            let _ = tx.send(QueryDone { key, result });
        });
    }

    /// Drain finished queries into state. Called every event tick.
    pub fn poll_queries(&mut self) {
        while let Ok(done) = self.query_rx.try_recv() {
            let state = match &done.result {
                Ok(text) => QueryState::Done(text.clone()),
                Err(e) => QueryState::Failed(e.clone()),
            };
            self.status = format!("{}: finished", done.key);
            self.queries.insert(done.key, state);
        }
    }

    pub fn query_state(&self, device_id: &str, kind: &str) -> Option<&QueryState> {
        self.queries.get(&Self::query_key(device_id, kind))
    }

    /// Seed a query state directly (captures and tests; live use
    /// goes through `start_query`).
    pub fn insert_query_state(&mut self, device_id: &str, kind: &str, state: QueryState) {
        self.queries.insert(Self::query_key(device_id, kind), state);
    }

    /// Compose a pending action for the selected device with the
    /// currently chosen action. The package text, if an edit is in
    /// flight or was last entered, rides along for install/update.
    pub fn compose_pending(&mut self) {
        let Some(device) = self.selected_device() else {
            self.status = "no device selected".to_string();
            return;
        };
        let action = COMPOSABLE_ACTIONS[self.compose_action % COMPOSABLE_ACTIONS.len()];
        let package = match action {
            Action::PackageInstall | Action::PackageUpdate => {
                let text = self.package_text.trim();
                if text.is_empty() {
                    None
                } else {
                    Some(text.to_string())
                }
            }
            _ => None,
        };
        let pending = PendingAction {
            seq: self.next_seq,
            action,
            device_id: device.id.clone(),
            package,
        };
        self.next_seq += 1;
        self.status = format!(
            "queued #{} {} for {}",
            pending.seq,
            pending.action.as_str(),
            pending.device_id
        );
        self.pending.push(pending);
        self.compose_selected = self.pending.len() - 1;
    }

    pub fn remove_selected_pending(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        let idx = self.compose_selected.min(self.pending.len() - 1);
        let removed = self.pending.remove(idx);
        self.status = format!("removed #{}", removed.seq);
        if self.compose_selected >= self.pending.len() && self.compose_selected > 0 {
            self.compose_selected -= 1;
        }
    }

    pub fn cycle_action(&mut self, delta: i32) {
        let len = COMPOSABLE_ACTIONS.len() as i32;
        self.compose_action = (self.compose_action as i32 + delta).rem_euclid(len) as usize;
    }

    pub fn begin_edit(&mut self, field: Editing) {
        self.editing = Some(field);
        self.edit_buffer = match field {
            Editing::Approver => self.approver.clone(),
            Editing::Package => self.package_text.clone(),
        };
    }

    pub fn commit_edit(&mut self) {
        match self.editing {
            Some(Editing::Approver) => {
                self.approver = self.edit_buffer.trim().to_string();
                self.status = if self.approver.is_empty() {
                    "approver cleared — verdicts show PENDING".to_string()
                } else {
                    format!("approver presented as {:?}", self.approver)
                };
            }
            Some(Editing::Package) => {
                self.package_text = self.edit_buffer.trim().to_string();
                self.status = "package text set for the next composed action".to_string();
            }
            None => {}
        }
        self.editing = None;
    }

    pub fn cancel_edit(&mut self) {
        self.editing = None;
        self.edit_buffer.clear();
    }
}

/// Run one read-only query on a fresh current-thread runtime.
/// The backend call is the server's own dispatch; its result JSON
/// is pretty-printed for display, errors surface as `code: msg`.
fn run_query(home: &std::path::Path, device: &DeviceRecord, kind: &str) -> Result<String, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime: {e}"))?;
    let result = runtime.block_on(async {
        match kind {
            "packages" => model::package_list(home, device).await,
            _ => model::diagnostics(home, device).await,
        }
    });
    match result {
        Ok(value) => Ok(serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string())),
        Err(e) => Err(format!("{}: {}", e.code, e.message)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixture_fleet_covers_the_platforms() {
        let app = App::fixture();
        assert_eq!(app.devices.len(), 4);
        assert_eq!(
            app.selected_device().map(|d| d.id.as_str()),
            Some("pixel-8")
        );
    }

    #[test]
    fn selection_wraps() {
        let mut app = App::fixture();
        app.move_selection(-1);
        assert_eq!(app.selected, 3);
        app.move_selection(1);
        assert_eq!(app.selected, 0);
    }

    #[test]
    fn composed_action_is_pending_without_an_approver() {
        let mut app = App::fixture();
        app.compose_pending();
        assert_eq!(app.pending.len(), 1);
        let line = app.pending[0].verdict_line(&app.devices, app.presented_approval().as_ref());
        assert_eq!(line, "PENDING operator_approval_required");
    }

    #[test]
    fn capability_refusal_is_visible_in_the_queue() {
        let mut app = App::fixture();
        app.selected = 3; // unenrolled iPhone: declares no capabilities
        app.compose_pending();
        app.begin_edit(Editing::Approver);
        app.edit_buffer = "operator".to_string();
        app.commit_edit();
        let line = app.pending[0].verdict_line(&app.devices, app.presented_approval().as_ref());
        assert_eq!(line, "REFUSED capability_not_declared");
    }
}
