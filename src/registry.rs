//! The fleet registry: Bacchetta's durable store for the
//! fleet-management design (DESIGN.md §2). Where `store` keeps
//! the Stage 0/1 device inventory for the MCP tool surface, the
//! registry is the fleet model: devices keyed by client
//! certificate fingerprint, identity evidence kept as
//! append-only attributed rows, inventory as immutable
//! snapshots, per-device capability advertisements, and
//! versioned desired-state documents.
//!
//! The discipline is the inventory store's, carried over: one
//! JSON file under the server home, bounded on read, rewritten
//! whole (write-then-rename) on change. A fleet is a household,
//! not a cloud; the bounds say so. All timestamps are unix
//! seconds supplied by the caller — the registry never reads a
//! clock, so registry behaviour is reproducible in tests and
//! twin runs are comparable.
//!
//! Identity rule (DESIGN.md §1.1): `cert_fingerprint` is the
//! identity key. Hostnames, serials, and addresses are evidence
//! fields in `EvidenceRow`s — they corroborate or contradict,
//! they never key a record.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::update::{Rollout, UpdatePlan};

/// Hard bound on the registry file.
pub const MAX_REGISTRY_BYTES: u64 = 1024 * 1024;
/// Hard bound on enrolled fleet devices.
pub const MAX_FLEET_DEVICES: usize = 256;
/// Hard bound on stored snapshots (they are the audit trail of
/// what devices claimed to run; the bound forces rotation
/// policy to be an explicit later decision, not silent growth).
pub const MAX_SNAPSHOTS: usize = 4096;

/// The fleet error shape: a stable machine code plus a human
/// message, the same shape as `store::StoreError` and
/// `scep::ScepError`.
#[derive(Debug)]
pub struct FleetError {
    pub code: &'static str,
    pub message: String,
}

impl FleetError {
    pub fn new(code: &'static str, message: impl Into<String>) -> FleetError {
        FleetError {
            code,
            message: message.into(),
        }
    }
}

/// A fleet operating system. The fleet model is wider than the
/// Stage 0/1 tool surface's three platforms: the design covers
/// three Linux flavours separately because their package
/// backends differ fundamentally (DESIGN.md §3).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FleetOs {
    LinuxMint,
    Arch,
    NixOs,
    Windows11,
    Android,
    Ios,
}

impl FleetOs {
    pub fn parse(raw: &str) -> Option<FleetOs> {
        match raw {
            "linux_mint" => Some(FleetOs::LinuxMint),
            "arch" => Some(FleetOs::Arch),
            "nixos" => Some(FleetOs::NixOs),
            "windows_11" => Some(FleetOs::Windows11),
            "android" => Some(FleetOs::Android),
            "ios" => Some(FleetOs::Ios),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            FleetOs::LinuxMint => "linux_mint",
            FleetOs::Arch => "arch",
            FleetOs::NixOs => "nixos",
            FleetOs::Windows11 => "windows_11",
            FleetOs::Android => "android",
            FleetOs::Ios => "ios",
        }
    }
}

/// Device lifecycle status (DESIGN.md §2.1). `Suspended` is
/// the revocation state: the certificate is refused at
/// authentication from the moment the status lands.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceStatus {
    Active,
    Suspended,
    Retired,
}

impl DeviceStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            DeviceStatus::Active => "active",
            DeviceStatus::Suspended => "suspended",
            DeviceStatus::Retired => "retired",
        }
    }
}

/// How the device's certificate was issued (DESIGN.md §2.1).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Provenance {
    ImageBaked,
    MdmPushed,
    PhysicalTouch,
    ScepMdm,
}

impl Provenance {
    pub fn as_str(&self) -> &'static str {
        match self {
            Provenance::ImageBaked => "image-baked",
            Provenance::MdmPushed => "mdm-pushed",
            Provenance::PhysicalTouch => "physical-touch",
            Provenance::ScepMdm => "scep-mdm",
        }
    }
}

/// One enrolled identity (DESIGN.md §2.1). The current
/// certificate lives in the `cert_*` fields; every superseded
/// certificate is in `cert_history`, so the fingerprint chain
/// is preserved across rotations.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct FleetDevice {
    pub device_id: String,
    /// SHA-256 of the current client certificate (DER), hex.
    /// The identity key. Unique across the registry.
    pub cert_fingerprint: String,
    pub cert_serial: String,
    pub cert_not_after: String,
    pub os: FleetOs,
    pub enrollment_provenance: Provenance,
    pub enrollment_token_id: String,
    pub enrolled_at: u64,
    pub first_seen_at: u64,
    pub last_seen_at: u64,
    pub status: DeviceStatus,
    pub group_ids: Vec<String>,
    pub cert_history: Vec<CertHistoryEntry>,
}

/// A superseded or revoked certificate in a device's chain.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CertHistoryEntry {
    pub cert_fingerprint: String,
    pub cert_serial: String,
    pub cert_not_after: String,
    pub issued_at: u64,
    pub superseded_at: u64,
    /// True when this certificate ended by revocation rather
    /// than rotation.
    pub revoked: bool,
}

/// Where an evidence row came from (DESIGN.md §2.2). Every row
/// is attributed; unattributed claims are not evidence.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceSource {
    #[default]
    SelfReport,
    Tailnet,
    Lan,
    Mdm,
}

impl EvidenceSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            EvidenceSource::SelfReport => "self-report",
            EvidenceSource::Tailnet => "tailnet",
            EvidenceSource::Lan => "lan",
            EvidenceSource::Mdm => "mdm",
        }
    }
}

/// One attributed identity-evidence observation (DESIGN.md
/// §2.2). Rows are append-only: a later row that contradicts an
/// earlier one is a finding, never an overwrite.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct EvidenceRow {
    pub device_id: String,
    pub observed_at: u64,
    pub source: EvidenceSource,
    pub hardware_uuid: Option<String>,
    pub serial_numbers: Vec<String>,
    pub hostname: Option<String>,
    pub os_name: Option<String>,
    pub os_version: Option<String>,
    pub os_build: Option<String>,
    pub arch: Option<String>,
    pub tailnet_node_id: Option<String>,
    pub wireguard_pubkey: Option<String>,
    pub tailnet_ip: Option<String>,
    pub lan_mac_addrs: Vec<String>,
    pub last_lan_ip: Option<String>,
    pub mdm_udid: Option<String>,
    pub supervised: Option<bool>,
}

/// One package in an inventory snapshot. `source` is mandatory
/// (DESIGN.md §2.3): "installed" means different things per
/// platform and the update path depends on it — `apt`,
/// `pacman`, `nix`, `winget`, `msi`, `store`, `windows-update`,
/// `msys2:<env>`, `play`, `device-owner-pushed`, `sideloaded`,
/// `mdm-vpp`, `mdm-manifest`, `app-store-user`, or `manual`
/// (visible, never managed).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PackageEntry {
    pub name: String,
    pub version: String,
    pub source: String,
    pub architecture: Option<String>,
}

/// Why a snapshot was taken (DESIGN.md §2.3).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SnapshotTrigger {
    Enrollment,
    Scheduled,
    PreUpdate,
    PostUpdate,
    OnDemand,
}

impl SnapshotTrigger {
    pub fn as_str(&self) -> &'static str {
        match self {
            SnapshotTrigger::Enrollment => "enrollment",
            SnapshotTrigger::Scheduled => "scheduled",
            SnapshotTrigger::PreUpdate => "pre-update",
            SnapshotTrigger::PostUpdate => "post-update",
            SnapshotTrigger::OnDemand => "on-demand",
        }
    }
}

/// An immutable inventory snapshot (DESIGN.md §2.3).
/// Verification is a comparison of snapshots, which is only
/// possible because they are never mutated after the fact.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct InventorySnapshot {
    pub snapshot_id: String,
    pub device_id: String,
    pub taken_at: u64,
    pub trigger: SnapshotTrigger,
    pub packages: Vec<PackageEntry>,
    pub os_patch_level: Option<String>,
}

/// A package backend (DESIGN.md §3). One interface, six
/// platform realities; the registry records which apply.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
    Apt,
    Pacman,
    NixOs,
    Winget,
    Msys2,
    WindowsUpdate,
    AndroidAgent,
    IosMdm,
}

impl Backend {
    pub fn parse(raw: &str) -> Option<Backend> {
        match raw {
            "apt" => Some(Backend::Apt),
            "pacman" => Some(Backend::Pacman),
            "nixos" => Some(Backend::NixOs),
            "winget" => Some(Backend::Winget),
            "msys2" => Some(Backend::Msys2),
            "windows_update" => Some(Backend::WindowsUpdate),
            "android_agent" => Some(Backend::AndroidAgent),
            "ios_mdm" => Some(Backend::IosMdm),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Backend::Apt => "apt",
            Backend::Pacman => "pacman",
            Backend::NixOs => "nixos",
            Backend::Winget => "winget",
            Backend::Msys2 => "msys2",
            Backend::WindowsUpdate => "windows_update",
            Backend::AndroidAgent => "android_agent",
            Backend::IosMdm => "ios_mdm",
        }
    }
}

/// How honestly a backend can roll back (DESIGN.md §3):
/// NixOS generation rollback is the only unqualified `Full`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RollbackSupport {
    Unsupported,
    BestEffort,
    Full,
}

impl RollbackSupport {
    pub fn as_str(&self) -> &'static str {
        match self {
            RollbackSupport::Unsupported => "unsupported",
            RollbackSupport::BestEffort => "best_effort",
            RollbackSupport::Full => "full",
        }
    }
}

/// What one device can be asked to do (DESIGN.md §2.4),
/// derived from platform reality and stored explicitly.
/// Capabilities are checked before operator approval — an
/// operator cannot approve a device into a capability its
/// platform does not have.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CapabilityAdvertisement {
    pub device_id: String,
    pub backends: Vec<Backend>,
    pub can_inventory: bool,
    pub can_diff: bool,
    pub can_apply: bool,
    pub can_reboot: bool,
    pub can_rollback: RollbackSupport,
    pub declared_at: u64,
    pub agent_version: String,
}

/// The advertisement for an OS: the backends that apply to
/// it, and the step flags as they honestly stand. Inventory
/// works at enrollment (the self-report is an inventory).
/// Diff and apply exist only where a backend implements the
/// §3 contract — at T1 that was nowhere, and every flag stood
/// false rather than emulated; T2's Linux backends (apt,
/// pacman) implement the contract, so LinuxMint and Arch flip
/// `can_diff`/`can_apply` here. The advertisement is the only
/// switch (a plan approval against an advertisement without
/// the flags is refused at the capability check, by design);
/// advertisements already recorded keep the flags they were
/// recorded with until re-declared.
pub fn advertisement_for(
    os: FleetOs,
    device_id: &str,
    agent_version: &str,
    now: u64,
) -> CapabilityAdvertisement {
    let (backends, can_rollback, can_diff, can_apply) = match os {
        FleetOs::LinuxMint => (vec![Backend::Apt], RollbackSupport::BestEffort, true, true),
        FleetOs::Arch => (
            vec![Backend::Pacman],
            RollbackSupport::BestEffort,
            true,
            true,
        ),
        FleetOs::NixOs => (vec![Backend::NixOs], RollbackSupport::Full, false, false),
        FleetOs::Windows11 => (
            vec![Backend::Winget, Backend::Msys2, Backend::WindowsUpdate],
            RollbackSupport::BestEffort,
            false,
            false,
        ),
        FleetOs::Android => (
            vec![Backend::AndroidAgent],
            RollbackSupport::BestEffort,
            false,
            false,
        ),
        FleetOs::Ios => (
            vec![Backend::IosMdm],
            RollbackSupport::Unsupported,
            false,
            false,
        ),
    };
    CapabilityAdvertisement {
        device_id: device_id.to_string(),
        backends,
        can_inventory: true,
        can_diff,
        can_apply,
        can_reboot: false,
        can_rollback,
        declared_at: now,
        agent_version: agent_version.to_string(),
    }
}

/// A version constraint in a desired-state entry.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "version")]
pub enum Constraint {
    Exact(String),
    AtLeast(String),
    Present,
    Absent,
}

/// One desired-state entry (DESIGN.md §2.5).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DesiredEntry {
    pub name: String,
    pub constraint: Constraint,
    /// Required where the platform needs disambiguation
    /// (e.g. `msys2:ucrt64`); compared against the snapshot's
    /// per-package source at diff time.
    pub source: Option<String>,
}

/// Whether a desired-state document binds one device or a
/// fleet group. Device scope overrides group scope.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "id")]
pub enum Scope {
    Device(String),
    Group(String),
}

/// A versioned desired-state document (DESIGN.md §2.5). A
/// diff is always against a named revision.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DesiredState {
    pub scope: Scope,
    pub backend: Backend,
    pub entries: Vec<DesiredEntry>,
    pub os_policy: Option<String>,
    pub revision: u64,
    pub authored_by: String,
    pub authored_at: u64,
}

/// A one-shot enrollment token (DESIGN.md §5.1). Only the
/// SHA-256 of the token is stored — the token itself is a
/// bearer secret shown once at minting, like the approval
/// channel's tokens. A token authorises issuance, nothing
/// else: it is single-use and short-lived.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct EnrollmentToken {
    pub token_id: String,
    pub token_hash: String,
    pub minted_by: String,
    pub minted_at: u64,
    pub expires_at: u64,
    pub used_at: Option<u64>,
    pub intended_os: Option<FleetOs>,
    pub provenance: Provenance,
}

/// The registry file's contents. Counters make every minted
/// ID deterministic: the same sequence of operations mints
/// the same IDs, which is what makes twin-run comparison
/// meaningful.
#[derive(Default, Deserialize, Serialize)]
struct RegistryData {
    version: u32,
    device_seq: u64,
    snapshot_seq: u64,
    token_seq: u64,
    plan_seq: u64,
    rollout_seq: u64,
    devices: Vec<FleetDevice>,
    evidence: Vec<EvidenceRow>,
    snapshots: Vec<InventorySnapshot>,
    advertisements: Vec<CapabilityAdvertisement>,
    desired_states: Vec<DesiredState>,
    tokens: Vec<EnrollmentToken>,
    plans: Vec<UpdatePlan>,
    rollouts: Vec<Rollout>,
}

pub struct Registry {
    path: PathBuf,
    data: RegistryData,
}

impl Registry {
    /// Load the registry at `path`, or start empty when the
    /// file does not exist. A file over the bound, or one that
    /// does not parse, is an error — never a silent reset of
    /// the fleet's identity records.
    pub fn load(path: PathBuf) -> Result<Registry, FleetError> {
        let data = match std::fs::metadata(&path) {
            Ok(meta) => {
                if meta.len() > MAX_REGISTRY_BYTES {
                    return Err(FleetError::new(
                        "registry_too_large",
                        format!(
                            "registry file is {} bytes; bound is {MAX_REGISTRY_BYTES}",
                            meta.len()
                        ),
                    ));
                }
                let text = std::fs::read_to_string(&path).map_err(|e| {
                    FleetError::new(
                        "registry_read_failed",
                        format!("cannot read {}: {e}", path.display()),
                    )
                })?;
                serde_json::from_str::<RegistryData>(&text).map_err(|e| {
                    FleetError::new(
                        "registry_parse_failed",
                        format!("cannot parse {}: {e}", path.display()),
                    )
                })?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => RegistryData {
                version: 1,
                ..RegistryData::default()
            },
            Err(e) => {
                return Err(FleetError::new(
                    "registry_read_failed",
                    format!("cannot stat {}: {e}", path.display()),
                ));
            }
        };
        if data.devices.len() > MAX_FLEET_DEVICES {
            return Err(FleetError::new(
                "registry_too_many_devices",
                format!(
                    "registry holds {} devices; bound is {MAX_FLEET_DEVICES}",
                    data.devices.len()
                ),
            ));
        }
        if data.snapshots.len() > MAX_SNAPSHOTS {
            return Err(FleetError::new(
                "registry_too_many_snapshots",
                format!(
                    "registry holds {} snapshots; bound is {MAX_SNAPSHOTS}",
                    data.snapshots.len()
                ),
            ));
        }
        Ok(Registry { path, data })
    }

    fn save(&self) -> Result<(), FleetError> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                FleetError::new(
                    "registry_write_failed",
                    format!("cannot create {}: {e}", parent.display()),
                )
            })?;
        }
        let text = serde_json::to_string_pretty(&self.data).map_err(|e| {
            FleetError::new(
                "registry_write_failed",
                format!("cannot serialize registry: {e}"),
            )
        })?;
        // Write-then-rename so a crash mid-write cannot leave
        // a torn registry behind.
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, text).map_err(|e| {
            FleetError::new(
                "registry_write_failed",
                format!("cannot write {}: {e}", tmp.display()),
            )
        })?;
        std::fs::rename(&tmp, &self.path).map_err(|e| {
            FleetError::new(
                "registry_write_failed",
                format!("cannot replace {}: {e}", self.path.display()),
            )
        })
    }

    /// Persist pending changes. Mutations accumulate in memory
    /// and land through this one door, so a failed step never
    /// leaves a half-written registry.
    pub fn persist(&self) -> Result<(), FleetError> {
        self.save()
    }

    // -- ID minting -------------------------------------------------

    pub fn mint_device_id(&mut self) -> String {
        self.data.device_seq += 1;
        format!("dev-{:04}", self.data.device_seq)
    }

    pub fn mint_snapshot_id(&mut self) -> String {
        self.data.snapshot_seq += 1;
        format!("snap-{:04}", self.data.snapshot_seq)
    }

    pub fn mint_token_id(&mut self) -> String {
        self.data.token_seq += 1;
        format!("tok-{:04}", self.data.token_seq)
    }

    pub fn mint_plan_id(&mut self) -> String {
        self.data.plan_seq += 1;
        format!("plan-{:04}", self.data.plan_seq)
    }

    pub fn mint_rollout_id(&mut self) -> String {
        self.data.rollout_seq += 1;
        format!("rollout-{:04}", self.data.rollout_seq)
    }

    // -- Devices ----------------------------------------------------

    pub fn devices(&self) -> &[FleetDevice] {
        &self.data.devices
    }

    pub fn device(&self, device_id: &str) -> Option<&FleetDevice> {
        self.data.devices.iter().find(|d| d.device_id == device_id)
    }

    pub fn device_mut(&mut self, device_id: &str) -> Option<&mut FleetDevice> {
        self.data
            .devices
            .iter_mut()
            .find(|d| d.device_id == device_id)
    }

    /// The identity lookup: a certificate fingerprint resolves
    /// to at most one device — current certificates and the
    /// preserved history chain are both searched, so a rotated
    /// device is still itself.
    pub fn device_by_fingerprint(&self, fingerprint: &str) -> Option<&FleetDevice> {
        self.data.devices.iter().find(|d| {
            d.cert_fingerprint == fingerprint
                || d.cert_history
                    .iter()
                    .any(|h| h.cert_fingerprint == fingerprint)
        })
    }

    pub fn add_device(&mut self, device: FleetDevice) -> Result<(), FleetError> {
        if self.device(&device.device_id).is_some() {
            return Err(FleetError::new(
                "device_id_taken",
                format!("a device with id {} is already enrolled", device.device_id),
            ));
        }
        if self
            .device_by_fingerprint(&device.cert_fingerprint)
            .is_some()
        {
            return Err(FleetError::new(
                "identity_already_enrolled",
                "this certificate fingerprint is already bound to an enrolled identity".to_string(),
            ));
        }
        if self.data.devices.len() >= MAX_FLEET_DEVICES {
            return Err(FleetError::new(
                "registry_full",
                format!("fleet bound of {MAX_FLEET_DEVICES} devices reached"),
            ));
        }
        self.data.devices.push(device);
        Ok(())
    }

    // -- Evidence and snapshots (append-only) -----------------------

    pub fn append_evidence(&mut self, row: EvidenceRow) {
        self.data.evidence.push(row);
    }

    pub fn evidence_for(&self, device_id: &str) -> Vec<&EvidenceRow> {
        self.data
            .evidence
            .iter()
            .filter(|r| r.device_id == device_id)
            .collect()
    }

    pub fn append_snapshot(&mut self, snapshot: InventorySnapshot) -> Result<(), FleetError> {
        if self.data.snapshots.len() >= MAX_SNAPSHOTS {
            return Err(FleetError::new(
                "registry_snapshot_bound",
                format!("snapshot bound of {MAX_SNAPSHOTS} reached"),
            ));
        }
        self.data.snapshots.push(snapshot);
        Ok(())
    }

    pub fn snapshots_for(&self, device_id: &str) -> Vec<&InventorySnapshot> {
        self.data
            .snapshots
            .iter()
            .filter(|s| s.device_id == device_id)
            .collect()
    }

    pub fn snapshot(&self, snapshot_id: &str) -> Option<&InventorySnapshot> {
        self.data
            .snapshots
            .iter()
            .find(|s| s.snapshot_id == snapshot_id)
    }

    // -- Advertisements and desired state ---------------------------

    pub fn set_advertisement(&mut self, advertisement: CapabilityAdvertisement) {
        if let Some(existing) = self
            .data
            .advertisements
            .iter_mut()
            .find(|a| a.device_id == advertisement.device_id)
        {
            *existing = advertisement;
        } else {
            self.data.advertisements.push(advertisement);
        }
    }

    pub fn advertisement(&self, device_id: &str) -> Option<&CapabilityAdvertisement> {
        self.data
            .advertisements
            .iter()
            .find(|a| a.device_id == device_id)
    }

    /// Author a desired-state revision. Revisions are
    /// per (scope, backend) and strictly increasing; authoring
    /// an old revision number again is a refusal, so a diff is
    /// always against an unambiguous document.
    pub fn author_desired_state(&mut self, state: DesiredState) -> Result<(), FleetError> {
        let current = self
            .data
            .desired_states
            .iter()
            .filter(|s| s.scope == state.scope && s.backend == state.backend)
            .map(|s| s.revision)
            .max();
        if let Some(current) = current
            && state.revision <= current
        {
            return Err(FleetError::new(
                "desired_revision_not_monotonic",
                format!(
                    "revision {} does not advance the current revision {current} for this scope and backend",
                    state.revision
                ),
            ));
        }
        self.data.desired_states.push(state);
        Ok(())
    }

    pub fn desired_state(&self, scope: &Scope, backend: Backend) -> Option<&DesiredState> {
        self.data
            .desired_states
            .iter()
            .filter(|s| &s.scope == scope && s.backend == backend)
            .max_by_key(|s| s.revision)
    }

    // -- Tokens -------------------------------------------------------

    pub fn add_token(&mut self, token: EnrollmentToken) {
        self.data.tokens.push(token);
    }

    pub fn token_by_hash(&self, token_hash: &str) -> Option<&EnrollmentToken> {
        self.data.tokens.iter().find(|t| t.token_hash == token_hash)
    }

    pub fn token_mut_by_hash(&mut self, token_hash: &str) -> Option<&mut EnrollmentToken> {
        self.data
            .tokens
            .iter_mut()
            .find(|t| t.token_hash == token_hash)
    }

    // -- Plans and rollouts -------------------------------------------

    pub fn add_plan(&mut self, plan: UpdatePlan) {
        self.data.plans.push(plan);
    }

    pub fn plan(&self, plan_id: &str) -> Option<&UpdatePlan> {
        self.data.plans.iter().find(|p| p.plan_id == plan_id)
    }

    pub fn plan_mut(&mut self, plan_id: &str) -> Option<&mut UpdatePlan> {
        self.data.plans.iter_mut().find(|p| p.plan_id == plan_id)
    }

    pub fn add_rollout(&mut self, rollout: Rollout) {
        self.data.rollouts.push(rollout);
    }

    pub fn rollout(&self, rollout_id: &str) -> Option<&Rollout> {
        self.data
            .rollouts
            .iter()
            .find(|r| r.rollout_id == rollout_id)
    }

    pub fn rollout_mut(&mut self, rollout_id: &str) -> Option<&mut Rollout> {
        self.data
            .rollouts
            .iter_mut()
            .find(|r| r.rollout_id == rollout_id)
    }

    // -- Discovery reconciliation (DESIGN.md §1.3) --------------------

    /// Reconcile discovery against enrollment, report-only.
    /// A discovered peer corroborates a device only when its
    /// WireGuard public key or tailnet node id matches an
    /// evidence row of an enrolled device; everything else is
    /// an unknown-device finding. Discovery never creates,
    /// authorises, or mutates a record — presence is not
    /// identity.
    pub fn reconcile(&self, discovered: &[DiscoveredPeer]) -> Reconciliation {
        let mut corroborated = Vec::new();
        let mut unknown = Vec::new();
        for peer in discovered {
            let matched = self.data.evidence.iter().find(|row| {
                (peer.wireguard_pubkey.is_some() && row.wireguard_pubkey == peer.wireguard_pubkey)
                    || (peer.tailnet_node_id.is_some()
                        && row.tailnet_node_id == peer.tailnet_node_id)
            });
            match matched {
                Some(row) => corroborated.push(Corroboration {
                    device_id: row.device_id.clone(),
                    tailnet_node_id: peer.tailnet_node_id.clone(),
                    wireguard_pubkey: peer.wireguard_pubkey.clone(),
                }),
                None => unknown.push(peer.clone()),
            }
        }
        Reconciliation {
            corroborated,
            unknown,
        }
    }

    // -- Twin-run comparison -------------------------------------------

    /// The registry state with every volatile field removed:
    /// timestamps, certificate material (fingerprints, serials,
    /// expiry strings), and token hashes. Two runs of the same
    /// operation sequence must produce identical projections;
    /// this is the comparison the T1 twin-run gate uses.
    pub fn deterministic_projection(&self) -> Value {
        let mut value =
            serde_json::to_value(&self.data).unwrap_or_else(|_| json!({"projection_error": true}));
        strip_volatile(&mut value);
        value
    }
}

/// Keys whose values never survive into the deterministic
/// projection, at any depth.
const VOLATILE_KEYS: &[&str] = &[
    "cert_fingerprint",
    "cert_serial",
    "cert_not_after",
    "token_hash",
    "enrolled_at",
    "first_seen_at",
    "last_seen_at",
    "observed_at",
    "taken_at",
    "declared_at",
    "authored_at",
    "minted_at",
    "expires_at",
    "used_at",
    "issued_at",
    "superseded_at",
    "created_at",
    "decided_at",
];

fn strip_volatile(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for key in VOLATILE_KEYS {
                map.remove(*key);
            }
            for child in map.values_mut() {
                strip_volatile(child);
            }
        }
        Value::Array(items) => {
            for item in items {
                strip_volatile(item);
            }
        }
        _ => {}
    }
}

/// A device the network claims to see (DESIGN.md §1.2).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DiscoveredPeer {
    pub tailnet_node_id: Option<String>,
    pub wireguard_pubkey: Option<String>,
    pub tailnet_ip: Option<String>,
    pub hostname: Option<String>,
}

/// The outcome of reconciling discovery against enrollment.
#[derive(Clone, Debug)]
pub struct Reconciliation {
    pub corroborated: Vec<Corroboration>,
    /// Discovered but not enrolled: findings, not clients.
    pub unknown: Vec<DiscoveredPeer>,
}

#[derive(Clone, Debug)]
pub struct Corroboration {
    pub device_id: String,
    pub tailnet_node_id: Option<String>,
    pub wireguard_pubkey: Option<String>,
}

/// The append-only audit log (DESIGN.md §5.4): one JSON line
/// per event, never rewritten. Every enrollment, issuance,
/// rotation, revocation, plan, verdict, and verification lands
/// here with actor, device, and timestamp.
pub struct AuditLog {
    path: PathBuf,
}

impl AuditLog {
    pub fn new(home: &Path) -> AuditLog {
        AuditLog {
            path: home.join("audit.jsonl"),
        }
    }

    pub fn append(
        &self,
        event: &str,
        actor: &str,
        device_id: Option<&str>,
        detail: &str,
        at: u64,
    ) -> Result<(), FleetError> {
        use std::io::Write;
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                FleetError::new(
                    "audit_write_failed",
                    format!("cannot create {}: {e}", parent.display()),
                )
            })?;
        }
        let line = json!({
            "at": at,
            "event": event,
            "actor": actor,
            "device_id": device_id,
            "detail": detail,
        });
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| {
                FleetError::new(
                    "audit_write_failed",
                    format!("cannot open {}: {e}", self.path.display()),
                )
            })?;
        writeln!(file, "{line}").map_err(|e| {
            FleetError::new(
                "audit_write_failed",
                format!("cannot append to {}: {e}", self.path.display()),
            )
        })
    }

    /// Read the whole log back (bounded by the file's size;
    /// the log is an audit artefact, read rarely and in full).
    pub fn read_all(&self) -> Result<Vec<Value>, FleetError> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                return Err(FleetError::new(
                    "audit_read_failed",
                    format!("cannot read {}: {e}", self.path.display()),
                ));
            }
        };
        let mut events = Vec::new();
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            events.push(serde_json::from_str::<Value>(line).map_err(|e| {
                FleetError::new(
                    "audit_parse_failed",
                    format!("cannot parse audit line: {e}"),
                )
            })?);
        }
        Ok(events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_registry(tag: &str) -> (PathBuf, Registry) {
        let dir = std::env::temp_dir().join(format!(
            "bacchetta-registry-test-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("registry.json");
        let registry = Registry::load(path).expect("fresh registry loads");
        (dir, registry)
    }

    fn device(id: &str, fingerprint: &str) -> FleetDevice {
        FleetDevice {
            device_id: id.to_string(),
            cert_fingerprint: fingerprint.to_string(),
            cert_serial: "01".to_string(),
            cert_not_after: "Jan 1 2030".to_string(),
            os: FleetOs::Arch,
            enrollment_provenance: Provenance::PhysicalTouch,
            enrollment_token_id: "tok-0001".to_string(),
            enrolled_at: 100,
            first_seen_at: 100,
            last_seen_at: 100,
            status: DeviceStatus::Active,
            group_ids: vec![],
            cert_history: vec![],
        }
    }

    #[test]
    fn registry_round_trips_through_disk() {
        let (dir, mut registry) = temp_registry("roundtrip");
        let id = registry.mint_device_id();
        registry.add_device(device(&id, "aa")).expect("add");
        registry.persist().expect("persist");
        let reloaded = Registry::load(dir.join("registry.json")).expect("reload");
        assert_eq!(reloaded.devices().len(), 1);
        assert_eq!(
            reloaded
                .device_by_fingerprint("aa")
                .map(|d| d.device_id.as_str()),
            Some(id.as_str())
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn duplicate_fingerprint_is_refused() {
        let (_dir, mut registry) = temp_registry("dupfp");
        registry
            .add_device(device("dev-0001", "aa"))
            .expect("first");
        let err = registry
            .add_device(device("dev-0002", "aa"))
            .expect_err("same fingerprint must refuse");
        assert_eq!(err.code, "identity_already_enrolled");
    }

    #[test]
    fn corrupt_registry_is_an_error_not_a_reset() {
        let dir = std::env::temp_dir().join(format!(
            "bacchetta-registry-test-{}-corrupt",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("registry.json");
        std::fs::write(&path, "{not json").expect("write");
        match Registry::load(path) {
            Ok(_) => panic!("corrupt registry must error"),
            Err(e) => assert_eq!(e.code, "registry_parse_failed"),
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn desired_state_revisions_are_monotonic() {
        let (_dir, mut registry) = temp_registry("desired");
        let scope = Scope::Device("dev-0001".to_string());
        let state = |revision: u64| DesiredState {
            scope: scope.clone(),
            backend: Backend::Pacman,
            entries: vec![],
            os_policy: None,
            revision,
            authored_by: "operator".to_string(),
            authored_at: 100,
        };
        registry.author_desired_state(state(1)).expect("rev 1");
        registry.author_desired_state(state(2)).expect("rev 2");
        let err = registry
            .author_desired_state(state(2))
            .expect_err("replayed revision must refuse");
        assert_eq!(err.code, "desired_revision_not_monotonic");
        assert_eq!(
            registry
                .desired_state(&scope, Backend::Pacman)
                .map(|s| s.revision),
            Some(2)
        );
    }

    #[test]
    fn reconciliation_corroborates_only_enrolled_peers() {
        let (_dir, mut registry) = temp_registry("reconcile");
        registry.add_device(device("dev-0001", "aa")).expect("add");
        registry.append_evidence(EvidenceRow {
            device_id: "dev-0001".to_string(),
            observed_at: 100,
            source: EvidenceSource::Tailnet,
            wireguard_pubkey: Some("wg-key-1".to_string()),
            tailnet_node_id: Some("node-1".to_string()),
            ..EvidenceRow::default()
        });
        let known = DiscoveredPeer {
            tailnet_node_id: Some("node-1".to_string()),
            wireguard_pubkey: Some("wg-key-1".to_string()),
            tailnet_ip: None,
            hostname: None,
        };
        let rogue = DiscoveredPeer {
            tailnet_node_id: Some("node-9".to_string()),
            wireguard_pubkey: Some("wg-key-9".to_string()),
            tailnet_ip: None,
            hostname: Some("totally-a-printer".to_string()),
        };
        let outcome = registry.reconcile(&[known, rogue]);
        assert_eq!(outcome.corroborated.len(), 1);
        assert_eq!(outcome.corroborated[0].device_id, "dev-0001");
        assert_eq!(outcome.unknown.len(), 1);
        assert_eq!(
            outcome.unknown[0].hostname.as_deref(),
            Some("totally-a-printer")
        );
    }
}
