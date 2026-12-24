//! The capability model: what a device can be asked to do is a
//! function of its platform and (for iOS) its enrollment state,
//! declared per device and enforced before any backend is touched.
//! A call outside a device's declared capabilities is refused
//! cleanly with a typed error — never attempted, never faked.

use serde::{Deserialize, Serialize};

/// A device platform. The three backends differ fundamentally in
/// transport and in what the platform permits; the model says so.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    Android,
    Windows,
    Ios,
}

impl Platform {
    pub fn parse(raw: &str) -> Option<Platform> {
        match raw {
            "android" => Some(Platform::Android),
            "windows" => Some(Platform::Windows),
            "ios" => Some(Platform::Ios),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Platform::Android => "android",
            Platform::Windows => "windows",
            Platform::Ios => "ios",
        }
    }
}

/// iOS enrollment state. Android and Windows devices are
/// `NotApplicable`; the distinction only carries meaning for MDM,
/// where supervision decides whether application management and
/// OS update scheduling exist at all.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Enrollment {
    #[default]
    NotApplicable,
    /// No MDM enrollment: the server knows the device, nothing more.
    Unenrolled,
    /// MDM-enrolled but unsupervised (user/account enrollment):
    /// queries answer; application management does not exist.
    EnrolledUnsupervised,
    /// MDM-enrolled and supervised (Apple Configurator or ADE):
    /// the full MDM command set is available.
    EnrolledSupervised,
}

impl Enrollment {
    pub fn parse(raw: &str) -> Option<Enrollment> {
        match raw {
            "not_applicable" => Some(Enrollment::NotApplicable),
            "unenrolled" => Some(Enrollment::Unenrolled),
            "enrolled_unsupervised" => Some(Enrollment::EnrolledUnsupervised),
            "enrolled_supervised" => Some(Enrollment::EnrolledSupervised),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Enrollment::NotApplicable => "not_applicable",
            Enrollment::Unenrolled => "unenrolled",
            Enrollment::EnrolledUnsupervised => "enrolled_unsupervised",
            Enrollment::EnrolledSupervised => "enrolled_supervised",
        }
    }
}

/// One declarable capability. Tool handlers name the capability
/// they need; the gate checks membership before anything runs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Capability {
    Diagnostics,
    PackageList,
    PackageInstall,
    PackageUpdate,
    Reboot,
    OsUpdateSchedule,
    // The USB provisioning family (Phase 2): declared only from a
    // device record's `usb` block — see `usb_capabilities_for`.
    UsbAttachCensus,
    UsbDiagnostics,
    ProfileInstallInteractive,
    ProfileInstallSilent,
    AppInstallUsb,
    BackupUsb,
    RestoreBackupUsb,
    EraseDeviceUsb,
    OsRestoreUsb,
    DeviceNaming,
    PrepareSupervise,
    SetupSkipConfigure,
    SupervisedEscalate,
    CloudConfigRead,
}

impl Capability {
    pub fn as_str(&self) -> &'static str {
        match self {
            Capability::Diagnostics => "diagnostics",
            Capability::PackageList => "package_list",
            Capability::PackageInstall => "package_install",
            Capability::PackageUpdate => "package_update",
            Capability::Reboot => "reboot",
            Capability::OsUpdateSchedule => "os_update_schedule",
            Capability::UsbAttachCensus => "usb_attach_census",
            Capability::UsbDiagnostics => "usb_diagnostics",
            Capability::ProfileInstallInteractive => "profile_install_interactive",
            Capability::ProfileInstallSilent => "profile_install_silent",
            Capability::AppInstallUsb => "app_install_usb",
            Capability::BackupUsb => "backup_usb",
            Capability::RestoreBackupUsb => "restore_backup_usb",
            Capability::EraseDeviceUsb => "erase_device_usb",
            Capability::OsRestoreUsb => "os_restore_usb",
            Capability::DeviceNaming => "device_naming",
            Capability::PrepareSupervise => "prepare_supervise",
            Capability::SetupSkipConfigure => "setup_skip_configure",
            Capability::SupervisedEscalate => "supervised_escalate",
            Capability::CloudConfigRead => "cloud_config_read",
        }
    }
}

/// The declared capabilities of one device, computed from its
/// platform and enrollment state. This is the whole model:
///
/// - Android over ADB: the full set. ADB is a debug bridge with
///   shell reach; package install/update and reboot are native.
/// - Windows over SSH/WinRM + winget: the full set; OS update
///   scheduling rides the Windows Update stack.
/// - iOS: diagnostics (DeviceInformation) and the installed-app
///   query exist for any MDM-enrolled device. Package install and
///   update (InstallApplication on managed apps) and OS update
///   scheduling require supervision. An unenrolled iOS device
///   declares nothing but its inventory presence.
pub fn capabilities_for(platform: Platform, enrollment: Enrollment) -> Vec<Capability> {
    use Capability::*;
    match platform {
        Platform::Android | Platform::Windows => {
            vec![
                Diagnostics,
                PackageList,
                PackageInstall,
                PackageUpdate,
                Reboot,
                OsUpdateSchedule,
            ]
        }
        Platform::Ios => match enrollment {
            Enrollment::EnrolledSupervised => {
                vec![
                    Diagnostics,
                    PackageList,
                    PackageInstall,
                    PackageUpdate,
                    OsUpdateSchedule,
                ]
            }
            Enrollment::EnrolledUnsupervised => vec![Diagnostics, PackageList],
            Enrollment::Unenrolled | Enrollment::NotApplicable => vec![],
        },
    }
}

/// USB attachment state for an iOS device served by the
/// `UsbLockdownBackend` (Phase 2). Every field is read from the
/// device (lockdown values, the MCInstall cloud configuration)
/// and cached in the record — never asserted by the operator.
/// The phase ladder is the design's §2 table: an attached device
/// climbs unpaired → paired → (Setup Assistant window) →
/// supervised, and the declared capabilities climb with it.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct UsbState {
    /// A pair record for this device is held in the home.
    #[serde(default)]
    pub paired: bool,
    /// The device is in its Setup Assistant window (activated,
    /// not yet configured) — read from the cloud configuration,
    /// never from the operator.
    #[serde(default)]
    pub in_setup_assistant: bool,
    /// The device reports itself supervised (lockdown
    /// `IsSupervised`) and the supervising organization's
    /// fingerprint is the one recorded here.
    #[serde(default)]
    pub supervised: bool,
    /// SHA-256 fingerprint (hex) of the supervising
    /// organization's certificate, when one is held or read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supervision_org_fingerprint: Option<String>,
    /// The device name as last read from the device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    /// The product type as last read (e.g. `iPhone16,2`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_type: Option<String>,
    /// The iOS build as last read (`BuildVersion`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_version: Option<String>,
}

/// The USB capabilities a device declares from its attachment
/// state (DESIGN.md §2, the gate's vocabulary for the USB
/// backend). Cumulative by rung of the ladder:
///
/// - attached, unpaired: the read-only attach census only.
/// - paired: the bench verbs — diagnostics, interactive profile
///   install, app install, backup/restore, erase, OS restore,
///   naming.
/// - in the Setup Assistant window: additionally prepare /
///   supervise, silent profile install, and Setup configuration.
/// - supervised (an organization identity is held): additionally
///   the supervised escalation, silent profile install, and the
///   cloud-configuration read.
pub fn usb_capabilities_for(state: &UsbState) -> Vec<Capability> {
    use Capability::*;
    let mut caps = vec![UsbAttachCensus];
    if state.paired {
        caps.extend([
            UsbDiagnostics,
            ProfileInstallInteractive,
            AppInstallUsb,
            BackupUsb,
            RestoreBackupUsb,
            EraseDeviceUsb,
            OsRestoreUsb,
            DeviceNaming,
        ]);
    }
    if state.in_setup_assistant {
        caps.extend([PrepareSupervise, ProfileInstallSilent, SetupSkipConfigure]);
    }
    if state.supervised {
        caps.extend([SupervisedEscalate, ProfileInstallSilent, CloudConfigRead]);
    }
    // The ladder rows overlap (silent install appears twice);
    // a declaration is a set.
    let mut out: Vec<Capability> = Vec::with_capacity(caps.len());
    for cap in caps {
        if !out.contains(&cap) {
            out.push(cap);
        }
    }
    out
}

/// One inventoried device. `transport` is the platform address the
/// backend dials: an ADB target (`host:port` or serial) for
/// Android, an SSH/WinRM host for Windows, the MDM device UDID
/// for iOS.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DeviceRecord {
    pub id: String,
    pub label: String,
    pub platform: Platform,
    pub transport: String,
    pub enrollment: Enrollment,
    /// USB attachment state, present only for iOS devices the
    /// USB backend has censused. `None` for every pre-Phase-2
    /// record and for devices the USB backend has never seen;
    /// the default keeps existing inventories parsing unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usb: Option<UsbState>,
}

impl DeviceRecord {
    pub fn capabilities(&self) -> Vec<Capability> {
        let mut caps = capabilities_for(self.platform, self.enrollment);
        if let Some(usb) = &self.usb {
            for cap in usb_capabilities_for(usb) {
                if !caps.contains(&cap) {
                    caps.push(cap);
                }
            }
        }
        caps
    }

    pub fn has(&self, capability: Capability) -> bool {
        self.capabilities().contains(&capability)
    }

    /// The record as served: the stored fields plus the computed
    /// capability names, so a caller reads the declaration from
    /// the same object the gate enforces.
    pub fn to_json(&self) -> serde_json::Value {
        let caps: Vec<&str> = self.capabilities().iter().map(Capability::as_str).collect();
        let mut body = serde_json::json!({
            "id": self.id,
            "label": self.label,
            "platform": self.platform.as_str(),
            "transport": self.transport,
            "enrollment": self.enrollment.as_str(),
            "capabilities": caps,
        });
        if let Some(usb) = &self.usb {
            body["usb"] = serde_json::json!({
                "paired": usb.paired,
                "in_setup_assistant": usb.in_setup_assistant,
                "supervised": usb.supervised,
                "supervision_org_fingerprint": usb.supervision_org_fingerprint,
                "device_name": usb.device_name,
                "product_type": usb.product_type,
                "build_version": usb.build_version,
            });
        }
        body
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_and_windows_declare_the_full_set() {
        for platform in [Platform::Android, Platform::Windows] {
            let caps = capabilities_for(platform, Enrollment::NotApplicable);
            assert_eq!(caps.len(), 6, "{platform:?} must declare six capabilities");
            assert!(caps.contains(&Capability::PackageInstall));
            assert!(caps.contains(&Capability::Reboot));
        }
    }

    #[test]
    fn ios_unenrolled_declares_nothing() {
        assert!(capabilities_for(Platform::Ios, Enrollment::Unenrolled).is_empty());
        assert!(capabilities_for(Platform::Ios, Enrollment::NotApplicable).is_empty());
    }

    #[test]
    fn ios_unsupervised_queries_but_never_installs() {
        let caps = capabilities_for(Platform::Ios, Enrollment::EnrolledUnsupervised);
        assert!(caps.contains(&Capability::Diagnostics));
        assert!(caps.contains(&Capability::PackageList));
        assert!(!caps.contains(&Capability::PackageInstall));
        assert!(!caps.contains(&Capability::PackageUpdate));
        assert!(!caps.contains(&Capability::OsUpdateSchedule));
        assert!(!caps.contains(&Capability::Reboot));
    }

    #[test]
    fn ios_supervised_installs_but_has_no_adb_style_reboot() {
        let caps = capabilities_for(Platform::Ios, Enrollment::EnrolledSupervised);
        assert!(caps.contains(&Capability::PackageInstall));
        assert!(caps.contains(&Capability::OsUpdateSchedule));
        // MDM has a RestartDevice command, but it is supervised-only
        // and queued, not a transport reboot; the scaffold does not
        // declare it until the MDM backend is live (Stage 1).
        assert!(!caps.contains(&Capability::Reboot));
    }

    #[test]
    fn parse_round_trips() {
        for raw in ["android", "windows", "ios"] {
            assert_eq!(Platform::parse(raw).map(|p| p.as_str()), Some(raw));
        }
        assert_eq!(Platform::parse("haiku"), None);
        for raw in [
            "not_applicable",
            "unenrolled",
            "enrolled_unsupervised",
            "enrolled_supervised",
        ] {
            assert_eq!(Enrollment::parse(raw).map(|e| e.as_str()), Some(raw));
        }
        assert_eq!(Enrollment::parse("jailbroken"), None);
    }

    fn usb_state(paired: bool, in_setup: bool, supervised: bool) -> UsbState {
        UsbState {
            paired,
            in_setup_assistant: in_setup,
            supervised,
            ..UsbState::default()
        }
    }

    #[test]
    fn usb_attached_unpaired_declares_only_the_census() {
        let caps = usb_capabilities_for(&usb_state(false, false, false));
        assert_eq!(caps, vec![Capability::UsbAttachCensus]);
    }

    #[test]
    fn usb_paired_declares_the_bench_verbs_but_not_prepare_or_escalate() {
        let caps = usb_capabilities_for(&usb_state(true, false, false));
        for expected in [
            Capability::UsbDiagnostics,
            Capability::ProfileInstallInteractive,
            Capability::AppInstallUsb,
            Capability::BackupUsb,
            Capability::RestoreBackupUsb,
            Capability::EraseDeviceUsb,
            Capability::OsRestoreUsb,
            Capability::DeviceNaming,
        ] {
            assert!(caps.contains(&expected), "{expected:?} must be declared");
        }
        // Adversarial: pairing alone must not unlock supervision
        // verbs — prepare and escalate belong to later rungs of
        // the ladder, and the gate believes this list.
        assert!(!caps.contains(&Capability::PrepareSupervise));
        assert!(!caps.contains(&Capability::SupervisedEscalate));
        assert!(!caps.contains(&Capability::ProfileInstallSilent));
        assert!(!caps.contains(&Capability::CloudConfigRead));
    }

    #[test]
    fn usb_setup_window_adds_prepare_and_silent_install() {
        let caps = usb_capabilities_for(&usb_state(true, true, false));
        assert!(caps.contains(&Capability::PrepareSupervise));
        assert!(caps.contains(&Capability::SetupSkipConfigure));
        assert!(caps.contains(&Capability::ProfileInstallSilent));
        assert!(!caps.contains(&Capability::SupervisedEscalate));
    }

    #[test]
    fn usb_supervised_adds_escalate_and_cloud_config_read() {
        let caps = usb_capabilities_for(&usb_state(true, false, true));
        assert!(caps.contains(&Capability::SupervisedEscalate));
        assert!(caps.contains(&Capability::CloudConfigRead));
        assert!(caps.contains(&Capability::ProfileInstallSilent));
        // No duplicates where the ladder rows overlap.
        let mut sorted: Vec<&str> = caps.iter().map(Capability::as_str).collect();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), caps.len());
    }

    #[test]
    fn device_record_usb_block_unions_into_capabilities_and_json() {
        let mut record = DeviceRecord {
            id: "usb-00008030-simulated0001".to_string(),
            label: "Bench iPhone".to_string(),
            platform: Platform::Ios,
            transport: "00008030-SIMULATED0001".to_string(),
            enrollment: Enrollment::Unenrolled,
            usb: Some(usb_state(true, false, false)),
        };
        // The MDM model alone would declare nothing for an
        // unenrolled iOS device; the usb block carries the bench.
        assert!(record.has(Capability::AppInstallUsb));
        assert!(!record.has(Capability::PackageInstall));
        let body = record.to_json();
        assert_eq!(body["usb"]["paired"], true);
        assert_eq!(body["usb"]["supervised"], false);
        record.usb = None;
        assert!(!record.has(Capability::AppInstallUsb));
        assert!(record.to_json().get("usb").is_none());
    }

    #[test]
    fn pre_phase2_inventory_json_parses_unchanged() {
        // Adversarial: an inventory written before the usb block
        // existed must load with `usb: None` — a parse failure
        // here would strand every existing deployment's store.
        let raw = r#"{"id":"iphone-1","label":"Phone","platform":"ios","transport":"00008030-AAAA","enrollment":"unenrolled"}"#;
        let record: DeviceRecord = serde_json::from_str(raw).expect("legacy record parses");
        assert!(record.usb.is_none());
        assert!(record.capabilities().is_empty());
    }
}
