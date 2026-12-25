//! The declared tool surface. Schemas and annotations are born
//! with the tools (Tiger Style MCP Rules 3 and 5): every input
//! schema is an object with an explicit `properties` key, and
//! every tool declares its access hints. The surface is 65
//! tools in 11 role-shaped groups. Stage 1 adds the `mdm`
//! group: the enrollment-profile generator, the command-queue
//! readback, and the APNs wake. The `curriculum` group was
//! folded in from the short-lived `bacchetta-curriculum` crate
//! (Owner ruling 2026-12-15: no separate curriculum server).
//! The `registry` group (0.3.0) is the accountability layer
//! over the inventory: custody, lifecycle, licence seats,
//! kits, and date-driven alerts, clean-room from the Snipe-IT
//! domain model. The `workflow` group (0.4.0) is the
//! procedures layer: data-driven templates for the standard
//! operating procedures an administrator follows, each step
//! discharged by a read tool, a gated mutation, a person, or
//! a named external system — and a gated run record that is
//! the audit trail of one procedure instance.
//!
//! No `outputSchema` is published at Stage 0: backend results
//! carry platform output whose shape is not yet stable, and a
//! schema that is not enforced is decoration (Rule 3). The
//! departure and its reason are recorded in the README.

use rmcp::model::{Tool, ToolAnnotations};
use serde_json::{Value, json};

use crate::gate::Action;

/// What a tool does to the world, for dispatch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// Read-only and ungated.
    Read,
    /// The gate itself, exposed so a caller can see a verdict
    /// without attempting a mutation (the meister_lane_check
    /// pattern).
    GateCheck,
    /// A mutation: dispatched only through `gate::decide`.
    Mutation(Action),
}

pub struct ToolSpec {
    pub name: &'static str,
    // The role-shaped group (Rule 8): consumed by trigger-scoped
    // loading and client-config generators, and asserted by the
    // catalog tests — dispatch itself keys on `kind`.
    #[allow(dead_code)]
    pub group: &'static str,
    pub description: &'static str,
    pub input: Value,
    pub annotations: ToolAnnotations,
    pub kind: Kind,
}

fn obj_schema(props: &[(&str, Value)], required: &[&str]) -> Value {
    let mut map = serde_json::Map::new();
    for (name, schema) in props {
        map.insert((*name).to_string(), schema.clone());
    }
    json!({
        "type": "object",
        "properties": map,
        "required": required,
        "additionalProperties": false,
    })
}

fn string_prop() -> Value {
    json!({"type": "string"})
}

fn approval_prop() -> Value {
    json!({
        "type": "object",
        "properties": {
            "approved_by": {"type": "string"},
            "note": {"type": "string"},
            "token": {"type": "string", "description": "Approval-channel token from `bacchetta approve`; required on servers holding an approval key."},
        },
        "required": ["approved_by"],
        "additionalProperties": false,
    })
}

fn read_ann() -> ToolAnnotations {
    ToolAnnotations::new()
        .read_only(true)
        .destructive(false)
        .idempotent(true)
        .open_world(false)
}

fn write_ann(idempotent: bool, destructive: bool) -> ToolAnnotations {
    ToolAnnotations::new()
        .read_only(false)
        .destructive(destructive)
        .idempotent(idempotent)
        .open_world(false)
}

fn device_id() -> (&'static str, Value) {
    ("device_id", json!({"type": "string"}))
}
const APPROVAL: &str = "operator_approval";

pub fn specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            name: "bacchetta_device_list",
            group: "inventory",
            description: "List inventoried devices with platform, enrollment, and declared capabilities. Bounded by `limit` (default 50, max 256); the total count is computed by the server.",
            input: obj_schema(
                &[(
                    "limit",
                    json!({"type": "integer", "minimum": 1, "maximum": 256}),
                )],
                &[],
            ),
            annotations: read_ann(),
            kind: Kind::Read,
        },
        ToolSpec {
            name: "bacchetta_device_get",
            group: "inventory",
            description: "Fetch one device's record, including the capabilities the gate will enforce for it.",
            input: obj_schema(&[device_id()], &["device_id"]),
            annotations: read_ann(),
            kind: Kind::Read,
        },
        ToolSpec {
            name: "bacchetta_usb_devices",
            group: "usb",
            description: "Census the devices attached over USB right now (the usbmux attach list): UDID, connection type, and whether bacchetta holds a pair record for each. Read-only and ungated; live hardware state, not the inventory.",
            input: obj_schema(&[], &[]),
            annotations: read_ann(),
            kind: Kind::Read,
        },
        ToolSpec {
            name: "bacchetta_usb_device_get",
            group: "usb",
            description: "Read one attached device's live USB state: pairing, the Setup Assistant window, supervision as the device itself reports it, and the capabilities that state declares. Read-only and ungated; the device is the source, never the operator.",
            input: obj_schema(&[("udid", string_prop())], &["udid"]),
            annotations: read_ann(),
            kind: Kind::Read,
        },
        ToolSpec {
            name: "bacchetta_supervision_identities",
            group: "usb",
            description: "List the supervision identities held in this home: organization names and certificate fingerprints. Key material is never served. Read-only and ungated.",
            input: obj_schema(&[], &[]),
            annotations: read_ann(),
            kind: Kind::Read,
        },
        ToolSpec {
            name: "bacchetta_usb_pair",
            group: "usb",
            description: "Pair this host with an attached device (the device asks its user to trust the host). A mutation: requires operator approval and the device's usb_attach_census capability. Stores the pair record at 0600 under the home; an existing record is validated instead of re-pairing.",
            input: obj_schema(
                &[device_id(), (APPROVAL, approval_prop())],
                &["device_id", APPROVAL],
            ),
            annotations: write_ann(false, false),
            kind: Kind::Mutation(Action::UsbPair),
        },
        ToolSpec {
            name: "bacchetta_supervision_identity_create",
            group: "usb",
            description: "Mint a supervision identity (self-signed X.509 keybag) for an organization, held at 0600 under the home. A mutation: requires operator approval. Refuses to overwrite an existing identity for the organization.",
            input: obj_schema(
                &[("org_name", string_prop()), (APPROVAL, approval_prop())],
                &["org_name", APPROVAL],
            ),
            annotations: write_ann(false, false),
            kind: Kind::Mutation(Action::SupervisionIdentityCreate),
        },
        ToolSpec {
            name: "bacchetta_usb_prepare",
            group: "usb",
            description: "Prepare a device sitting in its Setup Assistant window: write the cloud configuration that supervises it under an organization whose identity this home holds, skipping the named Setup panes (a default bench list when none are named). A mutation: requires operator approval and the device's prepare_supervise capability.",
            input: obj_schema(
                &[
                    device_id(),
                    ("org_name", string_prop()),
                    (
                        "skip_setup",
                        json!({"type": "array", "items": {"type": "string"}}),
                    ),
                    (APPROVAL, approval_prop()),
                ],
                &["device_id", "org_name", APPROVAL],
            ),
            annotations: write_ann(false, true),
            kind: Kind::Mutation(Action::UsbPrepare),
        },
        ToolSpec {
            name: "bacchetta_usb_install_profile",
            group: "usb",
            description: "Install a configuration profile from a host path (bounded at 1 MiB). Silent when the device's state allows (supervised via escalation, or the Setup Assistant window); otherwise the device asks its user. A mutation: requires operator approval and the device's profile_install_interactive capability. MDM/SCEP enrollment profiles belong to the MDM path, not this one.",
            input: obj_schema(
                &[
                    device_id(),
                    ("profile_path", string_prop()),
                    (APPROVAL, approval_prop()),
                ],
                &["device_id", "profile_path", APPROVAL],
            ),
            annotations: write_ann(false, false),
            kind: Kind::Mutation(Action::UsbProfileInstall),
        },
        ToolSpec {
            name: "bacchetta_usb_remove_profile",
            group: "usb",
            description: "Remove an installed configuration profile by its payload identifier. A mutation: requires operator approval and the device's profile_install_interactive capability.",
            input: obj_schema(
                &[
                    device_id(),
                    ("identifier", string_prop()),
                    (APPROVAL, approval_prop()),
                ],
                &["device_id", "identifier", APPROVAL],
            ),
            annotations: write_ann(false, false),
            kind: Kind::Mutation(Action::UsbProfileRemove),
        },
        ToolSpec {
            name: "bacchetta_usb_erase",
            group: "usb",
            description: "Erase all content and settings on a device (the MCInstall erase, not a firmware restore). Destructive: requires operator approval and the device's erase_device_usb capability. Find My sign-out is the owner's precondition and is never touched by this tool.",
            input: obj_schema(
                &[
                    device_id(),
                    ("preserve_data_plan", json!({"type": "boolean"})),
                    ("disallow_proximity_setup", json!({"type": "boolean"})),
                    (APPROVAL, approval_prop()),
                ],
                &["device_id", APPROVAL],
            ),
            annotations: write_ann(true, true),
            kind: Kind::Mutation(Action::UsbErase),
        },
        ToolSpec {
            name: "bacchetta_usb_install_app",
            group: "usb",
            description: "Install an .ipa from a host path (bounded at 64 MiB): staged onto the device over AFC, installed through installation_proxy. A mutation: requires operator approval and the device's app_install_usb capability.",
            input: obj_schema(
                &[
                    device_id(),
                    ("app_path", string_prop()),
                    (APPROVAL, approval_prop()),
                ],
                &["device_id", "app_path", APPROVAL],
            ),
            annotations: write_ann(false, false),
            kind: Kind::Mutation(Action::UsbInstallApp),
        },
        ToolSpec {
            name: "bacchetta_usb_backup",
            group: "usb",
            description: "Back the device up into this home's backup store (usb/backups/<UDID>/, MobileSync layout). A mutation of host state: requires operator approval and the device's backup_usb capability.",
            input: obj_schema(
                &[device_id(), (APPROVAL, approval_prop())],
                &["device_id", APPROVAL],
            ),
            annotations: write_ann(false, false),
            kind: Kind::Mutation(Action::UsbBackup),
        },
        ToolSpec {
            name: "bacchetta_usb_restore_backup",
            group: "usb",
            description: "Restore this home's held backup onto the device. Destructive to device state: requires operator approval and the device's restore_backup_usb capability; refuses when no backup is held.",
            input: obj_schema(
                &[device_id(), (APPROVAL, approval_prop())],
                &["device_id", APPROVAL],
            ),
            annotations: write_ann(true, true),
            kind: Kind::Mutation(Action::UsbRestoreBackup),
        },
        ToolSpec {
            name: "bacchetta_usb_set_name",
            group: "usb",
            description: "Set the device's name (the lockdown DeviceName value). A mutation: requires operator approval and the device's device_naming capability.",
            input: obj_schema(
                &[
                    device_id(),
                    ("name", string_prop()),
                    (APPROVAL, approval_prop()),
                ],
                &["device_id", "name", APPROVAL],
            ),
            annotations: write_ann(true, false),
            kind: Kind::Mutation(Action::UsbSetName),
        },
        ToolSpec {
            name: "bacchetta_usb_os_restore",
            group: "usb",
            description: "Restore firmware from an extracted IPSW layout directory (BuildManifest.plist plus the components it names): personalized through the TSS transport, then the restored conversation serves the components the device requests. Destructive: requires operator approval and the device's os_restore_usb capability.",
            input: obj_schema(
                &[
                    device_id(),
                    ("ipsw_path", string_prop()),
                    (APPROVAL, approval_prop()),
                ],
                &["device_id", "ipsw_path", APPROVAL],
            ),
            annotations: write_ann(true, true),
            kind: Kind::Mutation(Action::UsbOsRestore),
        },
        ToolSpec {
            name: "bacchetta_device_register",
            group: "inventory",
            description: "Register a device in the inventory. A mutation: requires operator approval. iOS devices register with an enrollment state; supervision is what later unlocks application management.",
            input: obj_schema(
                &[
                    ("id", string_prop()),
                    ("label", string_prop()),
                    (
                        "platform",
                        json!({"type": "string", "enum": ["android", "windows", "ios"]}),
                    ),
                    ("transport", string_prop()),
                    (
                        "enrollment",
                        json!({"type": "string", "enum": ["not_applicable", "unenrolled", "enrolled_unsupervised", "enrolled_supervised"]}),
                    ),
                    (APPROVAL, approval_prop()),
                ],
                &["id", "label", "platform", "transport", APPROVAL],
            ),
            annotations: write_ann(false, false),
            kind: Kind::Mutation(Action::RegisterDevice),
        },
        ToolSpec {
            name: "bacchetta_device_diagnostics",
            group: "diagnostics",
            description: "Collect a device's diagnostics bundle (platform facts the provisioning flow asks first: battery, storage, build/OS). Read-only and ungated; refused for devices that do not declare the diagnostics capability.",
            input: obj_schema(&[device_id()], &["device_id"]),
            annotations: read_ann(),
            kind: Kind::Read,
        },
        ToolSpec {
            name: "bacchetta_package_list",
            group: "diagnostics",
            description: "List packages/applications on a device (Android: pm list; Windows: winget list; iOS: the MDM installed-application query). Read-only and ungated.",
            input: obj_schema(&[device_id()], &["device_id"]),
            annotations: read_ann(),
            kind: Kind::Read,
        },
        ToolSpec {
            name: "bacchetta_package_install",
            group: "packages",
            description: "Install a package on a device. A mutation: requires operator approval and the device's package_install capability. Android takes an APK path on the server host; Windows a winget id; iOS a managed-app identifier (queued via MDM).",
            input: obj_schema(
                &[
                    device_id(),
                    ("package", string_prop()),
                    (APPROVAL, approval_prop()),
                ],
                &["device_id", "package", APPROVAL],
            ),
            annotations: write_ann(true, false),
            kind: Kind::Mutation(Action::PackageInstall),
        },
        ToolSpec {
            name: "bacchetta_package_update",
            group: "packages",
            description: "Update packages on a device. A mutation: requires operator approval and the package_update capability. Omit `package` on Windows to upgrade all (winget upgrade --all); Android and iOS name one package.",
            input: obj_schema(
                &[
                    device_id(),
                    ("package", string_prop()),
                    (APPROVAL, approval_prop()),
                ],
                &["device_id", APPROVAL],
            ),
            annotations: write_ann(true, false),
            kind: Kind::Mutation(Action::PackageUpdate),
        },
        ToolSpec {
            name: "bacchetta_device_reboot",
            group: "power",
            description: "Reboot a device. A mutation: requires operator approval and the reboot capability (Android and Windows; iOS does not declare it at Stage 0).",
            input: obj_schema(
                &[device_id(), (APPROVAL, approval_prop())],
                &["device_id", APPROVAL],
            ),
            annotations: write_ann(true, true),
            kind: Kind::Mutation(Action::Reboot),
        },
        ToolSpec {
            name: "bacchetta_mdm_enrollment_profile",
            group: "mdm",
            description: "Generate the .mobileconfig enrollment profile for an inventoried iOS device and open its one-shot enrollment session. A mutation: requires operator approval. The profile carries the server URL, the push topic (placeholder until the real certificate lands), and the SCEP endpoint; the device's first check-in spends the session.",
            input: obj_schema(
                &[
                    device_id(),
                    (
                        "enrollment",
                        json!({"type": "string", "enum": ["enrolled_unsupervised", "enrolled_supervised"]}),
                    ),
                    (APPROVAL, approval_prop()),
                ],
                &["device_id", "enrollment", APPROVAL],
            ),
            annotations: write_ann(false, false),
            kind: Kind::Mutation(Action::EnrollDevice),
        },
        ToolSpec {
            name: "bacchetta_mdm_queue",
            group: "mdm",
            description: "Read the MDM state: enrolled devices (push-credential presence only, never values) and command records with their states and recorded responses. Read-only and ungated.",
            input: obj_schema(&[device_id()], &[]),
            annotations: read_ann(),
            kind: Kind::Read,
        },
        ToolSpec {
            name: "bacchetta_mdm_send_push",
            group: "mdm",
            description: "Send an APNs wake-up push to an enrolled iOS device so it checks in and picks up queued commands. A mutation: requires operator approval and the diagnostics capability. Refuses typed errors when the device has not stored push credentials or no push certificate is configured.",
            input: obj_schema(
                &[device_id(), (APPROVAL, approval_prop())],
                &["device_id", APPROVAL],
            ),
            annotations: write_ann(true, false),
            kind: Kind::Mutation(Action::PushWake),
        },
        ToolSpec {
            name: "bacchetta_gate_check",
            group: "gate",
            description: "Ask the mutation gate for its verdict on an action (and optionally a device and approval) without performing it. Read-only; the answer is the same decision a real call would meet.",
            input: obj_schema(
                &[
                    (
                        "action",
                        json!({"type": "string", "enum": ["register_device", "enroll_device", "package_install", "package_update", "reboot", "push_wake", "registry_define", "registry_enroll", "custody_issue", "custody_return", "custody_transfer", "registry_lifecycle", "workflow_start", "workflow_step", "workflow_abandon", "usb_pair", "supervision_identity_create", "usb_prepare", "usb_profile_install", "usb_profile_remove", "usb_install_app", "usb_backup", "usb_restore_backup", "usb_erase", "usb_os_restore", "usb_set_name"]}),
                    ),
                    device_id(),
                    (APPROVAL, approval_prop()),
                ],
                &["action"],
            ),
            annotations: read_ann(),
            kind: Kind::GateCheck,
        },
        ToolSpec {
            name: "bacchetta_curriculum_obligations",
            group: "curriculum",
            description: "Audit calendar: obligations and state: overdue, due_soon, scheduled, undated.",
            input: obj_schema(
                &[
                    ("as_of", json!({"type": "string"})),
                    ("window_days", json!({"type": "integer"})),
                ],
                &[],
            ),
            annotations: read_ann(),
            kind: Kind::Read,
        },
        ToolSpec {
            name: "bacchetta_curriculum_risks",
            group: "curriculum",
            description: "Risk register: counts by level/status plus rows; filters optional.",
            input: obj_schema(
                &[
                    ("min_risk", json!({"type": "string"})),
                    ("status", json!({"type": "string"})),
                ],
                &[],
            ),
            annotations: read_ann(),
            kind: Kind::Read,
        },
        ToolSpec {
            name: "bacchetta_curriculum_evidence",
            group: "curriculum",
            description: "Evidence tree: per obligation, charter/report/remediation/closure presence.",
            input: obj_schema(&[], &[]),
            annotations: read_ann(),
            kind: Kind::Read,
        },
        ToolSpec {
            name: "bacchetta_curriculum_tasks",
            group: "curriculum",
            description: "Task packs: checkbox totals; optional module filter.",
            input: obj_schema(&[("module", json!({"type": "integer"}))], &[]),
            annotations: read_ann(),
            kind: Kind::Read,
        },
        ToolSpec {
            name: "bacchetta_registry_assets",
            group: "registry",
            description: "List registry records: assets (default `view`) with lifecycle and current holder, or licences with their seats, or kits with member states. Read-only.",
            input: obj_schema(
                &[
                    (
                        "view",
                        json!({"type": "string", "enum": ["assets", "licences", "kits"]}),
                    ),
                    (
                        "status",
                        json!({"type": "string", "enum": ["enrolled", "ready", "issued", "maintenance", "retired"]}),
                    ),
                    (
                        "limit",
                        json!({"type": "integer", "minimum": 1, "maximum": 256}),
                    ),
                ],
                &[],
            ),
            annotations: read_ann(),
            kind: Kind::Read,
        },
        ToolSpec {
            name: "bacchetta_registry_asset",
            group: "registry",
            description: "Fetch one registry asset by key: record, model/category, current custody, and the append-only event log (bounded by `limit`) with its chain verification. Read-only.",
            input: obj_schema(
                &[
                    ("key", string_prop()),
                    (
                        "limit",
                        json!({"type": "integer", "minimum": 1, "maximum": 256}),
                    ),
                ],
                &["key"],
            ),
            annotations: read_ann(),
            kind: Kind::Read,
        },
        ToolSpec {
            name: "bacchetta_registry_alerts",
            group: "registry",
            description: "Date-driven registry alerts: licence, seat, warranty, and certificate expiries plus overdue custody, as of `as_of` (default today) within `window_days` (default 30). Read-only.",
            input: obj_schema(
                &[
                    ("as_of", string_prop()),
                    (
                        "window_days",
                        json!({"type": "integer", "minimum": 0, "maximum": 3660}),
                    ),
                ],
                &[],
            ),
            annotations: read_ann(),
            kind: Kind::Read,
        },
        ToolSpec {
            name: "bacchetta_registry_define",
            group: "registry",
            description: "Define registry vocabulary — a category (with its fieldset), model, licence, or kit — per `kind` and the `definition` object. A mutation: requires operator approval.",
            input: obj_schema(
                &[
                    (
                        "kind",
                        json!({"type": "string", "enum": ["category", "model", "licence", "kit"]}),
                    ),
                    ("definition", json!({"type": "object"})),
                    (APPROVAL, approval_prop()),
                ],
                &["kind", "definition", APPROVAL],
            ),
            annotations: write_ann(false, false),
            kind: Kind::Mutation(Action::RegistryDefine),
        },
        ToolSpec {
            name: "bacchetta_registry_enroll",
            group: "registry",
            description: "Enroll an asset under a cert-fingerprint or asset-tag key. Free `fields` are validated against the model's category fieldset. A mutation: requires operator approval.",
            input: obj_schema(
                &[
                    ("key", string_prop()),
                    (
                        "key_kind",
                        json!({"type": "string", "enum": ["cert_fingerprint", "asset_tag"]}),
                    ),
                    ("label", string_prop()),
                    ("model_id", string_prop()),
                    ("location", string_prop()),
                    ("fields", json!({"type": "object"})),
                    ("warranty_until", string_prop()),
                    ("cert_expires_on", string_prop()),
                    (APPROVAL, approval_prop()),
                ],
                &["key", "key_kind", "label", APPROVAL],
            ),
            annotations: write_ann(false, false),
            kind: Kind::Mutation(Action::RegistryEnroll),
        },
        ToolSpec {
            name: "bacchetta_registry_issue",
            group: "registry",
            description: "Issue custody: one asset (`asset_key`), a whole kit as one act (`kit_id`), or a licence seat (`licence_id` + `seat_id`), to a holder. A mutation: requires operator approval.",
            input: obj_schema(
                &[
                    ("asset_key", string_prop()),
                    ("kit_id", string_prop()),
                    ("licence_id", string_prop()),
                    ("seat_id", string_prop()),
                    (
                        "holder_kind",
                        json!({"type": "string", "enum": ["person", "device", "location"]}),
                    ),
                    ("holder_id", string_prop()),
                    ("expected_return", string_prop()),
                    ("expires_on", string_prop()),
                    (APPROVAL, approval_prop()),
                ],
                &["holder_kind", "holder_id", APPROVAL],
            ),
            annotations: write_ann(false, false),
            kind: Kind::Mutation(Action::CustodyIssue),
        },
        ToolSpec {
            name: "bacchetta_registry_return",
            group: "registry",
            description: "Return custody: one asset (`asset_key`), a whole kit as one act (`kit_id`), or release a licence seat (`licence_id` + `seat_id`). A mutation: requires operator approval.",
            input: obj_schema(
                &[
                    ("asset_key", string_prop()),
                    ("kit_id", string_prop()),
                    ("licence_id", string_prop()),
                    ("seat_id", string_prop()),
                    (APPROVAL, approval_prop()),
                ],
                &[APPROVAL],
            ),
            annotations: write_ann(true, false),
            kind: Kind::Mutation(Action::CustodyReturn),
        },
        ToolSpec {
            name: "bacchetta_registry_transfer",
            group: "registry",
            description: "Transfer an issued asset's custody to a new holder, optionally resetting the expected return date. A mutation: requires operator approval.",
            input: obj_schema(
                &[
                    ("asset_key", string_prop()),
                    (
                        "holder_kind",
                        json!({"type": "string", "enum": ["person", "device", "location"]}),
                    ),
                    ("holder_id", string_prop()),
                    ("expected_return", string_prop()),
                    (APPROVAL, approval_prop()),
                ],
                &["asset_key", "holder_kind", "holder_id", APPROVAL],
            ),
            annotations: write_ann(false, false),
            kind: Kind::Mutation(Action::CustodyTransfer),
        },
        ToolSpec {
            name: "bacchetta_registry_lifecycle",
            group: "registry",
            description: "Move an asset through its lifecycle: `snapshot` (enrolled → ready), `maintain_start` / `maintain_end`, or `retire` (terminal; an issued asset must be returned first). A mutation: requires operator approval.",
            input: obj_schema(
                &[
                    ("key", string_prop()),
                    (
                        "transition",
                        json!({"type": "string", "enum": ["snapshot", "maintain_start", "maintain_end", "retire"]}),
                    ),
                    (APPROVAL, approval_prop()),
                ],
                &["key", "transition", APPROVAL],
            ),
            annotations: write_ann(false, false),
            kind: Kind::Mutation(Action::RegistryLifecycle),
        },
        ToolSpec {
            name: "bacchetta_workflow_templates",
            group: "workflow",
            description: "List the standard operating procedure templates (provisioning, account, offboarding, peripherals) with every step's discharge mode: automated (a read tool evidences it), gated_action (a gated mutation does it), manual (a person does it), or boundary (a named external system owns it).",
            input: obj_schema(&[], &[]),
            annotations: read_ann(),
            kind: Kind::Read,
        },
        ToolSpec {
            name: "bacchetta_workflow_template",
            group: "workflow",
            description: "Fetch one procedure template by id, with its steps in order.",
            input: obj_schema(&[("template_id", string_prop())], &["template_id"]),
            annotations: read_ann(),
            kind: Kind::Read,
        },
        ToolSpec {
            name: "bacchetta_workflow_runs",
            group: "workflow",
            description: "List workflow runs (procedure instances), newest last. Optional `status` filter: in_progress, completed, abandoned. Bounded by `limit` (default 50, max 256).",
            input: obj_schema(
                &[
                    (
                        "status",
                        json!({"type": "string", "enum": ["in_progress", "completed", "abandoned"]}),
                    ),
                    (
                        "limit",
                        json!({"type": "integer", "minimum": 1, "maximum": 256}),
                    ),
                ],
                &[],
            ),
            annotations: read_ann(),
            kind: Kind::Read,
        },
        ToolSpec {
            name: "bacchetta_workflow_run",
            group: "workflow",
            description: "Fetch one workflow run with its step records joined to the template: each step's mode, discharging tool or owning system, decision, evidence, decider, and the gate plan hash.",
            input: obj_schema(&[("run_id", string_prop())], &["run_id"]),
            annotations: read_ann(),
            kind: Kind::Read,
        },
        ToolSpec {
            name: "bacchetta_workflow_start",
            group: "workflow",
            description: "Start a run of a procedure template for a subject (a hire, a departing user, a device). A mutation: requires operator approval. The subject is a label, never a secret; deployment specifics (licence sets, group names) are run context, not template data.",
            input: obj_schema(
                &[
                    ("template_id", string_prop()),
                    ("subject", string_prop()),
                    ("device_id", string_prop()),
                    ("asset_key", string_prop()),
                    (APPROVAL, approval_prop()),
                ],
                &["template_id", "subject", APPROVAL],
            ),
            annotations: write_ann(false, false),
            kind: Kind::Mutation(Action::WorkflowStart),
        },
        ToolSpec {
            name: "bacchetta_workflow_step",
            group: "workflow",
            description: "Decide one step of an in-progress run: `completed` with a bounded evidence note, or `skipped` with the reason as evidence (manual and boundary steps only — a step a tool discharges cannot be skipped). A mutation: requires operator approval. A step is decided exactly once; when every step is decided the run closes as completed.",
            input: obj_schema(
                &[
                    ("run_id", string_prop()),
                    ("step_id", string_prop()),
                    (
                        "decision",
                        json!({"type": "string", "enum": ["completed", "skipped"]}),
                    ),
                    ("evidence", string_prop()),
                    (APPROVAL, approval_prop()),
                ],
                &["run_id", "step_id", "decision", "evidence", APPROVAL],
            ),
            annotations: write_ann(false, false),
            kind: Kind::Mutation(Action::WorkflowStep),
        },
        ToolSpec {
            name: "bacchetta_workflow_abandon",
            group: "workflow",
            description: "Abandon an in-progress run (the procedure will not be finished). The record stays — abandonment is a fact, not a deletion. A mutation: requires operator approval.",
            input: obj_schema(
                &[("run_id", string_prop()), (APPROVAL, approval_prop())],
                &["run_id", APPROVAL],
            ),
            annotations: write_ann(false, false),
            kind: Kind::Mutation(Action::WorkflowAbandon),
        },
        // The `intune` group (Intune-for-Apple module): an
        // operator surface over the Microsoft Graph Intune API.
        // Reads are ungated; every mutation passes the gate, and
        // the destructive trio additionally requires the
        // serial-retype confirmation the module enforces.
        ToolSpec {
            name: "bacchetta_intune_status",
            group: "intune",
            description: "Intune module state: configured?, transport kind (mock/live), beta on/off, granted-scope summary. Never returns credential material.",
            input: obj_schema(&[], &[]),
            annotations: read_ann(),
            kind: Kind::Read,
        },
        ToolSpec {
            name: "bacchetta_intune_device_list",
            group: "intune",
            description: "List Intune managed devices (iOS/iPadOS projection): id, name, serial, model, OS, compliance, supervision, enrollment type, declared capabilities. Filters: `compliance`, `supervised_only`, `query` (name/serial substring).",
            input: obj_schema(
                &[
                    ("compliance", string_prop()),
                    ("supervised_only", json!({"type": "boolean"})),
                    ("query", string_prop()),
                ],
                &[],
            ),
            annotations: read_ann(),
            kind: Kind::Read,
        },
        ToolSpec {
            name: "bacchetta_intune_device_get",
            group: "intune",
            description: "Fetch one Intune managed device by its Graph id, with its declared capability ladder.",
            input: obj_schema(&[("device_id", string_prop())], &["device_id"]),
            annotations: read_ann(),
            kind: Kind::Read,
        },
        ToolSpec {
            name: "bacchetta_intune_policy_list",
            group: "intune",
            description: "List iOS device configuration profiles and compliance policies with assignment and device-status summary. `kind`: configuration (default) or compliance.",
            input: obj_schema(
                &[(
                    "kind",
                    json!({"type": "string", "enum": ["configuration", "compliance"]}),
                )],
                &[],
            ),
            annotations: read_ann(),
            kind: Kind::Read,
        },
        ToolSpec {
            name: "bacchetta_intune_policy_get",
            group: "intune",
            description: "Fetch one iOS configuration or compliance policy by id (`kind` selects the collection).",
            input: obj_schema(
                &[
                    ("policy_id", string_prop()),
                    (
                        "kind",
                        json!({"type": "string", "enum": ["configuration", "compliance"]}),
                    ),
                ],
                &["policy_id"],
            ),
            annotations: read_ann(),
            kind: Kind::Read,
        },
        ToolSpec {
            name: "bacchetta_intune_app_list",
            group: "intune",
            description: "List the iOS mobile-app catalogue with assignment summary (intent + target group).",
            input: obj_schema(&[], &[]),
            annotations: read_ann(),
            kind: Kind::Read,
        },
        ToolSpec {
            name: "bacchetta_intune_sync",
            group: "intune",
            description: "Ask an Intune device to check in now (Graph syncDevice). A mutation: requires operator approval. `dry_run` returns the exact Graph request plus the gate verdict without sending it.",
            input: obj_schema(
                &[
                    ("device_id", string_prop()),
                    ("dry_run", json!({"type": "boolean"})),
                    (APPROVAL, approval_prop()),
                ],
                &["device_id", APPROVAL],
            ),
            annotations: write_ann(true, false),
            kind: Kind::Mutation(Action::IntuneSync),
        },
        ToolSpec {
            name: "bacchetta_intune_lock",
            group: "intune",
            description: "Remotely lock an Intune device (Graph remoteLock). A mutation: requires operator approval. Supports `dry_run`.",
            input: obj_schema(
                &[
                    ("device_id", string_prop()),
                    ("dry_run", json!({"type": "boolean"})),
                    (APPROVAL, approval_prop()),
                ],
                &["device_id", APPROVAL],
            ),
            annotations: write_ann(true, false),
            kind: Kind::Mutation(Action::IntuneLock),
        },
        ToolSpec {
            name: "bacchetta_intune_reboot",
            group: "intune",
            description: "Reboot (or `mode`: shutdown) a supervised Intune device (Graph rebootNow / shutDown). A mutation: requires operator approval and the supervised capability. Supports `dry_run`.",
            input: obj_schema(
                &[
                    ("device_id", string_prop()),
                    (
                        "mode",
                        json!({"type": "string", "enum": ["reboot", "shutdown"]}),
                    ),
                    ("dry_run", json!({"type": "boolean"})),
                    (APPROVAL, approval_prop()),
                ],
                &["device_id", APPROVAL],
            ),
            annotations: write_ann(true, false),
            kind: Kind::Mutation(Action::IntuneReboot),
        },
        ToolSpec {
            name: "bacchetta_intune_locate",
            group: "intune",
            description: "Locate a supervised Intune device (Graph locateDevice). Coordinates are returned in this result only and are never written to the audit trail. A mutation: requires operator approval. Supports `dry_run`.",
            input: obj_schema(
                &[
                    ("device_id", string_prop()),
                    ("dry_run", json!({"type": "boolean"})),
                    (APPROVAL, approval_prop()),
                ],
                &["device_id", APPROVAL],
            ),
            annotations: write_ann(true, false),
            kind: Kind::Mutation(Action::IntuneLocate),
        },
        ToolSpec {
            name: "bacchetta_intune_lost_mode",
            group: "intune",
            description: "Enable (Graph beta — requires BACCHETTA_INTUNE_BETA=1) or disable lost mode on a supervised Intune device. A mutation: requires operator approval. Supports `dry_run`.",
            input: obj_schema(
                &[
                    ("device_id", string_prop()),
                    (
                        "mode",
                        json!({"type": "string", "enum": ["enable", "disable"]}),
                    ),
                    ("dry_run", json!({"type": "boolean"})),
                    (APPROVAL, approval_prop()),
                ],
                &["device_id", "mode", APPROVAL],
            ),
            annotations: write_ann(true, false),
            kind: Kind::Mutation(Action::IntuneLostMode),
        },
        ToolSpec {
            name: "bacchetta_intune_policy_save",
            group: "intune",
            description: "Create or update an iOS configuration/compliance policy from an opaque JSON document: validated as JSON, size-bounded, and `@odata.type` allow-listed to the iOS types. `kind` selects the collection; `policy_id` present means update. A mutation: requires operator approval. Supports `dry_run`.",
            input: obj_schema(
                &[
                    (
                        "kind",
                        json!({"type": "string", "enum": ["configuration", "compliance"]}),
                    ),
                    ("policy_id", string_prop()),
                    ("document", json!({"type": "object"})),
                    ("dry_run", json!({"type": "boolean"})),
                    (APPROVAL, approval_prop()),
                ],
                &["document", APPROVAL],
            ),
            annotations: write_ann(false, false),
            kind: Kind::Mutation(Action::IntunePolicySave),
        },
        ToolSpec {
            name: "bacchetta_intune_app_assign",
            group: "intune",
            description: "Assign an iOS app to a group with an intent (available / required / uninstall), or unassign with intent `none`. A mutation: requires operator approval. Supports `dry_run`.",
            input: obj_schema(
                &[
                    ("app_id", string_prop()),
                    ("group_id", string_prop()),
                    (
                        "intent",
                        json!({"type": "string", "enum": ["available", "required", "uninstall", "none"]}),
                    ),
                    ("dry_run", json!({"type": "boolean"})),
                    (APPROVAL, approval_prop()),
                ],
                &["app_id", "group_id", "intent", APPROVAL],
            ),
            annotations: write_ann(true, false),
            kind: Kind::Mutation(Action::IntuneAppAssign),
        },
        ToolSpec {
            name: "bacchetta_intune_retire",
            group: "intune",
            description: "DESTRUCTIVE: retire an Intune device (Graph retire — removes company data and management). Requires operator approval AND `destructive_confirmation` carrying the device's serial re-typed plus action \"intune_retire\". One device per call; no bulk form exists. Supports `dry_run`.",
            input: obj_schema(
                &[
                    ("device_id", string_prop()),
                    (
                        "destructive_confirmation",
                        json!({"type": "object", "properties": {"serial": {"type": "string"}, "action": {"type": "string"}}, "required": ["serial", "action"], "additionalProperties": false}),
                    ),
                    ("dry_run", json!({"type": "boolean"})),
                    (APPROVAL, approval_prop()),
                ],
                &["device_id", APPROVAL],
            ),
            annotations: write_ann(true, true),
            kind: Kind::Mutation(Action::IntuneRetire),
        },
        ToolSpec {
            name: "bacchetta_intune_wipe",
            group: "intune",
            description: "DESTRUCTIVE: wipe an Intune device (Graph wipe). Withheld by construction on user-enrolled devices. Requires operator approval AND `destructive_confirmation` with the serial re-typed plus action \"intune_wipe\". Supports `dry_run`.",
            input: obj_schema(
                &[
                    ("device_id", string_prop()),
                    (
                        "destructive_confirmation",
                        json!({"type": "object", "properties": {"serial": {"type": "string"}, "action": {"type": "string"}}, "required": ["serial", "action"], "additionalProperties": false}),
                    ),
                    ("dry_run", json!({"type": "boolean"})),
                    (APPROVAL, approval_prop()),
                ],
                &["device_id", APPROVAL],
            ),
            annotations: write_ann(true, true),
            kind: Kind::Mutation(Action::IntuneWipe),
        },
        ToolSpec {
            name: "bacchetta_intune_delete",
            group: "intune",
            description: "DESTRUCTIVE: delete an Intune device record (Graph DELETE on the managedDevice — removes the Intune record only). Requires operator approval AND `destructive_confirmation` with the serial re-typed plus action \"intune_delete\". Supports `dry_run`.",
            input: obj_schema(
                &[
                    ("device_id", string_prop()),
                    (
                        "destructive_confirmation",
                        json!({"type": "object", "properties": {"serial": {"type": "string"}, "action": {"type": "string"}}, "required": ["serial", "action"], "additionalProperties": false}),
                    ),
                    ("dry_run", json!({"type": "boolean"})),
                    (APPROVAL, approval_prop()),
                ],
                &["device_id", APPROVAL],
            ),
            annotations: write_ann(true, true),
            kind: Kind::Mutation(Action::IntuneDelete),
        },
        ToolSpec {
            name: "bacchetta_intune_flow_list",
            group: "intune",
            description: "List the Configurator flow definitions (Setup Assistant, direct, ABM-add-via-iPhone, seamless-enrollment) with their destructive flags.",
            input: obj_schema(&[], &[]),
            annotations: read_ann(),
            kind: Kind::Read,
        },
        ToolSpec {
            name: "bacchetta_intune_flow_get",
            group: "intune",
            description: "Fetch one flow definition with its ordered steps and step kinds.",
            input: obj_schema(&[("flow_id", string_prop())], &["flow_id"]),
            annotations: read_ann(),
            kind: Kind::Read,
        },
        ToolSpec {
            name: "bacchetta_intune_flow_run",
            group: "intune",
            description: "Run a Configurator flow. Mac steps dispatch to the configured Mac endpoint (mock transcripts in this build) and refuse with mac_endpoint_not_configured when none is set; operator steps require confirmation by step name; destructive flows require the serial-retype confirmation. `dry_run` renders the full step plan and exact cfgutil lines without dispatching. A mutation: requires operator approval.",
            input: obj_schema(
                &[
                    ("flow_id", string_prop()),
                    ("device_id", string_prop()),
                    ("serial", string_prop()),
                    ("staged", json!({"type": "object"})),
                    (
                        "operator_confirmations",
                        json!({"type": "array", "items": {"type": "string"}}),
                    ),
                    (
                        "destructive_confirmation",
                        json!({"type": "object", "properties": {"serial": {"type": "string"}, "action": {"type": "string"}}, "required": ["serial", "action"], "additionalProperties": false}),
                    ),
                    ("dry_run", json!({"type": "boolean"})),
                    (APPROVAL, approval_prop()),
                ],
                &["flow_id", APPROVAL],
            ),
            annotations: write_ann(false, false),
            kind: Kind::Mutation(Action::IntuneFlowRun),
        },
    ]
}

pub fn spec_named(name: &str) -> Option<ToolSpec> {
    specs().into_iter().find(|s| s.name == name)
}

pub fn tool_definitions() -> Vec<Tool> {
    specs()
        .into_iter()
        .map(|spec| {
            let Value::Object(input_map) = spec.input else {
                unreachable!("catalog input schemas are objects");
            };
            Tool::new(spec.name, spec.description, input_map).with_annotations(spec.annotations)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn surface_is_sixty_five_tools_uniquely_named_and_prefixed() {
        let all = specs();
        assert_eq!(all.len(), 65);
        let mut names: Vec<&str> = all.iter().map(|s| s.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 65);
        assert!(names.iter().all(|n| n.starts_with("bacchetta_")));
    }

    #[test]
    fn every_input_schema_is_an_object_with_properties() {
        for spec in specs() {
            assert_eq!(spec.input["type"], "object", "{}", spec.name);
            assert!(spec.input.get("properties").is_some(), "{}", spec.name);
        }
    }

    #[test]
    fn every_tool_is_annotated_from_birth() {
        for spec in specs() {
            let a = &spec.annotations;
            assert!(a.read_only_hint.is_some(), "{}", spec.name);
            assert!(a.destructive_hint.is_some(), "{}", spec.name);
            assert!(a.idempotent_hint.is_some(), "{}", spec.name);
            // Declared access matches kind: reads declare read-only,
            // mutations declare writing. Both directions (Rule 5).
            match spec.kind {
                Kind::Read | Kind::GateCheck => {
                    assert_eq!(a.read_only_hint, Some(true), "{}", spec.name)
                }
                Kind::Mutation(_) => assert_eq!(a.read_only_hint, Some(false), "{}", spec.name),
            }
        }
    }

    #[test]
    fn every_mutation_schema_requires_the_approval() {
        for spec in specs() {
            if matches!(spec.kind, Kind::Mutation(_)) {
                let required = spec.input["required"].as_array().expect("required list");
                assert!(
                    required.iter().any(|r| r == "operator_approval"),
                    "{} must require operator_approval in its schema",
                    spec.name
                );
            }
        }
    }

    #[test]
    fn groups_are_the_eleven_declared() {
        let mut groups: Vec<&str> = specs().iter().map(|s| s.group).collect();
        groups.sort_unstable();
        groups.dedup();
        assert_eq!(
            groups,
            [
                "curriculum",
                "diagnostics",
                "gate",
                "intune",
                "inventory",
                "mdm",
                "packages",
                "power",
                "registry",
                "usb",
                "workflow"
            ]
        );
    }

    #[test]
    fn tools_list_payload_is_inside_the_token_budget() {
        // Rule 1 metadata budget: the full served tools/list
        // payload stays at or under the token budget (~4
        // chars/token is the conservative estimator the fleet
        // uses). The bound was 2,500 through 0.2.x, when the
        // 16-tool payload already measured ~2,487 — no headroom
        // for any addition. Amended to 4,500 for 0.3.0 with the
        // registry group (9 tools) as the stated reason: the
        // landed 25-tool payload measures ~4,323 tokens.
        // Amended to 6,000 for 0.4.0 with the workflow group
        // (7 tools) as the stated reason: the landed 32-tool
        // payload measures ~5,498 tokens, and the bound stays
        // a hard test, not a hope. Recorded in the CHANGELOG.
        // Amended to 7,500 for 0.5.0 with the usb group
        // (9 tools) as the stated reason: the landed 41-tool
        // payload measures ~7,286 tokens (29,146 bytes) at the
        // Rung 2 landing point; the remaining Rung 3–4 tools
        // land inside this bound or amend it again with their
        // own measurement. Amended to 8,500 at Rung 3: the
        // 45-tool payload measures ~8,093 tokens (32,373
        // bytes); one tool remains (Rung 4) inside the bound.
        // Amended to 12,500 for the intune group (19 tools,
        // Intune-for-Apple module): the landed 65-tool payload
        // measures ~11,822 tokens (47,288 bytes).
        let payload = serde_json::to_string(&tool_definitions()).expect("serialize tools");
        let estimated_tokens = payload.len() / 4;
        assert!(
            estimated_tokens <= 12500,
            "tools/list payload ~{estimated_tokens} tokens exceeds the 12,500 budget ({} bytes)",
            payload.len()
        );
    }
}
