//! Workflow runs: the provisioning procedures layer.
//!
//! The device tools act on one device at a time; the standard
//! operating procedures an administrator actually follows are
//! multi-step procedures that cross devices, the asset registry,
//! and systems this server does not drive (the identity provider,
//! the carrier, the vendor business consoles, the network
//! controller). This module is the honest middle: a data-driven
//! template for each procedure, decomposed into steps, where
//! every step declares how it is discharged:
//!
//! - `automated` — an existing read tool supplies the evidence
//!   (diagnostics, package list, MDM queue);
//! - `gated_action` — an existing gated mutation does the work
//!   (package install/update, reboot, registry acts);
//! - `manual` — a person does it on a device or in person
//!   (physical handling, on-device sign-in with the user);
//! - `boundary` — a named external system owns it (identity
//!   provider, carrier, vendor console). The template names the
//!   boundary instead of faking a tool for it.
//!
//! A run is the audit record of one procedure instance: it is
//! created and advanced only through the gate (the server builds
//! the `Acceptance`), every step completion carries a bounded
//! evidence note, and a run's record never carries secrets —
//! temporary passwords, PINs, and one-time codes are handled by
//! the steps' actors and are never written here (the templates
//! say so at the step).
//!
//! The core is pure: no I/O, no clock. The server passes the
//! timestamp in. Templates are fleet-generic procedure shapes;
//! deployment specifics (licence sets, group names, naming
//! conventions) arrive as run context, never baked in — the
//! source procedures disagree with each other on exactly those
//! points, and a template that picked one would be wrong.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::registry::Acceptance;

/// Bounds. Templates are fixed data; runs and their evidence
/// are operator-generated and therefore bounded like every
/// other store in this server.
pub const MAX_RUNS: usize = 256;
pub const MAX_SUBJECT_CHARS: usize = 128;
pub const MAX_EVIDENCE_CHARS: usize = 512;
pub const MAX_REF_CHARS: usize = 64;

/// How one step is discharged. The mode is part of the step's
/// contract: it decides which completions the core accepts.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StepMode {
    /// An existing read tool supplies the evidence.
    Automated,
    /// An existing gated mutation does the work.
    GatedAction,
    /// A person does it (device in hand, or with the user).
    Manual,
    /// A named external system owns it; bacchetta tracks the
    /// step, it does not perform it.
    Boundary,
}

impl StepMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            StepMode::Automated => "automated",
            StepMode::GatedAction => "gated_action",
            StepMode::Manual => "manual",
            StepMode::Boundary => "boundary",
        }
    }
}

/// One step of a template: fixed data, authored with the
/// template. `tool` names the bacchetta tool that discharges
/// the step for `automated` / `gated_action` steps; `system`
/// names the external system for `boundary` steps.
#[derive(Clone, Copy, Debug)]
pub struct StepDef {
    pub id: &'static str,
    pub title: &'static str,
    pub mode: StepMode,
    pub tool: Option<&'static str>,
    pub system: Option<&'static str>,
    pub note: Option<&'static str>,
}

/// One procedure template, in the owned form the core works
/// with: most templates are static slices, but two assemble
/// their step lists from shared blocks, so the owned form
/// carries a Vec.
#[derive(Clone, Debug)]
pub struct Template {
    pub id: &'static str,
    pub title: &'static str,
    pub steps: Vec<StepDef>,
}

/// A template in static form (steps as a slice) — the shape
/// the const declarations below use; `templates()` owns the
/// Vec form the core works with.
#[derive(Clone, Copy)]
pub struct TemplateDef {
    pub id: &'static str,
    pub title: &'static str,
    pub steps: &'static [StepDef],
}

impl TemplateDef {
    fn owned(&self) -> Template {
        Template {
            id: self.id,
            title: self.title,
            steps: self.steps.to_vec(),
        }
    }
}

const fn step(
    id: &'static str,
    title: &'static str,
    mode: StepMode,
    tool: Option<&'static str>,
    system: Option<&'static str>,
    note: Option<&'static str>,
) -> StepDef {
    StepDef {
        id,
        title,
        mode,
        tool,
        system,
        note,
    }
}

const fn auto(id: &'static str, title: &'static str, tool: &'static str) -> StepDef {
    step(id, title, StepMode::Automated, Some(tool), None, None)
}

const fn gated(id: &'static str, title: &'static str, tool: &'static str) -> StepDef {
    step(id, title, StepMode::GatedAction, Some(tool), None, None)
}

const fn gated_note(
    id: &'static str,
    title: &'static str,
    tool: &'static str,
    note: &'static str,
) -> StepDef {
    step(
        id,
        title,
        StepMode::GatedAction,
        Some(tool),
        None,
        Some(note),
    )
}

const fn manual(id: &'static str, title: &'static str) -> StepDef {
    step(id, title, StepMode::Manual, None, None, None)
}

const fn manual_note(id: &'static str, title: &'static str, note: &'static str) -> StepDef {
    step(id, title, StepMode::Manual, None, None, Some(note))
}

const fn boundary(id: &'static str, title: &'static str, system: &'static str) -> StepDef {
    step(id, title, StepMode::Boundary, None, Some(system), None)
}

const fn boundary_note(
    id: &'static str,
    title: &'static str,
    system: &'static str,
    note: &'static str,
) -> StepDef {
    step(
        id,
        title,
        StepMode::Boundary,
        None,
        Some(system),
        Some(note),
    )
}

// ---------------------------------------------------------------------------
// The templates. Wording is fleet-generic: no deployment's
// organisation name, people, addresses, or shared secrets
// appear here. Where the source procedures conflict (licence
// model, group naming), the step takes the deployment's value
// as run context instead of baking one side in.
// ---------------------------------------------------------------------------

const ACCOUNT_GENERATION: TemplateDef = TemplateDef {
    id: "account_generation",
    title: "Account generation",
    steps: &[
        manual_note(
            "source_record",
            "Confirm the new hire's details from the HR onboarding record of record",
            "Names, start date, site, and manager come from that record, not from email or memory.",
        ),
        boundary(
            "create_account",
            "Create the directory account with the deployment's username format",
            "identity provider admin console",
        ),
        boundary_note(
            "assign_licences",
            "Assign the deployment's licence set to the user",
            "identity provider admin console",
            "The licence set is deployment policy passed as run context; the source procedures disagree on the model, so no set is baked into this template.",
        ),
        boundary(
            "add_groups",
            "Add the user to the deployment's standard groups (all-staff, VPN, password manager)",
            "identity provider admin console",
        ),
        boundary(
            "provision_enterprise_apps",
            "Provision the user in the enterprise applications (password manager, VPN)",
            "identity provider enterprise-app provisioning",
        ),
        boundary(
            "password_manager_sso_group",
            "Add the user to the password manager's SSO group",
            "password manager admin console",
        ),
        boundary_note(
            "temporary_auth_number",
            "Android only: register a temporary IT-held phone number as the user's authentication method",
            "directory authentication methods",
            "Enrollment MFA goes to this number; it is replaced with the assigned number during Android provisioning. iPhone needs no equivalent step.",
        ),
        boundary(
            "managed_apple_id",
            "iPhone only: create the user's Managed Apple ID and set the staff role",
            "vendor business manager console",
        ),
    ],
};

const PASSWORD_RESET: TemplateDef = TemplateDef {
    id: "password_reset",
    title: "Password reset",
    steps: &[
        manual(
            "notify_user",
            "Tell the user before the reset: it signs them out of mail and chat immediately",
        ),
        manual_note(
            "verify_identity",
            "Verify the requester's identity through the deployment's channel before resetting",
            "The source procedure names no verification step; this template requires one. A reset without it is a social-engineering hole.",
        ),
        boundary(
            "admin_reset",
            "Reset the password in the directory; the temporary password must change at first use",
            "identity provider / device-management admin console",
        ),
        manual_note(
            "deliver_temporary",
            "Hand the temporary password to the verified user over a live channel",
            "Never write a password in a ticket, a note, or this run record.",
        ),
        manual(
            "user_sets_new_password",
            "The user sets their new password at first sign-in",
        ),
        manual(
            "save_in_vault",
            "The user saves the new password in their password manager",
        ),
    ],
};

const WINDOWS_PROVISIONING: TemplateDef = TemplateDef {
    id: "windows_laptop_provisioning",
    title: "Windows laptop provisioning",
    steps: &[
        gated(
            "record_asset",
            "Record serial, model, and purchase reference; enrol the asset in the registry",
            "bacchetta_registry_enroll",
        ),
        manual_note(
            "directory_join",
            "Complete first-run setup signed in with an IT join account so the device joins the directory and enrols in management",
            "Let policy and app delivery finish without interrupting it.",
        ),
        auto(
            "confirm_compliant",
            "Confirm the device shows joined and compliant",
            "bacchetta_device_diagnostics",
        ),
        boundary(
            "rename_device",
            "Rename the device to the deployment convention (prefix + serial number)",
            "device-management console",
        ),
        auto(
            "verify_apps",
            "Verify the required managed apps arrived (VPN, password manager, chat, browser)",
            "bacchetta_package_list",
        ),
        gated_note(
            "install_peripherals",
            "Install any per-device packages (printer/scanner drivers and companion apps)",
            "bacchetta_package_install",
            "Web-office deployments do not install desktop office apps; the run's package set comes from the deployment, not this template.",
        ),
        manual(
            "mail_app_setup",
            "Install the web mail app, set it to launch at startup, and pin it",
        ),
        auto(
            "confirm_encryption",
            "Confirm drive encryption is on; the recovery key must be escrowed in the management console",
            "bacchetta_device_diagnostics",
        ),
        auto(
            "confirm_endpoint_security",
            "Confirm endpoint protection is installed and onboarded",
            "bacchetta_package_list",
        ),
        gated(
            "update_all",
            "Update packages and OS to completion",
            "bacchetta_package_update",
        ),
        gated(
            "final_reboot",
            "Reboot the device after updates",
            "bacchetta_device_reboot",
        ),
        gated_note(
            "assign_user",
            "Issue custody of the asset to the assigned user and set them as primary user",
            "bacchetta_registry_issue",
            "The primary-user field itself lives in the management console; the registry custody act is the accountability record of the same assignment.",
        ),
        manual(
            "label_device",
            "Apply the asset label (device name and serial)",
        ),
        manual_note(
            "deliver",
            "Hand the laptop to the user in person, or ship it with the tracking number recorded",
            "For a Monday start, target arrival at the site by the prior Thursday.",
        ),
        manual(
            "first_signin_check",
            "User's first sign-in: hello/PIN setup and confirmation the core apps work; record receipt",
        ),
    ],
};

const ANDROID_PROVISIONING: TemplateDef = TemplateDef {
    id: "android_phone_provisioning",
    title: "Android phone provisioning (fully managed)",
    steps: &[
        gated(
            "record_asset",
            "Record IMEI, serial, and model; enrol the asset in the registry",
            "bacchetta_registry_enroll",
        ),
        boundary(
            "confirm_temp_auth",
            "Confirm the temporary IT authentication number is still on the user's account",
            "directory authentication methods",
        ),
        manual_note(
            "qr_enrollment",
            "Enrol fully managed: on the welcome screen, use the multi-tap gesture to open the QR scanner and scan the enrollment token; join Wi-Fi; sign in as the user; approve MFA on the IT phone",
            "The enrollment token lives in the management console (Android enrollment, corporate-owned fully managed).",
        ),
        auto(
            "confirm_compliant",
            "Confirm the device shows enrolled and compliant",
            "bacchetta_device_diagnostics",
        ),
        auto(
            "verify_apps",
            "Verify the managed work apps arrived (authenticator, mail, password manager, VPN, chat, endpoint security, browser, company portal)",
            "bacchetta_package_list",
        ),
        gated(
            "install_missing_apps",
            "Install any managed app that did not arrive",
            "bacchetta_package_install",
        ),
        manual_note(
            "app_signin_order",
            "Sign the user into the apps in order, authenticator first (it carries MFA), then mail, password manager, VPN, chat, endpoint security, browser, company portal",
            "Order matters: later sign-ins depend on the authenticator.",
        ),
        boundary_note(
            "activate_line",
            "Activate or assign the phone line (SIM or eSIM) on the standard plan and note the assigned number",
            "carrier business manager",
            "Never reuse a previously used number; an open line gets a number change with the region's area code first, which takes hours — request it as soon as the region is known.",
        ),
        boundary(
            "swap_auth_number",
            "Replace the temporary authentication number with the assigned number and test an MFA prompt",
            "directory authentication methods",
        ),
        gated(
            "assign_user",
            "Issue custody of the asset to the assigned user and set them as primary user",
            "bacchetta_registry_issue",
        ),
        manual("label_device", "Apply the asset label (serial number)"),
        manual(
            "deliver",
            "Hand the phone to the user in person, or ship it with the tracking number recorded; record receipt",
        ),
    ],
};

const IPHONE_ENROLLMENT: TemplateDef = TemplateDef {
    id: "iphone_enrollment",
    title: "iPhone enrollment (configurator)",
    steps: &[
        manual(
            "build_device_csv",
            "Build the device CSV (serial number, model) for the batch",
        ),
        boundary(
            "upload_devices",
            "Add the devices by CSV under the configurator enrolment section and assign the configurator enrollment profile",
            "device-management console",
        ),
        manual(
            "configurator_run",
            "Connect each device to the configurator workstation and run the configurator to apply the profile",
        ),
        auto(
            "verify_checked_in",
            "Confirm each device checked in and is bound at the declared enrollment",
            "bacchetta_mdm_queue",
        ),
    ],
};

const IPHONE_AFTER_ONBOARDING: TemplateDef = TemplateDef {
    id: "iphone_setup_after_onboarding",
    title: "iPhone setup after onboarding (staging)",
    steps: &[
        boundary_note(
            "assign_number",
            "Assign a number with the region's area code",
            "carrier business manager",
            "Never reuse a previously used number; an open line gets a number change first, which takes hours.",
        ),
        boundary_note(
            "reset_device",
            "Erase the device to a clean start before staging",
            "device-management console",
            "The erase is issued in the management console: bacchetta has no wipe tool, and this template does not fake one. The console's erase confirmation is the evidence recorded here.",
        ),
        manual_note(
            "staging_signin",
            "Sign in with the IT staging account to install and update apps",
            "Do NOT register this device as a trusted device for the staging account.",
        ),
        gated(
            "install_apps",
            "Install the managed app set and update every app; reboot and re-check",
            "bacchetta_package_install",
        ),
        manual(
            "staging_signout",
            "Sign out of the staging account; verify the messages app is not synced to it",
        ),
        boundary(
            "activate_esim",
            "Assign the eSIM / activate service on the assigned number",
            "carrier business manager",
        ),
        manual(
            "user_signin",
            "Sign in the user's Managed Apple ID (created during account generation)",
        ),
    ],
};

const IPHONE_APP_SIGNIN: &[StepDef] = &[
    manual_note(
        "authenticator_signin",
        "Sign into the authenticator and configure MFA — first, because it carries MFA and sign-in approvals",
        "If the user cannot reach MFA on an old device, run the password reset workflow first.",
    ),
    manual("outlook_signin", "Sign into mail"),
    manual(
        "contacts_account",
        "Add the mail account for contacts only (save only the contacts)",
    ),
    manual_note(
        "vault_signin",
        "Sign into the password manager: the one-time code arrives in the mail inbox; complete SSO setup; set it as the autofill provider; the user sets its PIN to their own device PIN",
        "Never record any PIN in this run. A shared default PIN in a written procedure is a defect, not a step: the user sets their own.",
    ),
    manual(
        "vpn_signin",
        "Sign into the VPN app (SSO) and allow the VPN configuration and permissions it requests",
    ),
    manual("teams_signin", "Sign into chat"),
    manual(
        "defender_signin",
        "Sign into endpoint security and follow its in-app settings prompts",
    ),
    manual("edge_signin", "Sign into the browser"),
    manual_note(
        "portal_signin",
        "Sign into the company portal",
        "With the app store locked down, the portal is the user's only self-service channel for app repair and updates.",
    ),
];

const NEW_HIRE_IPHONE: TemplateDef = TemplateDef {
    id: "new_hire_iphone_setup",
    title: "New hire iPhone setup (app sign-in)",
    steps: IPHONE_APP_SIGNIN,
};

const REPLACEMENT_PREPARE: StepDef = manual_note(
    "prepare_first",
    "Enrol and stage the replacement first (enrollment, then after-onboarding); do not move service yet",
    "Minimising downtime means the user keeps a working phone until the replacement is in their hands.",
);

const REPLACEMENT_FINISH: &[StepDef] = &[
    manual(
        "ship_device",
        "Ship the replacement to the user and wait for confirmed receipt",
    ),
    boundary(
        "activate_on_receipt",
        "Only after the user confirms receipt, move the SIM/eSIM service to the new device",
        "carrier business manager",
    ),
    gated_note(
        "retire_old_device",
        "Return the old device's custody to stock once its wipe is confirmed",
        "bacchetta_registry_return",
        "The wipe itself is issued in the device-management console (bacchetta has no wipe tool); confirm it there before this custody return closes the user's hold on the device.",
    ),
];

const AUTHENTICATOR_REPAIR: StepDef = manual_note(
    "authenticator_repair",
    "Troubleshooting branch — authenticator setup fails with a BadRequest error during mail sign-in: delete the authenticator method in the directory, remove and re-add the account on the device, retry",
    "If it still fails: look the correlation ID up in the directory sign-in/audit logs, check for a conditional-access policy on registering security info, and fall back to issuing a temporary access pass.",
);

const USER_OFFBOARDING: TemplateDef = TemplateDef {
    id: "user_offboarding",
    title: "User offboarding and equipment retirement",
    steps: &[
        manual(
            "record_trigger",
            "Record the authorizer, the user's last working day, manager, and site; access is shut off when the authorizer says so, not before",
        ),
        boundary(
            "check_signin_state",
            "Check whether sign-in is already blocked",
            "identity provider admin console",
        ),
        boundary(
            "block_signin",
            "Block sign-in on the account",
            "identity provider admin console",
        ),
        boundary(
            "revoke_sessions",
            "Revoke sessions so existing sign-ins on phones and browsers end",
            "identity provider admin console",
        ),
        boundary_note(
            "reset_password_random",
            "Reset the password to a random value",
            "identity provider admin console",
            "Do not record or share the random value anywhere, including this run.",
        ),
        boundary(
            "remove_auth_methods",
            "Remove all authentication methods (authenticator, phone numbers)",
            "directory authentication methods",
        ),
        boundary(
            "remove_groups",
            "Remove the user from all groups",
            "identity provider admin console",
        ),
        boundary_note(
            "mailbox_retention",
            "Keep the mailbox for the retention window; convert to shared and grant access only on a named request",
            "mail admin console",
            "A shared mailbox under the size threshold needs no licence.",
        ),
        boundary(
            "files_retention",
            "Keep the user's files for the retention window; grant the manager access only on request",
            "cloud admin console",
        ),
        boundary(
            "teams_ownership",
            "Make sure every team or channel the user owned has another owner (manager or IT)",
            "chat admin console",
        ),
        boundary_note(
            "remove_licences",
            "Remove licences — only after the mailbox and files steps are done",
            "identity provider admin console",
            "Keep the account disabled for the retention window, then delete it; note the deletion date in the run evidence.",
        ),
        boundary_note(
            "remove_third_party",
            "Remove the user from the password manager and VPN consoles",
            "password manager / VPN admin consoles",
            "Move any shared logins the user owned to IT or the manager first.",
        ),
        manual_note(
            "recover_devices",
            "Recover every device on the user's custody record: in person at the main office, or a prepaid return label with tracking recorded",
            "The registry custody record is the list of what to recover.",
        ),
        boundary_note(
            "wipe_devices",
            "Wipe each recovered device for reuse (per device)",
            "device-management console",
            "The wipe is issued per device in the management console: bacchetta has no wipe tool, and this template does not fake one. For vendor-manager phones, keep the device in the vendor console so it re-enrols automatically, and make sure activation lock is removed.",
        ),
        boundary(
            "clear_primary_user",
            "Clear each device's primary-user assignment",
            "device-management console",
        ),
        gated_note(
            "retire_or_reprovision",
            "Retire devices that are broken, old, or lost in the registry; reprovision the rest via the matching provisioning workflow",
            "bacchetta_registry_lifecycle",
            "The lifecycle act retires the asset of record (transition: retire). Reprovisioning runs as its own workflow run of the matching provisioning template.",
        ),
        boundary_note(
            "line_release",
            "Set the phone line to open/unassigned until a new hire takes it",
            "carrier business manager",
            "Never reassign a previously used number: request a number change, with the new region's area code, before the line goes out again.",
        ),
        gated_note(
            "inventory_update",
            "Update the custody/inventory record: status, assignee, date; lost or disposed devices move to the no-longer-held list with reason and date",
            "bacchetta_registry_return",
            "Custody return closes the user's hold on each recovered asset.",
        ),
    ],
};

const PRINTER_SETUP: TemplateDef = TemplateDef {
    id: "printer_setup",
    title: "Printer setup (fixed address)",
    steps: &[
        manual_note(
            "connect_network",
            "Connect the printer: Wi-Fi (WLAN enabled) or Ethernet (WLAN disabled, wired enabled, boot mode Auto)",
            "Ethernet is the stable choice where a drop exists; the point of this procedure is ending recurring connection troubleshooting.",
        ),
        boundary(
            "reserve_address",
            "Find the printer's client entry on the site's network controller and set a fixed/static IP reservation",
            "network controller console",
        ),
        gated(
            "enrol_asset",
            "Enrol the printer in the registry with its address and location",
            "bacchetta_registry_enroll",
        ),
        gated(
            "install_driver",
            "Install the vendor driver package on the user's device",
            "bacchetta_package_install",
        ),
        manual(
            "add_printer_by_ip",
            "Add the printer manually by its fixed IP on the user device (Settings > Bluetooth & devices > Printers & scanners > Add manually)",
        ),
        gated_note(
            "install_companion_app",
            "Install the vendor companion app where the model needs it for scanning",
            "bacchetta_package_install",
            "Do not create a vendor account for the user; printing works through normal print settings without one.",
        ),
    ],
};

const SCANNER_SETUP: TemplateDef = TemplateDef {
    id: "scanner_setup",
    title: "Desktop scanner setup",
    steps: &[
        gated_note(
            "install_app",
            "Install the scanner desktop application package on the device",
            "bacchetta_package_install",
            "Package sources are the vendor's published downloads; the package identifier comes from the deployment's catalogue, never from a procedure document.",
        ),
        gated(
            "install_driver",
            "Install the model-specific scanner driver package",
            "bacchetta_package_install",
        ),
        auto(
            "verify_scanner",
            "Verify the scanner appears (imaging devices) and the app sees it; a test scan reporting no paper means it is working",
            "bacchetta_device_diagnostics",
        ),
        manual_note(
            "fallback_checks",
            "If an install fails: check the vendor install-path permissions, install runtime libraries if prompted, and inspect Device Manager from an elevated terminal",
            "Elevation is IT-only, through the deployment's elevation account; never hand the user local admin.",
        ),
    ],
};

// ---------------------------------------------------------------------------
// Runs: the state machine over the templates.
// ---------------------------------------------------------------------------

/// The template set. Assembled in code (not const) because the
/// replacement-iPhone procedure reuses the app sign-in block
/// between its own framing steps.
pub fn templates() -> Vec<Template> {
    let mut new_hire_steps: Vec<StepDef> = IPHONE_APP_SIGNIN.to_vec();
    new_hire_steps.push(AUTHENTICATOR_REPAIR);
    let mut replacement_steps: Vec<StepDef> = vec![REPLACEMENT_PREPARE];
    replacement_steps.extend_from_slice(IPHONE_APP_SIGNIN);
    replacement_steps.extend_from_slice(REPLACEMENT_FINISH);
    vec![
        ACCOUNT_GENERATION.owned(),
        PASSWORD_RESET.owned(),
        WINDOWS_PROVISIONING.owned(),
        ANDROID_PROVISIONING.owned(),
        IPHONE_ENROLLMENT.owned(),
        IPHONE_AFTER_ONBOARDING.owned(),
        Template {
            id: "new_hire_iphone_setup",
            title: NEW_HIRE_IPHONE.title,
            steps: new_hire_steps,
        },
        Template {
            id: "replacement_iphone",
            title: "Replacement iPhone",
            steps: replacement_steps,
        },
        USER_OFFBOARDING.owned(),
        PRINTER_SETUP.owned(),
        SCANNER_SETUP.owned(),
    ]
}

pub fn template(id: &str) -> Option<Template> {
    templates().into_iter().find(|t| t.id == id)
}

/// The state of one step in one run.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    Pending,
    Completed,
    Skipped,
}

impl StepStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            StepStatus::Pending => "pending",
            StepStatus::Completed => "completed",
            StepStatus::Skipped => "skipped",
        }
    }
}

/// The state of a run.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    InProgress,
    Completed,
    Abandoned,
}

impl RunStatus {
    pub fn parse(raw: &str) -> Option<RunStatus> {
        match raw {
            "in_progress" => Some(RunStatus::InProgress),
            "completed" => Some(RunStatus::Completed),
            "abandoned" => Some(RunStatus::Abandoned),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            RunStatus::InProgress => "in_progress",
            RunStatus::Completed => "completed",
            RunStatus::Abandoned => "abandoned",
        }
    }
}

/// One step's record inside a run. The decision fields are set
/// exactly once, by the gated act that decided the step; the
/// plan hash is the acceptance's, so the record can be checked
/// against the gate's audit trail.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct StepRecord {
    pub step_id: String,
    pub status: StepStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_hash: Option<String>,
}

/// One run of one template.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct WorkflowRun {
    pub id: String,
    pub template_id: String,
    /// Who or what the procedure is about (a hire, a departing
    /// user, a device). A label, never a secret.
    pub subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_key: Option<String>,
    pub status: RunStatus,
    pub created_at: String,
    pub created_by: String,
    pub steps: Vec<StepRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_by: Option<String>,
}

/// The workflow store's whole state: the runs plus the id
/// sequence. Persisted beside the inventory and registry by
/// `workflowstore`, in the same pattern.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct Workflows {
    #[serde(default)]
    pub runs: Vec<WorkflowRun>,
    #[serde(default)]
    pub next_seq: u64,
}

/// A workflow refusal. Typed like every other refusal in the
/// crate: a stable code plus a human reason.
#[derive(Debug)]
pub struct WorkflowError {
    pub code: &'static str,
    pub message: String,
}

impl WorkflowError {
    fn new(code: &'static str, message: String) -> WorkflowError {
        WorkflowError { code, message }
    }
}

pub type WorkflowResult<T> = Result<T, WorkflowError>;

fn invalid(message: String) -> WorkflowError {
    WorkflowError::new("workflow_invalid", message)
}

fn bounded(value: &str, what: &str, max: usize) -> WorkflowResult<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(invalid(format!("{what} must be non-empty")));
    }
    if trimmed.chars().count() > max {
        return Err(invalid(format!("{what} exceeds {max} chars")));
    }
    Ok(trimmed.to_string())
}

fn evidence_arg(evidence: &str) -> WorkflowResult<String> {
    bounded(evidence, "evidence", MAX_EVIDENCE_CHARS)
}

/// Canonical plan strings: the gate's approval artefact binds
/// the act in these words, and the run stores the acceptance's
/// hash of the same string.
pub fn plan_start(template_id: &str, subject: &str) -> String {
    format!("workflow start: template {template_id} for {subject}")
}

pub fn plan_step(run_id: &str, step_id: &str, decision: &str) -> String {
    format!("workflow step: run {run_id} step {step_id} {decision}")
}

pub fn plan_abandon(run_id: &str) -> String {
    format!("workflow abandon: run {run_id}")
}

impl Workflows {
    pub fn run(&self, id: &str) -> Option<&WorkflowRun> {
        self.runs.iter().find(|r| r.id == id)
    }

    fn run_mut(&mut self, id: &str) -> Option<&mut WorkflowRun> {
        self.runs.iter_mut().find(|r| r.id == id)
    }

    /// Start a run of a template. The acceptance is the gate's
    /// artefact for the start act; its approver becomes the
    /// run's creator of record.
    pub fn start(
        &mut self,
        template_id: &str,
        subject: &str,
        device_id: Option<&str>,
        asset_key: Option<&str>,
        acceptance: &Acceptance,
        at: &str,
    ) -> WorkflowResult<WorkflowRun> {
        let Some(template) = template(template_id) else {
            return Err(WorkflowError::new(
                "workflow_unknown_template",
                format!("no workflow template with id {template_id:?}"),
            ));
        };
        if self.runs.len() >= MAX_RUNS {
            return Err(WorkflowError::new(
                "workflow_limit_reached",
                format!("workflow store holds the bound of {MAX_RUNS} runs"),
            ));
        }
        let subject = bounded(subject, "subject", MAX_SUBJECT_CHARS)?;
        let device_id = match device_id {
            Some(raw) => Some(bounded(raw, "device_id", MAX_REF_CHARS)?),
            None => None,
        };
        let asset_key = match asset_key {
            Some(raw) => Some(bounded(raw, "asset_key", MAX_REF_CHARS)?),
            None => None,
        };
        self.next_seq += 1;
        let run = WorkflowRun {
            id: format!("wf-{:04}", self.next_seq),
            template_id: template.id.to_string(),
            subject,
            device_id,
            asset_key,
            status: RunStatus::InProgress,
            created_at: at.to_string(),
            created_by: acceptance.approved_by.clone(),
            steps: template
                .steps
                .iter()
                .map(|s| StepRecord {
                    step_id: s.id.to_string(),
                    status: StepStatus::Pending,
                    evidence: None,
                    decided_by: None,
                    decided_at: None,
                    plan_hash: None,
                })
                .collect(),
            closed_at: None,
            closed_by: None,
        };
        self.runs.push(run.clone());
        Ok(run)
    }

    /// Decide one step of an in-progress run: `completed` (with
    /// evidence) for any mode, `skipped` (with a reason as the
    /// evidence) only for steps a person or an external system
    /// discharges — an automated or gated-action step must be
    /// evidenced by its tool's act, never waved through.
    pub fn decide_step(
        &mut self,
        run_id: &str,
        step_id: &str,
        decision: &str,
        evidence: &str,
        acceptance: &Acceptance,
        at: &str,
    ) -> WorkflowResult<WorkflowRun> {
        let evidence = evidence_arg(evidence)?;
        let Some(run) = self.run_mut(run_id) else {
            return Err(WorkflowError::new(
                "workflow_run_not_found",
                format!("no workflow run with id {run_id:?}"),
            ));
        };
        if run.status != RunStatus::InProgress {
            return Err(WorkflowError::new(
                "workflow_run_closed",
                format!(
                    "run {run_id} is {}; its steps can no longer be decided",
                    run.status.as_str()
                ),
            ));
        }
        let template = template(&run.template_id).expect("a run's template exists");
        let Some(def) = template.steps.iter().find(|s| s.id == step_id) else {
            return Err(WorkflowError::new(
                "workflow_step_not_found",
                format!("template {} has no step {step_id:?}", run.template_id),
            ));
        };
        if decision == "skipped" && matches!(def.mode, StepMode::Automated | StepMode::GatedAction)
        {
            return Err(WorkflowError::new(
                "workflow_step_not_skippable",
                format!(
                    "step {step_id} is discharged by {}; it cannot be skipped — complete it with the tool's evidence",
                    def.tool.unwrap_or("its tool")
                ),
            ));
        }
        let status = match decision {
            "completed" => StepStatus::Completed,
            "skipped" => StepStatus::Skipped,
            other => {
                return Err(invalid(format!(
                    "unknown step decision {other:?}; expected completed or skipped"
                )));
            }
        };
        let Some(record) = run.steps.iter_mut().find(|s| s.step_id == step_id) else {
            return Err(WorkflowError::new(
                "workflow_step_not_found",
                format!("run {run_id} has no step record {step_id:?}"),
            ));
        };
        if record.status != StepStatus::Pending {
            return Err(WorkflowError::new(
                "workflow_step_already_decided",
                format!(
                    "step {step_id} in run {run_id} is already {}",
                    record.status.as_str()
                ),
            ));
        }
        record.status = status;
        record.evidence = Some(evidence);
        record.decided_by = Some(acceptance.approved_by.clone());
        record.decided_at = Some(at.to_string());
        record.plan_hash = Some(acceptance.plan_hash.clone());
        if run
            .steps
            .iter()
            .all(|s| matches!(s.status, StepStatus::Completed | StepStatus::Skipped))
        {
            run.status = RunStatus::Completed;
            run.closed_at = Some(at.to_string());
            run.closed_by = Some(acceptance.approved_by.clone());
        }
        Ok(run.clone())
    }

    /// Abandon an in-progress run (the procedure will not be
    /// finished — the hire fell through, the device went
    /// elsewhere). The record stays; abandonment is a fact,
    /// not a deletion.
    pub fn abandon(
        &mut self,
        run_id: &str,
        acceptance: &Acceptance,
        at: &str,
    ) -> WorkflowResult<WorkflowRun> {
        let Some(run) = self.run_mut(run_id) else {
            return Err(WorkflowError::new(
                "workflow_run_not_found",
                format!("no workflow run with id {run_id:?}"),
            ));
        };
        if run.status != RunStatus::InProgress {
            return Err(WorkflowError::new(
                "workflow_run_closed",
                format!("run {run_id} is already {}", run.status.as_str()),
            ));
        }
        run.status = RunStatus::Abandoned;
        run.closed_at = Some(at.to_string());
        run.closed_by = Some(acceptance.approved_by.clone());
        Ok(run.clone())
    }
}

/// Render a template: definition plus, for a run, nothing —
/// templates are the same for every caller.
pub fn template_json(template: &Template) -> Value {
    let steps: Vec<Value> = template
        .steps
        .iter()
        .map(|s| {
            let mut body = json!({
                "id": s.id,
                "title": s.title,
                "mode": s.mode.as_str(),
            });
            if let Some(tool) = s.tool {
                body["tool"] = json!(tool);
            }
            if let Some(system) = s.system {
                body["system"] = json!(system);
            }
            if let Some(note) = s.note {
                body["note"] = json!(note);
            }
            body
        })
        .collect();
    json!({
        "id": template.id,
        "title": template.title,
        "step_count": steps.len(),
        "steps": steps,
    })
}

/// Render one run with its steps joined back to their template
/// definitions, so a reader sees mode and discharging tool
/// beside the decision record.
pub fn run_json(run: &WorkflowRun) -> Value {
    let template = template(&run.template_id);
    let steps: Vec<Value> = run
        .steps
        .iter()
        .map(|record| {
            let mut body = json!({
                "step_id": record.step_id,
                "status": record.status.as_str(),
            });
            if let Some(def) = template
                .as_ref()
                .and_then(|t| t.steps.iter().find(|s| s.id == record.step_id))
            {
                body["title"] = json!(def.title);
                body["mode"] = json!(def.mode.as_str());
                if let Some(tool) = def.tool {
                    body["tool"] = json!(tool);
                }
                if let Some(system) = def.system {
                    body["system"] = json!(system);
                }
            }
            if let Some(evidence) = &record.evidence {
                body["evidence"] = json!(evidence);
            }
            if let Some(by) = &record.decided_by {
                body["decided_by"] = json!(by);
            }
            if let Some(at) = &record.decided_at {
                body["decided_at"] = json!(at);
            }
            if let Some(hash) = &record.plan_hash {
                body["plan_hash"] = json!(hash);
            }
            body
        })
        .collect();
    let decided = run
        .steps
        .iter()
        .filter(|s| s.status != StepStatus::Pending)
        .count();
    let mut body = json!({
        "id": run.id,
        "template_id": run.template_id,
        "subject": run.subject,
        "status": run.status.as_str(),
        "created_at": run.created_at,
        "created_by": run.created_by,
        "steps_total": run.steps.len(),
        "steps_decided": decided,
        "steps": steps,
    });
    if let Some(device_id) = &run.device_id {
        body["device_id"] = json!(device_id);
    }
    if let Some(asset_key) = &run.asset_key {
        body["asset_key"] = json!(asset_key);
    }
    if let Some(at) = &run.closed_at {
        body["closed_at"] = json!(at);
    }
    if let Some(by) = &run.closed_by {
        body["closed_by"] = json!(by);
    }
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at() -> &'static str {
        "2026-12-22T18:00:00Z"
    }

    fn acceptance(plan: String) -> Acceptance {
        Acceptance::new("operator", None, false, plan, at())
    }

    fn start(w: &mut Workflows, template_id: &str) -> WorkflowRun {
        w.start(
            template_id,
            "subject label",
            Some("dev-1"),
            None,
            &acceptance(plan_start(template_id, "subject label")),
            at(),
        )
        .expect("start run")
    }

    #[test]
    fn the_eleven_templates_exist_with_unique_step_ids() {
        let all = templates();
        assert_eq!(all.len(), 11);
        let mut ids: Vec<&str> = all.iter().map(|t| t.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), 11);
        for t in &all {
            assert!(!t.steps.is_empty(), "{} has steps", t.id);
            let mut step_ids: Vec<&str> = t.steps.iter().map(|s| s.id).collect();
            step_ids.sort_unstable();
            step_ids.dedup();
            assert_eq!(step_ids.len(), t.steps.len(), "{} step ids unique", t.id);
            for s in &t.steps {
                match s.mode {
                    StepMode::Automated | StepMode::GatedAction => {
                        assert!(s.tool.is_some(), "{}:{} names its tool", t.id, s.id)
                    }
                    StepMode::Boundary => {
                        assert!(s.system.is_some(), "{}:{} names its system", t.id, s.id)
                    }
                    StepMode::Manual => {}
                }
            }
        }
    }

    #[test]
    fn no_template_carries_a_secret_or_a_name() {
        // The templates are fleet-generic procedure shapes: no
        // shared PIN, no staging account, no person's name, no
        // organisation's name may ever land in this data. The
        // needles are shapes, not the values themselves.
        let rendered =
            serde_json::to_string(&templates().iter().map(template_json).collect::<Vec<_>>())
                .expect("render");
        for needle in ["@", ".org", "147", "PIN is", "password is"] {
            assert!(
                !rendered.contains(needle),
                "template data must not contain {needle:?}"
            );
        }
    }

    #[test]
    fn a_run_walks_to_completion_and_closes() {
        let mut w = Workflows::default();
        let run = start(&mut w, "iphone_enrollment");
        assert_eq!(run.status, RunStatus::InProgress);
        assert_eq!(run.steps.len(), 4);
        let mut current = run.clone();
        assert_eq!(current.steps.len(), 4);
        for step_id in ["build_device_csv", "upload_devices", "configurator_run"] {
            current = w
                .decide_step(
                    &run.id,
                    step_id,
                    "completed",
                    "done, per console record",
                    &acceptance(plan_step(&run.id, step_id, "completed")),
                    at(),
                )
                .expect("decide step");
            assert_eq!(current.status, RunStatus::InProgress);
        }
        let done = w
            .decide_step(
                &run.id,
                "verify_checked_in",
                "completed",
                "queue shows the device bound",
                &acceptance(plan_step(&run.id, "verify_checked_in", "completed")),
                at(),
            )
            .expect("final step");
        assert_eq!(done.status, RunStatus::Completed);
        assert!(done.closed_at.is_some());
        // A closed run refuses further decisions.
        let err = w
            .decide_step(
                &run.id,
                "build_device_csv",
                "completed",
                "again",
                &acceptance(plan_step(&run.id, "build_device_csv", "completed")),
                at(),
            )
            .expect_err("closed run refuses");
        assert_eq!(err.code, "workflow_run_closed");
    }

    #[test]
    fn tool_discharged_steps_cannot_be_skipped() {
        let mut w = Workflows::default();
        let run = start(&mut w, "windows_laptop_provisioning");
        let err = w
            .decide_step(
                &run.id,
                "confirm_compliant",
                "skipped",
                "looked fine",
                &acceptance(plan_step(&run.id, "confirm_compliant", "skipped")),
                at(),
            )
            .expect_err("automated step is not skippable");
        assert_eq!(err.code, "workflow_step_not_skippable");
        // A manual step can be skipped, with the reason as evidence.
        let after = w
            .decide_step(
                &run.id,
                "label_device",
                "skipped",
                "label printer unavailable; label ordered",
                &acceptance(plan_step(&run.id, "label_device", "skipped")),
                at(),
            )
            .expect("manual skip");
        assert_eq!(
            after
                .steps
                .iter()
                .find(|s| s.step_id == "label_device")
                .map(|s| s.status),
            Some(StepStatus::Skipped)
        );
    }

    #[test]
    fn decided_steps_stay_decided_and_evidence_is_bounded() {
        let mut w = Workflows::default();
        let run = start(&mut w, "password_reset");
        w.decide_step(
            &run.id,
            "notify_user",
            "completed",
            "told on the call",
            &acceptance(plan_step(&run.id, "notify_user", "completed")),
            at(),
        )
        .expect("first decision");
        let err = w
            .decide_step(
                &run.id,
                "notify_user",
                "completed",
                "told again",
                &acceptance(plan_step(&run.id, "notify_user", "completed")),
                at(),
            )
            .expect_err("second decision refuses");
        assert_eq!(err.code, "workflow_step_already_decided");
        let long = "x".repeat(MAX_EVIDENCE_CHARS + 1);
        let err = w
            .decide_step(
                &run.id,
                "verify_identity",
                "completed",
                &long,
                &acceptance(plan_step(&run.id, "verify_identity", "completed")),
                at(),
            )
            .expect_err("over-bound evidence refuses");
        assert_eq!(err.code, "workflow_invalid");
    }

    #[test]
    fn abandon_closes_a_run_without_erasing_it() {
        let mut w = Workflows::default();
        let run = start(&mut w, "account_generation");
        let closed = w
            .abandon(&run.id, &acceptance(plan_abandon(&run.id)), at())
            .expect("abandon");
        assert_eq!(closed.status, RunStatus::Abandoned);
        assert!(w.run(&run.id).is_some(), "the record stays");
    }

    #[test]
    fn unknown_template_and_unknown_run_are_typed() {
        let mut w = Workflows::default();
        let err = w
            .start(
                "nope",
                "subject",
                None,
                None,
                &acceptance(plan_start("nope", "subject")),
                at(),
            )
            .expect_err("unknown template");
        assert_eq!(err.code, "workflow_unknown_template");
        let err = w
            .abandon("wf-9999", &acceptance(plan_abandon("wf-9999")), at())
            .expect_err("unknown run");
        assert_eq!(err.code, "workflow_run_not_found");
    }
}
