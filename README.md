# Bacchetta

mcp-name: ai.qompass/bacchetta
<a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-blue.svg" alt="License: Apache 2.0"></a>
<a href="https://crates.io/crates/bacchetta"><img src="https://img.shields.io/crates/v/bacchetta.svg" alt="crates.io"></a>
<a href="https://registry.modelcontextprotocol.io/v0/servers/ai.qompass%2Fbacchetta/versions"><img src="https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fregistry.modelcontextprotocol.io%2Fv0%2Fservers%2Fai.qompass%252Fbacchetta%2Fversions&query=%24.servers%5B0%5D.server.version&label=MCP%20Registry" alt="MCP Registry"></a>
Qompass AI's remote device provisioning MCP server — the boatswain
for the household fleet: one surface that inventories devices,
collects their diagnostics, and (only ever through an
operator-approved gate) installs and updates packages and reboots
them, across **Android, Windows, and iOS**. iOS is served by a real
MDM — check-in endpoint, command queue, SCEP device identity, APNs
push — not a companion subset.

Bacchetta is an MCP-over-stdio server on rmcp, speaking the MCP modern
era only (**2026-07-28**). Sessions open with `server/discover`;
a legacy `initialize` is refused at the stdio front door with the
typed `-32022` unsupported-version error. See `STAGE1.md` for the
current stage record: what is live, what is fenced, and the exact
remaining gate (`STAGE0.md` keeps the certificate-route and
enrollment research it stands on).

## The domain and the surface

One domain: **device provisioning** — plus, since 0.3.0, the
**registry**: the accountability layer over the inventory
(custody, lifecycle, licence seats, kits, date-driven alerts;
see `docs/registry.md`) — and, since 0.4.0, the **workflow**
group: the procedures layer (data-driven SOP templates whose
steps are discharged by a read tool, a gated mutation, a
person, or a named external system, with a gated run record
as the audit trail; see `docs/workflows.md`) — and, since
0.5.0, the **usb** group: the clean-room USB provisioning
backend (usbmux/lockdown pairing, supervision identities and
MCInstall prepare, profile and app installation, backup and
restore, gated erase, and IPSW restore behind a TSS seam),
plus the console transport for operator faces
(`docs/console-transport-2026-12-23.md`). Forty-six
tools in ten role-shaped groups (the trigger-scoped loading
groupings):

| Group | Tools | Access |
| --- | --- | --- |
| inventory | `bacchetta_device_list`, `bacchetta_device_get`, `bacchetta_device_register` | reads ungated; register gated |
| diagnostics | `bacchetta_device_diagnostics`, `bacchetta_package_list` | read-only, ungated |
| packages | `bacchetta_package_install`, `bacchetta_package_update` | gated mutations |
| power | `bacchetta_device_reboot` | gated mutation |
| mdm | `bacchetta_mdm_enrollment_profile`, `bacchetta_mdm_queue`, `bacchetta_mdm_send_push` | profile + push gated; queue read ungated |
| curriculum | `bacchetta_curriculum_obligations`, `bacchetta_curriculum_risks`, `bacchetta_curriculum_evidence`, `bacchetta_curriculum_tasks` | read-only, ungated |
| registry | `bacchetta_registry_assets`, `bacchetta_registry_asset`, `bacchetta_registry_alerts`, `bacchetta_registry_define`, `bacchetta_registry_enroll`, `bacchetta_registry_issue`, `bacchetta_registry_return`, `bacchetta_registry_transfer`, `bacchetta_registry_lifecycle` | reads ungated; mutations gated |
| workflow | `bacchetta_workflow_templates`, `bacchetta_workflow_template`, `bacchetta_workflow_runs`, `bacchetta_workflow_run`, `bacchetta_workflow_start`, `bacchetta_workflow_step`, `bacchetta_workflow_abandon` | reads ungated; mutations gated |
| usb | `bacchetta_usb_devices`, `bacchetta_usb_device_get`, `bacchetta_supervision_identities`, `bacchetta_usb_pair`, `bacchetta_supervision_identity_create`, `bacchetta_usb_prepare`, `bacchetta_usb_install_profile`, `bacchetta_usb_remove_profile`, `bacchetta_usb_erase`, `bacchetta_usb_install_app`, `bacchetta_usb_backup`, `bacchetta_usb_restore_backup`, `bacchetta_usb_set_name`, `bacchetta_usb_os_restore` | reads ungated; mutations gated |
| gate | `bacchetta_gate_check` | read-only verdict |

Every tool is annotated from birth; every input schema is an
object with an explicit `properties` key. No `outputSchema` is
published at Stage 0 — backend results carry platform output whose
shape is not yet stable, and an unenforced schema is decoration.
That departure is deliberate and closes when the backend result
shapes are pinned by the Stage 1/2 live exercises.

For how Anthropic's HIPAA readiness and legacy zero-data-retention
arrangements do and do not reach a bacchetta deployment — Claude
Code and the hosted MCP connector are both outside HIPAA
readiness — see `docs/hipaa-applicability.md`.

## The gate

Every mutation passes through `gate::decide` — a pure function
(no I/O, no clock, no ambient authority) in the phlow/ache
pattern. A mutation is allowed only when:

1. the target device **declares the capability** the action needs
   (checked first — an operator cannot approve a device into a
   capability its platform does not have), and
2. the call carries an **operator approval**
   (`operator_approval.approved_by`, non-empty).

Denials are typed (`capability_not_declared`,
`operator_approval_required`, `device_not_found`, …) and return
before the store or any backend is touched. `bacchetta_gate_check`
exposes the same verdict without performing the action.

Stage 0's approval was a presented object. Stage 1 lands the
verified approval channel without changing the decision
structure: when the server holds an approval key
(`$BACCHETTA_HOME/approval.key`, 0600), an approval counts only with
a token minted by `bacchetta approve` — HMAC-bound to the action,
the device, the approver, and a ≤ 1 hour expiry — passed as
`operator_approval.token` and verified by the server before the
gate runs. Keyless deployments keep the presented semantics.

## The capability model

Capabilities are computed per device from platform + enrollment
and are served inside the device record itself:

- **Android** (ADB): diagnostics, package list/install/update,
  reboot — the full set.
- **Windows** (SSH + winget): the full set.
- **iOS** (MDM): an *unenrolled* device declares nothing. An
  *enrolled, unsupervised* device declares diagnostics and the
  installed-application query. An *enrolled, supervised* device
  additionally declares package install/update (managed apps) and
  OS update scheduling. iOS does not declare the transport-style
  reboot at Stage 0; MDM's queued `RestartDevice` joins when the
  MDM backend goes live.

## Backends

- **Android**: real `adb` command paths (diagnostics bundle via
  `dumpsys`/`getprop`, `pm list packages`, `install -r`,
  `reboot`), every call under a 20 s timeout and a 64 KiB output
  bound. Implemented, **not yet exercised against a live device**.
- **Windows**: real `ssh` + `winget` command paths (CIM
  diagnostics, `winget list/install/upgrade`). Same exercise
  status.
- **iOS**: the MDM is live server-side (Stage 1). Commands
  enqueue in the persisted MDM state and report `queued` with
  their command UUID; `bacchetta mdm-serve` runs the HTTPS check-in
  (`Authenticate`/`TokenUpdate`/`CheckOut`) and command channel
  that deliver them and record device responses against the
  queue records; APNs wake-ups go through a bounded
  `curl --http2` client-certificate push. Enrollment runs
  through one-shot session profiles; SCEP is a fenced local-CA
  step (see `STAGE1.md` for the choice and its limits). The
  remaining gate is the real-device round-trip, which waits on
  the Owner's push-certificate steps.

## Configuration

- `BACCHETTA_HOME`: directory holding `inventory.json`
  (default `~/.local/share/bacchetta`). The inventory is one bounded
  JSON file (256 KiB, 256 devices), rewritten atomically. The
  MDM state (`mdm_state.json`), the approval key, the local CA,
  and generated profiles live alongside it.
- `BACCHETTA_INTUNE_*`: the Intune-for-Apple module's
  contract — `TRANSPORT` (`mock` default; `live` requires the
  full credential set or startup refuses, fail closed),
  `TENANT_ID`, `CLIENT_ID`, `CLIENT_SECRET_FILE` (a path to a
  0600 file; the secret is never an env value, never logged,
  never in a tool result), `BETA` (Graph beta surfaces, off by
  default). The `[intune]` table in `bacchetta.toml` mirrors
  the family; env wins. `BACCHETTA_MAC_ENDPOINT` names a Mac
  running Apple Configurator for the flow module's Mac steps.
  **Tenant act checklist** (the registration is an Owner/tenant
  act; this build creates nothing): register an app in Entra
  ID, grant admin consent for the scopes the deployment needs
  — `DeviceManagementManagedDevices.Read.All` for a read-only
  posture; add `DeviceManagementManagedDevices.ReadWrite.All`,
  `DeviceManagementManagedDevices.PrivilegedOperations.All`,
  `DeviceManagementConfiguration.ReadWrite.All`, and
  `DeviceManagementApps.ReadWrite.All` only as the deployment
  rules — create the client secret, and place it in the 0600
  file the config names.
- `BACCHETTA_MDM_*`: the MDM server's contract — `SERVER_URL`
  (public https base), `BIND`, `TLS_CERT`/`TLS_KEY`,
  `PUSH_CERT`/`PUSH_KEY`, `TOPIC` (override; otherwise read
  from the push certificate), `ALLOW_PLAIN_LOOPBACK` (dev/test
  only). Subcommands: `bacchetta mdm-serve`, `bacchetta ca-init`,
  `bacchetta approve`. Full detail in `STAGE1.md`.

## Front ends

Two operator front ends over the same server state, sharing one
theme and one settings file via `crates/bacchetta-ui-core`:

- **`bacchetta-tui`** (`crates/bacchetta-tui`): ratatui terminal UI —
  inventory, read-only diagnostics, and the pending-approvals
  queue. A terminal renders with the terminal's font; the
  crate's README ships the configuration for the estate
  default, Daddy Time Mono Nerd Font.
- **`bacchetta-gui`** (`crates/bacchetta-gui`): Slint 1.19.1 window with
  the same surfaces plus Settings, where the font switcher is
  real: Daddy Time Mono Nerd Font by default, seven verified
  Nerd Font families, the choice persisted to `ui-settings.json`
  in the bacchetta home.

Theme (Owner commission 2026-11-28): icy electric blue `#6EE7FF`
on dark blue-charcoal `#0A0E14` (WCAG contrast 13.39:1), defined
once in `bacchetta-ui-core::theme` and consumed by both front ends;
agreement tests pin the tokens and read each front end's
effective colours back. Neither front end executes a mutation:
both compose pending actions and show the gate's verdict from
`gate::decide()` itself; execution remains the server's, behind
its verified approval channel.

## The path to 1.0

- **Stage 0 (this tree)**: scaffold, capability model, gate,
  inventory, backend skeletons, the APNs push-certificate route
  and the enrollment path, both written down in `STAGE0.md`.
- **Stage 1**: the MDM protocol round-trip. The server-side
  build is landed (`STAGE1.md`): check-in + command server,
  APNs push, SCEP step, enrollment profiles, verified approval
  channel, all proven against a simulated device. The
  completion gate stays open until the push certificate is
  installed (Owner portal steps, `STAGE0.md`) and one real
  iPhone, enrolled via Apple Configurator supervision,
  round-trips `DeviceInformation` and `InstallApplication`.
- **Stage 2**: live Android and Windows exercise against the
  Owner's devices (diagnostics first, then one gated install
  each); the guard's ordering barrier if Stage 1 evidence asks
  for it.
- **Stage 3**: publication — crates.io, the MCP Registry, the
  fleet client configs, and the qompass.ai listing, under the
  fleet's per-push and publish rules.

## Citizenship

`server.json` (MCP Registry manifest) and
`.well-known/agent-card.json` (A2A capability manifest, fleet
profile D-1607) are a provisioning pair; `tests/manifest_agreement.rs`
holds their join invariant by test. Provider of record is the
studio, Qompass AI — never a personal name (D-489).

## License

This repository is licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for the full text.
