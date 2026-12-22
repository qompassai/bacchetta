# Workflows

The workflow group (0.4.0) is bacchetta's procedures layer.
The device, MDM, and registry tools act on one thing at a
time; the standard operating procedures an administrator
actually follows are multi-step procedures that cross
devices, the asset registry, and systems this server does
not drive. A workflow template is the honest middle: one
procedure, decomposed into steps, where every step declares
how it is discharged.

## Step modes

- **automated** — an existing read tool supplies the evidence
  (diagnostics, package list, MDM queue).
- **gated_action** — an existing gated mutation does the work
  (package install/update, reboot, registry acts).
- **manual** — a person does it, on a device or in person
  (physical handling, on-device sign-in with the user).
- **boundary** — a named external system owns it (identity
  provider, carrier, vendor business console, network
  controller). The template names the boundary instead of
  faking a tool for it. There is deliberately no wipe tool:
  erase steps are boundary steps against the device-management
  console, and the console's confirmation is the evidence a
  run records.

## Templates

Eleven, one per standard procedure: `account_generation`,
`password_reset`, `windows_laptop_provisioning`,
`android_phone_provisioning`, `iphone_enrollment`,
`iphone_setup_after_onboarding`, `new_hire_iphone_setup`,
`replacement_iphone`, `user_offboarding`, `printer_setup`,
`scanner_setup`. The new-hire and replacement iPhone
procedures share one app sign-in block; the replacement
procedure frames it with its own prepare / ship / activate
steps.

Templates are fleet-generic procedure shapes. Deployment
specifics — licence sets, group names, device naming
conventions — arrive as run context, never baked in: the
source procedures disagree with each other on exactly those
points, and a template that picked one would be wrong.

## Runs

A run is the audit record of one procedure instance, created
for a subject (a hire, a departing user, a device — a label,
never a secret). Runs are created and advanced only through
the gate: three workflow-internal actions (`workflow_start`,
`workflow_step`, `workflow_abandon`) require an operator
approval and no device capability, and on an allow the
server builds the `Acceptance` whose plan hash each step
record carries.

Rules the core enforces:

- a step is decided exactly once, with a bounded evidence
  note (512 chars) naming what discharged it;
- a step a tool discharges (`automated` / `gated_action`)
  cannot be skipped — it is completed with its tool's
  evidence, or the run stays open;
- `manual` and `boundary` steps may be skipped, with the
  reason as the evidence;
- when every step is decided the run closes as `completed`;
  a run may instead be `abandoned` — the record stays,
  abandonment is a fact, not a deletion;
- no run record ever carries a secret: temporary passwords,
  PINs, and one-time codes are handled by the steps' actors
  and are never written here, and the templates say so at
  the step.

State persists in `workflows.json` beside `inventory.json`
under the same home discipline (bounded at 256 runs and
1 MiB, rewritten whole, write-then-rename). A corrupt file
is an error, never a silent reset: a run is an audit record
of a procedure performed on a person and their devices, and
losing it quietly is the failure the record exists to
prevent.

## Tools

| Tool | Access |
| --- | --- |
| `bacchetta_workflow_templates` | read, ungated |
| `bacchetta_workflow_template` | read, ungated |
| `bacchetta_workflow_runs` | read, ungated |
| `bacchetta_workflow_run` | read, ungated |
| `bacchetta_workflow_start` | gated mutation (`workflow_start`) |
| `bacchetta_workflow_step` | gated mutation (`workflow_step`) |
| `bacchetta_workflow_abandon` | gated mutation (`workflow_abandon`) |
