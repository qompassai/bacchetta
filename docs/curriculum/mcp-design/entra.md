# MCP design note — Entra ID / Microsoft Graph admin plane (Module 06)

Status: **design only — not built.** Same reason as the Azure
note: Graph app permissions are granted by an admin of the
employer's tenant; that grant is the employer's act. The fleet's
existing `outlook_mail` / `outlook_calendar` / `outlook_contacts`
connectors are the *data* plane (a user's mailbox/calendar) and
do not touch the admin surfaces Module 06 verifies.

## What it would wrap

Microsoft Graph (and, where Graph has no surface, the documented
report exports) for exactly the Module 06 verification reports:

- **Conditional Access policies** — list/export policies with
  assignments, conditions, and grant controls, diffable against
  the CA-01…CA-08 baseline (`templates/entra-baseline-checklist.md`).
- **Authentication methods registration report** — per-user
  registered / capable / enforced, producing the MFA coverage
  number Module 10 demands.
- **Sign-in logs** — filtered queries: legacy client apps (must
  be zero after CA-01), break-glass account sign-ins (must page,
  and the log is the audit trail), failures by policy.
- **Identity Protection** (P2) — risky users and risky sign-ins.
- **Directory inventories** — role assignments (standing Global
  Admins vs the named minimum), guest accounts with sponsors,
  service principals and app registrations with secret/certificate
  expiry dates.

## Tool shape (read-only)

`entra_ca_policies` (export + baseline diff) ·
`entra_mfa_coverage` (the coverage report as data) ·
`entra_signin_query` (bounded, filtered: legacy clients,
break-glass, failures) · `entra_risky_users` ·
`entra_privileged_inventory` (roles, guests, service principals,
expiring secrets). Every tool returns evidence-shaped output
(counts, names, dates) suitable for filing in the SRA evidence
tree.

## Auth model

Entra app registration with **application permissions, read-only
scopes only** (`Policy.Read.All`, `AuditLog.Read.All`,
`Reports.Read.All`, `Directory.Read.All`,
`IdentityRiskyUser.Read.All`), admin-consented by the employer,
certificate-authenticated. No write scopes are requested — the
absence of `Policy.ReadWrite.ConditionalAccess` is a deliberate
design property, recorded here so a future scope request has to
argue against it.

## Posture

Read-only; the server verifies and reports, it never enforces a
policy or disables an account. Break-glass credentials are never
a tool input. Sign-in data is employee metadata — results are
filed as evidence, handled as internal records, and queries are
bounded (date windows, result caps) so the tool cannot become a
general staff-monitoring surface.
