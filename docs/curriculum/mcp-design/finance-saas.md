# MCP design note — finance SaaS integrations (Module 07)

Status: **mixed — one surface exists, two are design only.**

## QuickBooks Online — EXISTS

The fleet already carries a `quickbooks` connector wrapping
Intuit's official MCP service: the full QBO accounting/payroll
tool surface, with per-tool scope-status reporting
(`status --for-command <tool>` reports whether the recorded grant
covers a tool, and surfaces the additional-access flow when it
does not). For Module 07 that covers:

- the **data plane** (company info, reports, invoices, aging) —
  not needed by the curriculum's custody workflow day to day, but
  present;
- **scope evidence**: the connector's scope reporting is direct
  evidence for the integration register's scope column (which
  scopes are actually granted vs the register's claim).

What it does not do, by design: it connects to *a* company
through the operator's own authorisation. Connecting it to the
employer's company file is the employer's authorisation act.
Token *custody* for the organisation's own integrations (the
refresh token in Key Vault, the dedicated connecting user) is
the Module 07 skill's workflow, not a connector feature.

## Expensify — design only

The partner API authenticates with a shared secret
(`partnerUserID`/`partnerUserSecret`) and acts across employee
expense data. A server wrapping it would expose read tools over
expense exports and policy state (`expensify_export_status`,
`expensify_policy_read`). Posture if built: the secret lives in
the employer's Key Vault and is fetched at runtime; tools are
read-only; exports land in a controlled location (scheduled
export beats always-on access, per the module). Not built here:
it needs the employer's partner credentials, and Module 07 first
requires verifying whether the organisation even uses the API
vs a card feed or the QBO connector — building before that
verification would tool the wrong shape.

## Online Check Writer — design only, verify first

Module 07 deliberately asserts nothing about this vendor's API:
the integration shape (API? file exchange? human web app?) and
auth model are day-one verification items. The design therefore
starts one step earlier than a tool list: **no server is
specified until the vendor's documentation and the contract
answer the shape question.** If an API exists, the server's
first tools are read-only and fraud-shaped, mirroring the
module's baseline: `ocw_payee_changes` (new payees are the fraud
event), `ocw_issuance_register` (what was issued, by whom,
approved by whom — the dual-control evidence), `ocw_user_roles`
(who can create vs release). Any write capability is out of
scope for a first build: money movement stays in the vendor UI
under dual control until the read-side evidence has run clean
for at least a quarter.
