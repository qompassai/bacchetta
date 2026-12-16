# MCP design note — Azure management plane (Module 05)

Status: **design only — not built.** A working server needs
credentials against the employer's tenant; creating that
registration is the employer's act on the employer's systems,
outside this lane's estate-side scope. This note fixes the shape
so the build, when authorised in the job, is mechanical.

## What it would wrap

Read APIs of the Azure management plane, in the order Module 05
consumes them:

- **Azure Resource Graph** — the asset inventory backbone:
  resource inventory queries (the Module 02/10 reconciliation
  source), tag coverage (`data-classification`, `owner`).
- **Azure Policy** — assignment state and compliance results for
  the baseline guardrails (deny public blob access, require
  private endpoints, require TDE).
- **Microsoft Defender for Cloud** — secure score, regulatory
  compliance dashboard (HIPAA initiative), active alerts.
- **Azure Monitor / Log Analytics** — diagnostic-settings
  coverage per resource (is this resource actually sending
  logs?) and the monthly report's queries.
- **Service Trust Portal compliance offerings** — *not* an API
  surface; the BAA in-scope check stays a filed manual
  verification (`templates/baa-inscope-verification.md`).

## Tool shape (read-only)

`azure_inventory` (Resource Graph query passthrough with a
small set of canned inventory queries) · `azure_policy_state`
(assignment + compliance by scope) · `azure_secure_score`
(current score + trend) · `azure_alerts` (Defender alerts by
severity/status) · `azure_diagnostics_coverage` (per-resource
log destination vs the Module 05 spine) · `azure_baseline_check`
(the Module 05 checklist evaluated as queries, returning
pass/fail/unknown per item — unknown is a first-class result,
never silently passed).

## Auth model

A dedicated Entra app registration in the employer's tenant with
**Reader** at the management-group/subscription scope (plus
Security Reader for Defender surfaces), authenticated by
certificate or federated credential — no client secret in a
file, no human's token. The server runs where the hire runs it;
the employer's tenant, the employer's registration, revocable by
disabling the app.

## Posture

Read-only by construction: the tool set contains no write verbs
and the granted role cannot write. Baseline *remediation* stays
a human act in the portal/CLI; this server produces evidence,
not changes. All results are evidence artefacts for the SRA and
the Module 01 calendar — PHI must never be a tool result (the
queries return configuration and metadata, never data rows).
