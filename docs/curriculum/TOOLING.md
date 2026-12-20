# Curriculum tooling index

Every module's working artefacts, and the tooling that serves
them. Templates live in [`templates/`](templates/), task packs in
[`tasks/`](tasks/), skills in the estate skill homes (primo
`~/.local/share/skills/`, authored in the hatch authoring set),
and MCP coverage is split between the bacchetta server (whose
`curriculum` tool group serves these artefacts), the fleet
connectors that already exist, and design notes for the servers
that need the employer's own systems (`mcp-design/`).

## Module map

| Module | Templates | Skill | Tasks | MCP |
|---|---|---|---|---|
| 01 Audit calendar | `templates/audit-calendar.md`, `evidence-freeze-checklist.md`, `closure-memo.md` | `local-audit-calendar` | `tasks/module-01-audit-calendar.md` | `bacchetta` → `bacchetta_curriculum_obligations`, `bacchetta_curriculum_evidence` |
| 02 HIPAA risk assessment | `risk-assessment-charter.md`, `asset-inventory.md`, `risk-register.md`, `risk-management-plan.md`, `closure-memo.md` | `local-hipaa-risk-assessment` | `tasks/module-02-hipaa-risk-assessment.md` | `bacchetta` → `bacchetta_curriculum_risks`, `bacchetta_curriculum_evidence` |
| 03 Penetration-test programme | `pentest-sow.md`, `rules-of-engagement.md`, `evidence-freeze-checklist.md`, `closure-memo.md` | `local-penetration-test-programme` | `tasks/module-03-penetration-test-programme.md` | `bacchetta` → `bacchetta_curriculum_evidence` (the evidence tree carries the cycle) |
| 04 Application security reviews | `asvs-evidence-pack.md`, `review-gate-decision.md` | `local-asvs-review` | `tasks/module-04-application-security-reviews.md` | — (ASVS workbook data is a future input; see the census note in the lane record) |
| 05 Azure platform | `azure-baseline-checklist.md`, `baa-inscope-verification.md` | `local-azure-hipaa-baseline` | `tasks/module-05-azure-platform.md` | Design note: [`mcp-design/azure.md`](mcp-design/azure.md) |
| 06 Entra identity | `entra-baseline-checklist.md` | `local-entra-identity-baseline` | `tasks/module-06-entra-identity.md` | Design note: [`mcp-design/entra.md`](mcp-design/entra.md) (the fleet's outlook connectors are the data plane, not this admin plane) |
| 07 Integration APIs | `integration-register.md`, `baa-agreement.md` | `local-integration-custody` | `tasks/module-07-integration-apis.md` | QuickBooks: the fleet `quickbooks` connector exists. Expensify / Online Check Writer: [`mcp-design/finance-saas.md`](mcp-design/finance-saas.md) |
| 08 Site networks (UniFi) | `unifi-site-checklist.md` | `local-unifi-site-networks` | `tasks/module-08-site-networks.md` | Design note: [`mcp-design/unifi.md`](mcp-design/unifi.md) |
| 09 WA + sector overlays | `vendor-baa-inventory.md`, `grant-register.md` | `local-sector-overlays` | `tasks/module-09-sector-overlays.md` | — |
| 10 First two weeks | `leadership-brief.md` (+ the Module 02/05/06 inventories and censuses) | `local-first-weeks-verification` | `tasks/module-10-first-two-weeks.md` | `bacchetta` → `bacchetta_curriculum_tasks` (progress across all packs) |

## The estate server

The bacchetta server's `curriculum` tool group — folded in from
the short-lived `bacchetta-curriculum` crate (Owner ruling
2026-12-15: no separate server for the curriculum) — reads
artefact instances, built from these templates, from one root
directory (`--root`, `$BACCHETTA_CURRICULUM_ROOT`, or the
default root under the data home —
`~/.local/share/bacchetta/curriculum-artefacts`):

```text
<root>/
  audit-calendar.md
  risk-register.md
  evidence/<obligation>/…
  tasks/*.md
```

Four read-only tools: `bacchetta_curriculum_obligations`,
`bacchetta_curriculum_risks`, `bacchetta_curriculum_evidence`,
`bacchetta_curriculum_tasks`. When the root is not a directory
the tools refuse in-band with a typed error, so a misconfigured
launch fails loudly instead of answering zeroes.

## Deliberately not built

- **Azure / Entra / UniFi servers** — design notes only. Each
  needs credentials against the employer's own tenant or network
  edge; creating those registrations is the employer's act, and
  nothing in this repo touches an employer system. The notes fix
  the tool shapes, auth models, and read-only postures so the
  in-job builds are mechanical.
- **An ASVS-data tool** — the ASVS workbook lives with the
  reviewer; the evidence pack and gate-decision templates are
  the artefacts of record. Revisit if a workbook instance format
  settles.
