# Audit & Assessment Calendar — instance template

Module 01 · Skill: local-audit-calendar · One row per obligation.
A row with an unknown in any column is itself a tracked finding —
never leave a blank; write `UNKNOWN — chased by <name>, due <date>`.

| Obligation | Driver | Owner | Cadence | Last completed | Next due | Status | Evidence |
|---|---|---|---|---|---|---|---|
| Penetration test | Risk management, 45 CFR 164.308(a)(1)(ii)(B); internal policy |  | Annual |  |  |  |  |
| HIPAA risk assessment (risk analysis) | Law, 45 CFR 164.308(a)(1)(ii)(A) |  | Annual refresh + on major change |  |  |  |  |
| External security review — EMR | Pre-go-live assurance |  | Once pre-go-live, then on major release |  |  |  |  |
| External security review — grant-tracking application | Funder expectations; HMIS-adjacent sensitivity |  | Once, then periodic |  |  |  |  |
| OCR audit / investigation readiness | Regulator's standing process |  | Standing |  |  |  |  |
| Access reviews (identity) | 45 CFR 164.312(a); Module 06 |  | Quarterly |  |  |  |  |
| Integration register review | 45 CFR 164.308(b); Module 07 |  | Quarterly |  |  |  |  |
| Firmware / patch window (sites) | 45 CFR 164.312(b) evidence; Module 08 |  | Monthly |  |  |  |  |

## Date and name corrections

Record what the source document said, what was found, and the
corrected value with its source. Never silently rewrite a date or
a name in a produced document.

| Item | As stated (source) | As found | Corrected value | Source of correction | Date |
|---|---|---|---|---|---|
|  |  |  |  |  |  |

## Evidence tree

One directory per obligation per cycle, in the organisation's
document store (not this repo):

```text
audits/
  <obligation>/
    <cycle-date>/
      charter-or-scope.*
      report.*
      remediation-tracker.*
      closure-memo.*
```

Retention: HIPAA documentation is retained **six years** from
creation or last effective date (45 CFR 164.316(b)(2)(i)). State
this in the document policy.
