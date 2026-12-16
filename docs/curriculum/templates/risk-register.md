# Risk Register

Module 02 · Skill: local-hipaa-risk-assessment ·
Method: NIST SP 800-30 Rev. 1, Step 2 (Conduct, tasks 2-1…2-6).

Rules: every row traces the full causal chain (threat source →
event → vulnerability → likelihood → impact → risk). Every
High/Critical gets a response plan and a date. "Accept" requires
a named leadership sign-off. This register is the risk management
plan's backlog; the audit calendar (Module 01) tracks it
quarterly. The bacchetta server's `bacchetta_curriculum_risks`
tool reads this table — keep the header row verbatim.

| ID | Asset | Threat source → event | Vulnerability / predisposing condition | Existing safeguards | Likelihood (init × success) | Impact | Risk | Response (mitigate/accept/transfer/avoid) | Owner | Due | Status |
|---|---|---|---|---|---|---|---|---|---|---|---|
| R-01 | *(example)* Blob storage | External actor → bulk download of scanned files | Public network access not disabled on storage account | Entra auth; TLS | Mod × Low | High | High | Mitigate: private endpoints + disable public access (Mod. 05) | IT lead | 2027-01-30 | Open |

## Scales (SP 800-30 Appendices G/H, semi-quantitative)

- Likelihood (each part) and Impact: Very Low / Low / Moderate /
  High / Very High.
- Risk: the matrix combination of overall likelihood and impact,
  recorded as Very Low / Low / Moderate / High / Very High
  (written Low/Mod/High in rows is acceptable shorthand if used
  uniformly).

## Review log

| Date | Reviewer | Changes |
|---|---|---|
|  |  |  |
