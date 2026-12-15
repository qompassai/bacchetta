# Module 02 — The HIPAA Risk Assessment (Security Risk Analysis)

## Learning objectives

- State the legal requirement precisely and explain why "we did one once" fails it.
- Run a defensible risk analysis end-to-end using NIST SP 800-30 Rev. 1, scoped to *this* stack: Azure services, Entra ID, five UniFi sites, three SaaS APIs, one EMR in build, one grant app in production.
- Produce the two artefacts OCR actually asks for: the **risk analysis** (what the risks are) and the **risk management plan** (what you're doing about them, by when, owned by whom).

## The requirement, at mechanism level

The HIPAA Security Rule's Security Management Process standard, 45 CFR 164.308(a)(1), has four implementation specifications. Two are **Required** (no "addressable" flexibility):

- **(a)(1)(ii)(A) Risk analysis** — "Conduct an accurate and thorough assessment of the potential risks and vulnerabilities to the confidentiality, integrity, and availability of electronic protected health information held by the [organization]."
- **(a)(1)(ii)(B) Risk management** — implement security measures sufficient to reduce those risks to a reasonable and appropriate level.

Key properties OCR enforces:

1. **Scope is all ePHI** the organization creates, receives, maintains, or transmits — every medium, every location, *including systems run by vendors*. A risk analysis that covers the servers but not the SaaS, or HQ but not the other four sites, is the classic deficient analysis.
2. **No prescribed methodology** — but OCR's guidance lists the elements any method must produce: defined scope, data collection, identification of threats and vulnerabilities, assessment of current safeguards, likelihood determination, impact determination, risk level, and documentation. NIST SP 800-30 is the methodology OCR's own guidance leans on.
3. **It is a living document.** Reviewed periodically and updated on environmental/operational change. An overdue assessment — this organization's situation — is the single most-cited deficiency in OCR settlements; OCR runs a dedicated **Risk Analysis Initiative**, and failure to conduct an accurate and thorough analysis appears in the overwhelming majority of recent resolution agreements. Penalties scale by culpability tier under 45 CFR 160.404 (2026 figures: per-violation maximum $73,011; annual cap per violation category $2,190,294 — verify current-year inflation adjustments when budgeting exposure).
4. **The pending modernization does not change today's duty.** HHS's January 2025 NPRM (90 FR 898, RIN 0945-AA22) would make the rule far more prescriptive — mandatory MFA and encryption, a written asset inventory and network map, annual pen tests and compliance audits. As of late 2026 it remains a **proposal**; the 2026 Unified Agenda moved projected final action to **July 2027**. Strategy: comply with the 2013 rule now, but build the artefacts the NPRM would require anyway (asset inventory, network map) — they are already what a thorough analysis needs.

## Method: NIST SP 800-30 Rev. 1

Four steps, fifteen tasks (SP 800-30 Ch. 3):

| Step | Tasks | Output |
|---|---|---|
| 1. Prepare | 1-1 purpose · 1-2 scope · 1-3 assumptions/constraints · 1-4 information sources · 1-5 risk model & analytic approach | Charter: semi-quantitative approach, 5×5 likelihood/impact scales from SP 800-30 Appendices G/H |
| 2. Conduct | 2-1 threat sources · 2-2 threat events · 2-3 vulnerabilities & predisposing conditions · 2-4 likelihood · 2-5 impact · 2-6 risk determination | The risk register |
| 3. Communicate | 3-1 report results · 3-2 share risk information | Leadership briefing; register shared with system owners |
| 4. Maintain | 4-1 monitor risk factors · 4-2 update the assessment | Quarterly register review; annual full refresh |

Risk is modelled as: **threat source → threat event → vulnerability/predisposing condition → likelihood → adverse impact → risk level**. Every register row must trace that chain; a row that says "ransomware — high" with no chain is an opinion, not an analysis.

## Asset inventory for THIS environment (Step 1-2/2-3 input)

Build the inventory from systems of record, not interviews alone:

| Asset class | System of record | ePHI? | Notes |
|---|---|---|---|
| Azure SQL Database (Serverless) | Azure Resource Graph / portal export | Yes — EMR + app data (TO VERIFY which DBs hold ePHI) | Module 05 |
| Azure Blob Storage (scanned files) | Storage account inventory | Yes — scanned documents are classic ePHI | Module 05 |
| Azure Functions (Flex) | Function app list + code repos | Processes ePHI in transit | Modules 05, 07 |
| Web application ("Azure Single Web Application" per questionnaire — likely Azure App Service or a Static Web App; **TO VERIFY** which) | Portal | Front end to ePHI | Module 05 |
| Entra ID tenant | Entra admin center | Identity for everything | Module 06 |
| EMR (in build) | Developer | Yes — core system | Module 04 |
| Grant-tracking application | Vendor | Client PII; possibly ePHI-adjacent — classify in Module 09 | Module 04 |
| QuickBooks Online / Online Check Writer / Expensify | Vendor consoles | Financial data; client-linked grant disbursements may make rows identifiable | Module 07 |
| 5 × UniFi Dream Machine Pro/Max + site LANs/Wi-Fi | UniFi controller exports | Network path to ePHI | Module 08 |
| Endpoints (staff laptops/desktops, printers/scanners) | MDM/Intune if present — TO VERIFY | Scanners feed Blob; endpoints render ePHI | — |
| Backups (Azure Backup / SQL PITR / Blob versioning) | Portal | Copies of ePHI | Module 05 |

For each asset record: owner, data classification, where ePHI enters/leaves (this becomes the **network/data-flow map**), existing safeguards, and vendor/BAA status.

## Threat & vulnerability work (Step 2)

- **Threat sources** for a small healthcare nonprofit, realistically: ransomware affiliates and initial-access brokers (healthcare is a top-targeted sector; OCR's ransomware enforcement actions track this), phishing-led credential theft, malicious or careless insiders, lost/stolen endpoints, vendor compromise, and non-adversarial hazards (misconfiguration, accidental deletion, regional outage).
- **Vulnerability inputs:** the last pen test report (Module 01 — if it exists), Microsoft Defender for Cloud secure score, Entra ID Protection risk reports, UniFi firmware currency, the EMR developer's known-issues list, and interview findings (shared accounts? personal devices? USB?).
- **Rate honestly.** Likelihood uses SP 800-30's two-part construction (likelihood of initiation × likelihood of success given current safeguards). Impact for ePHI rows must weigh breach-notification duties (45 CFR 164.400s), OCR exposure, grant-funder consequences, and — for the grant app — client safety (Module 09).

## Risk register template

| ID | Asset | Threat source → event | Vulnerability / predisposing condition | Existing safeguards | Likelihood (init × success) | Impact | Risk | Response (mitigate/accept/transfer/avoid) | Owner | Due | Status |
|---|---|---|---|---|---|---|---|---|---|---|---|
| R-01 | *(example)* Blob storage | External actor → bulk download of scanned files | Public network access not disabled on storage account | Entra auth; TLS | Mod × Low | High | High | Mitigate: private endpoints + disable public access (Mod. 05) | IT lead | 2027-01-30 | Open |

Rules: every High/Critical gets a response plan and a date; "accept" requires a named leadership sign-off; the register *is* the risk management plan's backlog — Module 01's calendar tracks it quarterly.

## Tooling note

ONC/OCR publish a free **SRA Tool** (a structured questionnaire app). It is a reasonable scaffolding for a first pass at a 65-person organization, but its output alone has been criticized as checkbox-grade; pair it with the SP 800-30 register above so the analysis shows its reasoning, not just its answers.

## Checklist

- [ ] Charter signed: scope = all ePHI, all five sites, all vendors; method = SP 800-30 semi-quantitative
- [ ] Asset inventory built from system-of-record exports and reconciled against finance's vendor list
- [ ] Data-flow map drawn (sites → VPN → Azure; Functions ↔ SQL/Blob; APIs in/out)
- [ ] Threat/vuln workshops held per asset class; pen test + Defender + Entra reports ingested as evidence
- [ ] Register drafted with full causal chains; leadership briefing delivered
- [ ] Risk management plan: every High/Critical owned and dated; accepted risks signed
- [ ] Six-year retention noted; refresh triggers defined (annual + EMR go-live + any breach)

## Sources (accessed 2026-12-14)

- OCR, *Guidance on Risk Analysis Requirements under the HIPAA Security Rule*: https://www.hhs.gov/hipaa/for-professionals/security/guidance/guidance-risk-analysis/index.html
- NIST SP 800-30 Rev. 1, *Guide for Conducting Risk Assessments*: https://www.nist.gov/publications/guide-conducting-risk-assessments (DOI 10.6028/NIST.SP.800-30r1)
- SP 800-30 task structure summary: https://www.smartsuite.com/frameworks/nist-sp-800-30-rev-1
- NPRM status (proposal only; final action projected July 2027): https://theuptimereport.com/hipaa-security-rule-changes-2026/
- Penalty tiers (45 CFR 160.404), 2026 amounts: https://www.superhipaa.com/guides/hipaa-violations-fines-penalties/
