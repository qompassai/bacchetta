# Module 03 — Penetration Test Programme

## Learning objectives

- Distinguish a penetration test from a vulnerability scan and from the Module 02 risk assessment — and explain how the three feed each other.
- Scope a test that is meaningful for a cloud-only, five-site healthcare nonprofit (the interesting attack surface is identity and SaaS, not the LAN).
- Run the engagement lifecycle: SOW → rules of engagement → execution → remediation → retest → evidence filing.

## Standards and method

- **NIST SP 800-115** (*Technical Guide to Information Security Testing and Assessment*) frames assessment in planning → execution → post-execution phases, and groups techniques into review, target identification/analysis, and target vulnerability validation — the pen test is the validation family: testers mimic real attacks to *prove* exploitability rather than list theoretical weaknesses.
- **PTES** (Penetration Testing Execution Standard) gives the engagement skeleton most firms follow: pre-engagement, intelligence gathering, threat modelling, vulnerability analysis, exploitation, post-exploitation, reporting.
- Healthcare scoping practice: because OCR treats the risk analysis as foundational, the pen test's findings must land *in* the risk register as evidence (likelihood-of-success inputs), and the SRA's high-risk assets must land *in* the pen test scope. Neither document is complete without the other.

## Scoping for THIS environment

A generic "external network test" would waste the budget — there are no on-prem servers. Scope deliberately:

| Surface | Include? | Rationale |
|---|---|---|
| External perimeter (public IPs of 5 sites, Azure public endpoints) | Yes | The UDMs and any exposed Azure endpoints are the front door |
| Azure tenant configuration review (SQL firewall rules, Blob public access, Function auth levels, Key Vault access policies) | Yes — config review, not just "testing" | Misconfiguration is the dominant cloud breach vector |
| Entra ID attack paths (password spray resilience, legacy auth, privileged-role escalation, guest accounts) | Yes | Identity is the perimeter in a cloud-only org |
| Web application / EMR (when testable) | Coordinate with Module 04 review — don't double-pay | The early-2027 review covers app-layer depth |
| Grant-tracking application | Coordinate with Module 04 | Same |
| Social engineering / phishing simulation | Yes, with HR/leadership agreement and care rules (healthcare staff, no patient-impact lures) | Phishing is the top initial-access vector |
| Site LANs (one representative site + HQ) | Yes | Tests UniFi segmentation (Module 08) from inside |
| Physical (site walk-in) | Optional year 2 | Clinics are public-facing; defer unless SRA flags it |
| Denial of service | **No** | Availability risk to care operations; standard exclusion |

**Rules of engagement** (written, signed, before any packet flies): testing windows; prohibited actions (no DoS, no exfiltrating real ePHI beyond the minimum proof — screenshots/hashes, no bulk download; no altering production data); emergency stop contact both sides; source IPs of the testers (whitelist in UniFi/Defender so you test controls, not the alerting vendor's patience — and a *separate* unannounced element if you want to test detection); data handling for the report itself (it becomes one of your most sensitive documents: encrypted delivery, named recipients, retention).

**Vendor hygiene:** the firm is a business associate if it may encounter ePHI — BAA before the SOW is signed. Ask for: named testers and certifications (OSCP/GPEN or equivalent experience), sample report, professional liability insurance, and whether testing is manual or scanner-with-a-logo. **This organization's vendor name is currently blank in its own questionnaire** — Module 01/10 cover identifying it; if no firm is actually engaged, run a small competitive selection against the criteria above.

## Findings lifecycle

1. Criticals are phoned in during the test, not discovered in the PDF three weeks later — require this in the SOW.
2. Every finding → risk register row (Module 02) with CVSS score *and* a business-impact note; CVSS alone misranks (a "medium" on the grant app may outrank a "high" on a test VM).
3. Remediation SLAs by severity (suggested: Critical 14 days, High 30, Medium 90, Low next cycle) — leadership-approved, tracked on the Module 01 calendar.
4. **Retest** is a line item in the SOW, not a new purchase order; closure requires the firm's retest letter, filed with the report.
5. Trend year over year: repeat findings are a governance failure, and the Spring 2027 test should explicitly diff against the prior report.

## Checklist

- [ ] Vendor identified/selected; BAA + SOW signed; testers named
- [ ] Scope covers identity, Azure config, perimeter, one LAN, phishing — app-layer deferred to Module 04
- [ ] ROE signed: windows, prohibitions, stop contacts, tester IPs, report handling
- [ ] Findings flow into the risk register; SLAs set; retest booked at signing
- [ ] Report + retest letter filed in the evidence tree (six-year retention)

## Sources (accessed 2026-12-14)

- NIST SP 800-115 / SP 800-30 relationship and assessment phases: https://www.stingrai.io/blog/it-security-assessment-vs-penetration-test-2026
- NIST SP 800-30 Rev. 1: https://www.nist.gov/publications/guide-conducting-risk-assessments
- OCR risk-analysis enforcement context (why test evidence belongs in the SRA): https://healthtechauthority.com/ocr-enforcement-2025-2026-why-incomplete-security-risk-analyses-are-still-1-settlement-driver
