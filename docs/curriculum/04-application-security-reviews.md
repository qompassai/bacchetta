# Module 04 — Application Security Reviews (EMR + Grant-Tracking App)

## Learning objectives

- Plan and commission the two external security reviews scheduled for early 2027 so they produce go/no-go-grade evidence, not shelfware.
- Use OWASP ASVS to set a verifiable security bar for the EMR under construction, and write security requirements into the development relationship *before* the review, not after it.
- Scope the grant-tracking application review around what makes its data dangerous: it links identifiable homeless clients to money — a fraud, safety, and funder-compliance target — and may sit inside HUD HMIS expectations.

## The two reviews at a glance

| | EMR (in build) | Grant-tracking application (in production) |
|---|---|---|
| Timing | Early 2027, **pre-go-live gate** | Early 2027, point-in-time review |
| Data | ePHI — full HIPAA scope | Client PII + grant awards; HMIS overlap TO VERIFY (Module 09) |
| Primary standard | OWASP ASVS (below) + HIPAA §164.312 technical safeguards | ASVS L2 + HMIS privacy/security standards if applicable |
| Counterparty | Developer (custom build — TO VERIFY vendor vs in-house) | Vendor or developer — TO VERIFY |
| Your leverage | Contract milestones: go-live conditional on review closure | Contract renewal / remediation plan |
| Output feeds | Go-live decision; SRA delta review | Risk register; funder reporting if required |

## OWASP ASVS — the yardstick

The OWASP Application Security Verification Standard defines testable requirements in 14 chapters (V1 architecture/threat modelling, V2 authentication, V3 session management, V4 access control, V5 validation/encoding, V6 cryptography, V7 error handling/logging, V8 data protection, V9 communications, V10 malicious code, V11 business logic, V12 files/resources, V13 APIs, V14 configuration) at three levels:

- **L1** — baseline; verifiable by black-box testing alone. For low-sensitivity apps.
- **L2** — "applications that contain sensitive data… the recommended level for most apps"; explicitly the tier ASVS names for apps that process **healthcare information**. Requires code-assisted review.
- **L3** — highest assurance: sensitive medical data, high-value transactions, safety-critical functions; adds deep design review and defence-in-depth verification.

**Recommendation to take to leadership:** contract the EMR at **ASVS L2 verified across all chapters, with L3 requirements adopted selectively** for authentication (V2), access control (V4), cryptography (V6), and audit logging (V7) — the chapters whose failure becomes a breach headline. Pure L3 for a 65-person nonprofit's EMR buys diminishing returns at real cost; L2-with-L3-hotspots is the defensible middle. The grant app: **L2**, with V11 business-logic scrutiny (award amounts, eligibility edits, approval workflows — fraud lives there).

For the EMR, ASVS works best as a *build-time* contract, not a *review-time* surprise: give the developer the target level now, require a developer self-assessment against the ASVS checklist as a review entry criterion, and require evidence artefacts (threat model, data-flow diagram, dependency inventory/SBOM, secrets-handling description, logging spec). The external reviewer then *verifies* rather than *discovers* — cheaper and faster.

HIPAA crosswalk for the EMR review (the reviewer should test these explicitly): unique user IDs and automatic logoff (§164.312(a)(2)(iii)/(iv)-adjacent controls), person/entity authentication (§164.312(d)), audit controls (§164.312(b)) — every ePHI read/write attributable to a person, integrity controls (§164.312(c)), transmission security (§164.312(e)(1): TLS everywhere, including service-to-service inside Azure).

## Review execution plan (both apps)

1. **Entry criteria:** evidence pack received (architecture + data flows, ASVS self-assessment for the EMR, admin/user role matrix, API inventory, prior test reports, hosting description tying back to Module 05 baselines).
2. **Method mix:** documentation/design review → authenticated dynamic testing (each role, including cross-tenant/cross-client access attempts — IDOR on client records is *the* test for both apps) → code review of auth/session/crypto paths (EMR; grant app if code access exists) → configuration review of the hosting (Module 05 checklist as the script).
3. **Data rules:** test tenants/synthetic data only; if production access is unavoidable for the grant app, ROE per Module 03 (no real client records exfiltrated; proof by screenshot/hash).
4. **Findings & gate:** severity-rated findings with ASVS requirement IDs; EMR go-live gate = no open Critical/High and a dated plan for Mediums, signed by leadership — the gate decision and any risk acceptance go in the evidence tree and the SRA delta.
5. **Retest & regression:** fix verification included in the engagement; ASVS checklist becomes the regression suite for future major releases.

## Grant-app specifics

- **Business-logic abuse cases** to hand the reviewer: award amount tampering, duplicate awards, ghost clients, eligibility override without second approval, export of full client lists, audit-trail gaps on edits/deletes, segregation-of-duties between case worker and approver.
- **Financial-data adjacency:** awards flow toward QuickBooks Online / Online Check Writer (Module 07) — test the seams: does the app push disbursements, and can a compromised app account mint a payment?
- **Client-safety lens:** for homeless clients, a data leak is not only a privacy event — location/program-participation data can endanger people (notably domestic-violence survivors; HMIS has special provisions for victim service providers, Module 09). Rate confidentiality impact accordingly in findings.

## Checklist

- [ ] ASVS target levels agreed with leadership and written to both counterparties
- [ ] EMR developer: evidence-pack expectations + self-assessment deadline set (first month)
- [ ] Reviewer(s) selected; BAAs signed (both apps' reviewers may encounter ePHI/PII)
- [ ] ROE + synthetic-data plan for the production grant app
- [ ] Go-live gate criteria for the EMR documented and leadership-signed
- [ ] Findings → risk register workflow agreed; retest included in both engagements

## Sources (accessed 2026-12-14)

- OWASP ASVS project & Developer Guide (levels, chapter structure; L2 recommended for sensitive data incl. healthcare processing; L3 for sensitive medical data/high value): https://devguide.owasp.org/en/03-requirements/05-asvs/
- ASVS 4.0.3, *Using the ASVS* (level definitions): https://www.asvs.dev/v4.0.3/Using-ASVS/
- HUD HMIS Data and Technical Standards (privacy/security baseline; DV-provider provisions): https://www.govinfo.gov/content/pkg/FR-2004-10-19/html/04-23438.htm
