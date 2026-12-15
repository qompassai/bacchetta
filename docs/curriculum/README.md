# IT Job-Prep Curriculum — Cloud-Only Nonprofit Healthcare

**Audience:** one incoming IT hire. **Environment (from the employer's own questionnaire answers):** a 65-person nonprofit healthcare provider, five locations, headquarters in Spokane, Washington. Cloud services only — no on-premises servers at any site. Every location runs a UniFi Dream Machine Pro or Pro Max as its only network/server-class device. The clinical/financial stack is Microsoft Azure + Entra ID, with three SaaS API integrations (QuickBooks Online, Online Check Writer, Expensify).

**How to use this curriculum.** Each numbered module is self-contained: learning objectives, the substance at mechanism level, how it applies to *this* environment, and a checklist of actions. Work them in order for the audit/compliance spine (01–04), then the platform modules (05–08), then the overlays (09). Module 10 is the day-one checklist — read it before your first day; the rest can be worked across the first 90 days.

> **A note on dates.** This curriculum was written 2026-12-14. The employer's questionnaire says a penetration test is "due in the Spring of 2026" — that date has already passed. Module 01 and Module 10 treat this as the single most urgent open item: on day one, establish whether the test happened (and get the report) or is now overdue (and schedule it), and plan the Spring 2027 cycle either way. The questionnaire also left the penetration-test vendor's name blank; identifying the vendor and its contract is a named open item in Modules 01 and 10.

## Curriculum map

| # | Module | What it covers | Primary obligation it serves |
|---|--------|----------------|------------------------------|
| 01 | [Audit & assessment calendar](01-audit-calendar.md) | Every dated external obligation: pen test cycle, HIPAA risk assessment, early-2027 EMR + grant-app security reviews; owners, prep, evidence | Governance |
| 02 | [HIPAA risk assessment](02-hipaa-risk-assessment.md) | The overdue Security Rule risk analysis, end to end: NIST SP 800-30 method, asset inventory for this exact stack, risk register template | 45 CFR 164.308(a)(1)(ii)(A) |
| 03 | [Penetration test programme](03-penetration-test-programme.md) | Scoping, standards (NIST SP 800-115, PTES), rules of engagement, remediation & retest | Risk management, 164.308(a)(1)(ii)(B) |
| 04 | [Application security reviews](04-application-security-reviews.md) | The early-2027 external reviews: the EMR under construction (OWASP ASVS) and the grant-tracking application (incl. HUD HMIS standards) | Pre-go-live assurance |
| 05 | [Azure platform](05-azure-platform.md) | Service-by-service: Azure SQL Serverless, Blob Storage, Functions Flex, VPN/Gateway, Key Vault, Resource Groups, the web app; BAA status, baselines, misconfigurations | HIPAA technical safeguards, 164.312 |
| 06 | [Entra ID & identity](06-entra-identity.md) | MFA, Conditional Access baseline, privileged access, break-glass, access reviews | 164.312(a)/(d) |
| 07 | [Integration APIs](07-integration-apis.md) | QuickBooks Online, Online Check Writer, Expensify: OAuth scopes, least privilege, token custody, monitoring | Vendor/BAA management, 164.308(b) |
| 08 | [Site networking — UniFi](08-site-networking-unifi.md) | Five-site design on UDM Pro/Max: segmentation, VPN topology to Azure, firmware discipline | 164.310/164.312(e) |
| 09 | [Washington & sector overlays](09-washington-and-sector-overlays.md) | WA My Health My Data Act, HMIS privacy/security standards, grant-compliance touchpoints | State law + funder terms |
| 10 | [First two weeks](10-first-two-weeks.md) | Day-one verification checklist: pen test status, vendor + BAA inventory, MFA coverage, backup posture, the blank-vendor item | Onboarding |

## First-90-days action calendar (synthesis)

| When | Action | Module |
|------|--------|--------|
| Day 1 | Verify pen test status (done Spring 2026? report? or overdue?); identify the blank-named pen test vendor + contract | 10, 01 |
| Week 1 | Full vendor + BAA inventory (Microsoft, pen test firm, EMR developer, grant-app vendor, the three API SaaS providers, UniFi/Ubiquiti, ISPs) | 10 |
| Week 1–2 | MFA/Conditional Access coverage report from Entra ID; confirm two break-glass accounts exist and are monitored | 06, 10 |
| Week 2 | Backup & restore posture: Azure SQL point-in-time restore settings, Blob soft delete/versioning, one witnessed test restore | 05, 10 |
| Weeks 2–4 | Kick off the overdue HIPAA risk assessment (Module 02 method); charter, scope, asset inventory from Azure Resource Graph + Entra + UniFi inventories | 02 |
| Month 2 | Risk assessment fieldwork: threat/vulnerability analysis per asset class; draft risk register; brief leadership on top risks | 02 |
| Month 2 | Pen test: if overdue, contract/schedule immediately for the earliest window; if done, work the remediation backlog and book the Spring 2027 retest | 01, 03 |
| Month 2–3 | EMR review readiness: agree ASVS target level with the developer, evidence pack, data-flow diagrams; grant-app review scoping incl. HMIS standards | 04 |
| Month 3 | Risk management plan from the register (owners + dates); board/leadership report; set the recurring calendar (annual SRA refresh, annual pen test, quarterly access reviews, monthly patch/firmware windows) | 01, 02 |
| Early 2027 | External security reviews of the EMR (pre-go-live gate) and the grant-tracking application execute | 04 |

## Conventions

- **TO VERIFY** marks a fact that could not be confirmed from public sources at writing time and must be checked against the live tenant, contract, or vendor documentation before being relied on.
- Sources are cited inline with URLs and the access date **2026-12-14**.
- No real data appears anywhere in this curriculum. All examples are generic.
