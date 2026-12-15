# Module 09 — Washington & Sector Overlays

HIPAA is the floor, not the ceiling. Three overlays matter for this organization: a Washington State health-privacy law with teeth, the federal homeless-services data standards that may govern the grant application, and the grant-compliance machinery that can claw back funding.

## Learning objectives

- Determine where the WA **My Health My Data Act** (MHMDA) applies *despite* HIPAA, and what it demands operationally.
- Explain HUD **HMIS** privacy/security standards and decide — with evidence — whether the grant-tracking application lives inside them.
- Map grant-compliance touchpoints (funder data terms, single-audit readiness, records retention) into the Module 01 calendar.

## 9.1 Washington My Health My Data Act (RCW 19.373)

**Why it exists:** MHMDA (signed April 2023, effective March 31, 2024) deliberately covers the health data HIPAA *doesn't* — "consumer health data" held by entities outside HIPAA's covered-entity perimeter.
**Applicability mechanics:**
- "Regulated entities" = any legal entity doing business in WA (or targeting WA consumers) that determines the purpose/means of processing consumer health data. **Nonprofits are expressly included; there is no size/revenue threshold** (small businesses merely got a later compliance date, July 2024). Government agencies and tribal nations are excluded.
- "Consumer health data" is broad: information linked or reasonably linkable to a consumer that identifies past/present/future physical or mental health status — including data about *seeking* healthcare services, biometric/genetic data, and precise location indicating an attempt to obtain care.
- **The HIPAA carve-out is data-level, not entity-level:** data that *is* PHI under HIPAA is exempt — but a covered entity's *non-PHI* consumer health data is still regulated. For this organization, the exposure lives at the edges: website/app analytics touching health-service pages, marketing or outreach lists, donor/volunteer data with health context, client data in systems that fall outside the HIPAA perimeter (the grant app is the candidate to analyze — §9.2), and any wellness/program data not treated as PHI.
**Obligations to operationalize:** a separate, prominently-linked **consumer health privacy policy**; consent before collecting/sharing consumer health data beyond what's needed to provide a requested service; a valid authorization (signed, specific) before any *sale*; consumer rights to confirm, access, and **delete**; a ban on **geofencing** around healthcare facilities to identify/track/collect/send notifications; security practices proportionate to the data. Enforcement: WA Consumer Protection Act — AG enforcement **and a private right of action**, which is what makes MHMDA a litigation risk rather than a paperwork exercise.
**Your actions:** commission a data-mapping exercise (which systems hold WA consumer health data that is *not* PHI?), get counsel's applicability memo (this is a legal determination — your job is the inventory that makes it possible), and fold the deletion/consent workflows into the same request-handling process as HIPAA access requests so staff run one playbook.

## 9.2 HUD HMIS standards & the grant-tracking application

**What HMIS is:** the Homeless Management Information System regime — HUD's data standards for organizations serving homeless clients, administered locally by each Continuum of Care (CoC). If the organization's homeless-services funding is HUD/CoC money (highly likely for grant tracking of awards to homeless clients — **TO VERIFY**: identify the funder(s) and whether the app *is* the HMIS, *feeds* the HMIS, or is purely internal), the app and its operators sit inside:
- **Data standards:** defined universal data elements (name, SSN, DOB, race/ethnicity, gender, veteran status, disabling condition, entry/exit, household IDs…) collected to HUD's current Data Standards — data *quality* (completeness, timeliness) is monitored and can affect funding.
- **Privacy standards** (2004 HMIS Data & Technical Standards, as implemented by the CoC's own privacy/security policies): baseline fair-information practices — a posted privacy notice, defined uses/disclosures of protected personal information, client consent norms, and security standards covering user authentication (unique IDs), access control, and workstation/network safeguards. Local CoC policies typically restate these concretely (antivirus, supported OS, locking screensavers, individual firewalls…) — get the **Spokane CoC's** current HMIS policies; they are the operative document.
- **Domestic-violence carve-out:** victim service providers are prohibited from entering personally identifying information into HMIS and use a comparable database instead — if any program in the organization serves DV survivors, verify its data never transits the grant app/HMIS path.
**Your actions for the early-2027 review (Module 04):** settle the applicability question first; if HMIS applies, add the CoC's standards to the review checklist (unique user IDs, role-based access, audit trails, privacy notice alignment) and confirm who the CoC's HMIS lead/administrator is — that relationship is a standing operational dependency.

## 9.3 Grant-compliance touchpoints (general)

- **Funder terms rule:** each grant's agreement carries its own data, reporting, and retention clauses; the strictest applicable term wins. Build a one-page register: funder → programme → data terms → retention → reporting cadence → owner. Federal awards bring Uniform Guidance (2 CFR 200) expectations — internal controls over compliance, and a **single audit** if federal expenditure crosses the current threshold (**TO VERIFY** the current threshold and the organization's status with finance).
- **Retention conflicts:** HIPAA documentation 6 years; grant records commonly 3+ years after final report; HMIS/CoC its own schedule — the document policy must take the *longest* applicable period per record class, and legal holds override all schedules.
- **Subrecipient/contractor flow-down:** if grant money flows onward (e.g., to landlords via Online Check Writer disbursements), the data and audit terms flow with it — Module 07's dual-control and reconciliation controls are also grant-compliance controls.

## Checklist

- [ ] Counsel-reviewed MHMDA applicability memo commissioned; non-PHI consumer-health-data inventory started
- [ ] Consumer health privacy policy status checked (exists? linked? separate?)
- [ ] Grant app: funder(s) identified; HMIS applicability answered in writing; CoC HMIS policies obtained
- [ ] DV-program data separation verified
- [ ] Grant register (terms/retention/reporting per award) drafted with finance
- [ ] Retention schedule reconciled across HIPAA/grant/HMIS; longest-period rule documented

## Sources (accessed 2026-12-14)

- MHMDA scope, nonprofit inclusion, HIPAA data-level exemption, obligations, private right of action: https://www.legal500.com/intelligence/united-states/privacy/closing-the-privacy-gap-understanding-the-nuances-and-heightened-risk-of-washington's-my-health-my-data-act
- MHMDA enactment/effectivity and regulated-entity definition: https://www.lexology.com/library/detail.aspx?g=dde28ede-52ed-4592-8a27-1650b1129cec
- HUD HMIS Data and Technical Standards Final Notice (privacy/security provisions; DV-provider special provisions): https://www.govinfo.gov/content/pkg/FR-2004-10-19/html/04-23438.htm
- CoC-level HMIS security policy example (how HUD standards land locally): https://santacruz.bitfocus.com/hubfs/Community%20Admin%20Sites/Santa%20Cruz%20-%20Community%20Admin%20Site/HMIS%20Reboot%20Forms%20-%20Policies%20and%20Procedures/Santa%20Cruz%20HMIS%20Security%20Policy.pdf?hsLang=en
