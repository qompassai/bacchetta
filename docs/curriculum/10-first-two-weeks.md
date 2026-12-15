# Module 10 — First Two Weeks: The Verification Checklist

You are walking into an environment described by a questionnaire with one blank name and one impossible date. Your first job is not to change anything — it is to replace assertions with verified facts, in the order an auditor (or an incident) would ask for them. Every item below ends in an artefact filed in the evidence tree (Module 01).

## Day one

- [ ] **Penetration test status.** Ask, in this order: Did the Spring 2026 test happen? Where is the report? If not: when is it scheduled, with whom? Record answers verbatim with names/dates — Module 01's date problem gets resolved today, in writing.
- [ ] **The blank vendor.** The questionnaire names no pen-test firm. Get the name, the SOW/contract, and the BAA status from the hiring manager or finance. If nobody can produce them, that *is* the finding: open the vendor-selection path in Module 03 and note the gap in the risk register.
- [ ] **Your own access.** Named (not shared) accounts: Entra ID, Azure portal, UniFi, and each SaaS. MFA registered for yourself. If you're handed a shared admin password, changing that pattern is week-one work, politely and immediately.
- [ ] **Who is the HIPAA Security Official and Privacy Official?** Named humans, in writing. If it's you, get that in writing too — the role carries the Module 02 obligation.
- [ ] **Anything on fire?** Open incidents, known outages, expiring contracts/certs, the EMR build's current milestone. A 15-minute standup question, not a project.

## Week one: inventories

- [ ] **Vendor + BAA inventory.** One row per vendor: Microsoft (Azure/Entra — BAA via Product Terms; file the in-scope services check, Module 05), pen-test firm (above), EMR developer, grant-app vendor, QuickBooks/Intuit, Online Check Writer, Expensify, Ubiquiti, ISPs, any MSP. Columns: service, data touched, BAA/contract status, renewal date, named contact. Every "unknown" is a task with a date.
- [ ] **Azure reality check.** Export the resource inventory (Resource Graph) and reconcile against the questionnaire's list: SQL Serverless databases, storage accounts, Function apps (Flex), VPN Gateway, Key Vaults, resource groups, and identify what "Azure Single Web Application" actually is (App Service? Static Web App?). Flag any resource nobody can explain — orphaned resources are unowned risk.
- [ ] **MFA coverage report.** Entra reporting: per-user MFA registration and enforcement; list every account without MFA, every admin without a separate admin account, every guest. Produce the number, not an impression (Module 06).
- [ ] **Break-glass check.** Confirm two emergency-access accounts exist, are CA-excluded, alarmed, and their credentials are sealed somewhere findable by exactly the right people. If they don't exist, creating them is your first change ticket.
- [ ] **UniFi census.** All five sites: model (Pro vs Pro Max), UniFi OS/Network versions, firmware currency, who else has admin, is cloud management on, are config backups happening and where do they go.

## Week two: posture proofs

- [ ] **Backup posture, proven.** Azure SQL: PITR retention per database; Blob: soft delete/versioning status per account; Key Vault: purge protection. Then **one witnessed test restore** of a non-production copy — a backup that has never been restored is a hypothesis (Modules 02/05).
- [ ] **Logging spine.** Is there a Log Analytics workspace? Are SQL, Blob, Key Vault, Functions, and the VPN Gateway actually sending diagnostics to it? Who reads Defender for Cloud alerts today? (If the answer is "no one," the fix is a mailbox + a calendar entry, this week.)
- [ ] **The three API integrations.** Locate each connection (Module 07 register): who connected it, with whose account, where the tokens/secrets live. Anything stored in a spreadsheet or a person's mailbox gets moved to Key Vault and rotated.
- [ ] **Risk assessment kickoff.** Charter drafted (Module 02), leadership meeting booked, evidence requests sent (last pen test, policies, training records, prior SRAs if any exist).
- [ ] **EMR + grant-app reviews.** Named contacts at both counterparties; Module 04 evidence-pack expectations sent to the EMR developer; HMIS applicability question (Module 09) opened with the CoC/finance.
- [ ] **Calendar built.** Module 01's calendar instantiated with real dates and owners: SRA milestones, pen-test path (remediation or scheduling), Spring 2027 pen-test slot, early-2027 reviews, quarterly access reviews, monthly firmware window.

## What "done" looks like at day 14

A one-page brief to leadership: (1) verified environment facts vs the questionnaire (with the two discrepancies — date, blank vendor — resolved or escalated); (2) the top five risks as you currently see them, each tied to a module in this curriculum; (3) the 90-day calendar. That brief is the first artefact of your tenure and the seed of the risk register.

## Sources (accessed 2026-12-14)

- OCR audit expectations (risk analysis as the first document request; desk-audit document sets): https://bayareacompliance.com/resources/ocr-hipaa-audit-preparation-checklist
- Break-glass and CA verification practice: https://srvscripts.com/guides/conditional-access-baseline-policies/
- Microsoft BAA in-scope verification discipline: https://quickblox.com/blog/is-microsoft-azure-hipaa-compliant/
