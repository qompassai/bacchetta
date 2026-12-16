---
module: 10
title: First two weeks
source: docs/curriculum/10-first-two-weeks.md
skill: local-first-weeks-verification
---

# Task pack — Module 10: First two weeks

## Day one

- [ ] M10-01 Penetration test status: did the Spring 2026 test happen? Where is the report? If not: when is it scheduled, with whom? Answers recorded verbatim with names/dates
- [ ] M10-02 The blank vendor: name, SOW/contract, and BAA status obtained from the hiring manager or finance — or the gap opened as a Module 03 vendor-selection finding and a risk register row
- [ ] M10-03 Your own access: named (not shared) accounts for Entra ID, Azure portal, UniFi, and each SaaS; MFA registered for yourself
- [ ] M10-04 HIPAA Security Official and Privacy Official identified — named humans, in writing
- [ ] M10-05 Anything on fire: open incidents, known outages, expiring contracts/certs, EMR build milestone — established

## Week one: inventories

- [ ] M10-06 Vendor + BAA inventory complete (one row per vendor; every "unknown" is a task with a date)
- [ ] M10-07 Azure reality check: Resource Graph export reconciled against the questionnaire's list; the actual web-app resource type identified; unexplained resources flagged
- [ ] M10-08 MFA coverage report produced (per-user registration/enforcement; accounts without MFA, admins without separate admin accounts, guests — as numbers)
- [ ] M10-09 Break-glass check: two emergency-access accounts exist, CA-excluded, alarmed, credentials sealed findably — or creating them is the first change ticket
- [ ] M10-10 UniFi census: all five sites (model, versions, firmware currency, other admins, cloud management, config backups and their location)

## Week two: posture proofs

- [ ] M10-11 Backup posture proven: SQL PITR retention per database; Blob soft delete/versioning per account; Key Vault purge protection; one witnessed test restore of a non-production copy
- [ ] M10-12 Logging spine verified: Log Analytics workspace exists; SQL, Blob, Key Vault, Functions, VPN Gateway diagnostics flowing; Defender for Cloud alerts have a named reader
- [ ] M10-13 The three API integrations located (who connected each, with whose account, where tokens/secrets live); anything in a spreadsheet or mailbox moved to Key Vault and rotated
- [ ] M10-14 Risk assessment kickoff: charter drafted (Module 02), leadership meeting booked, evidence requests sent
- [ ] M10-15 EMR + grant-app reviews: named contacts at both counterparties; evidence-pack expectations sent to the EMR developer; HMIS applicability question opened
- [ ] M10-16 Calendar built: Module 01 calendar instantiated with real dates and owners (SRA milestones, pen-test path, Spring 2027 slot, early-2027 reviews, quarterly access reviews, monthly firmware window)
