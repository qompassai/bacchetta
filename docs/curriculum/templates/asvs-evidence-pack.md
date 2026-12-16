# ASVS Evidence Pack — entry criteria for an application security review

Module 04 · Skill: local-asvs-review ·
No pack, no review: the reviewer *verifies* rather than
*discovers*. Reviewer selected and BAA signed before the pack
changes hands.

## Review record

- **Application:** 
- **Counterparty:** (developer / vendor; named contact)
- **Reviewer:** 
- **Target ASVS level:** (EMR-class: L2 all chapters + L3 for
  V2/V4/V6/V7 · client-data apps: L2 with V11 scrutiny)
- **Agreed by leadership on:** 

## Pack contents (all required before the review starts)

- [ ] Architecture description and data-flow diagrams
- [ ] ASVS self-assessment against the target level (EMR;
      developer-completed)
- [ ] Admin/user role matrix
- [ ] API inventory
- [ ] Dependency inventory / SBOM
- [ ] Secrets-handling description
- [ ] Logging specification (what is logged, where, retention;
      how ePHI reads/writes are attributed to a person —
      45 CFR 164.312(b))
- [ ] Prior test reports (pen test, prior reviews)
- [ ] Hosting description tied to the platform baselines
      (Module 05 checklist as the configuration script)

## Data rules

- Test tenants / synthetic data only. If production access is
  unavoidable, Module 03 rules of engagement apply: no real
  client records exfiltrated; proof by screenshot/hash.

## Business-logic abuse cases to hand the reviewer (grant /
client-data applications)

- [ ] Award amount tampering
- [ ] Duplicate awards
- [ ] Ghost clients
- [ ] Eligibility override without second approval
- [ ] Export of full client lists
- [ ] Audit-trail gaps on edits/deletes
- [ ] Segregation of duties: case worker vs approver
- [ ] Payment seams: can a compromised app account mint a
      payment into the disbursement path?

Received complete on: ______________  Reviewed by: ______________
