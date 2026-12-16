# Risk Assessment Charter

Module 02 · Skill: local-hipaa-risk-assessment ·
Method: NIST SP 800-30 Rev. 1, Step 1 (Prepare, tasks 1-1…1-5).

- **Purpose (1-1):** Conduct an accurate and thorough assessment
  of the potential risks and vulnerabilities to the
  confidentiality, integrity, and availability of electronic
  protected health information, per 45 CFR 164.308(a)(1)(ii)(A),
  and produce the risk management plan required by
  164.308(a)(1)(ii)(B).
- **Scope (1-2):** All ePHI the organisation creates, receives,
  maintains, or transmits — every medium, every location,
  including systems run by vendors. Asset classes in scope are
  enumerated in the asset inventory; anything excluded is named
  here with its reason:
  - Exclusions: 
- **Assumptions and constraints (1-3):** 
- **Information sources (1-4):** system-of-record exports
  (cloud resource inventory, identity tenant, network
  controllers, vendor consoles); latest penetration test report;
  Defender for Cloud secure score; identity protection risk
  reports; firmware currency reports; interviews.
- **Risk model and analytic approach (1-5):** Semi-quantitative.
  5×5 likelihood/impact scales per SP 800-30 Appendices G/H.
  Likelihood is two-part: likelihood of threat initiation ×
  likelihood of success given current safeguards. Risk is
  modelled as: threat source → threat event → vulnerability /
  predisposing condition → likelihood → adverse impact → risk
  level.
- **Refresh triggers:** annual full refresh; delta review on
  major change (new system go-live, breach, material vendor
  change).
- **Retention:** six years (45 CFR 164.316(b)(2)(i)).

Charter approved by: ______________  Date: ______________
Security Official: ______________
