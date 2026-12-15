# Module 01 — Audit & Assessment Calendar

## Learning objectives

- Name every external audit/assessment obligation the organization carries, its driver (law, contract, funder, or internal policy), its owner, and its evidence trail.
- Explain the difference between a *risk assessment* (HIPAA-required, internal or assisted), a *penetration test* (adversarial testing by an external firm), a *security review* (application-focused assessment), and an *OCR audit/investigation* (the regulator's own process — the thing the first three prepare you for).
- Run a calendar that never lets an obligation silently lapse — the failure mode that produced two of the three open items below.

## The obligation inventory

| Obligation | Driver | Status per questionnaire (Dec 2026) | Owner (typical) | Cadence |
|---|---|---|---|---|
| Penetration test | Internal policy / risk management under HIPAA §164.308(a)(1)(ii)(B); also proposed as *annual* under the pending Security Rule NPRM | "Due Spring 2026" — **date has passed; status unknown** | IT lead + external firm | Annual |
| HIPAA security risk assessment (risk analysis) | **Law**: 45 CFR 164.308(a)(1)(ii)(A) — a *required* implementation specification | **Overdue** | Security/privacy official; IT supplies evidence | At least annual refresh + on major change |
| External security review — EMR under construction | Pre-go-live assurance; feeds HIPAA risk analysis; may be a grant/contract condition — TO VERIFY | Planned early 2027 | IT lead + EMR developer + external reviewer | Once pre-go-live, then on major release |
| External security review — grant-tracking application (in production) | Funder expectations; HMIS-adjacent data sensitivity (Module 09) | Planned early 2027 | IT lead + app vendor + external reviewer | Once, then periodic |
| OCR audit / investigation readiness | OCR runs periodic audits and investigates breaches/complaints; risk analysis is its #1 document request | Standing | Privacy/security officials | Standing |

## ⚠ The date problem (read first)

The questionnaire, answered for a role starting **December 2026**, says the pen test is "due in the Spring of 2026." Three readings are possible:

1. The test **happened** in Spring 2026 and the answer is stale boilerplate — then your job is to obtain the report, track remediation, and schedule Spring 2027.
2. The test was **planned but slipped** — it is now ~6+ months overdue; treat scheduling it as a first-month deliverable.
3. "Spring 2026" is a **typo for Spring 2027** — confirm with whoever owns the vendor relationship; the calendar below works either way.

**Do not silently "fix" the date in any document you produce.** Record what the questionnaire said, what you found, and the corrected date with its source. Auditors reward a documented correction; they punish a quietly rewritten history.

**The blank vendor.** The questionnaire's pen-test sentence names no firm ("performed by ."). Until identified, you cannot confirm scope, contract, BAA, or report location. Day-one actions (Module 10): ask the hiring manager/finance for (a) the firm's name, (b) the statement of work, (c) whether a BAA is on file — a pen test firm that touches systems holding ePHI is a business associate and needs one (45 CFR 164.308(b)).

## How each obligation runs

### Penetration test (annual cycle)

- **T-8 weeks:** confirm vendor, SOW, BAA, scope (Module 03), rules of engagement, testing window that avoids clinical peak hours and grant deadlines.
- **T-2 weeks:** evidence freeze — asset inventory snapshot, network diagrams, list of in-scope Azure resources and site gateways; notify staff on a need-to-know basis only.
- **Test week:** daily check-ins; a critical finding (e.g., internet-reachable path to ePHI) triggers immediate containment, not end-of-engagement batching.
- **T+2 weeks:** report received; findings enter the risk register (Module 02) with owners and dates.
- **T+30/60/90 days:** remediation milestones; retest of criticals/highs by the same firm; closure memo filed with the report.

### HIPAA risk assessment

Runs on the Module 02 method. Calendar-wise: charter in your first month (it is already overdue — every week of delay extends the exposure window OCR cares about), fieldwork weeks 3–8, register + risk management plan by day 90. Thereafter: full refresh annually, delta reviews on major change (the EMR go-live is exactly such a change — plan a post-go-live delta).

### Early-2027 application security reviews

See Module 04. Calendar-wise the critical path is *readiness*: the EMR review can only start when the developer can produce an evidence pack (architecture, data flows, ASVS self-assessment); begin that conversation in your first month even though the review itself is early 2027.

### Evidence discipline (applies to all of the above)

OCR's audit protocol asks for documents, not intentions: current and prior risk analyses, risk management plans, policies, training records, BAAs, asset inventories. Keep an `audits/` evidence tree (in the organization's document store, not this repo) where every obligation leaves: charter/scope → report → remediation tracker → closure memo. Retention: HIPAA documentation must be retained **six years** from creation or last effective date (45 CFR 164.316(b)(2)(i)).

## Checklist

- [ ] Pen test: status established and documented (done / overdue / mis-dated), vendor + SOW + BAA located
- [ ] Pen test: Spring 2027 cycle tentatively scheduled with the vendor
- [ ] Risk assessment: charter signed by leadership; start date on the calendar
- [ ] EMR review: developer contact named; evidence-pack expectations sent
- [ ] Grant-app review: vendor contact named; HMIS applicability question opened (Module 09)
- [ ] Evidence tree created; six-year retention noted in the document policy

## Sources (accessed 2026-12-14)

- 45 CFR 164.308(a)(1) & 164.316 — HIPAA Administrative Simplification, Security Rule: https://www.hhs.gov/hipaa/for-professionals/security/guidance/guidance-risk-analysis/index.html
- OCR enforcement patterns and the Risk Analysis Initiative: https://blog.rsisecurity.com/hipaa-audit-findings/
- HIPAA Security Rule NPRM status (still a proposal; final action projected July 2027): https://247compliance.com/blogs/hipaa-security-rule-update-still-proposed-what-applies-now/116/
