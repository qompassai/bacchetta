# Business Associate Agreement (template)

> **DRAFT TEMPLATE — NOT EXECUTED, NOT LEGAL ADVICE,
> REQUIRES COUNSEL REVIEW BEFORE ANY USE.** No arrangement
> may begin, and no PHI may flow, on the strength of this
> document. It becomes an agreement only when counsel for
> both parties has reviewed it, the brackets are settled,
> and it is signed.

Module 07 · Skill: local-integration-custody ·
Frame: the provisions 45 CFR 164.314(a)(2) and 164.504(e)
require in a business associate agreement. Executed BAAs are
inventoried in `templates/vendor-baa-inventory.md` (Module
10); in-scope service checks file under Module 05.

**Parties.** This Business Associate Agreement ("Agreement")
is between **[COVERED ENTITY — full legal name]**
("Covered Entity") and **[BUSINESS ASSOCIATE — full legal
name, exactly as it appears in the entity's formation /
corporate records]** ("Business Associate"), effective
**[EFFECTIVE DATE]**, and is entered into alongside
**[UNDERLYING ARRANGEMENT — name and date of the services
agreement it rides on]** (the "Underlying Arrangement").

**Recitals.**

- Business Associate creates, receives, maintains, or
  transmits protected health information ("PHI") on behalf
  of Covered Entity in performing the services in
  **Schedule A**. A party that does so *is* a business
  associate; this Agreement records the satisfactory
  assurances 45 CFR 164.502(e), 164.504(e), 164.308(b), and
  164.314(a) require before any PHI flows.
- Business Associate acknowledges it is **directly liable**
  under the HIPAA Rules for its own failures to comply
  (45 CFR 160.402), and that this Agreement **transfers
  none of Covered Entity's own safeguard duties** — each
  party's duties under the Rules remain its own.
- Nothing in this Agreement authorises a use or disclosure
  the Privacy Rule does not permit. Where this Agreement
  and the Rules differ, the Rules govern.

**Definitions.** "PHI", "ePHI", "Breach", "Security
Incident", "Unsecured PHI", "Designated Record Set", and
"Subcontractor" carry their 45 CFR 160.103 meanings.
References to a section of the CFR include its successor
provisions.

## 1. Permitted uses and disclosures

Business Associate may use or disclose PHI **only** as
necessary to perform the services in Schedule A under the
Underlying Arrangement, or as Required by Law (164.314(a)
(2)(i)(A)). Business Associate will make reasonable
efforts to limit PHI to the **minimum necessary** for the
purpose (164.502(b)).

## 2. Prohibition on other uses

Business Associate will not use or disclose PHI other
than as permitted by this Agreement or Required by Law,
and will not use or disclose PHI in a manner that would
violate the Privacy Rule if done by Covered Entity
(164.314(a)(2)(i)(B)).

## 3. No secondary use; retention and deletion

Business Associate will not use PHI — including prompts,
outputs, logs, or files derived from PHI — to train,
tune, or improve any model or service, and will not use
PHI for its own independent purposes, except as expressly
and lawfully agreed in writing in Schedule A. Secondary
use of PHI to train a vendor's general model is not
treatment, payment, or health care operations for Covered
Entity and is not permitted by this Agreement
(164.502(a), 164.508). Business Associate retains PHI
only for **[RETENTION TERM — Schedule A states the period
or the deletion trigger]** and deletes it as Schedule A
provides.

## 4. Safeguards

Business Associate will implement appropriate safeguards
to prevent uses or disclosures not provided for by this
Agreement (164.530(c)), and, for ePHI, will comply with
Subpart C of Part 164 — administrative, physical, and
technical safeguards (164.308, 164.310, 164.312) — as
164.314(a)(2)(i)(C) requires.

## 5. Reporting — breaches, impermissible uses, security incidents

Business Associate will report to Covered Entity, without
unreasonable delay and in no case later than
**[REPORTING WINDOW — number of calendar days after
Discovery; see drafting note 1]**: (a) any Breach of
Unsecured PHI (164.314(a)(2)(i)(D)); (b) any use or
disclosure of PHI not provided for by this Agreement; and
(c) any Security Incident of which it becomes aware.
Each report will identify, so far as known: the
individuals affected, the types of PHI involved, the date
of the event and of discovery, and the mitigation taken —
enough for Covered Entity to run its breach risk
assessment under Subpart D (164.400–414), where an
impermissible acquisition, use, or disclosure is presumed
to be a Breach unless an exception applies or a low
probability of compromise is documented.
**[OPTIONAL — see drafting note 2: notice is not required
for unsuccessful Security Incidents, e.g. pings, port
scans, and denied connection attempts that do not result
in access.]**

## 6. Subcontractors — flow-down

Before any Subcontractor creates, receives, maintains, or
transmits PHI on Business Associate's behalf, Business
Associate will obtain that Subcontractor's **written
agreement** to the same restrictions, conditions, and
obligations that apply to Business Associate under this
Agreement (164.314(a)(2)(i)(E), 164.504(e)(5)). Business
Associate remains responsible under the Rules for a
Subcontractor's acts within the scope of its engagement.
**[Schedule A lists the Subcontractors of record, or
states that there are none.]**

## 7. Support for individual rights

- **Access (164.524).** Business Associate will make PHI
  in a Designated Record Set available to Covered Entity
  within **[ACCESS WINDOW — days]** of a request, so
  Covered Entity can meet its access duties; or, where
  Schedule A so provides, directly to the individual.
- **Amendment (164.526).** Business Associate will make
  PHI available for amendment and will incorporate
  amendments as Covered Entity directs.
- **Accounting (164.528).** Business Associate will
  document disclosures of PHI as 164.528 requires and
  make that documentation available to Covered Entity in
  time for it to answer an individual's accounting
  request.

## 8. Access by the Secretary

Business Associate will make its internal practices,
books, and records relating to the use and disclosure of
PHI available to the Secretary of HHS, during regular
business hours or as the Secretary requests, for purposes
of determining compliance with the Rules
(164.314(a)(2)(i) / 164.504(e)(2)(ii)(E)).

## 9. Mitigation

Business Associate will mitigate, to the extent
practicable, any harmful effect of a use or disclosure of
PHI in violation of this Agreement or the Rules that it
knows of (164.504(e)(2)(ii)(D)).

## 10. Return or destruction at termination

On termination of the Underlying Arrangement or this
Agreement, Business Associate will, at Covered Entity's
election, **return or destroy** all PHI it or its
Subcontractors maintain, and retain no copies; destruction
will be **certified in writing** by an authorised officer
of Business Associate. If return or destruction is
infeasible, Business Associate will notify Covered Entity
of the conditions making it infeasible, extend the
protections of this Agreement to the retained PHI for as
long as it is kept, and limit further uses to the purposes
making return or destruction infeasible
(164.314(a)(2)(i)(F), 164.504(e)(2)(ii)(J)).

## 11. Termination for cause

If Covered Entity determines Business Associate has
breached a material term of this Agreement, Covered Entity
may terminate the Underlying Arrangement and this
Agreement in accordance with 164.504(e)(2)(iii) — cure
within **[CURE PERIOD — days]** where cure is feasible,
termination where it is not, and report to the Secretary
where neither cure nor termination is feasible. Business
Associate will cooperate with any cure, termination, or
report under this section.

## 12. General

- **Term.** This Agreement runs from the Effective Date
  until all PHI has been returned or destroyed under §10.
- **Amendment.** The parties will amend this Agreement as
  necessary to comply with changes to the Rules.
- **Governing law:** **[GOVERNING LAW — state]**.
  *(Drafting note 3.)*

**Signatures**

Covered Entity: ______________  Name / title: ______________
Date: ______________
Business Associate: ______________  Name / title: ______________
Date: ______________

## Schedule A — services, permitted uses, subcontractors

- **Services:** [describe the services under the
  Underlying Arrangement that involve PHI]
- **Permitted uses beyond §1:** [none, unless expressly
  and lawfully agreed — see §3]
- **Retention / deletion term (per §3):** [period or
  trigger]
- **Subcontractors of record (per §6):** [list, or "none"]

## Drafting notes — remove before execution

1. **Reporting window (§5).** A negotiation variable, left
   bracketed on purpose. Covered Entity's Subpart D
   notification clocks (60 days, 164.404/164.408) run from
   *its* discovery; the window here must be short enough
   to leave Covered Entity room to run its risk assessment
   and meet those clocks. Do not copy the 60-day figure
   into this clause — it is not the BA's reporting window.
2. **Unsuccessful-incident carve-out (§5).** Many executed
   BAAs negotiate this; the regulatory definition of
   Security Incident does not contain it. Whether it
   appears, and in what words, is counsel's call — it is
   bracketed here rather than silently included or omitted.
3. **Terms not chosen.** Governing law, the cure period,
   and the §7 windows are negotiation variables; the
   brackets stand until the parties settle them with
   counsel. The Jan 2025 Security Rule NPRM (90 FR 898)
   would add duties — e.g. annual safeguard verification
   by business associates, 24-hour notice on contingency-
   plan activation — but it is **proposed only** (final
   action projected July 2027); nothing in this template
   presents an NPRM term as a current requirement. Counsel
   may add such terms voluntarily.
4. **Party names.** Fill the Business Associate's legal
   name from its formation / corporate records of record
   at execution time — never from memory, a trade name, or
   a prior contract's caption.
