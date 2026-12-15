# Module 07 — Integration APIs: QuickBooks Online, Online Check Writer, Expensify

## Learning objectives

- Treat every API integration as a *standing credential with a blast radius*: inventory it, scope it, custody its tokens, monitor it, and be able to revoke it in minutes.
- Explain OAuth 2.0 scope mechanics well enough to spot the trap in this stack: QuickBooks Online's accounting scope is effectively all-or-nothing, so least privilege must be enforced *around* the integration, not inside the scope.
- Apply HIPAA business-associate analysis to financial SaaS: grant money awarded to identifiable clients can make "accounting data" into client data.

## The pattern (applies to all three)

For each integration, answer five questions and file the answers in the vendor inventory (Module 10):

1. **What connects to what?** (e.g., Azure Function ↔ QBO; grant app ↔ OCW; a human's browser ↔ Expensify?) Draw it on the SRA data-flow map.
2. **What credential?** OAuth tokens, API keys, or a person's username/password (the third is a finding).
3. **What scope?** The narrowest the vendor offers; where the vendor's scope is coarse, compensating controls (dedicated service account, IP allow-listing if offered, amount limits, dual approval).
4. **Where do secrets live?** Key Vault (Module 05.5) — never in code, config files, or someone's mailbox.
5. **Who can revoke, and how fast?** A written revocation runbook per integration, tested once.

BAA analysis per vendor: if the integration carries ePHI (or client-identifying grant data — see below), the vendor is a business associate and needs a BAA or equivalent contract terms. **TO VERIFY per vendor** — do not assume a consumer-grade SaaS click-through covers you.

## 7.1 QuickBooks Online (Intuit) API

**Mechanics:** OAuth 2.0 authorization-code flow against Intuit's platform. Access tokens live **1 hour**; refresh tokens live **100 days**, rotate on use, and cap at 5 years — a refresh token is therefore a long-lived skeleton key and is the artefact to protect. Redirect URIs must be HTTPS and pre-registered; state/CSRF parameters are required.
**Scopes:** the Accounting API is essentially **one coarse scope**, `com.intuit.quickbooks.accounting` — full read/write to the company file's accounting entities. There is no read-only accounting scope; `com.intuit.quickbooks.payment` (Payments) is separate and should **not** be granted unless the integration genuinely processes payments. Intuit's own guidance: request scopes incrementally; changing scopes forces re-authorization.
**Least-privilege consequences:** because the token can do anything in the books, compensate around it:
- Connect the integration using a **dedicated QBO user** with the minimum QBO role that works (not the primary admin), so QBO's own audit log attributes API actions to that identity.
- The connecting Azure Function (Module 05.3) holds the refresh token **only in Key Vault**, via managed identity; token use is logged; alert on token use from unexpected contexts and on scope changes/re-consent events.
- Reconnect/revocation runbook: disconnect the app in QBO *and* revoke at Intuit *and* rotate — know that revoking in only one place may leave a valid refresh token.
**Data note:** QBO holds vendor payments and possibly client-linked grant disbursements; treat the company file as confidential financial data with client-identifiability risk (Module 09).

## 7.2 Online Check Writer

**Role:** cloud check printing/payment issuance — in this environment, plausibly how grant funds physically reach clients or landlords/vendors on clients' behalf. That makes it the **highest-fraud-blast-radius** integration in the stack: a compromised OCW path can mint money movement.
**TO VERIFY on day one:** the exact integration shape (vendor API? file export/import? human-driven web app?), its authentication model (API key vs OAuth), whether it offers IP allow-listing, user roles, and approval workflows — the vendor's public API documentation and your contract will answer these; this curriculum does not assert them.
**Baseline regardless of shape:**
- Dual control: the person/system that *creates* a payment must not be the one that *releases* it; enforce in OCW roles if offered, procedurally if not.
- Dedicated account for any API connection; credentials in Key Vault; positive-pay / bank reconciliation cadence agreed with finance (weekly at minimum) so fraudulent issuance is detected in days, not at audit.
- Alerting on new payees and on amount outliers — new-payee creation is the fraud event, not the check itself.
- BAA/contract review: OCW will hold payee names/addresses and bank details; classify the data and contract accordingly.

## 7.3 Expensify API

**Mechanics (from Expensify's public integration documentation):** the partner API authenticates with `partnerUserID` / `partnerUserSecret` credentials and can act across employee expense data — a **shared-secret, broad-authority** pattern, very different from QBO's OAuth. **TO VERIFY** the exact current auth model and whether your use is the API, a card feed, or a QBO↔Expensify connector (the third is common — in which case Expensify's access to QBO is *another* integration to inventory, with its own consent grant).
**Baseline:**
- The partner secret lives in Key Vault; anyone who has seen it is effectively an expense-system admin — rotate on staff changes.
- Scope the integration's *use*: scheduled exports to a controlled location beat always-on API access from multiple systems.
- Expense data is employee PII (and may reference client travel/visits) — include Expensify in the vendor inventory, retention, and offboarding (leavers' Expensify access dies with Entra/account disablement — verify the linkage; SaaS accounts often outlive the IdP account).

## Cross-cutting: the integration register

| Integration | Credential type | Scope/authority | Secret location | Owner | Revocation tested | BAA/contract status |
|---|---|---|---|---|---|---|
| QBO | OAuth refresh token | `…accounting` (coarse) | Key Vault | Finance + IT | ☐ | TO VERIFY |
| Online Check Writer | TO VERIFY | TO VERIFY | Key Vault | Finance + IT | ☐ | TO VERIFY |
| Expensify | Partner secret (TO VERIFY) | Broad (TO VERIFY) | Key Vault | Finance + IT | ☐ | TO VERIFY |

Review quarterly (with Module 06 access reviews); any integration nobody can explain gets disconnected until somebody can.

## Checklist

- [ ] All three integrations drawn on the data-flow map; connecting identities named
- [ ] QBO: payments scope absent unless justified; dedicated connecting user; refresh token only in Key Vault
- [ ] OCW: integration shape + auth model documented; dual control live; new-payee alerting; reconciliation cadence set
- [ ] Expensify: auth model verified; partner secret in Key Vault + rotation rule; QBO-connector possibility checked
- [ ] Revocation runbook per integration, one live test each
- [ ] BAA/contract status resolved per vendor and filed

## Sources (accessed 2026-12-14)

- Intuit, *Learn about scopes* (QBO scope list; incremental-scope guidance): https://developer.intuit.com/app/developer/qbo/docs/learn/scopes
- Intuit, *Authorization FAQ* (token lifetimes: access 1 h, refresh 100 days rotating, 5-year cap; HTTPS redirect rules): https://developer.intuit.com/app/developer/qbo/docs/develop/authentication-and-authorization/faq
- QBO scope catalogue (incl. separate payment/payroll scopes): https://apis.io/scopes/quickbooks/quickbooks-scopes/
