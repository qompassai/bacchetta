# Module 06 — Entra ID & Identity

## Learning objectives

- Explain why, in a cloud-only organization, **identity is the perimeter**: there is no castle wall; every control in Modules 05/07/08 eventually asks Entra "who is this and should they?"
- Produce and verify a Conditional Access (CA) baseline appropriate to a 65-person healthcare nonprofit, and prove MFA coverage with reports rather than impressions.
- Operate privileged access safely: separate admin accounts, just-in-time elevation, break-glass discipline, joiner/mover/leaver hygiene, and quarterly access reviews.

## The mechanism in one paragraph

Entra ID issues tokens after evaluating signals (user, device, location, sign-in risk) against CA policies at *every* sign-in. A policy is: assignments (who, which apps) × conditions (where, which client, what risk) → grant controls (require MFA / compliant device / block). Everything else in this module is making that evaluation trustworthy: strong authentication methods registered, legacy protocols (which cannot do MFA) blocked, privileged roles minimized because a Global Admin token is the keys to the BAA-covered kingdom — including the ability to weaken every other control in this curriculum.

## The baseline policy set

Build in **report-only mode first**, watch a week of sign-in logs, then enforce — the standard safe rollout. Security Defaults and CA are alternatives; if CA is in use, Security Defaults must be off, and the tenant must never sit in a gap between the two.

| # | Policy | Assignments | Control | Licence |
|---|---|---|---|---|
| CA-01 | Block legacy authentication | All users (excl. break-glass) | Block (EAS/other clients — these bypass MFA) | P1 |
| CA-02 | Require MFA — admins | All directory admin roles | Require MFA, phishing-resistant strength preferred (passkey/FIDO2, CBA) | P1 |
| CA-03 | Require MFA — all users | All users (excl. break-glass) | Require MFA, all cloud apps | P1 |
| CA-04 | Admin device trust | Admin roles | Require compliant or hybrid-joined device | P1 + Intune |
| CA-05 | Block unknown/unmanaged device platforms | All users | Block | P1 |
| CA-06 | Sign-in risk | All users | High risk → block or require MFA + password change | P2 (ID Protection) |
| CA-07 | User risk | All users | High user risk → secure password reset with MFA | P2 |
| CA-08 | Admin portal MFA | All users | MFA for Microsoft admin portals specifically | P1 (also available as a Microsoft-managed policy) |

Licence reality check (verify the tenant's actual SKUs on day one — Module 10): CA needs **Entra ID P1** (bundled in Microsoft 365 Business Premium/E3/E5); risk-based policies CA-06/07 need **P2**. If the tenant is on Business Premium (a common 65-person nonprofit choice), you have P1: the NPRM's direction (mandatory MFA) is still achievable; risk policies become a budget conversation, documented in the SRA either way.

## Privileged access

- **Two break-glass accounts**: cloud-only, `.onmicrosoft.com`, permanent Global Admin, phishing-resistant credentials stored sealed/offline, **excluded from all CA policies** (otherwise a CA misconfiguration locks you out of the tenant entirely) — and alarmed: any sign-in by them pages you. Test them quarterly; an untested break-glass account is a hope, not a control.
- **Separate admin accounts** for anyone with directory roles: daily account has no roles; admin account does no email/web.
- **PIM (Privileged Identity Management, P2)**: eligible-not-active role assignments, approval + MFA on activation, time-boxed. Without P2, compensate with a small permanent-admin list reviewed monthly — and write the gap into the risk register.
- **No standing Global Admins** beyond break-glass + one named human pair.

## Lifecycle & hygiene (where small orgs actually fail)

- **Joiner/mover/leaver**: account creation tied to HR notice; role changes re-approved; **leaver disablement same-day** — terminated-employee access is a recurring OCR settlement theme. Automate where possible (HR-driven provisioning), checklist where not.
- **Authentication methods**: drive registration of phishing-resistant methods for admins and Authenticator for all; disable SMS for admins (SIM-swap); monitor the registration campaign report until coverage is 100%.
- **Guests**: inventory external/guest accounts quarterly — stale guests from vendors past are a quiet backdoor; sponsor + expiry on every guest.
- **Service principals & app registrations**: inventory them; an over-privileged app registration with a never-expiring secret is an admin you forgot. Secrets → certificates or managed identities (Module 05/07); expiry alerts on.
- **Access reviews** (P2 Governance, or manual with P1): quarterly for groups/roles with ePHI-system access; reviewers are the data owners, not IT alone. Output filed as SRA evidence.

## Verification, not vibes (Module 10 uses this)

- Entra → Reports: **MFA registration coverage** (registered / capable / enforced per user).
- Sign-in logs filtered by legacy client apps — must be zero after CA-01.
- CA policy export (Graph PowerShell) filed quarterly; diff against this baseline.
- ID Protection risky users/sign-ins reviewed weekly (P2) or compensating manual review.

## Checklist

- [ ] Licence SKUs verified; P1/P2 gaps written into the risk register with a budget ask or compensating controls
- [ ] CA-01…CA-05 enforced (report-only period documented); CA-06/07 if P2
- [ ] Two break-glass accounts exist, CA-excluded, alarmed, tested
- [ ] Admin/daily account separation; permanent Global Admin list = named minimum
- [ ] Legacy-auth sign-ins = 0; MFA registration = 100% of active users
- [ ] Guest + service-principal inventories current; quarterly access reviews calendared

## Sources (accessed 2026-12-14)

- Baseline CA policy set, break-glass practice, report-only rollout, licensing (P1 for CA, P2 for risk): https://srvscripts.com/guides/conditional-access-baseline-policies/
- Regulated-business CA practice (admin/user MFA split, Security Defaults migration): https://adeliarisk.com/conditional-access-best-practices-every-regulated-business-should-follow/
- Zero Trust / Entra as policy decision point in healthcare M365: https://www.epcgroup.net/microsoft-365-security-best-practices-enterprise-guide
