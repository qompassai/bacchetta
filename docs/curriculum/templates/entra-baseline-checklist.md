# Entra ID Baseline Checklist

Module 06 · Skill: local-entra-identity-baseline ·
Build in report-only mode first, watch a week of sign-in logs,
then enforce. Security Defaults and Conditional Access are
alternatives — if CA is in use, Security Defaults must be off;
the tenant must never sit in a gap between the two.

Tenant SKUs verified on: ______________ (CA needs P1; risk
policies + PIM need P2 — gaps go in the risk register)

## Conditional Access policy set

| # | Policy | Assignments | Control | Licence | State (report-only / on / off) |
|---|---|---|---|---|---|
| CA-01 | Block legacy authentication | All users (excl. break-glass) | Block (EAS/other clients — these bypass MFA) | P1 |  |
| CA-02 | Require MFA — admins | All directory admin roles | Require MFA, phishing-resistant strength preferred (passkey/FIDO2, CBA) | P1 |  |
| CA-03 | Require MFA — all users | All users (excl. break-glass) | Require MFA, all cloud apps | P1 |  |
| CA-04 | Admin device trust | Admin roles | Require compliant or hybrid-joined device | P1 + Intune |  |
| CA-05 | Block unknown/unmanaged device platforms | All users | Block | P1 |  |
| CA-06 | Sign-in risk | All users | High risk → block or require MFA + password change | P2 (ID Protection) |  |
| CA-07 | User risk | All users | High user risk → secure password reset with MFA | P2 |  |
| CA-08 | Admin portal MFA | All users | MFA for Microsoft admin portals specifically | P1 |  |

## Break-glass

- [ ] Two cloud-only `.onmicrosoft.com` emergency-access
      accounts, permanent Global Admin
- [ ] Phishing-resistant credentials stored sealed/offline
- [ ] Excluded from **all** CA policies
- [ ] Sign-in alerting pages the IT lead; tested this quarter
      (date: ______)

## Privileged access

- [ ] Separate admin accounts (daily accounts hold no roles)
- [ ] PIM eligible-not-active assignments, or — without P2 — a
      small permanent-admin list reviewed monthly
- [ ] Standing Global Admins = break-glass + one named human
      pair only

## Lifecycle & hygiene

- [ ] Joiner/mover/leaver process tied to HR notice; leaver
      disablement same-day
- [ ] Phishing-resistant methods for admins; Authenticator for
      all; SMS disabled for admins
- [ ] Guest inventory current (sponsor + expiry on every guest)
- [ ] Service-principal / app-registration inventory current;
      secret expiries alerted; certificates or managed
      identities preferred
- [ ] Quarterly access reviews calendared (reviewers = data
      owners)

## Verification reports (file quarterly)

- [ ] MFA registration coverage report (registered / capable /
      enforced per user) — coverage: ______%
- [ ] Sign-in logs filtered to legacy client apps — count: ______
      (must be 0 after CA-01)
- [ ] CA policy export (Graph PowerShell) diffed against this
      baseline
- [ ] Risky users / risky sign-ins review (P2, or documented
      compensating manual review)
