# Integration Register + Revocation Runbook

Module 07 · Skill: local-integration-custody ·
One row per integration. Review quarterly with the Module 06
access reviews. Any integration nobody can explain gets
disconnected until somebody can. The register table below is the
module's own — keep its columns verbatim.

| Integration | Credential type | Scope/authority | Secret location | Owner | Revocation tested | BAA/contract status |
|---|---|---|---|---|---|---|
| QBO | OAuth refresh token | `…accounting` (coarse) | Key Vault | Finance + IT | ☐ | TO VERIFY |
| Online Check Writer | TO VERIFY | TO VERIFY | Key Vault | Finance + IT | ☐ | TO VERIFY |
| Expensify | Partner secret (TO VERIFY) | Broad (TO VERIFY) | Key Vault | Finance + IT | ☐ | TO VERIFY |

## Per-integration custody record (the five questions)

### <integration name>

1. **What connects to what?** (endpoints + connecting identity;
   drawn on the SRA data-flow map: ☐)
2. **What credential?** (OAuth tokens / API key / — a finding —
   a person's username+password)
3. **What scope?** (narrowest offered; compensating controls
   where the scope is coarse)
4. **Where do secrets live?** (Key Vault — never code, config,
   spreadsheets, or a mailbox)
5. **Who can revoke, and how fast?** (runbook below; tested: ☐)

### Revocation runbook — <integration name>

1. 
2. 
3. 

Notes: revoking in only one place may leave a valid credential
(e.g. for OAuth accounting integrations: disconnect in the SaaS,
revoke at the provider, **and** rotate). Record the live test:
date, who ran it, how long full revocation took.

Live test: date __________ · by __________ · time to revoke ____
