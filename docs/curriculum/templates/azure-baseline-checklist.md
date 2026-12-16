# Azure Baseline Checklist

Module 05 · Skill: local-azure-hipaa-baseline ·
Verify in the tenant; every failure becomes a risk register row
with an owner and a date. A checklist that only records passes is
not evidence.

Verified by: ______________  Date: ______________

## SQL Database (Serverless)

- [ ] Transparent Data Encryption on; key management decided
      (Microsoft-managed vs customer-managed in Key Vault)
- [ ] Public network access disabled; private endpoint only
- [ ] Server firewall: no broad IP ranges (no
      0.0.0.0–255.255.255.255 sprawl)
- [ ] Entra authentication enabled; Entra admin set; SQL logins
      inventoried and minimised
- [ ] Auditing to Log Analytics with retention; Defender for SQL
      alerts on
- [ ] Point-in-time restore retention set; geo-redundancy
      decision documented; **restore tested** (date: ______)
- [ ] TLS 1.2 minimum
- [ ] Auto-pause / min vCores reviewed against clinical
      response-time needs (availability note for the SRA)

## Blob Storage (treat every container as ePHI until classified)

- [ ] Account-level public blob access disabled
      (`allowBlobPublicAccess = false`); containers private
- [ ] Private endpoints; firewall default-deny
- [ ] SAS tokens only short-lived and narrowly scoped
- [ ] Soft delete + versioning + point-in-time restore on
- [ ] Diagnostic logging of read/write/delete to Log Analytics;
      alert on anonymous or unusual-volume reads
- [ ] Lifecycle/retention aligned to records policy; legal hold
      where grant rules require

## Functions (Flex Consumption)

- [ ] VNet integration on; backends via private endpoints;
      public inbound restricted or private-endpoint-only
- [ ] Managed identity for every Azure call; no connection
      strings or storage keys in app settings; secrets via Key
      Vault references
- [ ] No `anonymous` auth level on data-bearing HTTP triggers
- [ ] Application Insights logging scrubbed of PHI (no request
      bodies/payloads logged)
- [ ] Deployment from CI with reviewed code; local publishing
      rights restricted
- [ ] No orphaned pilot function apps holding live credentials

## VPN Gateway

- [ ] IKEv2 with strong crypto; route-based SKU sized for the
      site count
- [ ] Point-to-site (if used): Entra authentication + Conditional
      Access, not shared certificates alone
- [ ] Diagnostics to Log Analytics; tunnel-down alerting live
- [ ] Topology documented in the SRA network map

## Key Vault

- [ ] RBAC mode (not legacy access policies); least-privilege
      assignments; no human standing access beyond named admins
- [ ] Soft delete **and purge protection** on
- [ ] Private endpoint; public network access disabled
- [ ] Logging of every secret/key operation; alert on
      `SecretGet` by unusual principals
- [ ] Rotation policy documented; expiry alerts on secrets/certs
- [ ] Separate vaults per environment

## Resource groups / management plane

- [ ] Naming/tagging standard incl. `data-classification` and
      `owner` tags
- [ ] Azure Policy: deny public blob access, require private
      endpoints, require TDE
- [ ] Defender for Cloud HIPAA initiative assigned; dashboard
      reviewed monthly
- [ ] Management locks on production groups; no standing
      Owner/Contributor beyond named admins; PIM if licensed
- [ ] Cost alerts per group

## Web front end

- [ ] Actual resource type established (App Service / Static Web
      App) and the matching baseline applied
- [ ] App Service: HTTPS-only, TLS 1.2+, managed identity,
      VNet integration + private endpoints for backends, FTPS
      disabled, logs shipped off-box, deployment slots with
      reviewed promotion
- [ ] Static Web Apps: Entra auth configured, backend via linked
      Functions under the Functions baseline, no secrets in
      front-end code

## Monitoring spine

- [ ] One Log Analytics workspace receiving all of the above
- [ ] Defender for Cloud enabled on SQL, Storage, Functions/App
      Service, Key Vault
- [ ] Alerts routed to a mailbox a named human reads
- [ ] Monthly one-page report to leadership scheduled
