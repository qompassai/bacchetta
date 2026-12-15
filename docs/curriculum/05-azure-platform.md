# Module 05 — Azure Platform, Service by Service

## Learning objectives

- For each Azure service in the questionnaire: state its role in this environment, whether Microsoft's HIPAA BAA covers it, the baseline configuration you will verify, how you monitor it, and the misconfigurations that actually cause breaches.
- Explain the shared-responsibility split: Microsoft's BAA covers the *service*; the *configuration* is the organization's — nearly every cloud healthcare breach is a configuration story.

## The BAA, mechanically

Microsoft's HIPAA Business Associate Agreement is not a document you negotiate and sign separately: it is incorporated by reference in the Microsoft Product Terms / Data Protection Addendum and applies automatically to covered entities and business associates — **but only for services Microsoft lists as in-scope** in its compliance offerings documentation (Service Trust Portal, "Azure Compliance Offerings," Appendices A/B). Preview features, free tiers, and some marketplace items are out of scope. Discipline: before any *new* service or feature touches ePHI, check the current in-scope list and file the check (list changes over time). All seven services named in the questionnaire are long-standing in-scope offerings; the per-service notes below still tell you what to verify in the tenant, because BAA coverage ≠ safe configuration.

## 5.1 Azure SQL Database — Serverless tier

**Role:** relational store — almost certainly the EMR/grant-app data tier (TO VERIFY which databases hold ePHI).
**Mechanism notes:** Serverless auto-scales compute and can auto-pause; billing follows usage. Auto-pause trades cold-start latency for cost — for a clinical app, verify the auto-pause delay and min vCores against response-time needs, and note that a paused database's first connection pays a resume delay (an availability consideration for the SRA, not just performance).
**Baseline to verify:**
- Transparent Data Encryption on (default) — and decide Microsoft-managed vs customer-managed keys in Key Vault (§5.5).
- **Public network access disabled**; private endpoint only; server-level firewall with no broad IP ranges.
- Entra ID authentication enabled, Entra admin set; SQL auth minimized and any SQL logins inventoried.
- Auditing to Log Analytics with retention; Advanced Threat Protection / Defender for SQL alerts on.
- Point-in-time restore configured (retention per policy), geo-redundant backup decision documented; **test a restore** (Module 10).
- TLS 1.2 minimum; `Force encryption` on clients.
**Common misconfigurations:** firewall rule `0.0.0.0–255.255.255.255` ("allow Azure services" sprawl), auditing never enabled, backups never test-restored, dormant SQL logins with weak passwords.

## 5.2 Azure Blob Storage — scanned files

**Role:** scanned documents (intake forms, IDs, clinical paperwork) — treat every container as ePHI until classified otherwise.
**Baseline to verify:**
- **No public access**: account-level `allowBlobPublicAccess = false`; containers private; access via the application or short-lived, narrowly-scoped SAS tokens only.
- Private endpoints; firewall default-deny.
- Encryption at rest (default) + CMK decision shared with §5.1; TLS 1.2+; secure transfer required.
- **Soft delete + versioning + point-in-time restore** for containers — your ransomware/accidental-deletion net for documents.
- Diagnostic logging of read/write/delete to Log Analytics; alert on anonymous or unusual-volume reads.
- Lifecycle policy: retention aligned to records policy; legal hold where grant rules require.
**Common misconfigurations:** a container flipped to "blob anonymous read" during troubleshooting and left; long-lived SAS tokens pasted into spreadsheets; no logging (you cannot scope a breach you cannot see); soft delete off.

## 5.3 Azure Functions — Flex Consumption plan

**Role:** serverless glue — likely the integration runtime for the Module 07 APIs and EMR background jobs.
**Mechanism notes:** Flex Consumption is the current-generation serverless plan: Linux-only, scale-to-zero, and — the decisive difference from legacy Consumption — it **supports VNet integration (outbound) and private endpoints (inbound)**, so functions can reach private SQL/Blob/Key Vault without public paths. One app per plan; isolated worker model.
**Baseline to verify:**
- VNet integration on; storage/SQL/Key Vault reached via private endpoints; public inbound restricted or private-endpoint-only.
- **Managed identity** for every Azure call — no connection strings or storage keys in app settings; secrets via Key Vault references.
- HTTP triggers: auth level never `anonymous` for data-bearing functions; Entra (Easy Auth) or function keys treated as the floor, not the goal.
- Application Insights logging **scrubbed of PHI** — logs and telemetry are the classic accidental-ePHI store; verify no request bodies/payloads are logged.
- Deployment: from CI with reviewed code; local publishing rights restricted (a publish-rights holder can replace production code).
**Common misconfigurations:** storage account key in plain app settings; anonymous HTTP trigger "temporarily" exposed; verbose logging capturing client payloads; orphaned function apps from pilots still running with live credentials.

## 5.4 Azure VPN / Gateway

**Role:** site-to-cloud connectivity: Azure VPN Gateway (the questionnaire lists both "Azure Virtual Private Network" and "Azure Gateway" — most plausibly one VPN Gateway resource; TO VERIFY the actual topology) terminating tunnels from the five UniFi sites (Module 08) and/or remote-access VPN for staff.
**Baseline to verify:**
- IKEv2 with strong crypto (no legacy proposals); route-based gateway SKU sized for five sites.
- Point-to-site, if used: Entra ID authentication (not shared certificates alone), integrated with Conditional Access (Module 06).
- Gateway diagnostics to Log Analytics; alert on tunnel down — a dead tunnel at a clinic is an availability incident.
- Document the topology (hub/spoke vs five independent tunnels) in the network map the SRA needs.
**Common misconfigurations:** pre-shared keys shared across all sites and never rotated; tunnels terminating with overly broad local-network definitions; no monitoring, so a site silently falls back to local-only operation.

## 5.5 Azure Key Vault

**Role:** the secrets/keys root: CMKs for SQL/Blob, API credentials for Module 07 integrations, certificates.
**Baseline to verify:**
- RBAC mode (not legacy access policies); least-privilege role assignments; **no human standing access** to production secrets beyond named admins.
- Soft delete **and purge protection** on (irreversible-delete protection for ePHI keys).
- Private endpoint; public network access disabled.
- Diagnostic logging of every secret/key operation; alert on `SecretGet` by unusual principals.
- Key rotation policy documented; expiry alerts on secrets/certs.
**Common misconfigurations:** one vault for dev+prod; app settings holding raw secrets "because Key Vault was phase 2"; purge protection off (ransomware can then destroy keys = destroy data).

## 5.6 Azure Resource Groups (and the management plane)

**Role:** the organizational/compliance boundary: resource groups, subscriptions, tags, and Azure Policy are how a one-person IT shop enforces the baselines above at scale.
**Baseline to verify:**
- Naming/tagging standard incl. `data-classification` and `owner` tags — this is also your SRA inventory backbone (Resource Graph queries).
- Azure Policy assignments: deny public blob access, require private endpoints, require TDE — policy turns this module's checklists from intentions into guardrails; Microsoft Defender for Cloud regulatory-compliance dashboard (HIPAA initiative) as the continuous evidence feed.
- Management locks on production groups; RBAC: no standing Owner/Contributor beyond named admins; PIM (just-in-time elevation) if licensed.
- Cost alerts per group (a runaway Serverless SQL or Functions bill is also an anomaly signal).

## 5.7 "Azure Single Web Application" — the web front end

The questionnaire's phrase most plausibly means an **Azure App Service web app** (or a Static Web App) hosting the application front end — **TO VERIFY** the exact resource type on day one, because baselines differ.
**Baseline (App Service):** HTTPS-only, TLS 1.2+, managed identity to SQL/Key Vault, VNet integration + private endpoints for backends, inbound access restrictions or private endpoint, FTPS disabled, diagnostic + web-server logs shipped off-box, deployment slots with reviewed promotion (no direct-to-prod publishes).
**Baseline (Static Web Apps):** Entra auth configured, API backend via linked Functions with the §5.3 baseline, no secrets in front-end code (anything shipped to the browser is public).

## Monitoring spine (all services)

One Log Analytics workspace; Defender for Cloud enabled on SQL, Storage, Functions/App Service, Key Vault; alerts routed to a mailbox someone reads; a monthly one-page report (secure score trend, top alerts, policy violations) to leadership — this is Module 01 calendar evidence and SRA "maintain" input.

## Checklist

- [ ] BAA in-scope verification filed for every service in use (Service Trust Portal list, dated)
- [ ] SQL: private endpoint only, auditing on, PITR retention set, restore tested
- [ ] Blob: public access disabled account-wide, soft delete + versioning on, read logging on
- [ ] Functions: managed identities everywhere, no anonymous data triggers, logs PHI-scrubbed
- [ ] VPN Gateway: topology documented, IKEv2, tunnel-down alerting
- [ ] Key Vault: RBAC mode, purge protection, private endpoint, SecretGet alerting
- [ ] Policy + Defender HIPAA initiative assigned; monthly report scheduled

## Sources (accessed 2026-12-14)

- Microsoft, *Azure Functions networking options* (Flex Consumption: VNet integration + private endpoints supported; legacy Consumption: neither): https://learn.microsoft.com/en-us/azure/azure-functions/functions-networking-options
- Microsoft HIPAA BAA mechanics (Product Terms/DPA; in-scope services only; verify via Service Trust Portal compliance offerings): https://quickblox.com/blog/is-microsoft-azure-hipaa-compliant/
- Covered-service categories (SQL, Blob, Functions, Key Vault, VPN Gateway, Entra ID in scope): https://www.bacancytechnology.com/insights/azure-hipaa-compliance
