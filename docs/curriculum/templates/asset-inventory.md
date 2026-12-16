# Asset Inventory

Module 02 · Skill: local-hipaa-risk-assessment ·
Build from systems of record (exports), not interviews alone;
reconcile against finance's vendor list. One row per asset or
asset class. The ePHI flow columns become the data-flow map.

| Asset class | System of record | Owner | ePHI? | Data classification | ePHI enters from | ePHI leaves to | Existing safeguards | Vendor / BAA status |
|---|---|---|---|---|---|---|---|---|
| Relational database (serverless) | Cloud resource inventory export |  |  |  |  |  |  |  |
| Object storage (scanned files) | Storage account inventory |  |  |  |  |  |  |  |
| Serverless functions | Function app list + code repos |  |  |  |  |  |  |  |
| Web application front end | Portal (record the actual resource type) |  |  |  |  |  |  |  |
| Identity tenant | Identity admin centre |  |  |  |  |  |  |  |
| EMR (in build) | Developer |  |  |  |  |  |  |  |
| Grant-tracking application | Vendor |  |  |  |  |  |  |  |
| Accounting SaaS | Vendor console |  |  |  |  |  |  |  |
| Payment-issuance SaaS | Vendor console |  |  |  |  |  |  |  |
| Expense SaaS | Vendor console |  |  |  |  |  |  |  |
| Site gateways + LANs/Wi-Fi (per site) | Network controller exports |  |  |  |  |  |  |  |
| Endpoints (laptops/desktops, printers/scanners) | MDM inventory if present |  |  |  |  |  |  |  |
| Backups (database PITR, storage versioning, backup service) | Portal |  |  |  |  |  |  |  |

## Data-flow map

Draw from the flow columns above. Minimum content: sites → VPN →
cloud network; functions ↔ database/storage/key vault; each SaaS
integration in/out; scanner → storage upload path. File the
diagram with this inventory; it is a named input to the risk
register and to the penetration test scope.

## Reconciliation

- Export date: ______________
- Finance vendor list date: ______________
- Resources/vendors in one source but not the other (each becomes
  a risk register row until explained):
  - 
