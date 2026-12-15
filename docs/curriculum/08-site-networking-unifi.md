# Module 08 — Site Networking: Five Sites on UniFi Dream Machines

## Learning objectives

- Design a consistent, segmented network for five sites whose *only* network device of consequence is a UniFi Dream Machine Pro or Pro Max — and know exactly where that platform's ceiling is.
- Build the VPN topology from sites to Azure (Module 05.4) and between sites, with a documented subnet plan that can never collide.
- Run a firmware/configuration discipline that survives a one-person IT shop: staged updates, config backups, and change windows.

## What the box actually is

The UDM Pro / Pro Max is a converged gateway: router + stateful, application-aware (Layer 7/DPI) firewall + UniFi Network controller + (optionally Protect/Access apps) in one 1U unit. Current platform capabilities relevant here:

- **Zone-Based Firewall** (UniFi Network 9.x, gateway firmware 4.1+): networks are grouped into zones (built-ins include Internal, External, Gateway, VPN, DMZ, Hotspot) and policy is written zone-to-zone in a matrix — a much safer mental model than hundreds of ordered rules. Note: migrating to ZBF is effectively one-way (reversal = restore a pre-migration backup), so plan it, don't click it.
- **IDS/IPS** with 55,000+ signatures (CyberSecure) at up to ~5 Gbps on the Pro Max.
- **VPN**: site-to-site via Site Magic (Ubiquiti's license-free SD-WAN mesh), IPsec, or OpenVPN; remote-access via WireGuard, Teleport, L2TP, OpenVPN, and Identity Endpoint one-click VPN.
- **Segmentation**: VLANs/subnets with zone policies; content filtering; multi-WAN with failover (and Shadow Mode VRRP on the Pro Max).

**The ceiling, honestly:** no on-prem servers means the UDM *is* the site's infrastructure — it is also a **single point of failure** per site (mitigate: cold spare or next-day replacement plan, config backups off-box, UPS), its logging is shallow compared to a SIEM (export/syslog what you can; lean on Azure-side logging), and Protect cameras/other UniFi apps expand its attack surface — disable every app the site doesn't use.

## Reference design (apply identically at all five sites)

**Subnet plan** (example — adopt or adapt, but write it down once, centrally):

| Site | Block | VLANs inside the block |
|---|---|---|
| HQ | 10.51.0.0/16 | staff / clinical systems / printers+scanners / IoT+building / guest / management |
| Site 2 | 10.52.0.0/16 | same VLAN pattern, site offset |
| Site 3–5 | 10.53–55.0.0/16 | same |

Non-overlapping blocks are what make site-to-site and site-to-Azure routing boring — overlap is the classic UniFi VPN failure (the controller itself now warns on overlapping S2S subnets).

**Zones & policy (the segmentation that matters clinically):**
- **Staff/clinical zone** → Azure VPN zone: allowed (this is the ePHI path). → Internet: allowed. → Guest/IoT: denied.
- **Printers/scanners zone**: reachable from staff; scanners can reach only the upload path (they feed Blob via the app); printers initiate nothing outward.
- **IoT/building zone** (HVAC, TVs, cameras): Internet-only; **denied to all internal zones** — IoT is the soft underbelly; a compromised camera must not see a workstation.
- **Guest zone**: Internet-only, client isolation on, bandwidth-limited; never a path to anything internal.
- **Management zone**: the only zone that can reach UDM admin interfaces and device management; admin access via Entra-backed UniFi identity where possible, unique local admin as break-glass only, MFA on the Ubiquiti account.

**Wi-Fi:** WPA2/WPA3-Enterprise is ideal (RADIUS = Entra via NPS or a cloud RADIUS — TO VERIFY budget/appetite); at minimum WPA3-personal with a rotated passphrase per site for staff, separate guest SSID mapped to the guest VLAN, client isolation on guest/IoT SSIDs.

## VPN topology

- **To Azure:** each site runs an IPsec tunnel to the Azure VPN Gateway (Module 05.4) — five independent tunnels (a site outage never cascades) with a shared, documented crypto profile and **per-site pre-shared keys**, rotated annually and on staff change. Route only the Azure address space over the tunnel (split tunnel); general internet egress stays local (with IPS on) to keep the gateway bill and latency sane.
- **Between sites:** Site Magic mesh is the low-effort option and is license-free; if used, document that inter-site traffic transits Ubiquiti-coordinated tunnels and restrict site-to-site flows by zone policy anyway (a flat five-site LAN is five times the blast radius). If sites have no business need to reach each other (likely — everything lives in Azure), **don't build site-to-site at all**; the Azure hub is the only rendezvous. Decide explicitly; write it in the network map.
- **Remote access:** staff VPN via WireGuard/Identity Endpoint tied to identity, not a shared L2TP secret; administrative remote access to UDMs through the UniFi cloud with MFA — and an explicit decision, recorded, about whether cloud management stays enabled (convenience vs. attack surface; if enabled, MFA + strong password + login alerts are non-negotiable).

## Firmware & configuration discipline

- **Staged updates:** UniFi OS + Network application + device firmware on a monthly window; HQ first, one satellite site second, fleet after a soak week. Never auto-update the whole fleet the night a version drops; never run Early Access channels in production.
- **Backups:** scheduled controller backups exported off-box (they contain your entire network configuration — protect like a credential); test a restore onto a spare/reset unit once a year.
- **Change control lite:** a one-line log per change (date, site, what, why, rollback) — this is SRA evidence and your future self's debugging aid.
- **Monitoring:** tunnel-down and device-offline alerts to your mailbox/phone (UniFi + Azure side, Module 05.4); a monthly glance at IPS alerts and top blocked categories per site.
- **Physical:** UDM in a locked room/rack, UPS-backed, console port treated as admin access; the sites are clinics — assume public proximity.

## Checklist

- [ ] Subnet plan documented; zero overlap across sites and Azure VNets
- [ ] ZBF migration planned per site (or explicitly deferred with pre-migration backups taken)
- [ ] Zone policy matrix implemented identically at all sites; IoT/guest isolation tested from a test device
- [ ] Per-site IPsec tunnels to Azure up, monitored, keys inventoried for rotation
- [ ] Site-to-site: built-with-restrictions or explicitly not built — decision recorded
- [ ] Monthly firmware window + off-box config backups running; restore tested
- [ ] Unused UniFi apps disabled per site; cloud management decision recorded; Ubiquiti account MFA on

## Sources (accessed 2026-12-14)

- Ubiquiti, *UDM Pro Max tech specs* (zone-based firewall, 55k+ IPS signatures, Site Magic/IPsec/OpenVPN/WireGuard, segmentation): https://techspecs.ui.com/unifi/cloud-gateways/udm-pro-max
- UniFi Network 9.0 release notes (Zone-Based Firewall introduction; gateway firmware 4.1+ requirement): https://community.ui.com/releases/UniFi-Network-Application-9-0-108/4e4c885a-311f-41b1-ad5d-9b6afcee77f7
- Zone-Based Firewall concepts and zone model: https://www.storagereview.com/review/unifi-network-9-0-92-early-access-zone-based-firewall-in-action
