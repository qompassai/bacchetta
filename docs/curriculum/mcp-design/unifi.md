# MCP design note — UniFi site gateways (Module 08)

Status: **design only — not built.** The gateways are the
employer's production network edge at five care sites; estate
tooling does not connect to them. This note fixes the shape for
an in-job build.

## What it would wrap

The UniFi OS / UniFi Network local APIs on each site's Dream
Machine (and, if cloud management is enabled and the employer
accepts it, the vendor's site API — the local API is preferred:
it keeps the control path on the LAN the device already guards).

- **Device/site inventory** — model, UniFi OS and Network
  versions, firmware currency vs the current release (the Module
  10 census and the monthly window's input).
- **Configuration export** — networks/VLANs, zone-based firewall
  policy matrix, SSIDs, VPN tunnels and their state — diffable
  against the reference design (`templates/unifi-site-checklist.md`)
  so "identical at all five sites" becomes a check, not a hope.
- **Backup status** — last controller backup time and export
  destination.
- **Health/alerts** — device offline, tunnel down, IPS alert
  summaries (the monthly glance, as data).

## Tool shape (read-only)

`unifi_site_census` (all sites: model, versions, firmware
currency) · `unifi_config_diff` (a site's exported configuration
vs the reference design, by section) · `unifi_vpn_state`
(tunnels up/down per site) · `unifi_backup_status` ·
`unifi_alerts` (bounded window). No write tools in v1: firmware
updates and policy changes stay in the controller UI inside the
staged monthly window, where a human watches the soak.

## Auth model

A dedicated local UniFi account per site (or one identity-backed
account where the deployment supports it), read-oriented role
where the platform permits, credentials in the employer's Key
Vault — never in the server's config. The server runs on the
management network segment it reads about; it is never exposed
to guest/IoT zones or the internet.

## Posture

Read-only, LAN-local, evidence-producing. The one write-shaped
future addition worth pre-arguing: triggering a controller
backup before the firmware window — if ever added, it is a
separate tool with its own gate, not a flag on a read tool.
Configuration exports contain the network's full design and are
handled like credentials (Module 08 says the same of backups).
