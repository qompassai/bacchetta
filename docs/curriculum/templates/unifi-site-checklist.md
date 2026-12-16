# UniFi Site Checklist + Change Log

Module 08 · Skill: local-unifi-site-networks ·
One instance per site. The design is identical at every site;
this file records the site's facts and every change.

- **Site:** 
- **Gateway:** UDM Pro / Pro Max (circle one) · UniFi OS ____ ·
  Network application ____
- **Cloud management:** on / off — decision recorded on
  __________ (if on: Ubiquiti account MFA ☐, login alerts ☐)
- **Other admins:** 
- **Unused UniFi apps disabled:** ☐

## Subnet plan (central plan — one block per site, no overlap)

| Site | Block | VLANs inside the block |
|---|---|---|
| HQ | 10.51.0.0/16 | staff / clinical systems / printers+scanners / IoT+building / guest / management |
| Site 2 | 10.52.0.0/16 | same VLAN pattern, site offset |
| Site 3–5 | 10.53–55.0.0/16 | same |

## Zone policy verification (probe from a test device)

- [ ] Staff/clinical → Azure VPN allowed; → Internet allowed;
      → Guest/IoT denied
- [ ] Printers/scanners reachable from staff; scanners reach
      only the upload path; printers initiate nothing outward
- [ ] IoT/building Internet-only; denied to all internal zones
- [ ] Guest Internet-only; client isolation on; bandwidth-limited
- [ ] Management zone is the only path to device admin
      interfaces
- [ ] Wi-Fi: staff SSID (WPA3 / Enterprise as decided), guest
      SSID on guest VLAN with client isolation

## VPN

- [ ] Per-site IPsec tunnel to the cloud gateway up and
      monitored; PSK inventoried for rotation (annual + on staff
      change)
- [ ] Only the cloud address space routed over the tunnel
- [ ] Site-to-site: built-with-restrictions / **not built** —
      decision recorded in the network map on __________

## Firmware & backups

- Monthly window: HQ first, one satellite second, fleet after a
  soak week. No Early Access channels in production.
- [ ] Controller backups scheduled and exported off-box
- [ ] Restore onto a spare/reset unit tested (date: ______)
- [ ] Tunnel-down and device-offline alerts reach a named human
- [ ] Gateway in a locked room/rack, UPS-backed

## Change log (one line per change — SRA evidence)

| Date | Site | What | Why | Rollback |
|---|---|---|---|---|
|  |  |  |  |  |
