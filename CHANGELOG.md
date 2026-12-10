# Changelog

## 0.3.0 — 2026-12-09

MCP Apps surface (SEP-1865, `io.modelcontextprotocol/ui`): the
server advertises the Apps extension, enables resources, and
serves one read-only surface — the device inventory board at
`ui://bacchetta/device-inventory`, rendered at read time from
the live inventory (device list, declared diagnostics /
package-list capabilities, and a pure gate-check verdict per
device; a resource read never touches a platform backend) and
linked from the `bacchetta_device_list` tool definition. The
era guard now shape-validates `resources/read` (a uri-less read
is refused at the guard with `-32602`). Additive only:
`bacchetta_device_list`'s text result is byte-identical with
and without the extension, proven by the two-session protocol
proof in `tests/apps.rs`. Version moves in lockstep across the
root package, the three member crates, both `server.json`
fields and the agent card. Development register (SemVer 0.x).
Crates.io and MCP Registry republication are separate
Owner-authorized acts and have NOT been performed for 0.3.0.

## 0.2.0 — 2026-12-02

Version-surface sync and metadata fix, no behaviour change: the root
package gains the `repository` field it was missing at the 0.1.0
crates.io publish (the field takes effect on the next crates.io
publish of the new version), and the version moves in lockstep
across the root package, the three member crates
(`bacchetta-ui-core`, `bacchetta-tui`, `bacchetta-gui`), both
`server.json` fields and the agent card. Development register
(SemVer 0.x). Crates.io and MCP Registry republication are separate
Owner-authorized acts and have NOT been performed for 0.2.0.

## 0.1.0 (as bacchetta) — 2026-12-02

**Renamed: `bosun` -> `bacchetta`** (Owner ruling 2026-12-02: the
Italian word for the conductor's baton). The GitHub repo
`qompassai/bosun` was renamed to `qompassai/bacchetta` via the API
(the old URL redirects); the crate, binary, MCP server name, tool
names, environment variables (`BOSUN_*` -> `BACCHETTA_*`), and the
registry identity (`ai.qompass/bosun` -> `ai.qompass/bacchetta`) all
carry the new name. The new name starts its own version line at
0.1.0; `bosun` 0.1.3 remains published on crates.io under the old
name permanently, and its Zenodo DOI (10.5281/zenodo.24731494)
stays attached to the bosun release. Wire-visible renames of note:
the approval-token domain string (`bosun-approval-v1` ->
`bacchetta-approval-v1`) and the MDM command UUID prefix
(`bosun-cmd-` -> `bacchetta-cmd-`). No functional changes.

## 0.1.3 — 2026-11-27

Patch: publish-metadata correction — the crates.io publish wire format
carries the README text itself in the metadata `readme` field; 0.1.2
sent the filename, so crates.io served a 17-byte readme and the MCP
Registry's mcp-name ownership validation still could not pass.
No code changes.

## 0.1.2 — 2026-11-27

Patch: declares `readme = "README.md"` in the manifest so crates.io
serves the README (0.1.1's publish metadata omitted it, so the MCP
Registry's ownership validation could not see the mcp-name marker).
No code changes.

## 0.1.1 — 2026-11-27

Patch: adds the `mcp-name: ai.qompass/bosun` ownership marker to the
README, which the MCP Registry requires to validate the crates.io
package against this server name. No code changes.

## 0.1.0 — 2026-11-27

First release. Remote device provisioning MCP: device inventory and
diagnostics for Android, Windows, and iOS, operator-gated package
install/update and reboot, and a full MDM for iOS — 12 tools in 6 groups.
Stage 1 gate: simulated-device end-to-end (enroll, push wake,
DeviceInformation, InstallApplication, adversarial refusals), 20/20
(STAGE1.md). Published to crates.io and the MCP Registry as the first
release at the tree's own 0.1.0 lineage: the build programme is staged
(Stage 1 of record), so a 1.0.0 claim would overstate maturity.
