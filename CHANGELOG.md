# Changelog
## 0.3.0 — 2026-12-16

The registry core: a new `registry` tool group (9 tools, 25
total) — the accountability layer over the inventory, built
clean-room from the Snipe-IT domain model (domain model and
workflows only; no Snipe-IT code, text, or schema — Snipe-IT
is AGPL-3.0). Assets keyed by cert fingerprint or asset tag;
models rolling up to categories with per-category fieldsets
validated at enrollment; a lifecycle beside (never merged
with) the cert states — enrolled → ready ⇄ issued, ready ⇄
maintenance, → retired; custody as gated issue / return /
transfer acts whose stored acceptance record is the gate's
approval artefact (approver, verified flag, canonical plan,
plan hash, timestamp); licences with assignable, expirable
seats; kits issued and returned as one gated act; an
append-only, hash-chained per-subject event log; and
date-driven alerts (licence, seat, warranty, cert expiry,
overdue custody). Six new gate actions (`registry_define`,
`registry_enroll`, `custody_issue`, `custody_return`,
`custody_transfer`, `registry_lifecycle`), all
registry-internal: approval required, no device capability.
State persists in `registry.json` beside `inventory.json`
under the same home discipline; a corrupt file is an error,
never a reset. The tools/list token budget is amended from
2,500 to 4,500 with this group as the stated reason: the
16-tool payload already measured ~2,487, leaving no headroom
for any addition, and the landed 25-tool payload measures
~4,323 tokens; the bound stays a hard test in the catalog
and in `scripts/probe.py`. The RE-corpus fit is proven by a
fixture (`tests/registry_corpus_fixture.rs`): three real
tracker titles held as registry assets. Deferred: sync
adapters (read-side reconciliation) as a follow-on rung.
Version surfaces move in lockstep (root package, the three
member crates, both `server.json` fields, the agent card).
Crates.io and MCP Registry republication are separate
Owner-authorized acts and have NOT been performed for 0.3.0.

## 0.2.1 — 2026-12-16

XDG data cure (xdg-standard/1, tranche T1): the curriculum
artefact root's compiled default no longer resolves against the
process CWD (`./curriculum-artefacts`). Resolution is now
`--root`, then `$BACCHETTA_CURRICULUM_ROOT`, then
`<data home>/curriculum-artefacts`, where the data home is
`$BACCHETTA_HOME`, else the systemd `$STATE_DIRECTORY`
declaration, else `$XDG_DATA_HOME/bacchetta`, else
`~/.local/share/bacchetta`; when no step yields a path the
curriculum tools refuse in-band instead of serving whatever the
CWD happens to hold. No tool surface change (16 tools).
Version surfaces move in lockstep (root package, the three
member crates, both `server.json` fields, the agent card).
Crates.io and MCP Registry republication are separate
Owner-authorized acts and have NOT been performed for 0.2.1.

## Unreleased

- Fleet shape cure (2026-12-11): agent card invocation now names the installed member `/opt/bacchetta/bin/bacchetta` (was `~/.local/bin/bacchetta`); README gains the fleet header-kit badges (License, crates.io, MCP Registry); fleet `rust-toolchain.toml` pin added (nightly-2026-10-30); LICENSE normalised to the canonical Apache-2.0 text (one missing leading blank line restored; holder unchanged, Qompass AI). No code change.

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
