# Changelog
## Unreleased

The Intune-for-Apple module (Owner commission 2026-12-25;
intake record `intune-bacchetta-intake-20261225`): a new
`intune` tool group (19 tools, 65 total, eleven groups) that
operates Microsoft Intune's iOS/iPadOS estate over the Graph
API — managed-device inventory, configuration/compliance
policy read + gated authoring (raw document, `@odata.type`
allow-listed to the iOS types), app catalogue + assignment,
and the remote actions (sync, lock, reboot/shutdown, locate,
lost mode, retire, wipe, delete). Every mutation passes the
pure `decide()` gate; the module's own capability ladder
derives from the Intune device record (supervision +
enrollment type), with wipe withheld on user-enrolled devices
by construction and iOS passcode actions never declared.
Retire/wipe/delete form a destructive class: gate approval
plus the operator re-typing the target device's serial, one
device per call, dry-run rendering the exact Graph request.
Locate coordinates are returned in the tool result only and
never enter the audit trail. Transport is behind a trait: the
recorded-fixture mock is the default and the only transport
exercised; the live transport activates only when the full
`BACCHETTA_INTUNE_*` credential set is present in the config
slot (fail closed otherwise) — the Entra registration itself
is an Owner/tenant act, not this build's.

The Configurator flows module rides the same group: flow
definitions as data (Setup Assistant, direct, ABM-add-via-
iPhone, and the guided seamless-enrollment flow that stages
the device record and assignment rules, walks the operator
through the single Configurator-for-iPhone pairing, then
detects arrival, assigns, applies, and verifies — with
ABM-linked reseller/carrier devices skipping Configurator
entirely as zero-touch). Mac steps dispatch to a configured
Mac endpoint (recorded cfgutil transcripts in this build)
and refuse with `mac_endpoint_not_configured` when none is
set. The tools/list token budget is amended to 12,500 for
the intune group (landed 65-tool payload ~11,822 tokens).

## 0.5.0 — 2026-12-23

The USB provisioning backend (Phase 2, rungs 1–5 of the
Configurator-mechanism adaptation design): a new `usb` tool
group (14 tools, 46 total, ten groups) implementing the
bench provisioning channel clean-room in Rust — usbmux and
lockdown pairing with a host identity and pair records held
at 0600, TLS sessions with the paired device's certificate
pinned byte-for-byte, supervision identities (host-minted
X.509 keypairs) and the MCInstall service: prepare
(cloud-configuration write with the skip-setup panes),
Escalate challenge-response for silent profile operations
on supervised devices, profile install/remove, erase. App
installation stages over AFC into InstallationProxy;
provisioning profiles ride Misagent; backup and restore
speak mobilebackup2 into a per-device store (manifest
plist + SHA-1-named payloads; the SQLite `Manifest.db`
duplicate is not produced — no SQLite implementation is in
the dependency set, and the restore path reads the plist).
IPSW restore personalizes through a TSS seam: the fixture
transport is the only one the tests construct; the live
transport is bounded-subprocess curl, unexercised by
design. Every mutation passes the same pure `decide()`
gate, with the device record's USB state (read from the
device, never operator-asserted) declaring the USB
capabilities. Device records gain a `usb` state block
(`#[serde(default)]`, so existing inventories load
unchanged).

The console surface (rung 5): `bacchetta console-serve`
serves the same catalog over single-shot JSON-RPC/HTTPS
with a host-held, fingerprint-pinned certificate (decision
record: `docs/console-transport-2026-12-23.md`); the face
core in bacchetta-ui-core is an approval **request**
surface — it presents action, device, and plan hash, the
operator mints the token on the host with
`bacchetta approve`, and the face resubmits. No new minting
path exists; the approval key never leaves the host; token
semantics are unchanged. The TUI's composable actions gain
the USB bench actions. Two TLS pump defects found by the
console work were cured at the root in all three pumps
(TLS 1.3 post-handshake flush ordering; `read_tls`
tail-drop on multi-record payloads).

The tools/list token budget was re-based twice during the
build (6,000 → 7,500 at 41 tools, → 8,500 at 45 tools;
the 46-tool payload measures ~8,093 tokens), each time
with the measurement recorded in the budget test.

Not in this release: the real-device round trip (Rung 6 —
one physical iPhone through attach → pair → prepare →
enroll) remains the open gate, together with the Stage 1
push-certificate acts. No /opt deployment and no
crates.io or MCP Registry republication accompany this
version; `server.json`'s `packages[0].version` is
unchanged, as ever, until a republication act moves it.

## 0.4.0 — 2026-12-22

The workflow core: a new `workflow` tool group (7 tools, 32
total) — the procedures layer over the device, MDM, and
registry surfaces. The standard operating procedures an
administrator actually follows are multi-step procedures that
cross devices, the asset registry, and systems this server
does not drive (the identity provider, the carrier, the
vendor business consoles, the network controller). Each
procedure is a data-driven template whose steps each declare
how they are discharged: `automated` (an existing read tool
supplies the evidence), `gated_action` (an existing gated
mutation does the work), `manual` (a person does it), or
`boundary` (a named external system owns it — the template
names the boundary instead of faking a tool for it; there is
deliberately no wipe tool, so erase steps are boundary steps
against the management console). Eleven templates: account
generation, password reset, Windows laptop provisioning,
Android phone provisioning, iPhone enrollment (configurator),
iPhone setup after onboarding, new hire iPhone setup,
replacement iPhone, user offboarding, printer setup, scanner
setup. Templates are fleet-generic procedure shapes:
deployment specifics the source procedures disagree on
(licence model, group naming) arrive as run context, never
baked in, and no run record ever carries a secret — temporary
passwords, PINs, and one-time codes are handled by the steps'
actors and are never written to a run. A run is the audit
record of one procedure instance: created and advanced only
through the gate (three new actions — `workflow_start`,
`workflow_step`, `workflow_abandon` — workflow-internal:
approval required, no device capability), every step decided
exactly once with a bounded evidence note and the deciding
acceptance's plan hash, tool-discharged steps never
skippable, and a run closing itself when every step is
decided. State persists in `workflows.json` beside
`inventory.json` under the same home discipline; a corrupt
file is an error, never a reset. The tools/list token budget
is amended from 4,500 to 6,000 with this group as the stated
reason: the landed 32-tool payload measures ~5,498 tokens;
the bound stays a hard test in the catalog and in
`scripts/probe.py`. Version surfaces move in lockstep (root
package, the three member crates, both `server.json` fields,
the agent card). Crates.io and MCP Registry republication
are separate Owner-authorized acts and have NOT been
performed for 0.4.0. The deployed binary at
`/opt/bacchetta/bin/bacchetta` is replaced only by a named
act and has NOT been replaced by this landing.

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
