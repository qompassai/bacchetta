# The registry

The registry (0.3.0) is bacchetta's accountability layer: the
inventory says what devices exist; the registry says where
tracked things are, who holds them, and what state they are
in — with every change an auditable, gated act.

It is a clean-room build of the asset-registry domain model
(the shape Snipe-IT made familiar): domain model and
workflows only, re-derived in bacchetta's own shapes. No
Snipe-IT code, text, or schema is used. Parity with any
existing product is explicitly not the goal; multi-tenancy,
LDAP/SCIM, depreciation beyond simple date fields, and any
web UI are not built.

## Model

- **Category** — a class of assets, carrying a *fieldset*:
  named free fields (`text` / `date` / `number` / `bool`, each
  required or optional) that assets' fields are validated
  against at enrollment.
- **Model** — a kind of asset, rolling up to one category and
  optionally a manufacturer.
- **Asset** — one tracked thing, keyed by its certificate
  fingerprint where one exists, else by an estate asset tag.
  Carries a label, an optional model, a location, validated
  free fields, an enrollment date, and optional warranty /
  certificate expiry dates.
- **Licence + Seat** — a named entitlement with a seat count
  and optional expiry. Seats are assignable, expirable child
  records that materialise at first assignment; the seat
  count bounds how many can exist.
- **Kit** — a named bundle of asset keys, issued and returned
  as one gated act, all-or-nothing.
- **Custody** — the standing fact of who holds an asset now
  (a person, a device, or a location), since when, and the
  expected return date when one was set.

## Lifecycle

Beside — never merged with — the certificate and enrollment
states, which describe identity health:

```
enroll → Enrolled —snapshot→ Ready ⇄(issue/return) Issued
             │                  │
             └────⇄ Maintenance─┘
Enrolled | Ready | Maintenance → Retired (terminal;
an issued asset must be returned first)
```

## The gate and the acceptance record

Every registry mutation flows through the same pure
`gate::decide` as every device mutation: no approval, no act.
Six actions — `registry_define`, `registry_enroll`,
`custody_issue`, `custody_return`, `custody_transfer`,
`registry_lifecycle` — are registry-internal: they require an
operator approval and no device capability. On an allow, the
server builds an **acceptance**: the stored form of the
approval (approver, note, verified flag, the canonical plan
string the approval covered, its SHA-256, and the decision
timestamp). The acceptance rides the event the act appends,
so the audit record names exactly what was approved.

## The event log

One append-only log for the whole registry; each subject's
events form a hash chain (sequence from 1, `prev_hash`
genesis `"genesis"`, each hash covering the event's canonical
form). Definitions, enrollments, snapshots, issues, returns,
transfers, maintenance, retirements, and seat acts all land
here. `bacchetta_registry_asset` returns a subject's log tail
with the chain verification result.

## Alerts

`bacchetta_registry_alerts` is a pure function of the
registry, a date, and a window: licence expiry, seat expiry
(assigned seats), warranty expiry, certificate expiry —
overdue before the date, due-soon inside the window — plus
overdue custody (expected return passed). Retired assets are
silent.

## Persistence and bounds

State lives in `registry.json` beside `inventory.json` in
the bacchetta home (2 MiB bound, write-then-rename). A
corrupt file is an error the tools report in-band as
`registry_unavailable` — never a silent reset. Bounds: 256
categories / models / licences / kits, 1024 assets / seats,
16384 events.

## The corpus fit

The registry is engine-agnostic about what an asset *is*. The
estate's RE corpus rides it directly: a game holding is an
asset (key = tracker key, location = holding path), a lane
is a holder, and §3 / proof-state facts ride the category
fieldset. `tests/registry_corpus_fixture.rs` proves the fit
with three real titles from the register; the tracker itself
is not modified.

## Deferred

Sync adapters (read-side reconciliation against an external
system of record) are a follow-on rung, not part of this
core.
