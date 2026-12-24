# Console transport decision — 2026-12-23

Status: decided and built in the Phase 2 Rung 5 landing
(0.5.0). This note is the rung's design record; the Phase 1
design (DESIGN.md §5) fixed the requirements, this note picks
the transport and records the threat model.

## Requirements (from DESIGN.md §5)

- The iPhone/iPad console is an approval **request** surface:
  it presents the pending action, the device, and the plan
  hash. Approval itself is minted on the host through the
  existing verified channel (`bacchetta approve`,
  `bacchetta-approval-v1` HMAC tokens bound to action +
  device + approver, ≤ 1 h expiry).
- The approval key never leaves the host. The pure `decide()`
  verdict and the token semantics do not change — the
  transport must carry the existing MCP tool surface
  unchanged, or the face does not ship (the lane's F5 rule).
- The server is stdio-only today; the console surface and
  its transport land together.

## Decision

**Single-shot JSON-RPC 2.0 over HTTPS POST** (`POST /rpc`),
served by a new `bacchetta console-serve` subcommand on the
host, plus a `GET /health` liveness route. Two methods:
`tools/list` (the catalog definitions, byte-identical to the
stdio surface's) and `tools/call` (dispatched into the same
`BacchettaServer::call_tool` the stdio front door uses — one
dispatch path, one gate, one acceptance shape).

TLS is rustls with a host-held self-signed certificate
generated on first serve under `$BACCHETTA_HOME/console/`
(key file 0600, directory 0700). The face pins the
certificate: the operator reads the certificate's SHA-256
fingerprint on the host (it is printed at serve start and
recorded in `console/cert.json`) and confirms it in the
face at first pairing; afterwards the face refuses any
other certificate. This is trust-on-first-use with a human
in the loop, the same posture as pairing a device.

Bind defaults to `127.0.0.1:8917`; `BACCHETTA_CONSOLE_BIND`
overrides. A LAN bind is an explicit operator act, never a
default.

## Alternatives considered

- **Full MCP Streamable HTTP transport** — the spec-shaped
  answer, and a much larger surface (sessions, SSE streams,
  resumability) than a single-operator console needs. The
  console's traffic is one request per operator act; the
  single-shot POST carries the same tool payloads without
  the session machinery. Revisit if a second client class
  appears.
- **Plain HTTP on loopback only** — simpler, and it would
  make the iPhone/iPad face impossible (the phone is never
  on the host's loopback). Rejected: the face is the point.
- **WebSocket / duplex streaming** — no requirement pulls
  for server-push; approvals are operator-paced. Rejected
  as unearned machinery.
- **A bespoke binary protocol** — rejected on sight: the
  JSON-RPC payloads are the MCP payloads, so the gate, the
  catalog, and the acceptance records stay byte-identical
  across transports.

## Threat model

- **The approval key is the crown jewel and it never
  moves.** It exists only in `$BACCHETTA_HOME/approval.key`
  on the host. Tokens are minted by the operator on the
  host (`bacchetta approve`), carried to the face by the
  operator, and verified by the server. A stolen token is
  bound to one action + device + approver and dies within
  the hour; it mints nothing.
- **The face holds no authority.** It can compose calls and
  present denials. Every mutation still passes `decide()` on
  the server; the console transport adds no path around the
  gate (the rung's structural test exercises the console
  path without approval and requires the same denials as
  stdio).
- **Transport confidentiality/integrity** rests on TLS with
  a pinned certificate. An attacker who can substitute the
  certificate must also defeat the operator's fingerprint
  check at pairing. After pairing, substitution fails
  closed in the face's verifier.
- **Exposure**: loopback by default. On a LAN bind, the
  surface is the tool catalog: reads are the inventory the
  operator already sees, mutations are gate-bound. There is
  no transport-level credential to steal because the gate's
  token is the only credential, and it is per-act.
- **Denial of service** is out of scope for a bench tool
  (bounded request size, one request per connection,
  connection: close).

## What the face does (approval flow)

1. The face composes a mutation call and sends it.
2. The server denies (`approval_not_verified` on a
   key-holding host). The face computes the plan hash with
   the same `usb::plan_for` the server uses and presents
   the **approval request**: action, device, plan hash.
3. The operator mints a token on the host
   (`bacchetta approve --action … --device … --by …`) and
   hands it to the face.
4. The face resubmits the call with the token. The server
   verifies, decides, executes, and returns the acceptance
   — whose plan hash equals the one the face presented.

Token semantics are byte-unchanged: no new minting path
exists anywhere in this rung.
