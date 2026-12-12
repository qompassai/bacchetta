# Capability doc — bacchetta

- **Server:** bacchetta 0.3.0 (`ai.qompass/bacchetta`)
- **Implementation:** rmcp
- **Protocol era:** 2026-07-28
- **Transport:** stdio
- **Surface of record:**
  - The installed server at `/opt/bacchetta/bin/bacchetta` (gunsmith specs generated from source commit `8e238b5`)
  - The apps-lineage source that commit names (`src/catalog.rs`, `src/server.rs`, `src/gate.rs`, `src/store.rs`, `src/app.rs`)
- **Evidence rule:** every claim below traces to a live probe of the installed server (2026-12-11) or to source in that lineage — file named where it matters.
- **Scope:** this doc is descriptive and prescriptive only; it changes no code.
- **Probe discipline:**
  - The probe was list/discover plus read-only calls only (`bacchetta_device_list`, `bacchetta_gate_check`, the board resource read).
  - No mutation — register, install, update, reboot, enrollment, push — was ever called; provisioning verbs act on real devices.
- **Divergence, stated up front:**
  - The installed 0.3.0 surface is **not reproducible from `main`**: `8e238b5` lives only on `pax/bacchetta-apps-20261209` and is not an ancestor of `main` (tip `e8a9102`, version 0.2.0, no `src/app.rs`).
  - A rebuild from `main` silently drops the Apps board resource, the extensions declaration, and `bacchetta_device_list`'s `_meta.ui` link.
  - The live installed surface governs this doc throughout; the divergence itself is §6 gap 2.

---

## Format spec — the fixed section set for every fleet capability doc

- Every fleet MCP server carries one capability doc in its repo's docs, following this exact section set, in this order:
  - **0. Header**
    - Server name, version, registry name, implementation, protocol era, transport
    - The surface of record (installed binary / card / specs) and the date of the probe the doc rests on
    - Example:
    ```markdown
    # Capability doc — bacchetta

    - **Server:** bacchetta 0.3.0 (`ai.qompass/bacchetta`)
    - **Implementation:** rmcp
    - **Protocol era:** 2026-07-28
    - **Transport:** stdio
    - **Surface of record:** the installed server at `/opt/bacchetta/bin/bacchetta` (probe date 2026-12-11)
    ```
  - **1. Instructions**
    - The server's `instructions` string, drafted to the surveyed pattern (see the fleet instructions survey)
    - First line ≤ 250 chars carrying the key rule (some clients show only the first 250 chars of a deferred server's first line)
    - Call rules paired with skip rules
    - Failure behaviour stated
    - Total ≤ 2,048 chars (the known client truncation ceiling)
    - The doc prints the string verbatim and its two counts
    - Example (excerpt — the string as entered, first and last lines shown):
    ```json
    "instructions": "Check bacchetta_gate_check before any mutation, and never call a bacchetta mutation without operator_approval: the gate checks the device's declared capability first, then approval — an approval cannot create a capability.\n…\nDevice ids are exactly as bacchetta_device_list returns them; if an id does not resolve, list again — never invent one."
    ```
  - **2. Capability declarations**
    - Field by field, alphabetical (completions, experimental, extensions, logging, prompts, resources, tools)
    - Current declaration (from a live discover/probe or the code)
    - Recommended declaration
    - The behaviour that backs it — or why it stays undeclared
    - No recommended declaration without the behaviour that backs it
    - Example (one field, entered as bacchetta enters it):
    ```json
    "resources": {}
    ```
    - Example (the field's doc entry):
    ```markdown
    - **Current:** declared `{}`
    - **Recommended:** keep `{}`
    - **Why:** `list_resources` returns exactly one resource and `read_resource` renders it from live state; no `subscribe` (no update notifications exist) and no `listChanged` (the list is static per build).
    ```
  - **3. Per-tool annotations**
    - A table over *every* tool from a live `tools/list`
    - The four hints (readOnly, destructive, idempotent, openWorld)
    - Current value (or "unset → spec default") and recommended value
    - Each justified by what the tool does in code
    - The meaning of each hint, with its spec citation
    - Example (one tool's row, and the profile it comes from):
    ```markdown
    | bacchetta_device_list | T | F | T | F | Bounded inventory read over the server-held store; total computed server-side. |
    ```
    ```json
    "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
    ```
  - **4. Completions candidates**
    - Which prompt arguments / resource-template variables should complete, and from which server-held set
    - If no surface exists where completions apply, the doc says so plainly, with the evidence
    - Example (the exchange a candidate would serve):
    ```json
    → { "method": "completion/complete",
        "params": {
          "ref": { "type": "ref/prompt", "name": "provision" },
          "argument": { "name": "device", "value": "pix" } } }

    ← { "result": { "completion": {
          "values": ["pixel-8"],
          "total": 1, "hasMore": false } } }
    ```
    - Example (the no-surface verdict, as this doc states it):
    ```markdown
    - **Verdict: none.** Live probes return `prompts: []` and `resourceTemplates: []`, and the single resource is a fixed URI with no template variables — there is no argument surface a `completion/complete` handler could serve.
    ```
  - **5. Structured-output candidates**
    - Which tools should declare `outputSchema` and return `structuredContent` (schema shape sketched for the top candidates)
    - Which stay text, and why
    - Example (one candidate's declaration):
    ```json
    "outputSchema": { "type": "object", "properties": { "action": { "type": "string" }, "decision": { "enum": ["allow", "deny"] }, "code": { "type": "string" }, "reason": { "type": "string" } }, "required": ["action", "decision"] }
    ```
  - **6. Gaps summary**
    - The delta between current and recommended, ordered by value
    - The implementation backlog this doc creates
    - Example (one gap entry):
    ```markdown
    - **1. No `instructions`.**
      - The highest-leverage gap: every client session currently meets bacchetta as a bare tool list, with the gate rules nowhere stated.
      - Fix: set the §1 string in `get_info`. One string, no surface change.
    ```

---

## 1. Instructions

- **Current state: none.**
  - A live `server/discover` against the installed server returns `supportedVersions`, `capabilities`, and `serverInfo` — no `instructions`.
  - In source, `get_info` (`src/server.rs`, `impl ServerHandler for BacchettaServer`) builds server info and capabilities only; no instructions are set anywhere in the lineage.
- **Counts:** 1,484 chars total; first line 222 chars.
- **Cite:** [MCP schema — `instructions` on the discover/initialize result](https://modelcontextprotocol.io/specification/2026-07-28/schema)
- **What you enter:**

```json
"instructions": "Check bacchetta_gate_check before any mutation, and never call a bacchetta mutation without operator_approval: the gate checks the device's declared capability first, then approval — an approval cannot create a capability.\nBacchetta is the device-provisioning server for the inventoried household fleet (Android, Windows, iOS): inventory, diagnostics, package install/update, reboot, and iOS MDM (enrollment profiles, command queue, APNs wake), all over the devices registered in its store.\nStart with the ungated reads: bacchetta_device_list to find a device, bacchetta_device_get for its declared capabilities, bacchetta_device_diagnostics and bacchetta_package_list for platform facts, bacchetta_mdm_queue for MDM state.\nMutations — bacchetta_device_register, bacchetta_package_install, bacchetta_package_update, bacchetta_device_reboot, bacchetta_mdm_enrollment_profile, bacchetta_mdm_send_push — go through the pure decide() gate first and need operator_approval with a non-empty approved_by (plus the approval-channel token where the server holds a key).\nIf the task is not about a device in bacchetta's inventory, do not call bacchetta at all.\nRead every denial by its code — device_required, capability_not_declared, operator_approval_required, approval_not_verified, device_not_found — and stop: a denial is the gate working, not an error to retry around. Device ids are exactly as bacchetta_device_list returns them; if an id does not resolve, list again — never invent one."
```

- **Drafting notes:**
  - The gate order in the first line is the source's own order (`src/gate.rs`, `decide_with_policy`): device-required, then capability, then approval presence, then approval verification under `RequireVerified`.
  - The denial codes named are the gate's stable codes plus the dispatch layer's `device_not_found` (`src/server.rs`, mutation path); all are part of the tool contract per `src/gate.rs`.
  - **DRAFT ONLY** — this string is a recommendation in this doc; setting it in `get_info` is a separate code act.

## 2. Capability declarations

- **Source:** the live `server/discover` result (installed server, 2026-12-11).
- **Current declarations, as returned:**

```json
"capabilities": {
  "extensions": { "io.modelcontextprotocol/ui": { "mimeTypes": ["text/html;profile=mcp-app"] } },
  "resources": {},
  "tools": {}
}
```

- **Net:**
  - The declared set is already honest.
  - The only capability-class gap is not in this object at all — it is the missing `instructions` (§1), which the era carries on the discover result, not inside `capabilities`.

### completions

- **Current:** undeclared
- **Recommended:** stay undeclared
- **Why:**
  - No surface exists for completions to attach to: live `prompts/list` returns `[]` and `resources/templates/list` returns `[]` (see §4).
  - Declaring it would promise a handler with nothing to complete.
- **Cite:** [MCP — Completion](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/completion)
- **What you enter** (only if a surface existed — bacchetta enters nothing):

```json
"completions": {}
```

### experimental

- **Current:** undeclared
- **Recommended:** stay undeclared
- **Why:**
  - The server offers no experimental, non-standard capability.
  - Everything it does is in the era's core surface or the one declared extension.
- **Cite:** [MCP schema — `experimental` capability map](https://modelcontextprotocol.io/specification/2026-07-28/schema)
- **What you enter** (bacchetta enters nothing):

```json
"experimental": {}
```

### extensions

- **Current:** `io.modelcontextprotocol/ui` with `mimeTypes: ["text/html;profile=mcp-app"]`
- **Recommended:** keep, unchanged
- **Why:**
  - Backed in code: `src/app.rs` serves the device-inventory board as the `ui://bacchetta/device-inventory` resource.
  - `bacchetta_device_list`'s tool definition carries the `_meta.ui.resourceUri` link to that board.
  - Verified live: the resource is in `resources/list`, the link is on the tool, and `resources/read` returns the rendered board.
  - Caveat: the backing `src/app.rs` exists only on the apps lineage, not on `main` (§6 gap 2).
- **Cite:** [MCP — Extensions overview](https://modelcontextprotocol.io/extensions/overview)
- **What you enter:**

```json
"extensions": { "io.modelcontextprotocol/ui": { "mimeTypes": ["text/html;profile=mcp-app"] } }
```

### logging

- **Current:** undeclared
- **Recommended:** stay undeclared
- **Why:**
  - The server emits no `notifications/message`; the live probe captured nothing on stderr.
  - Logging is also deprecated in the 2026-07-28 era.
  - Nothing to declare.
- **Cite:** [MCP — Logging](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/logging)
- **What you enter** (bacchetta enters nothing):

```json
"logging": {}
```

### prompts

- **Current:** undeclared
- **Recommended:** stay undeclared
- **Why:**
  - The server defines no prompts (live `prompts/list` → `[]`, a proper empty list, not an error).
  - Its guidance to callers belongs in `instructions` (§1), not in prompt templates it does not have.
- **Cite:** [MCP — Prompts](https://modelcontextprotocol.io/specification/2026-07-28/server/prompts)
- **What you enter** (bacchetta enters nothing):

```json
"prompts": { "listChanged": false }
```

### resources

- **Current:** declared `{}`
- **Recommended:** keep `{}`
- **Why:**
  - Backed: `list_resources` returns exactly one resource (the Apps board) and `read_resource` renders it from live store state (`board_snapshot` in `src/server.rs` — the inventory plus a pure gate verdict per device; a resource read never touches a platform backend); any other URI is a typed refusal.
  - No `subscribe` — no resource-update notifications exist.
  - No `listChanged` — the list is one static entry per build; both flags correctly absent.
- **Cite:** [MCP — Resources](https://modelcontextprotocol.io/specification/2026-07-28/server/resources)
- **What you enter:**

```json
"resources": {}
```

### tools

- **Current:** declared `{}`
- **Recommended:** keep `{}`
- **Why:**
  - Backed: 12 tools served from compiled-in definitions (`catalog::tool_definitions()`, `src/catalog.rs`).
  - No `listChanged` — the tool list cannot change within a build, so the flag's absence is accurate.
- **Cite:** [MCP — Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)
- **What you enter:**

```json
"tools": {}
```

## 3. Per-tool annotations

- **Source:** live `tools/list` against the installed server — **12 tools**, and every one carries all four hints explicitly; bacchetta sets annotations from birth (asserted by the catalog tests in `src/catalog.rs`).
- **In source:** two helpers in `src/catalog.rs`:
  - `read_ann()` = readOnly T / destructive F / idempotent T / openWorld F
  - `write_ann(idempotent, destructive)` = F / (parameter) / (parameter) / F
- **Defaults:** "spec default" never applies, because nothing is unset.
- **Verdict up front:** every current value is correct as it stands — this section's work is the justification, not a correction. The one destructive write is already declared destructive (see `bacchetta_device_reboot` below).
- **Cite:** [MCP — Tools (annotations)](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)
- **What you enter — the read profile:**

```json
"annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
```

- **What you enter — the additive-write profile** (`write_ann(false, false)`):

```json
"annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false }
```

- **What you enter — the idempotent-write profile** (`write_ann(true, false)`):

```json
"annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
```

- **What you enter — the destructive-write profile** (`write_ann(true, true)`; only `bacchetta_device_reboot`):

```json
"annotations": { "readOnlyHint": false, "destructiveHint": true, "idempotentHint": true, "openWorldHint": false }
```

- **What each hint means** (spec wording, [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)):
  - **`readOnlyHint`** — if true, the tool does not modify its environment.
    - Default when omitted: **false**.
    - Cite: [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  - **`destructiveHint`** — if true, the tool may perform destructive updates to its environment; if false, the tool performs only additive updates.
    - Meaningful only when `readOnlyHint` is false.
    - Default when omitted: **true**.
    - Cite: [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  - **`idempotentHint`** — if true, calling the tool repeatedly with the same arguments will have no additional effect on its environment.
    - Meaningful only when `readOnlyHint` is false.
    - Default when omitted: **false**.
    - Cite: [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  - **`openWorldHint`** — if true, the tool may interact with an "open world" of external entities; if false, the tool's domain of interaction is closed.
    - The schema's own example: the world of a web search tool is open, whereas that of a memory tool is not.
    - Default when omitted: **true**.
    - Cite: [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  - **Standing caveat (the schema's own note):** all annotation properties are *hints* — they are not guaranteed to faithfully describe tool behaviour, and clients should never make tool-use decisions based on annotations received from untrusted servers.
    - Cite: [MCP — Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)

### Reads

- **Verdict:** the current profile is correct for all six; no change recommended.
- **Why:** each is a pure read — over the server-held store, the pure gate, or a device backend query — with no side effects, so readOnly T, destructive F, idempotent T, openWorld F is exact.
- **openWorld note:** `bacchetta_device_diagnostics` and `bacchetta_package_list` do contact a device backend (Android `pm list`, Windows `winget list`, the iOS MDM query), but only for a device already in the closed inventory — the domain of interaction is the inventoried fleet, not an open set of entities, so F stands.

| Tool | readOnly | destructive | idempotent | openWorld | Justification (from the tool definitions and dispatch) |
|---|---|---|---|---|---|
| bacchetta_device_list | T | F | T | F | Bounded inventory read over the store (`limit` default 50, max 256; total computed server-side). Also the board's backing tool (the `_meta.ui` link is not an annotation concern). |
| bacchetta_device_get | T | F | T | F | One device record by id, including the capabilities the gate will enforce. |
| bacchetta_device_diagnostics | T | F | T | F | Collects a diagnostics bundle (battery, storage, build/OS) from the device backend; read-only and ungated by construction, refused when the device does not declare the diagnostics capability. |
| bacchetta_package_list | T | F | T | F | Package/application listing via the platform backend; read-only and ungated. |
| bacchetta_mdm_queue | T | F | T | F | Reads MDM state — enrolled devices (push-credential presence only, never values) and command records with states and responses. |
| bacchetta_gate_check | T | F | T | F | Runs the pure `decide()` verdict for an action/device/approval without performing it; the answer is the same decision a real call would meet. Verified live: a device-less `reboot` check returns deny / `device_required` and changes nothing. |

### Writes

- **Verdict:** all six current profiles are correct; no change recommended.
- **The gate is not an annotation:** every write below passes `gate::decide` before any store or backend is touched (`src/server.rs` dispatch contract) — that is behaviour, recorded here because it is what makes the non-destructive claims below safe to make.

| Tool | readOnly | destructive | idempotent | openWorld | Justification |
|---|---|---|---|---|---|
| bacchetta_device_register | F | F | F | F | Additive only: inserts one new inventory record. Not idempotent — ids are unique and a duplicate id is refused, never overwritten (`src/store.rs`: "duplicate must refuse"), so a repeat call is a named refusal, not a no-op. Keep current. |
| bacchetta_package_install | F | F | T | F | Installs one named package (APK path / winget id / MDM-queued managed app). Additive — it deletes or overwrites no inventory or device state beyond the install itself — and convergent: re-installing the same package has no additional effect. Keep current. |
| bacchetta_package_update | F | F | T | F | Updates one named package (or, on Windows with `package` omitted, upgrades all). An update replaces a package version, but the spec's destructive class is about destructive updates *to the tool's environment* as data loss; the catalog's deliberate T/F split against reboot (below) records the author's judgement that an approved, capability-checked update is the additive maintenance path, and this doc does not overrule source on a judgement call. Keep current. |
| bacchetta_device_reboot | F | **T** | T | F | **The surface's one destructive write, already declared.** A reboot is the spec's destructive case in operational form: it interrupts everything running on the device and discards its volatile state — an effect no other write here has. Justified from the dispatch: on gate allow it calls the platform backend's reboot directly (Android and Windows; iOS does not declare the capability), with no undo and no graceful drain. Idempotent T: a second identical reboot request converges on the same end state (a rebooted device). Keep current — this row is the proof the annotation set was authored, not defaulted. |
| bacchetta_mdm_enrollment_profile | F | F | F | F | Generates a `.mobileconfig` profile and opens a one-shot enrollment session. Not idempotent — each call mints a fresh session token and writes a new profile file, and the device's first check-in spends the session. Additive: a new session supersedes nothing destructively; an unspent prior session is not deleted by a later call. Keep current. |
| bacchetta_mdm_send_push | F | F | T | F | Sends one APNs wake-up push so an enrolled iOS device checks in. No state on the device or server is deleted or overwritten; a repeat wake has no additional effect beyond waking again. Typed refusals (`push_not_ready`) fire before any send when credentials or a push certificate are absent. Keep current. |

- **openWorld F is correct for all 12:** bacchetta interacts only with its own inventory, its MDM state, and the inventoried devices' platform backends, never with an external or open set of entities.

## 4. Completions candidates

- **Verdict: none — plainly, with the evidence.**
- **Why:**
  - Completions attach to prompt arguments and resource-template variables.
  - Live probes of the installed server return `prompts: []` and `resourceTemplates: []`.
  - The single resource is a fixed URI (`ui://bacchetta/device-inventory`) with no template variables.
  - There is no argument surface a `completion/complete` handler could serve, so the `completions` capability stays undeclared (§2).
- **The near-miss worth recording:**
  - Nearly every tool's `device_id` argument is chosen from a server-held set (the inventory returned by `bacchetta_device_list`), which *looks* like a completions candidate.
  - But completions do not apply to tool arguments — only to prompt arguments and resource-template variables.
  - If bacchetta ever grows prompts (e.g. a "provision" prompt taking a device argument), that argument becomes the first real candidate, completing from the inventory.
  - Until then: nothing to build.
- **Cite:** [MCP — Completion](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/completion)
- **What you enter** (the exchange shape, for when a surface exists — bacchetta serves none today):

```json
→ { "method": "completion/complete",
    "params": {
      "ref": { "type": "ref/prompt", "name": "provision" },
      "argument": { "name": "device", "value": "pix" } } }

← { "result": { "completion": {
      "values": ["pixel-8"],
      "total": 1, "hasMore": false } } }
```

## 5. Structured-output candidates

- **The current state:**
  - No tool declares an `outputSchema`, and no tool returns `structuredContent`.
  - Verified live: `bacchetta_device_list` and `bacchetta_gate_check` calls return a single text block carrying a JSON string (`{"devices":[],"returned":0,"total":0}`; the gate verdict likewise), with no `structuredContent` key.
  - In source: `text_result` (`src/server.rs`) is the single result constructor — it serialises the handler's `Value` into one text block, for successes and errors alike.
- **The departure is deliberate, and this doc records it rather than papering over it:**
  - `src/catalog.rs` states the reason at the surface's birth: no `outputSchema` is published while backend results carry platform output whose shape is not yet stable — a schema that is not enforced is decoration.
  - That reason is sound for the backend-shaped tools. It does **not** cover the server-owned shapes below, whose fields are bacchetta's own contract (the gate's codes are explicitly "part of the tool contract", `src/gate.rs`).
- **Recommendation:** declare `outputSchema` and return `structuredContent` for the server-owned shapes first (candidates 1–3); leave the backend-shaped tools text until their shapes pin.
- **Cite:** [MCP — Tools (`outputSchema` / `structuredContent`)](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)

- **Candidate 1 — bacchetta_gate_check** (the verdict is a pure, server-owned contract; shape observed live and in `Decision::to_json`)
  - **What you enter:**

```json
"outputSchema": { "type": "object", "properties": { "action": { "type": "string" }, "decision": { "enum": ["allow", "deny"] }, "code": { "type": "string" }, "reason": { "type": "string" }, "approved_by": { "type": "string" }, "approval_verified": { "type": "boolean" } }, "required": ["action", "decision"] }
```

- **Candidate 2 — bacchetta_device_list** (the inventory envelope every caller and the board consume first; envelope observed live)
  - **What you enter:**

```json
"outputSchema": { "type": "object", "properties": { "devices": { "type": "array", "items": { "type": "object", "properties": { "id": { "type": "string" }, "label": { "type": "string" }, "platform": { "enum": ["android", "windows", "ios"] }, "transport": { "type": "string" }, "enrollment": { "type": "string" }, "capabilities": { "type": "array", "items": { "type": "string" } } } } }, "returned": { "type": "integer" }, "total": { "type": "integer" } }, "required": ["devices", "returned", "total"] }
```

- **Candidate 3 — bacchetta_device_get / bacchetta_device_register** (the device record is one server-owned shape, `DeviceRecord::to_json`, shared by the read and the register receipt)
  - **What you enter:**

```json
"outputSchema": { "type": "object", "properties": { "id": { "type": "string" }, "label": { "type": "string" }, "platform": { "enum": ["android", "windows", "ios"] }, "transport": { "type": "string" }, "enrollment": { "type": "string" }, "capabilities": { "type": "array", "items": { "type": "string" } } }, "required": ["id", "platform"] }
```

- **Candidate 4 — bacchetta_mdm_queue** (server-owned MDM state readback)
  - Lower urgency: the shape is server-owned, but its command-record fields are still moving with the MDM stage work — declare once they settle.
- **What stays text, deliberately:**
  - `bacchetta_device_diagnostics`, `bacchetta_package_list`, `bacchetta_package_install`, `bacchetta_package_update`, `bacchetta_device_reboot` — their payloads embed platform backend output (adb / winget / MDM responses) whose shape is the unstable one the catalog names; text stays until a stage exercise pins them.
  - `bacchetta_mdm_enrollment_profile` — its payload embeds the rendered `.mobileconfig` document itself; the interesting content is a document, not data fields.
  - **Error results, deliberately.** A refusal is a sentence with a code (`device_not_found`, `push_not_ready`, the gate's denial codes); the `isError` flag plus the code already carry the machine-readable part.

## 6. Gaps summary — the backlog this doc creates, ordered by value

- **1. No `instructions`.**
  - The highest-leverage gap: every client session currently meets bacchetta as a bare tool list, and this server's rules are the least guessable in the fleet — capability-before-approval, gate-check-first, denial codes as contract.
  - A caller that does not know the gate's order will attempt mutations blind and read denials as errors.
  - Fix: set the §1 string in `get_info`. One string, no surface change.
- **2. The installed surface is not reproducible from `main`.**
  - Installed 0.3.0 was generated from `8e238b5`, which lives only on `pax/bacchetta-apps-20261209`; `main` is 0.2.0 (`e8a9102`) with no `src/app.rs`.
  - A rebuild from `main` silently drops the extensions declaration, the board resource, and `bacchetta_device_list`'s `_meta.ui` link while the card and specs keep advertising them.
  - Related staleness in the same act's sweep: the `/opt` specs' `server.json` carries `packages[0].version` 0.2.0 against its own top-level `version` 0.3.0.
  - Fix: land the apps lineage on `main` (an Owner act) and regenerate the specs; this doc's branch is based on `main` and documents the live surface, so the doc survives the landing unchanged in substance.
- **3. `outputSchema` / `structuredContent` absent — sound for backend shapes, uncovered for server-owned ones.**
  - The catalog's stated reason (unstable platform output) covers five tools; it does not cover `bacchetta_gate_check`, `bacchetta_device_list`, or the device record, whose shapes are bacchetta's own stable contract.
  - Fix: declare and emit for candidates 1–3 in §5; leave the rest text until their shapes pin, per the catalog's own rule.
- **Everything else probed needs no work:**
  - The capability declarations (honest as returned)
  - All 12 tools' annotations — explicit, and each verified against dispatch behaviour, including the one destructive write already declared destructive
  - The absence of completions and prompts (proper empty lists live, not errors)
  - The gate itself: capability first, then approval, verified channel failing closed — the doc found no gap in the mechanism, only in its documentation to clients (gap 1)
