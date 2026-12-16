# bacchetta-curriculum

A read-only MCP server over the bacchetta curriculum's own
artefacts — the living documents the curriculum's workflows run
on. It exists because the fleet census found no estate server
that reads them: bloch is fleet memory, gunsmith is the tool
registry, bacchetta is device provisioning. This crate is the
curriculum-artefact reader. Design context:
`docs/curriculum/TOOLING.md` and `docs/curriculum/mcp-design/`.

## Tools (all read-only)

| Tool | Answers |
|---|---|
| `curriculum_obligations` | Audit-calendar rows with due dates (stated, or computed from last completed + cadence) and state: overdue / due_soon / scheduled / undated |
| `curriculum_risks` | Risk-register counts by level and status, plus rows, filterable by minimum risk level and status |
| `curriculum_evidence` | Per-obligation evidence completeness: charter/scope, report, remediation tracker, closure memo — present or missing |
| `curriculum_tasks` | Task-pack checkbox progress per module and overall |

## Artefact root

Resolved in order: `--root <dir>`, `$BACCHETTA_CURRICULUM_ROOT`,
`./curriculum-artefacts`. The root holds instances built from
`docs/curriculum/templates/`:

```text
<root>/
  audit-calendar.md
  risk-register.md
  evidence/<obligation>/…
  tasks/*.md
```

The server refuses to start if the root is not a directory:
serving an empty root would answer every question with a
plausible-looking zero.

## Protocol

Modern era only (2026-07-28), per the fleet contract: a small
line-framing guard (`src/guard.rs`) refuses legacy `initialize`
with the typed `-32022` error, drops notifications unexecuted,
and forwards only `server/discover`, `tools/list`, and
`tools/call` to the rmcp SDK. The guard is deliberately compact;
its one simplification against the fleet's fullest guards is
named in its module docs.

## Build & test

```sh
cargo test -p bacchetta-curriculum
cargo build -p bacchetta-curriculum --release
```
