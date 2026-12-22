#!/usr/bin/env python3
"""Live probe of the bacchetta binary: modern-era discover, tools/list,
the legacy-initialize refusal, the gate's behaviour end to end, the
curriculum artefact tools over a fixture built from the repo's
own templates and task packs, the registry group end to end
(define, gated enroll, snapshot, issue, return, alerts), and the
workflow group end to end (templates, gated start, refused skip,
walk to completion, runs read-back).
Fleet probe shape: every request carries params._meta with the
2026-07-28 protocol version."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

BIN = os.environ.get(
    "BACCHETTA_BIN", "/home/phaedrus/.GH/Qompass/bacchetta/target/debug/bacchetta"
)
META = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientCapabilities": {},
}

checks = []


def check(name, ok, detail=""):
    checks.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")


def build_curriculum_fixture():
    """A curriculum artefact root built from the repo's own
    templates + task packs, plus one partial evidence directory
    (report + remediation tracker present; charter and closure
    memo missing)."""
    repo = Path(__file__).resolve().parent.parent
    docs = repo / "docs" / "curriculum"
    fixture = Path(tempfile.mkdtemp(prefix="bacchetta-curriculum-fixture-"))
    shutil.copy(docs / "templates" / "audit-calendar.md", fixture)
    shutil.copy(docs / "templates" / "risk-register.md", fixture)
    tasks_dir = fixture / "tasks"
    tasks_dir.mkdir()
    for pack in sorted((docs / "tasks").glob("*.md")):
        shutil.copy(pack, tasks_dir)
    pen = fixture / "evidence" / "pen-test-quarterly"
    pen.mkdir(parents=True)
    (pen / "report.md").write_text("# Pen test report\n")
    (pen / "remediation-tracker.md").write_text("# Remediation tracker\n")
    return str(fixture)


def main():
    home = tempfile.mkdtemp(prefix="bacchetta-probe-")
    fixture = build_curriculum_fixture()
    proc = subprocess.Popen(
        [BIN],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin", "BACCHETTA_HOME": home,
             "BACCHETTA_CURRICULUM_ROOT": fixture},
        text=True,
    )
    responses = {}

    def send(obj):
        proc.stdin.write(json.dumps(obj) + "\n")
        proc.stdin.flush()

    def read_until(want_ids, limit=40):
        for _ in range(limit):
            line = proc.stdout.readline()
            if not line:
                break
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            if "id" in msg:
                responses[msg["id"]] = msg
            if want_ids <= set(responses):
                return

    # 1. server/discover
    send({"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {"_meta": META}})
    # 2. tools/list
    send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {"_meta": META}})
    # 3. legacy initialize -> guard refusal -32022
    send({"jsonrpc": "2.0", "id": 3, "method": "initialize",
          "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "probe", "version": "0"}}})
    read_until({1, 2, 3})

    r1 = responses.get(1, {})
    result = r1.get("result", {})
    check("server/discover answers", bool(result), json.dumps(r1)[:160])
    check("discover era is 2026-07-28",
          result.get("supportedVersions") == ["2026-07-28"],
          str(result.get("supportedVersions")))
    server_info = result.get("_meta", {}).get("io.modelcontextprotocol/serverInfo", {})
    check("discover serverInfo is bacchetta 0.4.0",
          server_info.get("name") == "bacchetta" and server_info.get("version") == "0.4.0",
          json.dumps(server_info))

    tools = responses.get(2, {}).get("result", {}).get("tools", [])
    check("tools/list returns 32 tools", len(tools) == 32, f"got {len(tools)}")
    names = {t.get("name") for t in tools}
    check("mdm group present",
          {"bacchetta_mdm_enrollment_profile", "bacchetta_mdm_queue", "bacchetta_mdm_send_push"} <= names,
          str(sorted(n for n in names if "mdm" in n)))
    check("curriculum group present",
          {"bacchetta_curriculum_obligations", "bacchetta_curriculum_risks",
           "bacchetta_curriculum_evidence", "bacchetta_curriculum_tasks"} <= names,
          str(sorted(n for n in names if "curriculum" in n)))
    check("registry group present",
          {"bacchetta_registry_assets", "bacchetta_registry_asset",
           "bacchetta_registry_alerts", "bacchetta_registry_define",
           "bacchetta_registry_enroll", "bacchetta_registry_issue",
           "bacchetta_registry_return", "bacchetta_registry_transfer",
           "bacchetta_registry_lifecycle"} <= names,
          str(sorted(n for n in names if "registry" in n)))
    check("workflow group present",
          {"bacchetta_workflow_templates", "bacchetta_workflow_template",
           "bacchetta_workflow_runs", "bacchetta_workflow_run",
           "bacchetta_workflow_start", "bacchetta_workflow_step",
           "bacchetta_workflow_abandon"} <= names,
          str(sorted(n for n in names if "workflow" in n)))
    check("every tool annotated",
          all(t.get("annotations", {}).get("readOnlyHint") is not None for t in tools))
    check("every inputSchema has properties",
          all("properties" in t.get("inputSchema", {}) for t in tools))
    payload = json.dumps(tools, separators=(",", ":"))
    check("tools/list payload within 6000-token budget",
          len(payload) // 4 <= 6000, f"~{len(payload) // 4} tokens")

    r3 = responses.get(3, {})
    check("legacy initialize refused with -32022",
          r3.get("error", {}).get("code") == -32022,
          json.dumps(r3)[:160])

    # NOTE: requests are sent and awaited one at a time from here.
    # The server executes calls concurrently, so pipelining
    # dependent calls (list before/after a register) races.
    # 4. device list on the empty inventory
    send({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
          "params": {"name": "bacchetta_device_list", "arguments": {}, "_meta": META}})
    read_until({4})
    # 5. gate check without approval and without device
    send({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
          "params": {"name": "bacchetta_gate_check", "arguments": {"action": "package_install"}, "_meta": META}})
    read_until({5})
    # 6. register an android device WITH approval
    send({"jsonrpc": "2.0", "id": 6, "method": "tools/call",
          "params": {"name": "bacchetta_device_register",
                     "arguments": {"id": "flip7", "label": "Z Flip 7", "platform": "android",
                                   "transport": "100.100.21.122:5555",
                                   "operator_approval": {"approved_by": "probe"}},
                     "_meta": META}})
    read_until({6})

    def tool_body(resp_id):
        msg = responses.get(resp_id, {})
        content = msg.get("result", {}).get("content", [])
        if not content:
            return {}, msg.get("result", {}).get("isError", False)
        return json.loads(content[0]["text"]), msg.get("result", {}).get("isError", False)

    body, is_err = tool_body(4)
    check("device_list on empty inventory: total 0", body.get("total") == 0 and not is_err, json.dumps(body)[:120])
    body, _ = tool_body(5)
    check("gate_check without device denies device_required",
          body.get("decision") == "deny" and body.get("code") == "device_required", json.dumps(body)[:160])
    body, is_err = tool_body(6)
    check("register with approval succeeds", not is_err and body.get("id") == "flip7", json.dumps(body)[:160])

    # 7. install WITHOUT approval on the registered device -> gate denial, no backend
    send({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
          "params": {"name": "bacchetta_package_install",
                     "arguments": {"device_id": "flip7", "package": "x.apk"}, "_meta": META}})
    read_until({7})
    # 8. list again -> total 1
    send({"jsonrpc": "2.0", "id": 8, "method": "tools/call",
          "params": {"name": "bacchetta_device_list", "arguments": {}, "_meta": META}})
    read_until({8})
    body, is_err = tool_body(7)
    check("install without approval denied by gate",
          is_err and body.get("error", {}).get("code") == "operator_approval_required",
          json.dumps(body)[:160])
    body, _ = tool_body(8)
    check("device_list after register: total 1", body.get("total") == 1, json.dumps(body)[:120])

    # 9. register an iOS device (unenrolled by default)
    send({"jsonrpc": "2.0", "id": 9, "method": "tools/call",
          "params": {"name": "bacchetta_device_register",
                     "arguments": {"id": "probe-iphone", "label": "Probe iPhone", "platform": "ios",
                                   "transport": "UDID-PROBE",
                                   "operator_approval": {"approved_by": "probe"}},
                     "_meta": META}})
    read_until({9})
    # 10. enrollment profile WITHOUT approval -> gate denial
    send({"jsonrpc": "2.0", "id": 10, "method": "tools/call",
          "params": {"name": "bacchetta_mdm_enrollment_profile",
                     "arguments": {"device_id": "probe-iphone", "enrollment": "enrolled_supervised"},
                     "_meta": META}})
    read_until({10})
    # 11. enrollment profile WITH approval -> session + profile
    send({"jsonrpc": "2.0", "id": 11, "method": "tools/call",
          "params": {"name": "bacchetta_mdm_enrollment_profile",
                     "arguments": {"device_id": "probe-iphone", "enrollment": "enrolled_supervised",
                                   "operator_approval": {"approved_by": "probe"}},
                     "_meta": META}})
    read_until({11})
    # 12. mdm queue readback (the session exists; no commands yet)
    send({"jsonrpc": "2.0", "id": 12, "method": "tools/call",
          "params": {"name": "bacchetta_mdm_queue", "arguments": {}, "_meta": META}})
    read_until({12})
    # 13. gate_check push_wake on the unenrolled device -> capability denial
    send({"jsonrpc": "2.0", "id": 13, "method": "tools/call",
          "params": {"name": "bacchetta_gate_check",
                     "arguments": {"action": "push_wake", "device_id": "probe-iphone",
                                   "operator_approval": {"approved_by": "probe"}},
                     "_meta": META}})
    read_until({13})
    body, is_err = tool_body(9)
    check("register ios succeeds as unenrolled",
          not is_err and body.get("enrollment") == "unenrolled", json.dumps(body)[:120])
    body, is_err = tool_body(10)
    check("enrollment profile without approval denied",
          is_err and body.get("error", {}).get("code") == "operator_approval_required",
          json.dumps(body)[:160])
    body, is_err = tool_body(11)
    check("enrollment profile with approval opens a session",
          not is_err and bool(body.get("session_token"))
          and "com.apple.mdm" in body.get("profile", ""),
          json.dumps(body)[:160])
    body, is_err = tool_body(12)
    check("mdm_queue reads back empty commands",
          not is_err and body.get("commands") == [] and body.get("devices") == [],
          json.dumps(body)[:120])
    body, _ = tool_body(13)
    check("gate_check push_wake on unenrolled denies capability",
          body.get("decision") == "deny" and body.get("code") == "capability_not_declared",
          json.dumps(body)[:160])

    # 14-18. the curriculum artefact tools over the fixture root
    for call_id, tool, arguments in [
        (14, "bacchetta_curriculum_obligations", {}),
        (15, "bacchetta_curriculum_risks", {}),
        (16, "bacchetta_curriculum_risks", {"min_risk": "High"}),
        (17, "bacchetta_curriculum_evidence", {}),
        (18, "bacchetta_curriculum_tasks", {}),
    ]:
        send({"jsonrpc": "2.0", "id": call_id, "method": "tools/call",
              "params": {"name": tool, "arguments": arguments, "_meta": META}})
        read_until({call_id})
    body, is_err = tool_body(14)
    check("curriculum obligations reads the template calendar (8 rows)",
          not is_err and len(body.get("obligations", [])) == 8,
          json.dumps(body)[:160])
    body, is_err = tool_body(15)
    check("curriculum risks counts the example row as High",
          not is_err and body.get("counts", {}).get("by_risk", {}).get("High") == 1
          and len(body.get("rows", [])) == 1,
          json.dumps(body)[:160])
    body, is_err = tool_body(16)
    rows = body.get("rows", [])
    check("curriculum risks High filter returns R-01",
          not is_err and len(rows) == 1 and rows[0].get("id") == "R-01",
          json.dumps(body)[:160])
    body, is_err = tool_body(17)
    check("curriculum evidence: pen-test 2 present / 2 missing",
          not is_err and body.get("counts") == {"complete": 0, "total": 1}
          and len(body.get("obligations", [{}])[0].get("present", [])) == 2
          and len(body.get("obligations", [{}])[0].get("missing", [])) == 2,
          json.dumps(body)[:160])
    body, is_err = tool_body(18)
    check("curriculum tasks: 10 packs / 72 items",
          not is_err and len(body.get("packs", [])) == 10
          and body.get("totals", {}).get("total") == 72,
          json.dumps(body)[:160])

    # 19-25. the registry group end to end: define, gated
    # enroll, snapshot, issue, return, alerts.
    approval = {"operator_approval": {"approved_by": "probe"}}
    registry_calls = [
        (19, "bacchetta_registry_define",
         {"kind": "category",
          "definition": {"id": "laptop", "name": "Laptops",
                         "fields": [{"name": "serial", "kind": "text", "required": True}]},
          **approval}),
        (20, "bacchetta_registry_enroll",
         {"key": "TAG-PROBE", "key_kind": "asset_tag", "label": "Probe laptop"}),
        (21, "bacchetta_registry_enroll",
         {"key": "TAG-PROBE", "key_kind": "asset_tag", "label": "Probe laptop",
          **approval}),
        (22, "bacchetta_registry_lifecycle",
         {"key": "TAG-PROBE", "transition": "snapshot", **approval}),
        (23, "bacchetta_registry_issue",
         {"asset_key": "TAG-PROBE", "holder_kind": "person", "holder_id": "probe",
          "expected_return": "2027-01-01", **approval}),
        (24, "bacchetta_registry_return",
         {"asset_key": "TAG-PROBE", **approval}),
        (25, "bacchetta_registry_alerts", {}),
    ]
    for call_id, tool, arguments in registry_calls:
        send({"jsonrpc": "2.0", "id": call_id, "method": "tools/call",
              "params": {"name": tool, "arguments": arguments, "_meta": META}})
        read_until({call_id})
    body, is_err = tool_body(19)
    check("registry define category succeeds",
          not is_err and body.get("id") == "laptop", json.dumps(body)[:160])
    body, is_err = tool_body(20)
    check("registry enroll without approval denied by gate",
          is_err and body.get("error", {}).get("code") == "operator_approval_required",
          json.dumps(body)[:160])
    body, is_err = tool_body(21)
    check("registry enroll with approval succeeds as enrolled",
          not is_err and body.get("status") == "enrolled", json.dumps(body)[:160])
    body, is_err = tool_body(22)
    check("registry snapshot moves enrolled to ready",
          not is_err and body.get("status") == "ready", json.dumps(body)[:160])
    body, is_err = tool_body(23)
    check("registry issue records custody",
          not is_err and body.get("status") == "issued"
          and body.get("custody", {}).get("holder") == {"kind": "person", "id": "probe"},
          json.dumps(body)[:160])
    body, is_err = tool_body(24)
    check("registry return restores ready",
          not is_err and body.get("status") == "ready"
          and body.get("custody") is None,
          json.dumps(body)[:160])
    body, is_err = tool_body(25)
    check("registry alerts answers with a list",
          not is_err and isinstance(body.get("alerts"), list),
          json.dumps(body)[:160])

    # 26-31. the workflow group end to end: templates, a gated
    # start, a refused skip of a tool-discharged step, a walk
    # to completion, and the runs read-back.
    workflow_calls = [
        (26, "bacchetta_workflow_templates", {}),
        (27, "bacchetta_workflow_start",
         {"template_id": "iphone_enrollment", "subject": "probe batch"}),
        (28, "bacchetta_workflow_start",
         {"template_id": "iphone_enrollment", "subject": "probe batch",
          **approval}),
    ]
    for call_id, tool, arguments in workflow_calls:
        send({"jsonrpc": "2.0", "id": call_id, "method": "tools/call",
              "params": {"name": tool, "arguments": arguments, "_meta": META}})
        read_until({call_id})
    body, is_err = tool_body(26)
    check("workflow templates lists the eleven procedures",
          not is_err and body.get("total") == 11,
          json.dumps(body)[:160])
    body, is_err = tool_body(27)
    check("workflow start without approval denied by gate",
          is_err and body.get("error", {}).get("code") == "operator_approval_required",
          json.dumps(body)[:160])
    body, is_err = tool_body(28)
    check("workflow start with approval opens a run",
          not is_err and body.get("status") == "in_progress"
          and body.get("steps_total") == 4,
          json.dumps(body)[:160])
    run_id = body.get("id", "")
    send({"jsonrpc": "2.0", "id": 29, "method": "tools/call",
          "params": {"name": "bacchetta_workflow_step",
                     "arguments": {"run_id": run_id, "step_id": "verify_checked_in",
                                   "decision": "skipped", "evidence": "looked fine",
                                   **approval},
                     "_meta": META}})
    read_until({29})
    body, is_err = tool_body(29)
    check("tool-discharged step cannot be skipped",
          is_err and body.get("error", {}).get("code") == "workflow_step_not_skippable",
          json.dumps(body)[:160])
    last = {}
    for n, step_id in enumerate(
            ["build_device_csv", "upload_devices", "configurator_run",
             "verify_checked_in"]):
        call_id = 30 + n
        send({"jsonrpc": "2.0", "id": call_id, "method": "tools/call",
              "params": {"name": "bacchetta_workflow_step",
                         "arguments": {"run_id": run_id, "step_id": step_id,
                                       "decision": "completed",
                                       "evidence": "done, per record",
                                       **approval},
                         "_meta": META}})
        read_until({call_id})
        last, is_err = tool_body(call_id)
        if is_err:
            break
    check("workflow walk closes the run as completed",
          not is_err and last.get("status") == "completed"
          and last.get("steps_decided") == 4,
          json.dumps(last)[:160])
    send({"jsonrpc": "2.0", "id": 34, "method": "tools/call",
          "params": {"name": "bacchetta_workflow_runs",
                     "arguments": {"status": "completed"}, "_meta": META}})
    read_until({34})
    body, is_err = tool_body(34)
    check("workflow runs reads back the completed run",
          not is_err and body.get("total") == 1
          and body.get("runs", [{}])[0].get("id") == run_id,
          json.dumps(body)[:160])

    proc.stdin.close()
    try:
        proc.wait(timeout=10)
        check("server exits cleanly on stdin EOF", proc.returncode == 0, f"rc={proc.returncode}")
    except subprocess.TimeoutExpired:
        check("server exits cleanly on stdin EOF", False, "still running 10s after EOF")
        proc.kill()

    # 19. a non-directory curriculum root: the server still starts
    # (the device surface is unaffected) and the curriculum tools
    # refuse in-band with the typed error — never zeroes.
    home2 = tempfile.mkdtemp(prefix="bacchetta-probe-noroot-")
    proc2 = subprocess.Popen(
        [BIN],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin", "BACCHETTA_HOME": home2,
             "BACCHETTA_CURRICULUM_ROOT": "/definitely/not/a/directory"},
        text=True,
    )
    proc2.stdin.write(json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
         "params": {"name": "bacchetta_curriculum_obligations",
                    "arguments": {}, "_meta": META}}) + "\n")
    proc2.stdin.flush()
    refusal = {}
    for _ in range(40):
        line = proc2.stdout.readline()
        if not line:
            break
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if msg.get("id") == 1:
            refusal = msg
            break
    content = refusal.get("result", {}).get("content", [])
    refusal_body = json.loads(content[0]["text"]) if content else {}
    check("curriculum tools refuse a non-directory root in-band",
          refusal.get("result", {}).get("isError") is True
          and refusal_body.get("error", {}).get("code") == "curriculum_root_unavailable",
          json.dumps(refusal)[:160])
    proc2.stdin.close()
    try:
        proc2.wait(timeout=10)
        check("no-root session also exits cleanly", proc2.returncode == 0,
              f"rc={proc2.returncode}")
    except subprocess.TimeoutExpired:
        check("no-root session also exits cleanly", False, "still running 10s after EOF")
        proc2.kill()

    failed = [c for c in checks if not c[1]]
    print(f"\n{len(checks) - len(failed)}/{len(checks)} probe checks passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
