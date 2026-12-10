//! The MCP Apps surface (SEP-1865, `io.modelcontextprotocol/ui`).
//!
//! One read-only App: the device inventory board. The server
//! advertises the Apps extension in its capabilities, declares
//! the board as an ordinary `ui://` resource carrying the Apps
//! MIME type, and links it from `bacchetta_device_list` via the
//! tool's `_meta.ui.resourceUri`. The HTML is a single
//! self-contained file (no external origins — the resource's
//! `_meta.ui.csp` allows none) rendered at read time from a live
//! inventory snapshot; when a host's bridge answers, the page
//! can refresh itself by calling `bacchetta_device_list`
//! through the host.
//!
//! The snapshot's bound (the pilot's `live: false` equivalent):
//! a resource read never touches a platform backend. It carries
//! the `bacchetta_device_list` result, each device's declared
//! diagnostics / package-list capabilities (the state the
//! `bacchetta_device_diagnostics` and `bacchetta_package_list`
//! tools gate on), and a pure `bacchetta_gate_check` verdict per
//! device — all computed from the store, no device is dialled.
//!
//! Graceful degradation is structural, not a fallback path:
//! `bacchetta_device_list` keeps returning the complete
//! inventory as its ordinary text result whether or not the
//! client declared the extension. The App is an enhancement for
//! hosts that render it, never the only path to the data.

use rmcp::model::{MetaObject, Resource};
use serde_json::{Map, Value, json};

/// The Apps extension identifier (SEP-1865).
pub const UI_EXTENSION_ID: &str = "io.modelcontextprotocol/ui";

/// The one Apps resource this server serves.
pub const BOARD_URI: &str = "ui://bacchetta/device-inventory";

/// The Apps profile MIME type the board is served as.
pub const APP_MIME_TYPE: &str = "text/html;profile=mcp-app";

/// The settings object advertised for the extension: the MIME
/// types this server can serve as Apps.
pub fn extension_settings() -> Map<String, Value> {
    let mut settings = Map::new();
    settings.insert(
        "mimeTypes".to_string(),
        json!(["text/html;profile=mcp-app"]),
    );
    settings
}

/// The resource-level `_meta` for the board: the Apps `ui`
/// object. The page is fully self-contained, so the CSP allows
/// no external origins of any kind and no host permissions are
/// requested.
pub fn resource_ui_meta() -> MetaObject {
    let mut meta = MetaObject::new();
    meta.insert(
        "ui".to_string(),
        json!({
            "csp": {
                "connectDomains": [],
                "resourceDomains": [],
                "frameDomains": [],
                "baseUriDomains": [],
            },
            "permissions": {},
        }),
    );
    meta
}

/// The tool-level `_meta` linking a tool to its App resource.
pub fn tool_ui_meta() -> MetaObject {
    let mut meta = MetaObject::new();
    meta.insert("ui".to_string(), json!({"resourceUri": BOARD_URI}));
    meta
}

/// The board as a listable resource.
pub fn board_resource() -> Resource {
    let mut resource = Resource::new(BOARD_URI, "device-inventory");
    resource.title = Some("Device inventory board".to_string());
    resource.description = Some(
        "Bacchetta's household fleet rendered as an MCP App: every inventoried \
         device with its platform, enrolment, transport, declared capabilities, \
         and the gate's standing verdict. The same inventory is available as \
         ordinary text from the bacchetta_device_list tool."
            .to_string(),
    );
    resource.mime_type = Some(APP_MIME_TYPE.to_string());
    resource.meta = Some(resource_ui_meta());
    resource
}

/// Render the board HTML from a live inventory snapshot taken
/// at read time (see the module docs for the snapshot's bound).
pub fn render_board(snapshot: &Value) -> String {
    let payload = json!({
        "inventory": snapshot["inventory"].clone(),
        "devices": snapshot["devices"].clone(),
        "generated_by": "bacchetta device-inventory (MCP Apps)",
    });
    embed_payload(&payload)
}

/// Embed a JSON payload in the page. The payload rides in a
/// `application/json` script block; `<` is escaped so a device
/// label or reason string can never close the block early.
fn embed_payload(payload: &Value) -> String {
    let raw = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_string());
    let safe = raw.replace('<', "\\u003c");
    PAGE.replace("__BOARD_PAYLOAD__", &safe)
}

const PAGE: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Bacchetta — device inventory</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 1rem; color: #1a1a1a; }
  h1 { font-size: 1.15rem; margin: 0 0 .25rem; }
  .sub { color: #555; font-size: .85rem; margin-bottom: .75rem; }
  table { border-collapse: collapse; width: 100%; font-size: .85rem; }
  th, td { border-bottom: 1px solid #ddd; text-align: left; padding: .3rem .45rem; vertical-align: top; }
  .caps { color: #666; font-size: .78rem; }
  .gate-allow { color: #146c2e; }
  .gate-deny { color: #b3261e; }
  .empty { color: #555; font-size: .85rem; }
</style>
</head>
<body>
<h1>Device inventory</h1>
<div class="sub" id="sub">Loading inventory…</div>
<table>
  <thead><tr><th>Device</th><th>Platform</th><th>Enrolment</th><th>Transport</th><th>Capabilities</th><th>Gate (package_install, no approval)</th></tr></thead>
  <tbody id="devices"></tbody>
</table>
<div id="empty"></div>
<script type="application/json" id="board-data">__BOARD_PAYLOAD__</script>
<script>
"use strict";
function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
    return {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c];
  });
}
var gateById = {};
function render(payload) {
  var inventory = payload.inventory || {};
  var devices = inventory.devices || [];
  (payload.devices || []).forEach(function (d) {
    if (d && d.record) gateById[d.record.id] = d.gate || {};
  });
  document.getElementById("sub").textContent =
    (inventory.returned == null ? devices.length : inventory.returned) +
    " of " + (inventory.total == null ? devices.length : inventory.total) + " devices";
  var tbody = document.getElementById("devices");
  tbody.innerHTML = "";
  devices.forEach(function (d) {
    var gate = gateById[d.id] || {};
    var verdict = gate.decision || "";
    var tr = document.createElement("tr");
    tr.innerHTML =
      "<td>" + esc(d.label) + '<div class="caps">' + esc(d.id) + "</div></td>" +
      "<td>" + esc(d.platform) + "</td>" +
      "<td>" + esc(d.enrollment) + "</td>" +
      "<td>" + esc(d.transport) + "</td>" +
      '<td class="caps">' + esc((d.capabilities || []).join(", ")) + "</td>" +
      '<td class="gate-' + esc(verdict) + '">' + esc(verdict) +
        (gate.code ? '<div class="caps">' + esc(gate.code) + "</div>" : "") + "</td>";
    tbody.appendChild(tr);
  });
  document.getElementById("empty").innerHTML =
    devices.length ? "" : '<div class="empty">No devices inventoried.</div>';
}
var initial = JSON.parse(document.getElementById("board-data").textContent);
render(initial);
// MCP Apps bridge (SEP-1865): when a host renders this page, it
// answers ui/initialize over postMessage; the app may then ask
// the host to call bacchetta_device_list and push the fresh
// result back as ui/notifications/tool-result. If no host
// answers, the embedded snapshot above stands — degradation is
// the default.
(function () {
  if (window.parent === window) return;
  var nextId = 1;
  var pending = {};
  window.addEventListener("message", function (ev) {
    var msg = ev.data;
    if (!msg || msg.jsonrpc !== "2.0") return;
    if (msg.id != null && pending[msg.id]) {
      var done = pending[msg.id];
      delete pending[msg.id];
      done(msg.result);
    } else if (msg.method === "ui/notifications/tool-result") {
      var content = (msg.params && msg.params.content) || [];
      for (var i = 0; i < content.length; i++) {
        if (content[i].type === "text") {
          try {
            render({inventory: JSON.parse(content[i].text), devices: initial.devices});
          } catch (e) { /* keep the embedded snapshot */ }
        }
      }
    }
  });
  function send(method, params) {
    return new Promise(function (resolve) {
      var id = nextId++;
      pending[id] = resolve;
      window.parent.postMessage({jsonrpc: "2.0", id: id, method: method, params: params}, "*");
    });
  }
  send("ui/initialize", {
    protocolVersion: "2026-01-26",
    appInfo: {name: "bacchetta-device-inventory", version: "1"},
    appCapabilities: {}
  }).then(function () {
    return send("tools/call", {name: "bacchetta_device_list", arguments: {}});
  }).then(function (result) {
    var content = (result && result.content) || [];
    for (var i = 0; i < content.length; i++) {
      if (content[i].type === "text") {
        try {
          render({inventory: JSON.parse(content[i].text), devices: initial.devices});
        } catch (e) { /* keep the embedded snapshot */ }
      }
    }
  }).catch(function () { /* embedded snapshot stands */ });
})();
</script>
</body>
</html>
"##;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_cannot_close_the_script_block() {
        let payload = json!({"x": "</script><script>alert(1)</script>"});
        let page = embed_payload(&payload);
        // The only literal closing script tags are the template's own two.
        assert_eq!(page.matches("</script>").count(), 2);
        assert!(page.contains("\\u003c/script>"));
    }

    #[test]
    fn board_resource_carries_the_apps_shape() {
        let resource = board_resource();
        assert_eq!(resource.uri, BOARD_URI);
        assert_eq!(resource.mime_type.as_deref(), Some(APP_MIME_TYPE));
        let meta = resource.meta.expect("resource _meta");
        let ui = meta.get("ui").expect("ui object");
        assert_eq!(ui["csp"]["connectDomains"], json!([]));
        assert_eq!(ui["csp"]["resourceDomains"], json!([]));
        assert_eq!(ui["csp"]["frameDomains"], json!([]));
        assert_eq!(ui["csp"]["baseUriDomains"], json!([]));
        assert_eq!(ui["permissions"], json!({}));
    }

    #[test]
    fn extension_settings_name_the_apps_mime_type() {
        let settings = extension_settings();
        assert_eq!(settings["mimeTypes"], json!([APP_MIME_TYPE]));
    }

    #[test]
    fn board_renders_snapshot_devices() {
        let snapshot = json!({
            "inventory": {"total": 1, "returned": 1, "devices": [
                {"id": "dev-1", "label": "Kitchen Android", "platform": "android",
                 "transport": "serial-1", "enrollment": "not_applicable",
                 "capabilities": ["diagnostics", "package_list"]}
            ]},
            "devices": [
                {"record": {"id": "dev-1"}, "gate": {"decision": "deny", "code": "operator_approval_required"}}
            ],
        });
        let page = render_board(&snapshot);
        assert!(page.contains("\"label\":\"Kitchen Android\""));
        assert!(page.contains("id=\"board-data\""));
    }
}
