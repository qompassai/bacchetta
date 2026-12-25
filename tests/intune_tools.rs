//! The Intune-for-Apple module, exercised end to end through
//! the server's tool dispatch against the mock Graph transport
//! (the only transport this commission runs). Covers: reads,
//! the gate order (capability → approval → destructive
//! confirmation), dry-run request shapes, the beta refusal, and
//! the seamless-enrollment flow's two branches.

use std::path::PathBuf;

use rmcp::model::ContentBlock;
use serde_json::{Value, json};

use bacchetta::server::BacchettaServer;
use bacchetta::store::Store;

fn temp_home(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bacchetta-intune-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("home");
    dir
}

fn server(tag: &str) -> BacchettaServer {
    let home = temp_home(tag);
    let store = Store::load(home.join("inventory.json")).expect("store loads");
    BacchettaServer::new(store)
}

fn result_json(result: &rmcp::model::CallToolResult) -> Value {
    let ContentBlock::Text(text) = &result.content[0] else {
        panic!("expected text content");
    };
    serde_json::from_str(&text.text).expect("result text is JSON")
}

fn approval() -> Value {
    json!({"approved_by": "operator-test"})
}

#[tokio::test]
async fn status_and_device_reads_serve_the_fixtures() {
    let server = server("reads");
    let status = result_json(
        &server
            .call_tool("bacchetta_intune_status", &json!({}))
            .await,
    );
    assert_eq!(status["transport"], "mock");
    assert_eq!(status["configured"], false);

    let list = result_json(
        &server
            .call_tool("bacchetta_intune_device_list", &json!({}))
            .await,
    );
    assert_eq!(list["total"], 3);
    let supervised = result_json(
        &server
            .call_tool(
                "bacchetta_intune_device_list",
                &json!({"supervised_only": true}),
            )
            .await,
    );
    assert_eq!(supervised["total"], 1);
    assert_eq!(supervised["devices"][0]["id"], "md-supervised-001");
}

#[tokio::test]
async fn sync_without_approval_is_gate_denied_and_sends_nothing() {
    let server = server("gate");
    let out = result_json(
        &server
            .call_tool(
                "bacchetta_intune_sync",
                &json!({"device_id": "md-supervised-001"}),
            )
            .await,
    );
    assert_eq!(out["error"]["code"], "operator_approval_required");

    let ok = result_json(
        &server
            .call_tool(
                "bacchetta_intune_sync",
                &json!({"device_id": "md-supervised-001", "operator_approval": approval()}),
            )
            .await,
    );
    assert_eq!(ok["graph_status"], 204);
    assert_eq!(ok["gate"]["decision"], "allow");
}

#[tokio::test]
async fn locate_on_unsupervised_is_capability_denied_before_approval() {
    let server = server("capability");
    // Even with an approval attached, the structural refusal wins.
    let out = result_json(
        &server
            .call_tool(
                "bacchetta_intune_locate",
                &json!({"device_id": "md-unsupervised-002", "operator_approval": approval()}),
            )
            .await,
    );
    assert_eq!(out["error"]["code"], "capability_not_declared");
}

#[tokio::test]
async fn wipe_requires_the_serial_retype_confirmation() {
    let server = server("destructive");
    let base = json!({"device_id": "md-supervised-001", "operator_approval": approval()});
    let denied = result_json(&server.call_tool("bacchetta_intune_wipe", &base).await);
    assert_eq!(denied["error"]["code"], "destructive_confirmation_mismatch");

    let mut good = base.clone();
    good["destructive_confirmation"] = json!({"serial": "F2LX0001J1R0", "action": "intune_wipe"});
    let ok = result_json(&server.call_tool("bacchetta_intune_wipe", &good).await);
    assert_eq!(ok["graph_status"], 204);

    // Dry-run renders the exact request and sends nothing.
    let mut dry = good.clone();
    dry["dry_run"] = json!(true);
    let rendered = result_json(&server.call_tool("bacchetta_intune_wipe", &dry).await);
    assert_eq!(rendered["dry_run"], true);
    assert_eq!(
        rendered["request"]["path"],
        "/v1.0/deviceManagement/managedDevices/md-supervised-001/wipe"
    );
}

#[tokio::test]
async fn wipe_on_user_enrolled_device_is_withheld_by_construction() {
    let server = server("byod");
    let out = result_json(
        &server
            .call_tool(
                "bacchetta_intune_wipe",
                &json!({
                    "device_id": "md-user-003",
                    "operator_approval": approval(),
                    "destructive_confirmation": {"serial": "F9HN0003M8Q2", "action": "intune_wipe"},
                }),
            )
            .await,
    );
    assert_eq!(out["error"]["code"], "capability_not_declared");
}

#[tokio::test]
async fn lost_mode_enable_is_beta_gated() {
    let server = server("beta");
    let out = result_json(
        &server
            .call_tool(
                "bacchetta_intune_lost_mode",
                &json!({"device_id": "md-supervised-001", "mode": "enable", "operator_approval": approval()}),
            )
            .await,
    );
    assert_eq!(out["error"]["code"], "beta_surface_disabled");
    // Disable is v1.0 and works.
    let ok = result_json(
        &server
            .call_tool(
                "bacchetta_intune_lost_mode",
                &json!({"device_id": "md-supervised-001", "mode": "disable", "operator_approval": approval()}),
            )
            .await,
    );
    assert_eq!(ok["graph_status"], 204);
}

#[tokio::test]
async fn policy_save_enforces_the_type_allowlist() {
    let server = server("policy");
    let bad = result_json(
        &server
            .call_tool(
                "bacchetta_intune_policy_save",
                &json!({
                    "document": {"@odata.type": "#microsoft.graph.windows10GeneralConfiguration"},
                    "operator_approval": approval(),
                }),
            )
            .await,
    );
    assert_eq!(bad["error"]["code"], "policy_type_not_allowlisted");
    let good = result_json(
        &server
            .call_tool(
                "bacchetta_intune_policy_save",
                &json!({
                    "document": {"@odata.type": "#microsoft.graph.iosCompliancePolicy", "displayName": "Baseline"},
                    "operator_approval": approval(),
                    "dry_run": true,
                }),
            )
            .await,
    );
    assert_eq!(good["request"]["method"], "POST");
}

#[tokio::test]
async fn seamless_flow_zero_touch_and_pairing_branches() {
    let server = server("seamless");
    // Zero-touch: ABM-linked source skips Configurator entirely.
    let zt = result_json(
        &server
            .call_tool(
                "bacchetta_intune_flow_run",
                &json!({
                    "flow_id": "seamless-enrollment",
                    "device_id": "md-supervised-001",
                    "serial": "F2LX0001J1R0",
                    "staged": {"source": "abm_reseller"},
                    "operator_approval": approval(),
                }),
            )
            .await,
    );
    assert_eq!(zt["status"], "completed");
    assert_eq!(zt["zero_touch"], true);

    // Retail source: the pairing moment must be confirmed.
    let unconfirmed = result_json(
        &server
            .call_tool(
                "bacchetta_intune_flow_run",
                &json!({
                    "flow_id": "seamless-enrollment",
                    "device_id": "md-supervised-001",
                    "serial": "F2LX0001J1R0",
                    "staged": {"source": "retail"},
                    "operator_approval": approval(),
                }),
            )
            .await,
    );
    assert_eq!(unconfirmed["error"]["code"], "operator_step_unconfirmed");
    let confirmed = result_json(
        &server
            .call_tool(
                "bacchetta_intune_flow_run",
                &json!({
                    "flow_id": "seamless-enrollment",
                    "device_id": "md-supervised-001",
                    "serial": "F2LX0001J1R0",
                    "staged": {"source": "retail"},
                    "operator_confirmations": ["pairing_moment"],
                    "operator_approval": approval(),
                }),
            )
            .await,
    );
    assert_eq!(confirmed["status"], "completed");
    assert_eq!(confirmed["zero_touch"], false);
}

#[tokio::test]
async fn destructive_flow_requires_serial_confirmation() {
    let server = server("flowdestructive");
    let out = result_json(
        &server
            .call_tool(
                "bacchetta_intune_flow_run",
                &json!({
                    "flow_id": "configurator-setup-assistant",
                    "device_id": "md-supervised-001",
                    "serial": "F2LX0001J1R0",
                    "operator_approval": approval(),
                }),
            )
            .await,
    );
    assert_eq!(out["error"]["code"], "destructive_confirmation_mismatch");
    // With the confirmation, the run proceeds until the Mac
    // step, which refuses honestly: no endpoint is configured.
    let confirmed = result_json(
        &server
            .call_tool(
                "bacchetta_intune_flow_run",
                &json!({
                    "flow_id": "configurator-setup-assistant",
                    "device_id": "md-supervised-001",
                    "serial": "F2LX0001J1R0",
                    "destructive_confirmation": {"serial": "F2LX0001J1R0", "action": "configurator-setup-assistant"},
                    "operator_approval": approval(),
                }),
            )
            .await,
    );
    assert_eq!(confirmed["error"]["code"], "mac_endpoint_not_configured");
}

#[tokio::test]
async fn device_get_resolves_a_serial_substring() {
    let server = server("resolve");
    let got = result_json(
        &server
            .call_tool(
                "bacchetta_intune_device_get",
                &json!({"device_id": "F2LX0001"}),
            )
            .await,
    );
    assert_eq!(got["id"], "md-supervised-001");
    let missing = result_json(
        &server
            .call_tool(
                "bacchetta_intune_device_get",
                &json!({"device_id": "ZZZ-NOPE"}),
            )
            .await,
    );
    assert_eq!(missing["error"]["code"], "device_not_found");
}

#[tokio::test]
async fn denied_dry_run_renders_request_and_verdict() {
    let server = server("drydeny");
    // No approval at all: the gate denies, and the dry-run
    // still renders the exact request plus that verdict.
    let out = result_json(
        &server
            .call_tool(
                "bacchetta_intune_wipe",
                &json!({"device_id": "md-supervised-001", "dry_run": true}),
            )
            .await,
    );
    assert_eq!(out["dry_run"], true);
    assert_eq!(out["verdict"]["decision"], "deny");
    assert_eq!(out["verdict"]["code"], "operator_approval_required");
    assert_eq!(out["request"]["method"], "POST");
    assert!(
        out["request"]["path"]
            .as_str()
            .expect("path")
            .ends_with("/wipe")
    );
}
