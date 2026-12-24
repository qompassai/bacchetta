//! Rung 2 fixture suite: the gated USB verbs end to end —
//! identity creation, pairing, prepare, silent profile
//! install through a real escalation, removal, erase — plus
//! the rung's controls:
//!
//! - F2 structural: every Rung 2 mutation tool, called
//!   without approval, denies before the backend is touched
//!   (the simulated device's state must not move).
//! - Wrong keybag: escalation with an identity the device's
//!   cloud configuration did not register fails closed.
//! - F3 scan: no result body in the whole flow carries key
//!   material.
//! - Verified channel: with an approval key in the home, a
//!   presented approval denies and a minted token allows.

mod common;

use std::path::PathBuf;
use std::sync::Arc;

use serde_json::{Value, json};

use bacchetta::approval::ApprovalKey;
use bacchetta::capability::{DeviceRecord, Enrollment, Platform};
use bacchetta::server::BacchettaServer;
use bacchetta::store::Store;
use bacchetta::usb::UsbLockdownBackend;
use bacchetta::usb::supervision::SupervisionStore;
use bacchetta::usb::transport::MuxFactory;

use common::{SIM_UDID, SimDevice, SimMuxFactory, SimWorld};

const DEVICE_ID: &str = "bench-iphone";
const ORG: &str = "Qompass Bench Org";

fn temp_home(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("bacchetta-usb-rung2-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("home");
    dir
}

fn bench_device() -> DeviceRecord {
    DeviceRecord {
        id: DEVICE_ID.to_string(),
        label: "Bench iPhone".to_string(),
        platform: Platform::Ios,
        transport: SIM_UDID.to_string(),
        enrollment: Enrollment::Unenrolled,
        usb: None,
    }
}

struct Rig {
    home: PathBuf,
    world: Arc<SimWorld>,
    backend: Arc<UsbLockdownBackend>,
    server: BacchettaServer,
}

fn rig(tag: &str) -> Rig {
    let home = temp_home(tag);
    let world = SimWorld::new(vec![SimDevice::fixture()]);
    let factory: Arc<dyn MuxFactory> = Arc::new(SimMuxFactory {
        world: world.clone(),
    });
    let backend = Arc::new(UsbLockdownBackend::with_factory(&home, factory));
    let mut store = Store::load(home.join("inventory.json")).expect("store");
    store.register(bench_device()).expect("register");
    let server = BacchettaServer::with_usb_backend(
        store,
        bacchetta::curriculum::ArtefactRoot::resolve(None),
        UsbLockdownBackend::with_factory(
            &home,
            Arc::new(SimMuxFactory {
                world: world.clone(),
            }) as Arc<dyn MuxFactory>,
        ),
    );
    Rig {
        home,
        world,
        backend,
        server,
    }
}

async fn call(server: &BacchettaServer, name: &str, args: &Value) -> (bool, Value) {
    let result = server.call_tool(name, args).await;
    let wire = serde_json::to_value(&result).expect("result serializes");
    let text = wire["content"][0]["text"]
        .as_str()
        .expect("text content block")
        .to_string();
    let is_error = result.is_error.unwrap_or(false);
    (is_error, serde_json::from_str(&text).expect("result JSON"))
}

fn approved(args: &Value) -> Value {
    let mut args = args.clone();
    args["operator_approval"] = json!({"approved_by": "operator"});
    args
}

fn with_sim<R>(rig: &Rig, f: impl FnOnce(&SimDevice) -> R) -> R {
    let arc = rig.world.device(SIM_UDID).expect("device");
    let guard = arc.lock().expect("lock");
    f(&guard)
}

#[tokio::test]
async fn unapproved_mutations_never_touch_the_backend() {
    let rig = rig("f2");
    // Pair first through the backend directly, so the device
    // state declares the bench capabilities and only the
    // approval stands between the calls and the backend.
    rig.backend.pair(SIM_UDID).await.expect("pair");
    let calls: Vec<(&str, Value)> = vec![
        ("bacchetta_usb_pair", json!({"device_id": DEVICE_ID})),
        (
            "bacchetta_supervision_identity_create",
            json!({"org_name": ORG}),
        ),
        (
            "bacchetta_usb_prepare",
            json!({"device_id": DEVICE_ID, "org_name": ORG}),
        ),
        (
            "bacchetta_usb_install_profile",
            json!({"device_id": DEVICE_ID, "profile_path": "/nonexistent.mobileconfig"}),
        ),
        (
            "bacchetta_usb_remove_profile",
            json!({"device_id": DEVICE_ID, "identifier": "com.example.x"}),
        ),
        ("bacchetta_usb_erase", json!({"device_id": DEVICE_ID})),
    ];
    for (name, args) in calls {
        let (is_error, body) = call(&rig.server, name, &args).await;
        assert!(is_error, "{name} without approval must error: {body}");
        assert_eq!(
            body["error"]["code"], "operator_approval_required",
            "{name} denial must be the approval gate: {body}"
        );
    }
    with_sim(&rig, |d| {
        assert!(d.cloud_config.is_none(), "prepare must not have run");
        assert!(d.profiles.is_empty(), "no profile may be installed");
        assert_eq!(d.erase_count, 0, "erase must not have run");
    });
    assert!(
        !rig.home.join("usb/supervision-identities").exists(),
        "no identity may be minted"
    );
}

#[tokio::test]
async fn the_full_bench_flow() {
    let rig = rig("flow");
    let mut outputs = Vec::new();

    // 1. Create the supervision identity.
    let (err, body) = call(
        &rig.server,
        "bacchetta_supervision_identity_create",
        &approved(&json!({"org_name": ORG})),
    )
    .await;
    assert!(!err, "{body}");
    outputs.push(body.to_string());
    let fingerprint = body["identity"]["certificate_fingerprint"]
        .as_str()
        .expect("fingerprint")
        .to_string();

    // 2. The identities read lists it.
    let (err, body) = call(&rig.server, "bacchetta_supervision_identities", &json!({})).await;
    assert!(!err);
    assert_eq!(body["total"], 1);
    assert_eq!(body["identities"][0]["org_name"], ORG);
    outputs.push(body.to_string());

    // 3. Pair through the gate.
    let (err, body) = call(
        &rig.server,
        "bacchetta_usb_pair",
        &approved(&json!({"device_id": DEVICE_ID})),
    )
    .await;
    assert!(!err, "{body}");
    assert_eq!(body["paired"], true);
    assert!(body["acceptance"]["plan_hash"].is_string());
    outputs.push(body.to_string());

    // 4. Prepare: the device is in its Setup window.
    let (err, body) = call(
        &rig.server,
        "bacchetta_usb_prepare",
        &approved(&json!({"device_id": DEVICE_ID, "org_name": ORG})),
    )
    .await;
    assert!(!err, "{body}");
    assert_eq!(body["prepared"], true);
    outputs.push(body.to_string());
    with_sim(&rig, |d| {
        let cc = d.cloud_config.as_ref().expect("cloud config applied");
        assert_eq!(cc["IsSupervised"], true);
        assert_eq!(cc["OrganizationName"], ORG);
    });

    // 5. State now reads supervised, fingerprinted to the org.
    let view = rig.backend.device_state(SIM_UDID).await.expect("state");
    assert!(view.state.supervised);
    assert!(!view.state.in_setup_assistant);
    assert_eq!(
        view.state.supervision_org_fingerprint.as_deref(),
        Some(fingerprint.as_str())
    );

    // 6. A second prepare denies at the capability gate: the
    // Setup window has closed.
    let (err, body) = call(
        &rig.server,
        "bacchetta_usb_prepare",
        &approved(&json!({"device_id": DEVICE_ID, "org_name": ORG})),
    )
    .await;
    assert!(err);
    assert_eq!(body["error"]["code"], "capability_not_declared");

    // 7. Install a profile: silent, through a real escalation.
    let profile_path = rig.home.join("bench.mobileconfig");
    let profile = bacchetta::plist::to_string(&json!({
        "PayloadType": "Configuration",
        "PayloadIdentifier": "com.example.bench",
        "PayloadUUID": "11111111-2222-3333-4444-555555555555",
        "PayloadVersion": 1,
        "PayloadDisplayName": "Bench",
    }))
    .expect("profile plist");
    std::fs::write(&profile_path, profile).expect("write profile");
    let (err, body) = call(
        &rig.server,
        "bacchetta_usb_install_profile",
        &approved(&json!({
            "device_id": DEVICE_ID,
            "profile_path": profile_path.to_string_lossy(),
        })),
    )
    .await;
    assert!(!err, "{body}");
    assert_eq!(body["mode"], "silent");
    outputs.push(body.to_string());
    assert!(with_sim(&rig, |d| d
        .profiles
        .contains_key("com.example.bench")));

    // 8. Remove it.
    let (err, body) = call(
        &rig.server,
        "bacchetta_usb_remove_profile",
        &approved(&json!({"device_id": DEVICE_ID, "identifier": "com.example.bench"})),
    )
    .await;
    assert!(!err, "{body}");
    assert!(with_sim(&rig, |d| d.profiles.is_empty()));
    outputs.push(body.to_string());

    // 9. Erase: destructive, gated, and the device forgets
    // its cloud configuration.
    let (err, body) = call(
        &rig.server,
        "bacchetta_usb_erase",
        &approved(&json!({"device_id": DEVICE_ID})),
    )
    .await;
    assert!(!err, "{body}");
    assert_eq!(with_sim(&rig, |d| d.erase_count), 1);
    assert!(with_sim(&rig, |d| d.cloud_config.is_none()));
    outputs.push(body.to_string());

    // F3 scan over every output the flow produced.
    let joined = outputs.join("\n");
    assert!(
        !joined.contains("PRIVATE KEY"),
        "no key material in outputs"
    );
    assert!(!joined.contains("BEGIN RSA"), "no key material in outputs");
}

#[tokio::test]
async fn wrong_keybag_escalation_fails_closed() {
    let rig = rig("keybag");
    rig.backend.pair(SIM_UDID).await.expect("pair");
    let store = SupervisionStore::new(&rig.home);
    store.create(ORG).expect("identity A");
    rig.backend
        .prepare(SIM_UDID, ORG, &[])
        .await
        .expect("prepare with A");
    // A second identity, never registered with the device.
    store.create("Other Org").expect("identity B");
    let identity_b = store.load("Other Org").expect("load").expect("B");
    let mut client = rig.backend.mcinstall(SIM_UDID).await.expect("mcinstall");
    let err = client
        .escalate(&identity_b)
        .await
        .err()
        .expect("the wrong keybag must fail");
    assert_eq!(err.code, "device_error");
    // And the right keybag still escalates.
    let identity_a = store.load(ORG).expect("load").expect("A");
    client.escalate(&identity_a).await.expect("right keybag");
}

#[tokio::test]
async fn verified_channel_applies_to_usb_verbs() {
    let rig = rig("verified");
    // The key must exist before the server is constructed, so
    // this rig builds its own server over the same home.
    ApprovalKey::create(&rig.home.join("approval.key")).expect("create key");
    let mut store = Store::load(rig.home.join("inventory.json")).expect("store reload");
    let _ = &mut store;
    let server = BacchettaServer::with_usb_backend(
        Store::load(rig.home.join("inventory.json")).expect("store"),
        bacchetta::curriculum::ArtefactRoot::resolve(None),
        UsbLockdownBackend::with_factory(
            &rig.home,
            Arc::new(SimMuxFactory {
                world: rig.world.clone(),
            }) as Arc<dyn MuxFactory>,
        ),
    );
    let presented = call(
        &server,
        "bacchetta_usb_pair",
        &json!({"device_id": DEVICE_ID, "operator_approval": {"approved_by": "op"}}),
    )
    .await;
    assert_eq!(presented.1["error"]["code"], "approval_not_verified");
    let key = ApprovalKey::load(&rig.home.join("approval.key"))
        .expect("load")
        .expect("key");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let token = bacchetta::approval::mint(&key, "usb_pair", Some(DEVICE_ID), "op", now + 300);
    let (err, body) = call(
        &server,
        "bacchetta_usb_pair",
        &json!({"device_id": DEVICE_ID, "operator_approval": {"approved_by": "op", "token": token}}),
    )
    .await;
    assert!(!err, "{body}");
    assert_eq!(body["paired"], true);
    assert_eq!(body["acceptance"]["verified"], true);
}
