//! Rung 5: the console surface end to end. The real console
//! server (HTTPS JSON-RPC, pinned certificate) serves the
//! real catalog into the same call_tool the stdio door uses;
//! the face is bacchetta-ui-core's ConsoleClient with its
//! production HTTPS transport. The approval flow runs the
//! DESIGN §5 shape: submit → denial → approval request with
//! the plan hash → token minted on the host → resubmit →
//! acceptance carrying the same plan hash.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use bacchetta::approval::{self, ApprovalKey};
use bacchetta::capability::{DeviceRecord, Enrollment, Platform};
use bacchetta::catalog;
use bacchetta::console;
use bacchetta::curriculum::ArtefactRoot;
use bacchetta::server::BacchettaServer;
use bacchetta::store::Store;
use bacchetta::usb::UsbLockdownBackend;
use bacchetta::usb::transport::MuxFactory;
use bacchetta_ui_core::console::{ConsoleClient, FlowOutcome, HttpsConsoleTransport};
use serde_json::{Value, json};

use common::{SIM_UDID, SimDevice, SimMuxFactory, SimWorld};

const DEVICE_ID: &str = "bench-iphone";

static HOME_SEQ: AtomicU64 = AtomicU64::new(0);

fn fresh_home(tag: &str) -> PathBuf {
    let seq = HOME_SEQ.fetch_add(1, Ordering::SeqCst);
    let home = std::env::temp_dir().join(format!(
        "bacchetta-rung5-{tag}-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).expect("home");
    home
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn pem_der(path: &Path) -> Vec<u8> {
    let pem = std::fs::read_to_string(path).expect("read console cert");
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    bacchetta::plist::base64_decode(body.trim()).expect("cert decodes")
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

/// A server over the simulated stack, with an approval key
/// in the home so the policy is RequireVerified.
fn server_for(home: &Path) -> (BacchettaServer, Arc<SimWorld>) {
    ApprovalKey::create(&home.join("approval.key")).expect("approval key");
    let world = SimWorld::new(vec![SimDevice::fixture()]);
    let mut store = Store::load(home.join("inventory.json")).expect("store");
    store.register(bench_device()).expect("register");
    let factory: Arc<dyn MuxFactory> = Arc::new(SimMuxFactory {
        world: world.clone(),
    });
    let server = BacchettaServer::with_usb_backend(
        store,
        ArtefactRoot::resolve(None),
        UsbLockdownBackend::with_factory(home, factory),
    );
    (server, world)
}

/// Stand up the console server on an ephemeral port;
/// returns (client, home, world, cert fingerprint).
async fn console_rig(
    tag: &str,
) -> (
    ConsoleClient<HttpsConsoleTransport>,
    PathBuf,
    Arc<SimWorld>,
    String,
) {
    let home = fresh_home(tag);
    let (server, world) = server_for(&home);
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("probe bind");
    let port = probe.local_addr().expect("probe addr").port();
    drop(probe);
    let bind = format!("127.0.0.1:{port}");
    let cert = console::serve(server, &home, &bind)
        .await
        .expect("console serves");
    assert_eq!(cert.fingerprint.len(), 64);
    let der = pem_der(&cert.cert_path);
    assert_eq!(
        bacchetta_ui_core::console::fingerprint_of(&der),
        cert.fingerprint,
        "the face's fingerprint matches the host's"
    );
    let transport = HttpsConsoleTransport::new(&bind, &der).expect("transport");
    (ConsoleClient::new(transport), home, world, cert.fingerprint)
}

fn paired(world: &Arc<SimWorld>) -> bool {
    let arc = world.device(SIM_UDID).expect("device");
    arc.lock().expect("lock").paired_host_id.is_some()
}

fn erase_count(world: &Arc<SimWorld>) -> u32 {
    let arc = world.device(SIM_UDID).expect("device");
    arc.lock().expect("lock").erase_count
}

#[tokio::test]
async fn console_lists_the_full_catalogue() {
    let (client, _home, _world, _fp) = console_rig("list").await;
    let tools = client.list_tools().await.expect("tools/list");
    let tools = tools.as_array().expect("tools array");
    assert_eq!(tools.len(), catalog::specs().len());
    assert_eq!(tools.len(), 46);
}

#[tokio::test]
async fn approval_flow_end_to_end_over_https() {
    let (client, home, world, _fp) = console_rig("flow").await;
    // 1. Submit without approval: the gate denies, the face
    //    presents the approval request.
    let outcome = client
        .submit("bacchetta_usb_pair", &json!({"device_id": DEVICE_ID}))
        .await
        .expect("submit");
    let FlowOutcome::ApprovalNeeded(request) = outcome else {
        panic!("expected ApprovalNeeded, got {outcome:?}");
    };
    assert_eq!(request.action, "usb_pair");
    assert_eq!(request.device_id, DEVICE_ID);
    let (_, expected_hash) =
        bacchetta::usb::plan_for("usb_pair", DEVICE_ID, &json!({"device_id": DEVICE_ID}));
    assert_eq!(request.plan_hash, expected_hash);
    assert!(request.lines().iter().any(|l| l.contains(&expected_hash)));
    assert!(!paired(&world), "nothing executed yet");

    // 2. The operator mints the token on the host.
    let key = ApprovalKey::load(&home.join("approval.key"))
        .expect("load key")
        .expect("key exists");
    let token = approval::mint(
        &key,
        "usb_pair",
        Some(DEVICE_ID),
        "op-rung5",
        now_unix() + 300,
    );

    // 3. Resubmit with the token: allowed, executed, and the
    //    acceptance carries the presented plan hash.
    let outcome = client
        .submit_with_token(
            "bacchetta_usb_pair",
            &json!({"device_id": DEVICE_ID}),
            "op-rung5",
            &token,
        )
        .await
        .expect("resubmit");
    let FlowOutcome::Completed(body) = outcome else {
        panic!("expected Completed, got {outcome:?}");
    };
    assert_eq!(body["paired"], true);
    assert_eq!(body["acceptance"]["plan_hash"], expected_hash);
    assert_eq!(body["acceptance"]["verified"], true);
    assert!(paired(&world));
}

#[tokio::test]
async fn console_refusals_stay_refusals() {
    let (client, home, world, _fp) = console_rig("refuse").await;
    // A token minted for another device does not verify.
    let key = ApprovalKey::load(&home.join("approval.key"))
        .expect("load key")
        .expect("key exists");
    let foreign = approval::mint(
        &key,
        "usb_pair",
        Some("some-other-device"),
        "op-rung5",
        now_unix() + 300,
    );
    let outcome = client
        .submit_with_token(
            "bacchetta_usb_pair",
            &json!({"device_id": DEVICE_ID}),
            "op-rung5",
            &foreign,
        )
        .await
        .expect("resubmit foreign");
    let FlowOutcome::Refused(body) = outcome else {
        panic!("expected Refused, got {outcome:?}");
    };
    assert_eq!(body["error"]["code"], "approval_not_verified");
    assert!(!paired(&world));

    // A destructive call against a device that does not
    // declare the capability is refused on capability —
    // the gate checks capability before approval — and
    // never executes.
    let outcome = client
        .submit("bacchetta_usb_erase", &json!({"device_id": DEVICE_ID}))
        .await
        .expect("submit erase");
    let FlowOutcome::Refused(body) = outcome else {
        panic!("expected Refused, got {outcome:?}");
    };
    assert_eq!(body["error"]["code"], "capability_not_declared");
    assert_eq!(erase_count(&world), 0);
}

#[tokio::test]
async fn wrong_pinned_certificate_fails_closed() {
    let home = fresh_home("pin");
    let (server, _world) = server_for(&home);
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("probe bind");
    let port = probe.local_addr().expect("probe addr").port();
    drop(probe);
    let bind = format!("127.0.0.1:{port}");
    let _cert = console::serve(server, &home, &bind).await.expect("serves");
    // Pin a certificate the host does not hold.
    let transport = HttpsConsoleTransport::new(&bind, &[7u8; 64]).expect("transport");
    let client = ConsoleClient::new(transport);
    let result = client.list_tools().await;
    assert!(result.is_err(), "a wrong pin must fail the handshake");
}
