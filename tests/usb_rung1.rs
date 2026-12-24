//! Rung 1 fixture suite: usbmux census, lockdown values,
//! pairing against the simulated peer (tests/common), the
//! pair-record store, and the two read tools end to end.
//!
//! Controls exercised here:
//! - the corrupt-fixture control: a garbage lockdown response
//!   must surface as a typed error, not a panic or a hang;
//! - the refused-pair control: a device that answers Pair with
//!   its own error (a locked phone) yields that error and no
//!   stored record;
//! - the F3 custody control: no tool output or public summary
//!   carries key material (also unit-tested in pairrecord).

mod common;

use std::path::PathBuf;
use std::sync::Arc;

use serde_json::{Value, json};

use bacchetta::server::BacchettaServer;
use bacchetta::store::Store;
use bacchetta::usb::UsbLockdownBackend;
use bacchetta::usb::pairrecord::PairRecordStore;
use bacchetta::usb::transport::MuxFactory;

use common::{SIM_UDID, SimDevice, SimMuxFactory, SimWorld};

fn temp_home(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("bacchetta-usb-rung1-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("home");
    dir
}

fn backend(home: &PathBuf, world: Arc<SimWorld>) -> UsbLockdownBackend {
    let factory: Arc<dyn MuxFactory> = Arc::new(SimMuxFactory { world });
    UsbLockdownBackend::with_factory(home, factory)
}

#[tokio::test]
async fn census_lists_the_fixture_device_with_its_udid() {
    let home = temp_home("census");
    let world = SimWorld::new(vec![SimDevice::fixture()]);
    let backend = backend(&home, world);
    let devices = backend.attach_census().await.expect("census");
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].udid, SIM_UDID);
    assert_eq!(devices[0].connection_type, "USB");
    assert_eq!(devices[0].product_id, Some(0x12A8));
}

#[tokio::test]
async fn unpaired_state_reads_public_values_and_declares_only_census() {
    let home = temp_home("state");
    let world = SimWorld::new(vec![SimDevice::fixture()]);
    let backend = backend(&home, world);
    let view = backend.device_state(SIM_UDID).await.expect("state");
    assert!(view.attached);
    assert!(!view.state.paired);
    assert!(!view.state.supervised);
    assert_eq!(view.state.device_name.as_deref(), Some("Fixture iPhone"));
    assert_eq!(view.state.product_type.as_deref(), Some("iPhone16,2"));
    let caps = bacchetta::capability::usb_capabilities_for(&view.state);
    assert_eq!(
        caps,
        vec![bacchetta::capability::Capability::UsbAttachCensus]
    );
}

#[tokio::test]
async fn pair_stores_a_record_and_state_then_reads_paired() {
    let home = temp_home("pair");
    let world = SimWorld::new(vec![SimDevice::fixture()]);
    let backend = backend(&home, world.clone());
    let record = backend.pair(SIM_UDID).await.expect("pair");
    assert_eq!(record.escrow_bag, Some(vec![0xE5, 0xC0, 0xBA, 0x6]));
    // The stored record round-trips through the home store.
    let stored = PairRecordStore::new(&home)
        .load(SIM_UDID)
        .expect("load")
        .expect("stored");
    assert_eq!(stored.host_id, record.host_id);
    let view = backend.device_state(SIM_UDID).await.expect("state");
    assert!(view.state.paired);
    let caps = bacchetta::capability::usb_capabilities_for(&view.state);
    assert!(caps.contains(&bacchetta::capability::Capability::AppInstallUsb));
    // Rung 2 supersession (2026-12-23): device_state now reads
    // the cloud configuration through MCInstall. The fixture
    // device has none applied, which means it is sitting in
    // its Setup Assistant window — so PrepareSupervise IS
    // declared, where the Rung 1 read (no MCInstall consult)
    // asserted the opposite. Escalation stays undeclared
    // until the device is actually supervised.
    assert!(view.state.in_setup_assistant);
    assert!(caps.contains(&bacchetta::capability::Capability::PrepareSupervise));
    assert!(!caps.contains(&bacchetta::capability::Capability::SupervisedEscalate));
    // Pairing again proves the record instead of re-pairing.
    let again = backend.pair(SIM_UDID).await.expect("re-pair proves");
    assert_eq!(again.host_id, record.host_id);
}

#[tokio::test]
async fn refused_pair_stores_nothing() {
    let home = temp_home("refused");
    let mut device = SimDevice::fixture();
    device.pair_refused = true;
    let world = SimWorld::new(vec![device]);
    let backend = backend(&home, world);
    let err = backend.pair(SIM_UDID).await.err().expect("must refuse");
    assert_eq!(err.code, "device_error");
    assert!(err.message.contains("PasswordProtected"));
    assert!(
        PairRecordStore::new(&home)
            .load(SIM_UDID)
            .expect("load")
            .is_none(),
        "a refused pair must leave no record"
    );
}

#[tokio::test]
async fn corrupt_lockdown_response_is_a_typed_error() {
    let home = temp_home("corrupt");
    let world = SimWorld::new(vec![SimDevice::fixture()]);
    // Poison the first lockdown answer (the QueryType inside
    // lockdown_for).
    world
        .device(SIM_UDID)
        .expect("device")
        .lock()
        .expect("lock")
        .corrupt_next_lockdown_response = true;
    let backend = backend(&home, world);
    let err = backend
        .device_state(SIM_UDID)
        .await
        .err()
        .expect("corrupt response must error");
    assert_eq!(err.code, "lockdown_protocol_error");
}

#[tokio::test]
async fn server_reads_serve_the_census_and_state() {
    let home = temp_home("server");
    let world = SimWorld::new(vec![SimDevice::fixture()]);
    let store = Store::load(home.join("inventory.json")).expect("store");
    let usb = backend(&home, world);
    let server = BacchettaServer::with_usb_backend(
        store,
        bacchetta::curriculum::ArtefactRoot::resolve(None),
        usb,
    );
    let census = call(&server, "bacchetta_usb_devices", &json!({})).await;
    assert_eq!(census["total"], 1);
    assert_eq!(census["devices"][0]["udid"], SIM_UDID);
    assert_eq!(census["devices"][0]["paired"], false);
    let state = call(
        &server,
        "bacchetta_usb_device_get",
        &json!({"udid": SIM_UDID}),
    )
    .await;
    assert_eq!(state["attached"], true);
    assert_eq!(state["paired"], false);
    assert_eq!(state["capabilities"], json!(["usb_attach_census"]));
}

async fn call(server: &BacchettaServer, name: &str, args: &Value) -> Value {
    let result = server.call_tool(name, args).await;
    let wire = serde_json::to_value(&result).expect("result serializes");
    let text = wire["content"][0]["text"]
        .as_str()
        .expect("text content block");
    serde_json::from_str(text).expect("result text is JSON")
}
