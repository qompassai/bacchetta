//! Rung 4 fixture suite: IPSW restore behind the fixture
//! TSS transport — the personalized conversation end to end,
//! the TSS-refusal control (the restored service is never
//! contacted), the missing-component control, and the F2
//! structural control for the rung's tool. No test constructs
//! the live transport (F4 by construction).

mod common;

use std::path::PathBuf;
use std::sync::Arc;

use serde_json::{Value, json};

use bacchetta::capability::{DeviceRecord, Enrollment, Platform};
use bacchetta::server::BacchettaServer;
use bacchetta::store::Store;
use bacchetta::usb::UsbLockdownBackend;
use bacchetta::usb::restore::{FixtureTssTransport, TssTransport};
use bacchetta::usb::transport::MuxFactory;

use common::{SIM_UDID, SimDevice, SimMuxFactory, SimWorld};

const DEVICE_ID: &str = "bench-iphone";
const TICKET: &[u8] = b"fixture-personalized-ticket";

fn temp_home(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("bacchetta-usb-rung4-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("home");
    dir
}

/// Write an extracted-IPSW fixture layout; `omit` names a
/// component file to leave out (the missing-component
/// control).
fn write_ipsw(home: &std::path::Path, omit: Option<&str>) -> PathBuf {
    let dir = home.join("ipsw");
    std::fs::create_dir_all(&dir).expect("ipsw dir");
    let manifest = json!({
        "ProductType": "iPhone16,2",
        "BuildIdentities": [{
            "ApChipID": 33040,
            "ApBoardID": 12,
            "Info": {"DeviceClass": "d84ap"},
            "Manifest": {
                "SystemImage": {
                    "Digest": bacchetta::plist::data_value(b"system-digest"),
                    "Info": {"Path": "system.dmg"},
                },
                "BasebandFirmware": {
                    "Digest": bacchetta::plist::data_value(b"baseband-digest"),
                    "Info": {"Path": "baseband.bin"},
                },
            },
        }],
    });
    let text = bacchetta::plist::to_string(&manifest).expect("manifest plist");
    std::fs::write(dir.join("BuildManifest.plist"), text).expect("manifest");
    if omit != Some("system.dmg") {
        std::fs::write(dir.join("system.dmg"), b"fixture-system-image").expect("system");
    }
    if omit != Some("baseband.bin") {
        std::fs::write(dir.join("baseband.bin"), b"fixture-baseband").expect("baseband");
    }
    dir
}

struct Rig {
    home: PathBuf,
    world: Arc<SimWorld>,
    tss: Arc<FixtureTssTransport>,
    backend: Arc<UsbLockdownBackend>,
    server: BacchettaServer,
}

fn rig(tag: &str, tss: Arc<FixtureTssTransport>) -> Rig {
    let home = temp_home(tag);
    let world = SimWorld::new(vec![SimDevice::fixture()]);
    let factory = || {
        Arc::new(SimMuxFactory {
            world: world.clone(),
        }) as Arc<dyn MuxFactory>
    };
    let backend = Arc::new(
        UsbLockdownBackend::with_factory(&home, factory())
            .with_tss(tss.clone() as Arc<dyn TssTransport>),
    );
    let mut store = Store::load(home.join("inventory.json")).expect("store");
    store
        .register(DeviceRecord {
            id: DEVICE_ID.to_string(),
            label: "Bench iPhone".to_string(),
            platform: Platform::Ios,
            transport: SIM_UDID.to_string(),
            enrollment: Enrollment::Unenrolled,
            usb: None,
        })
        .expect("register");
    let server = BacchettaServer::with_usb_backend(
        store,
        bacchetta::curriculum::ArtefactRoot::resolve(None),
        UsbLockdownBackend::with_factory(&home, factory())
            .with_tss(tss.clone() as Arc<dyn TssTransport>),
    );
    Rig {
        home,
        world,
        tss,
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
async fn restore_conversation_end_to_end() {
    let tss = Arc::new(FixtureTssTransport::with_ticket(TICKET));
    let rig = rig("flow", tss);
    let ipsw = write_ipsw(&rig.home, None);
    rig.backend.pair(SIM_UDID).await.expect("pair");
    let (err, body) = call(
        &rig.server,
        "bacchetta_usb_os_restore",
        &approved(&json!({
            "device_id": DEVICE_ID,
            "ipsw_path": ipsw.to_string_lossy(),
        })),
    )
    .await;
    assert!(!err, "{body}");
    assert_eq!(body["restored"], true);
    assert_eq!(
        body["components_sent"],
        json!(["SystemImage", "BasebandFirmware"])
    );
    assert_eq!(body["final_progress"], 100);
    let expected_fingerprint = bacchetta::plist::hex_encode(&bacchetta::approval::sha256(TICKET));
    assert_eq!(body["ticket_fingerprint"], expected_fingerprint);
    // The personalization request named this device's ECID.
    let requests = rig.tss.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0]["ApECID"], 123_456_789u64);
    assert_eq!(
        requests[0]["Components"]["SystemImage"]["Trusted"],
        json!(true)
    );
    with_sim(&rig, |d| {
        assert_eq!(
            d.restored_data.get("SystemImage").map(Vec::as_slice),
            Some(b"fixture-system-image".as_slice())
        );
        assert_eq!(
            d.restored_data.get("BasebandFirmware").map(Vec::as_slice),
            Some(b"fixture-baseband".as_slice())
        );
        assert_eq!(d.restored_requests.len(), 1);
    });
}

#[tokio::test]
async fn tss_refusal_never_reaches_the_device() {
    let tss = Arc::new(FixtureTssTransport::new(json!({"STATUS": 100})));
    let rig = rig("refused", tss);
    let ipsw = write_ipsw(&rig.home, None);
    rig.backend.pair(SIM_UDID).await.expect("pair");
    let (err, body) = call(
        &rig.server,
        "bacchetta_usb_os_restore",
        &approved(&json!({
            "device_id": DEVICE_ID,
            "ipsw_path": ipsw.to_string_lossy(),
        })),
    )
    .await;
    assert!(err, "{body}");
    assert_eq!(body["error"]["code"], "tss_refused");
    with_sim(&rig, |d| {
        assert!(!d.restored_contacted, "the device must not be contacted");
    });
}

#[tokio::test]
async fn missing_component_fails_typed() {
    let tss = Arc::new(FixtureTssTransport::with_ticket(TICKET));
    let rig = rig("missing", tss);
    let ipsw = write_ipsw(&rig.home, Some("system.dmg"));
    rig.backend.pair(SIM_UDID).await.expect("pair");
    let (err, body) = call(
        &rig.server,
        "bacchetta_usb_os_restore",
        &approved(&json!({
            "device_id": DEVICE_ID,
            "ipsw_path": ipsw.to_string_lossy(),
        })),
    )
    .await;
    assert!(err, "{body}");
    assert_eq!(body["error"]["code"], "restore_component_missing");
}

#[tokio::test]
async fn os_restore_denies_unapproved() {
    let tss = Arc::new(FixtureTssTransport::with_ticket(TICKET));
    let rig = rig("f2", tss);
    let ipsw = write_ipsw(&rig.home, None);
    rig.backend.pair(SIM_UDID).await.expect("pair");
    let (err, body) = call(
        &rig.server,
        "bacchetta_usb_os_restore",
        &json!({
            "device_id": DEVICE_ID,
            "ipsw_path": ipsw.to_string_lossy(),
        }),
    )
    .await;
    assert!(err, "{body}");
    assert_eq!(body["error"]["code"], "operator_approval_required");
    with_sim(&rig, |d| assert!(!d.restored_contacted));
    assert!(rig.tss.requests().is_empty(), "no TSS request may be made");
}
