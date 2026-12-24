//! Rung 3 fixture suite: apps + backup — AFC staging and
//! installation_proxy install, the misagent provisioning
//! round-trip, the MobileSync backup → restore round-trip
//! against the on-host store, device naming, and the F2
//! structural control extended over the rung's four tools.

mod common;

use std::path::PathBuf;
use std::sync::Arc;

use serde_json::{Value, json};

use bacchetta::capability::{DeviceRecord, Enrollment, Platform};
use bacchetta::server::BacchettaServer;
use bacchetta::store::Store;
use bacchetta::usb::UsbLockdownBackend;
use bacchetta::usb::afc::AfcClient;
use bacchetta::usb::backup2::BackupStore;
use bacchetta::usb::services::{MISAGENT_SERVICE, MisagentClient};
use bacchetta::usb::transport::MuxFactory;

use common::{SIM_UDID, SimDevice, SimMuxFactory, SimWorld};

const DEVICE_ID: &str = "bench-iphone";

fn temp_home(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("bacchetta-usb-rung3-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("home");
    dir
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
    let factory = || {
        Arc::new(SimMuxFactory {
            world: world.clone(),
        }) as Arc<dyn MuxFactory>
    };
    let backend = Arc::new(UsbLockdownBackend::with_factory(&home, factory()));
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
        UsbLockdownBackend::with_factory(&home, factory()),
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
async fn app_install_stages_over_afc_and_installs() {
    let rig = rig("apps");
    rig.backend.pair(SIM_UDID).await.expect("pair");
    let ipa = rig.home.join("BenchApp.ipa");
    std::fs::write(&ipa, b"fake-ipa-bytes-for-the-bench").expect("ipa");
    let (err, body) = call(
        &rig.server,
        "bacchetta_usb_install_app",
        &approved(&json!({
            "device_id": DEVICE_ID,
            "app_path": ipa.to_string_lossy(),
        })),
    )
    .await;
    assert!(!err, "{body}");
    assert_eq!(body["device_path"], "/PublicStaging/BenchApp.ipa");
    with_sim(&rig, |d| {
        assert_eq!(
            d.afc_files
                .get("/PublicStaging/BenchApp.ipa")
                .map(Vec::as_slice),
            Some(b"fake-ipa-bytes-for-the-bench".as_slice())
        );
        assert!(d.apps.contains_key("BenchApp"));
    });
}

#[tokio::test]
async fn afc_round_trip() {
    let rig = rig("afc");
    rig.backend.pair(SIM_UDID).await.expect("pair");
    let stream = rig
        .backend
        .open_service(SIM_UDID, bacchetta::usb::afc::SERVICE_NAME)
        .await
        .expect("afc service");
    let mut afc = AfcClient::new(stream);
    let info = afc.device_info().await.expect("device info");
    assert!(
        info.iter()
            .any(|(k, v)| k == "Model" && v == "FixturePhone")
    );
    afc.make_dir("/Bench").await.expect("mkdir");
    afc.write_file("/Bench/data.bin", &[9, 8, 7, 6, 5])
        .await
        .expect("write");
    let entries = afc.read_dir("/Bench").await.expect("read dir");
    assert_eq!(entries, vec!["data.bin".to_string()]);
    let file_info = afc.file_info("/Bench/data.bin").await.expect("file info");
    assert!(file_info.iter().any(|(k, v)| k == "st_size" && v == "5"));
    let back = afc
        .read_file("/Bench/data.bin", 1024)
        .await
        .expect("read back");
    assert_eq!(back, vec![9, 8, 7, 6, 5]);
    afc.remove_path("/Bench/data.bin").await.expect("remove");
    let entries = afc.read_dir("/Bench").await.expect("read dir again");
    assert!(entries.is_empty());
    let missing = afc.file_info("/Bench/data.bin").await;
    assert!(missing.is_err(), "a removed file must refuse typed");
}

#[tokio::test]
async fn misagent_provisioning_round_trip() {
    let rig = rig("misagent");
    rig.backend.pair(SIM_UDID).await.expect("pair");
    let stream = rig
        .backend
        .open_service(SIM_UDID, MISAGENT_SERVICE)
        .await
        .expect("misagent service");
    let mut client = MisagentClient::new(stream);
    let profile = bacchetta::plist::to_string(&json!({
        "PayloadType": "Configuration",
        "PayloadIdentifier": "com.example.provisioning",
        "PayloadUUID": "22222222-3333-4444-5555-666666666666",
        "PayloadVersion": 1,
    }))
    .expect("profile plist");
    client
        .install(profile.as_bytes())
        .await
        .expect("install provisioning profile");
    let copied = client.copy().await.expect("copy");
    assert_eq!(copied.len(), 1);
    assert_eq!(copied[0].0, "com.example.provisioning");
    client
        .remove("com.example.provisioning")
        .await
        .expect("remove");
    let copied = client.copy().await.expect("copy again");
    assert!(copied.is_empty());
}

#[tokio::test]
async fn backup_then_restore_round_trips() {
    let rig = rig("backup");
    rig.backend.pair(SIM_UDID).await.expect("pair");
    let (err, body) = call(
        &rig.server,
        "bacchetta_usb_backup",
        &approved(&json!({"device_id": DEVICE_ID})),
    )
    .await;
    assert!(!err, "{body}");
    assert_eq!(body["files"], 2);
    assert_eq!(body["bytes"], 19 + 5);
    // The store carries the standard layout.
    let store = BackupStore::open(&rig.home, SIM_UDID).expect("store");
    for doc in ["Manifest.plist", "Info.plist", "Status.plist"] {
        assert!(store.dir().join(doc).exists(), "{doc} must exist");
    }
    let note_name = BackupStore::payload_name("HomeDomain", "Library/bench/note.txt");
    assert!(store.dir().join(&note_name).exists());
    let note = store
        .read_file("HomeDomain", "Library/bench/note.txt")
        .expect("read note")
        .expect("note present");
    assert_eq!(note, b"bench note contents");
    // Restore: the device takes both files back, byte-exact.
    let (err, body) = call(
        &rig.server,
        "bacchetta_usb_restore_backup",
        &approved(&json!({"device_id": DEVICE_ID})),
    )
    .await;
    assert!(!err, "{body}");
    assert_eq!(body["files"], 2);
    with_sim(&rig, |d| {
        assert_eq!(
            d.restored
                .get("HomeDomain|Library/bench/note.txt")
                .map(Vec::as_slice),
            Some(b"bench note contents".as_slice())
        );
        assert_eq!(
            d.restored
                .get("AppDomain-com.example.bench|Documents/save.dat")
                .map(Vec::as_slice),
            Some([1u8, 2, 3, 4, 5].as_slice())
        );
    });
}

#[tokio::test]
async fn set_name_through_the_gate() {
    let rig = rig("name");
    rig.backend.pair(SIM_UDID).await.expect("pair");
    let (err, body) = call(
        &rig.server,
        "bacchetta_usb_set_name",
        &approved(&json!({"device_id": DEVICE_ID, "name": "Bench Phone"})),
    )
    .await;
    assert!(!err, "{body}");
    let view = rig.backend.device_state(SIM_UDID).await.expect("state");
    assert_eq!(view.state.device_name.as_deref(), Some("Bench Phone"));
}

#[tokio::test]
async fn rung3_mutations_deny_unapproved() {
    let rig = rig("f2");
    rig.backend.pair(SIM_UDID).await.expect("pair");
    let calls: Vec<(&str, Value)> = vec![
        (
            "bacchetta_usb_install_app",
            json!({"device_id": DEVICE_ID, "app_path": "/nonexistent.ipa"}),
        ),
        ("bacchetta_usb_backup", json!({"device_id": DEVICE_ID})),
        (
            "bacchetta_usb_restore_backup",
            json!({"device_id": DEVICE_ID}),
        ),
        (
            "bacchetta_usb_set_name",
            json!({"device_id": DEVICE_ID, "name": "Nope"}),
        ),
    ];
    for (name, args) in calls {
        let (is_error, body) = call(&rig.server, name, &args).await;
        assert!(is_error, "{name} without approval must error: {body}");
        assert_eq!(body["error"]["code"], "operator_approval_required");
    }
    with_sim(&rig, |d| {
        assert!(d.apps.is_empty());
        assert!(d.restored.is_empty());
        assert_ne!(
            d.values.get("DeviceName").and_then(Value::as_str),
            Some("Nope")
        );
    });
    assert!(
        !rig.home.join("usb/backups").exists(),
        "no backup store may be created by a denied call"
    );
}
