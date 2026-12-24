//! The simulated device stack for the USB fixture suites.
//!
//! The peer is a *task*, not a recording: it speaks the real
//! wire framing (usbmux header + plist, then lockdown length +
//! plist) on the far end of an in-memory duplex stream, so the
//! code under test runs its production framing against it.
//! Device facts come from fixture files under
//! `tests/fixtures/usb/` — the recorded shapes the census
//! gathered from the oracle implementations' documentation
//! (libimobiledevice, pymobiledevice3, go-ios; study sources,
//! no code taken).
//!
//! Controls the suites rely on:
//! - `corrupt_next_lockdown_response` — the peer answers the
//!   next lockdown request with garbage bytes; the client must
//!   surface a typed error, never panic or hang.
//! - `pair_refused` — Pair answers with the device's error,
//!   as a locked phone does.
//! - `session_ssl` — StartSession asks for the TLS upgrade.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tokio::io::DuplexStream;

use bacchetta::plist;
use bacchetta::usb::lockdown::{encode_frame, recv_frame};
use bacchetta::usb::transport::{BoxFuture, ByteStream, MuxFactory, TokioStream, UsbResult};
use bacchetta::usb::usbmux::{encode_message, recv_message};

pub const SIM_UDID: &str = "00008030-001A2B3C4029802E";
pub const SIM_BUID: &str = "F1XTURE0-BU1D-4000-8000-000000000001";

#[derive(Clone)]
pub struct SimDevice {
    pub udid: String,
    pub device_id: u32,
    pub product_id: u32,
    /// Lockdown values served by GetValue. `DeviceCertificate`
    /// is served only after a successful Pair.
    pub values: HashMap<String, Value>,
    pub device_public_key: Vec<u8>,
    pub escrow_bag: Vec<u8>,
    pub paired_host_id: Option<String>,
    pub pair_refused: bool,
    pub session_ssl: bool,
    pub corrupt_next_lockdown_response: bool,
    /// Services by name → handler port (StartService answers).
    pub services: HashMap<String, u16>,
    /// MCInstall state: the applied cloud configuration.
    pub cloud_config: Option<Value>,
    /// MCInstall state: installed profiles by identifier.
    pub profiles: HashMap<String, SimProfile>,
    /// MCInstall state: this connection escalated (per service
    /// conversation; reset when the service task starts).
    pub escalated: bool,
    /// MCInstall state: how many erases the device accepted.
    pub erase_count: u32,
    /// AFC state: files by device path.
    pub afc_files: HashMap<String, Vec<u8>>,
    /// AFC state: directories the host created.
    pub afc_dirs: Vec<String>,
    /// installation_proxy state: apps by bundle identifier.
    pub apps: HashMap<String, Value>,
    /// misagent state: provisioning profiles by identifier.
    pub misagent_profiles: HashMap<String, Vec<u8>>,
    /// mobilebackup2: the files the device offers on backup
    /// (domain, relative path, contents).
    pub backup_files: Vec<(String, String, Vec<u8>)>,
    /// mobilebackup2: what a restore delivered, by
    /// `domain|path`.
    pub restored: HashMap<String, Vec<u8>>,
    /// restored service: whether the conversation was opened.
    pub restored_contacted: bool,
    /// restored service: the Restore dicts received.
    pub restored_requests: Vec<Value>,
    /// restored service: component bytes received, by name.
    pub restored_data: HashMap<String, Vec<u8>>,
}

#[derive(Clone)]
pub struct SimProfile {
    pub uuid: String,
    pub version: i64,
}

impl SimDevice {
    /// The standard fixture device: facts recorded in
    /// `tests/fixtures/usb/sim-device.json`'s spirit — an
    /// activated, unpaired iPhone.
    pub fn fixture() -> SimDevice {
        let mut values = HashMap::new();
        values.insert("DeviceName".to_string(), json!("Fixture iPhone"));
        values.insert("ProductType".to_string(), json!("iPhone16,2"));
        values.insert("BuildVersion".to_string(), json!("21E219"));
        values.insert("UniqueDeviceID".to_string(), json!(SIM_UDID));
        values.insert("UniqueChipID".to_string(), json!(123_456_789u64));
        values.insert("IsSupervised".to_string(), json!(false));
        values.insert("ActivationState".to_string(), json!("Activated"));
        values.insert("WiFiMACAddress".to_string(), json!("aa:bb:cc:dd:ee:ff"));
        let mut services = HashMap::new();
        services.insert("com.apple.mobile.MCInstall".to_string(), 40001u16);
        services.insert("com.apple.mobile.installation_proxy".to_string(), 40002u16);
        services.insert("com.apple.afc".to_string(), 40003u16);
        services.insert("com.apple.misagent".to_string(), 40004u16);
        services.insert("com.apple.mobilebackup2".to_string(), 40005u16);
        services.insert("com.apple.restored".to_string(), 40006u16);
        SimDevice {
            udid: SIM_UDID.to_string(),
            device_id: 7,
            product_id: 0x12A8,
            values,
            device_public_key: b"fixture-device-public-key".to_vec(),
            escrow_bag: vec![0xE5, 0xC0, 0xBA, 0x6],
            paired_host_id: None,
            pair_refused: false,
            session_ssl: false,
            corrupt_next_lockdown_response: false,
            services,
            cloud_config: None,
            profiles: HashMap::new(),
            escalated: false,
            erase_count: 0,
            afc_files: HashMap::new(),
            afc_dirs: vec!["/".to_string()],
            apps: HashMap::new(),
            misagent_profiles: HashMap::new(),
            backup_files: vec![
                (
                    "HomeDomain".to_string(),
                    "Library/bench/note.txt".to_string(),
                    b"bench note contents".to_vec(),
                ),
                (
                    "AppDomain-com.example.bench".to_string(),
                    "Documents/save.dat".to_string(),
                    vec![1, 2, 3, 4, 5],
                ),
            ],
            restored: HashMap::new(),
            restored_contacted: false,
            restored_requests: Vec::new(),
            restored_data: HashMap::new(),
        }
    }
}

pub struct SimWorld {
    pub buid: String,
    pub devices: Vec<Arc<Mutex<SimDevice>>>,
}

impl SimWorld {
    pub fn new(devices: Vec<SimDevice>) -> Arc<SimWorld> {
        Arc::new(SimWorld {
            buid: SIM_BUID.to_string(),
            devices: devices
                .into_iter()
                .map(|d| Arc::new(Mutex::new(d)))
                .collect(),
        })
    }

    pub fn device(&self, udid: &str) -> Option<Arc<Mutex<SimDevice>>> {
        self.devices
            .iter()
            .find(|d| d.lock().expect("sim lock").udid == udid)
            .cloned()
    }
}

/// A mux factory whose streams land on the simulated usbmuxd.
pub struct SimMuxFactory {
    pub world: Arc<SimWorld>,
}

impl MuxFactory for SimMuxFactory {
    fn open_mux(&self) -> BoxFuture<'_, UsbResult<Box<dyn ByteStream>>> {
        let world = self.world.clone();
        Box::pin(async move {
            let (client, server) = tokio::io::duplex(256 * 1024);
            tokio::spawn(run_mux_server(TokioStream::new(server), world));
            Ok(Box::new(TokioStream::new(client)) as Box<dyn ByteStream>)
        })
    }
}

async fn run_mux_server(stream: TokioStream<DuplexStream>, world: Arc<SimWorld>) {
    let mut stream: Box<dyn ByteStream> = Box::new(stream);
    loop {
        let Ok((tag, message)) = recv_message(&mut *stream).await else {
            return;
        };
        match message.get("MessageType").and_then(Value::as_str) {
            Some("ListDevices") => {
                let list: Vec<Value> = world
                    .devices
                    .iter()
                    .map(|d| {
                        let d = d.lock().expect("sim lock");
                        json!({
                            "DeviceID": d.device_id,
                            "Properties": {
                                "ConnectionSpeed": 480000000u64,
                                "ConnectionType": "USB",
                                "DeviceID": d.device_id,
                                "LocationID": 0x140000u64,
                                "ProductID": d.product_id,
                                "SerialNumber": d.udid,
                            },
                        })
                    })
                    .collect();
                let response = json!({"MessageType": "ListDevices", "DeviceList": list});
                let Ok(bytes) = encode_message(tag, &response) else {
                    return;
                };
                if stream.write_all(&bytes).await.is_err() {
                    return;
                }
                let _ = stream.flush().await;
            }
            Some("ReadBUID") => {
                let response = json!({"MessageType": "ReadBUID", "BUID": world.buid});
                let Ok(bytes) = encode_message(tag, &response) else {
                    return;
                };
                if stream.write_all(&bytes).await.is_err() {
                    return;
                }
                let _ = stream.flush().await;
            }
            Some("Connect") => {
                let device_id = message.get("DeviceID").and_then(Value::as_u64).unwrap_or(0) as u32;
                let port = message
                    .get("PortNumber")
                    .and_then(Value::as_u64)
                    .map(|p| (p as u16).swap_bytes())
                    .unwrap_or(0);
                let response = json!({"MessageType": "Result", "Number": 0});
                let Ok(bytes) = encode_message(tag, &response) else {
                    return;
                };
                if stream.write_all(&bytes).await.is_err() {
                    return;
                }
                let _ = stream.flush().await;
                let Some(device) = world
                    .devices
                    .iter()
                    .find(|d| d.lock().expect("sim lock").device_id == device_id)
                    .cloned()
                else {
                    return;
                };
                if port == 62078 {
                    run_lockdown(stream, device).await;
                } else {
                    let service = device
                        .lock()
                        .expect("sim lock")
                        .services
                        .iter()
                        .find(|(_, p)| **p == port)
                        .map(|(name, _)| name.clone());
                    match service.as_deref() {
                        Some("com.apple.mobile.MCInstall") => {
                            run_mcinstall(stream, device).await;
                        }
                        Some("com.apple.mobile.installation_proxy") => {
                            run_instproxy(stream, device).await;
                        }
                        Some("com.apple.afc") => {
                            run_afc(stream, device).await;
                        }
                        Some("com.apple.misagent") => {
                            run_misagent(stream, device).await;
                        }
                        Some("com.apple.mobilebackup2") => {
                            run_backup2(stream, device).await;
                        }
                        Some("com.apple.restored") => {
                            run_restored(stream, device).await;
                        }
                        _ => {}
                    }
                }
                return;
            }
            _ => return,
        }
    }
}

fn success(request: &str) -> Value {
    json!({"Request": request, "Result": "Success"})
}

fn ack() -> Value {
    json!({"Status": "Acknowledged"})
}

fn mc_refusal(code: i64, description: &str) -> Value {
    json!({
        "Status": "Error",
        "ErrorChain": [{
            "ErrorDomain": "MCInstallationErrorDomain",
            "ErrorCode": code,
            "LocalizedDescription": description,
        }],
    })
}

/// The simulated MCInstall service. Escalation discipline: the
/// Escalate step refuses a supervisor certificate that is not
/// the one the applied cloud configuration registered (the
/// wrong-keybag control); the silent install verb refuses on
/// an unescalated connection once a configuration is applied.
async fn run_mcinstall(stream: Box<dyn ByteStream>, device: Arc<Mutex<SimDevice>>) {
    let mut stream = stream;
    {
        let mut d = device.lock().expect("sim lock");
        d.escalated = false;
    }
    loop {
        let Ok(request) = recv_frame(&mut *stream).await else {
            return;
        };
        let name = request
            .get("RequestType")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let response = {
            let mut d = device.lock().expect("sim lock");
            match name.as_str() {
                "HelloHostIdentifier" | "Flush" => ack(),
                "GetCloudConfiguration" => {
                    let mut r = ack();
                    if let Some(cc) = &d.cloud_config {
                        r["CloudConfiguration"] = cc.clone();
                    }
                    r
                }
                "SetCloudConfiguration" => {
                    if let Some(cc) = request.get("CloudConfiguration") {
                        d.cloud_config = Some(cc.clone());
                    }
                    ack()
                }
                "Escalate" => {
                    let registered = d
                        .cloud_config
                        .as_ref()
                        .and_then(|cc| cc.get("SupervisorHostCertificates"))
                        .and_then(Value::as_array)
                        .and_then(|a| a.first())
                        .and_then(plist::data_bytes);
                    let presented = request
                        .get("SupervisorCertificate")
                        .and_then(plist::data_bytes);
                    if registered.is_some() && registered != presented {
                        mc_refusal(1101, "supervisor certificate is not registered")
                    } else {
                        let mut r = ack();
                        r["Challenge"] = plist::data_value(b"fixture-escalate-challenge");
                        r
                    }
                }
                "EscalateResponse" => {
                    let signed = request
                        .get("SignedRequest")
                        .and_then(plist::data_bytes)
                        .unwrap_or_default();
                    if signed.len() > 16 && signed[0] == 0x30 {
                        d.escalated = true;
                        ack()
                    } else {
                        mc_refusal(1102, "signed challenge is not a DER signature")
                    }
                }
                "ProceedWithKeybagMigration" => {
                    if d.escalated {
                        ack()
                    } else {
                        mc_refusal(1103, "keybag migration without escalation")
                    }
                }
                "GetProfileList" => {
                    let mut r = ack();
                    let mut metadata = serde_json::Map::new();
                    for (identifier, profile) in &d.profiles {
                        metadata.insert(
                            identifier.clone(),
                            json!({
                                "PayloadUUID": profile.uuid,
                                "PayloadVersion": profile.version,
                            }),
                        );
                    }
                    r["ProfileMetadata"] = Value::Object(metadata);
                    r
                }
                "InstallProfile" | "InstallProfileSilent" => {
                    if name == "InstallProfileSilent" && d.cloud_config.is_some() && !d.escalated {
                        mc_refusal(1104, "silent install requires escalation")
                    } else if let Some(payload) = request.get("Payload").and_then(plist::data_bytes)
                    {
                        match plist::parse(&payload) {
                            Ok(profile) => {
                                let identifier = profile
                                    .get("PayloadIdentifier")
                                    .and_then(Value::as_str)
                                    .unwrap_or("unknown.profile")
                                    .to_string();
                                let uuid = profile
                                    .get("PayloadUUID")
                                    .and_then(Value::as_str)
                                    .unwrap_or(&identifier)
                                    .to_string();
                                let version = profile
                                    .get("PayloadVersion")
                                    .and_then(Value::as_i64)
                                    .unwrap_or(1);
                                d.profiles.insert(identifier, SimProfile { uuid, version });
                                ack()
                            }
                            Err(_) => mc_refusal(1105, "profile payload is not a plist"),
                        }
                    } else {
                        mc_refusal(1106, "install carries no payload")
                    }
                }
                "RemoveProfile" => {
                    let doc = request
                        .get("ProfileIdentifier")
                        .and_then(plist::data_bytes)
                        .and_then(|bytes| plist::parse(&bytes).ok());
                    let identifier = doc
                        .as_ref()
                        .and_then(|doc| doc.get("PayloadIdentifier"))
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    match identifier {
                        Some(identifier) if d.profiles.remove(&identifier).is_some() => ack(),
                        _ => mc_refusal(1107, "profile is not installed"),
                    }
                }
                "EraseDevice" => {
                    d.erase_count += 1;
                    d.cloud_config = None;
                    d.profiles.clear();
                    d.values.insert("IsSupervised".to_string(), json!(false));
                    ack()
                }
                _ => mc_refusal(1100, "unknown request type"),
            }
        };
        let Ok(frame) = encode_frame(&response) else {
            return;
        };
        if stream.write_all(&frame).await.is_err() {
            return;
        }
        let _ = stream.flush().await;
    }
}

async fn run_lockdown(stream: Box<dyn ByteStream>, device: Arc<Mutex<SimDevice>>) {
    let mut stream = stream;
    loop {
        // The corrupt-fixture control: answer garbage once.
        let corrupt = {
            let mut d = device.lock().expect("sim lock");
            if d.corrupt_next_lockdown_response {
                d.corrupt_next_lockdown_response = false;
                true
            } else {
                false
            }
        };
        if corrupt {
            // A length prefix far past the framed bound.
            if stream.write_all(&[0xFF, 0xFF, 0xFF, 0xFF]).await.is_err() {
                return;
            }
            let _ = stream.flush().await;
            continue;
        }
        let Ok(request) = recv_frame(&mut *stream).await else {
            return;
        };
        let name = request
            .get("Request")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let response = {
            let mut d = device.lock().expect("sim lock");
            match name.as_str() {
                "QueryType" => {
                    let mut r = success("QueryType");
                    r["Type"] = json!("com.apple.mobile.lockdown");
                    r
                }
                "GetValue" => {
                    let mut r = success("GetValue");
                    match request.get("Key").and_then(Value::as_str) {
                        Some("DevicePublicKey") => {
                            r["Value"] = plist::data_value(&d.device_public_key.clone());
                        }
                        Some("DeviceCertificate") if d.paired_host_id.is_some() => {
                            r["Value"] = plist::data_value(
                                b"-----BEGIN CERTIFICATE-----\nFIXTURE-DEVICE-CERT\n-----END CERTIFICATE-----\n",
                            );
                        }
                        Some(key) => {
                            if let Some(v) = d.values.get(key) {
                                r["Value"] = v.clone();
                            } else {
                                r = json!({"Request": "GetValue", "Error": "InvalidService"});
                            }
                        }
                        None => {
                            let mut all = serde_json::Map::new();
                            for (k, v) in &d.values {
                                all.insert(k.clone(), v.clone());
                            }
                            all.insert(
                                "DevicePublicKey".to_string(),
                                plist::data_value(&d.device_public_key.clone()),
                            );
                            all.insert("UniqueDeviceID".to_string(), json!(d.udid.clone()));
                            r["Value"] = Value::Object(all);
                        }
                    }
                    r
                }
                "SetValue" => {
                    if let (Some(key), Some(value)) = (
                        request.get("Key").and_then(Value::as_str),
                        request.get("Value"),
                    ) {
                        d.values.insert(key.to_string(), value.clone());
                    }
                    success("SetValue")
                }
                "Pair" => {
                    if d.pair_refused {
                        json!({"Request": "Pair", "Error": "PasswordProtected"})
                    } else {
                        let host_id = request
                            .get("PairRecord")
                            .and_then(|r| r.get("HostID"))
                            .and_then(Value::as_str)
                            .map(str::to_string);
                        d.paired_host_id = host_id;
                        let mut r = success("Pair");
                        r["EscrowBag"] = plist::data_value(&d.escrow_bag.clone());
                        r
                    }
                }
                "ValidatePair" => {
                    let host_id = request
                        .get("PairRecord")
                        .and_then(|r| r.get("HostID"))
                        .and_then(Value::as_str);
                    if host_id == d.paired_host_id.as_deref() && host_id.is_some() {
                        success("ValidatePair")
                    } else {
                        json!({"Request": "ValidatePair", "Error": "InvalidHostID"})
                    }
                }
                "StartSession" => {
                    let mut r = success("StartSession");
                    r["SessionID"] = json!("fixture-session-1");
                    r["EnableSessionSSL"] = json!(d.session_ssl);
                    r
                }
                "StopSession" => success("StopSession"),
                "StartService" => {
                    let service = request
                        .get("Service")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    match d.services.get(&service) {
                        Some(port) => {
                            let mut r = success("StartService");
                            r["Port"] = json!(port);
                            r["EnableServiceSSL"] = json!(false);
                            r["Service"] = json!(service);
                            r
                        }
                        None => json!({"Request": "StartService", "Error": "InvalidService"}),
                    }
                }
                _ => json!({"Request": name, "Error": "InvalidRequest"}),
            }
        };
        let Ok(frame) = encode_frame(&response) else {
            return;
        };
        if stream.write_all(&frame).await.is_err() {
            return;
        }
        let _ = stream.flush().await;
    }
}

/// The simulated installation_proxy: single-shot status
/// answers; Install derives the bundle id from the staged
/// file name (the fixture contract).
async fn run_instproxy(stream: Box<dyn ByteStream>, device: Arc<Mutex<SimDevice>>) {
    let mut stream = stream;
    loop {
        let Ok(request) = recv_frame(&mut *stream).await else {
            return;
        };
        let response = {
            let mut d = device.lock().expect("sim lock");
            match request.get("Command").and_then(Value::as_str) {
                Some("Browse") => {
                    let apps: Vec<Value> = d.apps.values().cloned().collect();
                    let total = apps.len();
                    json!({
                        "Applications": apps,
                        "CurrentIndex": total,
                        "TotalCount": total,
                        "Status": "Complete",
                    })
                }
                Some("Lookup") => {
                    let id = request
                        .get("ApplicationIdentifier")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let mut result = serde_json::Map::new();
                    if let Some(attrs) = d.apps.get(&id) {
                        result.insert(id, attrs.clone());
                    }
                    json!({"LookupResult": Value::Object(result), "Status": "Complete"})
                }
                Some("Install") => {
                    let path = request
                        .get("Path")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    if d.afc_files.contains_key(&path) {
                        let stem = path
                            .rsplit('/')
                            .next()
                            .unwrap_or("app")
                            .trim_end_matches(".ipa")
                            .to_string();
                        d.apps.insert(
                            stem.clone(),
                            json!({
                                "CFBundleIdentifier": stem,
                                "CFBundleName": stem,
                                "Path": path,
                            }),
                        );
                        json!({"Status": "Complete"})
                    } else {
                        json!({
                            "Error": "InstallFailed",
                            "ErrorDescription": "the staged package is not on the device",
                            "Status": "Complete",
                        })
                    }
                }
                Some("Uninstall") => {
                    let id = request
                        .get("ApplicationIdentifier")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    d.apps.remove(&id);
                    json!({"Status": "Complete"})
                }
                _ => json!({"Error": "UnknownCommand", "Status": "Complete"}),
            }
        };
        let Ok(frame) = encode_frame(&response) else {
            return;
        };
        if stream.write_all(&frame).await.is_err() {
            return;
        }
        let _ = stream.flush().await;
    }
}

/// The simulated AFC peer: the binary packet protocol.
async fn run_afc(stream: Box<dyn ByteStream>, device: Arc<Mutex<SimDevice>>) {
    let mut stream = stream;
    let mut handles: HashMap<u64, (String, usize)> = HashMap::new();
    let mut next_handle: u64 = 100;
    loop {
        let mut header = [0u8; 40];
        if stream.read_exact(&mut header).await.is_err() {
            return;
        }
        if &header[0..8] != b"CFA6LPAA" {
            return;
        }
        let field = |at: usize| u64::from_le_bytes(header[at..at + 8].try_into().unwrap_or([0; 8]));
        let entire = field(8) as usize;
        let packet_number = field(24);
        let operation = field(32);
        if entire < 40 || entire > 2 * 1024 * 1024 {
            return;
        }
        let mut payload = vec![0u8; entire - 40];
        if !payload.is_empty() && stream.read_exact(&mut payload).await.is_err() {
            return;
        }
        let (op, body): (u64, Vec<u8>) = {
            let mut d = device.lock().expect("sim lock");
            match operation {
                11 => (
                    2,
                    b"Model\0FixturePhone\0FSBlockSize\04096\0FSTotalBytes\064000000000\0FSFreeBytes\032000000000\0"
                        .to_vec(),
                ),
                10 => {
                    let path = String::from_utf8_lossy(&payload).into_owned();
                    if let Some(bytes) = d.afc_files.get(&path) {
                        (
                            2,
                            format!("st_size\0{}\0st_ifmt\0S_IFREG\0", bytes.len()).into_bytes(),
                        )
                    } else if d.afc_dirs.contains(&path) {
                        (2, b"st_size\04096\0st_ifmt\0S_IFDIR\0".to_vec())
                    } else {
                        (1, 8u64.to_le_bytes().to_vec())
                    }
                }
                3 => {
                    let path = String::from_utf8_lossy(&payload).into_owned();
                    let prefix = if path == "/" {
                        "/".to_string()
                    } else {
                        format!("{path}/")
                    };
                    let mut names: Vec<String> = Vec::new();
                    for key in d.afc_files.keys().chain(d.afc_dirs.iter()) {
                        if let Some(rest) = key.strip_prefix(&prefix) {
                            if !rest.is_empty() && !rest.contains('/') {
                                names.push(rest.to_string());
                            }
                        }
                    }
                    names.sort();
                    let mut out = Vec::new();
                    for name in names {
                        out.extend_from_slice(name.as_bytes());
                        out.push(0);
                    }
                    (2, out)
                }
                9 => {
                    let path = String::from_utf8_lossy(&payload).into_owned();
                    if !d.afc_dirs.contains(&path) {
                        d.afc_dirs.push(path);
                    }
                    (1, 0u64.to_le_bytes().to_vec())
                }
                8 => {
                    let path = String::from_utf8_lossy(&payload).into_owned();
                    let had_file = d.afc_files.remove(&path).is_some();
                    let had_dir = d.afc_dirs.iter().position(|p| p == &path).map(|i| {
                        d.afc_dirs.remove(i);
                    });
                    if had_file || had_dir.is_some() {
                        (1, 0u64.to_le_bytes().to_vec())
                    } else {
                        (1, 8u64.to_le_bytes().to_vec())
                    }
                }
                13 => {
                    if payload.len() < 8 {
                        (1, 7u64.to_le_bytes().to_vec())
                    } else {
                        let path =
                            String::from_utf8_lossy(&payload[8..]).into_owned();
                        next_handle += 1;
                        handles.insert(next_handle, (path, 0));
                        (14, next_handle.to_le_bytes().to_vec())
                    }
                }
                16 => {
                    if payload.len() < 8 {
                        (1, 7u64.to_le_bytes().to_vec())
                    } else {
                        let handle =
                            u64::from_le_bytes(payload[0..8].try_into().unwrap_or([0; 8]));
                        match handles.get(&handle) {
                            Some((path, _)) => {
                                let path = path.clone();
                                d.afc_files
                                    .entry(path)
                                    .or_default()
                                    .extend_from_slice(&payload[8..]);
                                (1, 0u64.to_le_bytes().to_vec())
                            }
                            None => (1, 7u64.to_le_bytes().to_vec()),
                        }
                    }
                }
                15 => {
                    if payload.len() < 16 {
                        (1, 7u64.to_le_bytes().to_vec())
                    } else {
                        let handle =
                            u64::from_le_bytes(payload[0..8].try_into().unwrap_or([0; 8]));
                        let want =
                            u64::from_le_bytes(payload[8..16].try_into().unwrap_or([0; 8]))
                                as usize;
                        match handles.get_mut(&handle) {
                            Some((path, cursor)) => {
                                let bytes = d.afc_files.get(path).cloned().unwrap_or_default();
                                let start = (*cursor).min(bytes.len());
                                let end = (start + want).min(bytes.len());
                                *cursor = end;
                                (2, bytes[start..end].to_vec())
                            }
                            None => (1, 7u64.to_le_bytes().to_vec()),
                        }
                    }
                }
                20 => {
                    if payload.len() >= 8 {
                        let handle =
                            u64::from_le_bytes(payload[0..8].try_into().unwrap_or([0; 8]));
                        handles.remove(&handle);
                    }
                    (1, 0u64.to_le_bytes().to_vec())
                }
                _ => (1, 6u64.to_le_bytes().to_vec()),
            }
        };
        let total = (40 + body.len()) as u64;
        let mut frame = Vec::with_capacity(40 + body.len());
        frame.extend_from_slice(b"CFA6LPAA");
        frame.extend_from_slice(&total.to_le_bytes());
        frame.extend_from_slice(&total.to_le_bytes());
        frame.extend_from_slice(&packet_number.to_le_bytes());
        frame.extend_from_slice(&op.to_le_bytes());
        frame.extend_from_slice(&body);
        if stream.write_all(&frame).await.is_err() {
            return;
        }
        let _ = stream.flush().await;
    }
}

/// The simulated misagent: provisioning profiles.
async fn run_misagent(stream: Box<dyn ByteStream>, device: Arc<Mutex<SimDevice>>) {
    let mut stream = stream;
    loop {
        let Ok(request) = recv_frame(&mut *stream).await else {
            return;
        };
        let response = {
            let mut d = device.lock().expect("sim lock");
            match request.get("Action").and_then(Value::as_str) {
                Some("Install") => {
                    let bytes = request
                        .get("Profile")
                        .and_then(plist::data_bytes)
                        .unwrap_or_default();
                    let identifier = plist::parse(&bytes)
                        .ok()
                        .and_then(|v| {
                            v.get("PayloadIdentifier")
                                .and_then(Value::as_str)
                                .map(str::to_string)
                        })
                        .unwrap_or_else(|| "misagent.profile".to_string());
                    d.misagent_profiles.insert(identifier, bytes);
                    json!({"Status": 0})
                }
                Some("Remove") => {
                    let doc = request
                        .get("ProfileIdentifier")
                        .and_then(plist::data_bytes)
                        .and_then(|bytes| plist::parse(&bytes).ok());
                    let identifier = doc
                        .as_ref()
                        .and_then(|doc| doc.get("PayloadIdentifier"))
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    match identifier {
                        Some(id) if d.misagent_profiles.remove(&id).is_some() => {
                            json!({"Status": 0})
                        }
                        _ => json!({"Status": -1}),
                    }
                }
                Some("Copy") => {
                    let mut profiles = serde_json::Map::new();
                    for (id, bytes) in &d.misagent_profiles {
                        profiles.insert(id.clone(), plist::data_value(bytes));
                    }
                    json!({"Status": 0, "Profiles": Value::Object(profiles)})
                }
                _ => json!({"Status": -1}),
            }
        };
        let Ok(frame) = encode_frame(&response) else {
            return;
        };
        if stream.write_all(&frame).await.is_err() {
            return;
        }
        let _ = stream.flush().await;
    }
}

/// The simulated mobilebackup2 peer: on Backup it offers its
/// fixture files (names, then one contents array), asks the
/// free space, and closes clean; on Restore it names the
/// files it wants and records what arrives.
async fn run_backup2(stream: Box<dyn ByteStream>, device: Arc<Mutex<SimDevice>>) {
    let mut stream = stream;
    loop {
        let Ok(message) = recv_frame(&mut *stream).await else {
            return;
        };
        match message.get("MessageName").and_then(Value::as_str) {
            Some("Hello") => {
                let response = json!({
                    "MessageName": "Response",
                    "ProtocolVersion": "2.1",
                });
                let Ok(frame) = encode_frame(&response) else {
                    return;
                };
                if stream.write_all(&frame).await.is_err() {
                    return;
                }
                let _ = stream.flush().await;
            }
            Some("Backup") => {
                let files = {
                    let d = device.lock().expect("sim lock");
                    d.backup_files.clone()
                };
                let names: Vec<Value> = files
                    .iter()
                    .map(|(domain, path, _)| json!({"Domain": domain, "Path": path}))
                    .collect();
                let contents: Vec<Value> = files
                    .iter()
                    .map(|(_, _, bytes)| plist::data_value(bytes))
                    .collect();
                for message in [
                    json!(["DLMessageDownloadFiles", names]),
                    Value::Array(contents),
                    json!(["DLMessageGetFreeDiskSpace"]),
                ] {
                    let Ok(frame) = encode_frame(&message) else {
                        return;
                    };
                    if stream.write_all(&frame).await.is_err() {
                        return;
                    }
                    let _ = stream.flush().await;
                }
                // The host's free-space answer.
                let Ok(_answer) = recv_frame(&mut *stream).await else {
                    return;
                };
                let done = json!([
                    "DLMessageProcessMessage",
                    {"ErrorCode": 0, "ErrorDescription": ""}
                ]);
                let Ok(frame) = encode_frame(&done) else {
                    return;
                };
                if stream.write_all(&frame).await.is_err() {
                    return;
                }
                let _ = stream.flush().await;
                return;
            }
            Some("Restore") => {
                let files = {
                    let d = device.lock().expect("sim lock");
                    d.backup_files.clone()
                };
                let names: Vec<Value> = files
                    .iter()
                    .map(|(domain, path, _)| json!({"Domain": domain, "Path": path}))
                    .collect();
                let request = json!(["DLMessageUploadFiles", names]);
                let Ok(frame) = encode_frame(&request) else {
                    return;
                };
                if stream.write_all(&frame).await.is_err() {
                    return;
                }
                let _ = stream.flush().await;
                let Ok(contents) = recv_frame(&mut *stream).await else {
                    return;
                };
                {
                    let mut d = device.lock().expect("sim lock");
                    if let Some(data) = contents.as_array() {
                        for (index, (domain, path, _)) in files.iter().enumerate() {
                            let bytes = data
                                .get(index)
                                .and_then(plist::data_bytes)
                                .unwrap_or_default();
                            d.restored.insert(format!("{domain}|{path}"), bytes);
                        }
                    }
                }
                let done = json!([
                    "DLMessageProcessMessage",
                    {"ErrorCode": 0, "ErrorDescription": ""}
                ]);
                let Ok(frame) = encode_frame(&done) else {
                    return;
                };
                if stream.write_all(&frame).await.is_err() {
                    return;
                }
                let _ = stream.flush().await;
                return;
            }
            _ => return,
        }
    }
}

/// Send one restored-service message; false when the stream
/// is gone.
async fn restored_send(stream: &mut Box<dyn ByteStream>, message: Value) -> bool {
    let Ok(frame) = encode_frame(&message) else {
        return false;
    };
    stream.write_all(&frame).await.is_ok() && stream.flush().await.is_ok()
}

/// The simulated restored peer: demands a personalized
/// ticket, asks for the two fixture components in order,
/// reports progress, and closes successful. A Restore dict
/// without a ticket is refused on the spot.
async fn run_restored(stream: Box<dyn ByteStream>, device: Arc<Mutex<SimDevice>>) {
    let mut stream = stream;
    let Ok(request) = recv_frame(&mut *stream).await else {
        return;
    };
    {
        let mut d = device.lock().expect("sim lock");
        d.restored_contacted = true;
        d.restored_requests.push(request.clone());
    }
    if request
        .get("ApImg4Ticket")
        .and_then(plist::data_bytes)
        .is_none()
    {
        let _ = restored_send(
            &mut stream,
            json!({"MsgType": "Status", "Error": "restore requires a personalized ticket"}),
        )
        .await;
        return;
    }
    for (index, name) in ["SystemImage", "BasebandFirmware"].iter().enumerate() {
        if index > 0 {
            if !restored_send(
                &mut stream,
                json!({"MsgType": "Progress", "Operation": "Writing filesystem", "Progress": 50}),
            )
            .await
            {
                return;
            }
        }
        if !restored_send(
            &mut stream,
            json!({"MsgType": "DataRequest", "DataType": name}),
        )
        .await
        {
            return;
        }
        let Ok(reply) = recv_frame(&mut *stream).await else {
            return;
        };
        let bytes = reply
            .get("ImageData")
            .and_then(plist::data_bytes)
            .unwrap_or_default();
        let mut d = device.lock().expect("sim lock");
        d.restored_data.insert(name.to_string(), bytes);
    }
    let _ = restored_send(
        &mut stream,
        json!({"MsgType": "Progress", "Operation": "Finishing", "Progress": 100}),
    )
    .await;
    let _ = restored_send(
        &mut stream,
        json!({"MsgType": "Status", "Successful": true}),
    )
    .await;
}
