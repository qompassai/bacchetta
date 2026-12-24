//! The IPSW restore conversation (DESIGN.md §1, census
//! C-14) and the TSS personalization seam.
//!
//! Two halves, deliberately separated:
//!
//! - **Personalization (TSS)** sits behind the
//!   [`TssTransport`] trait. The fixture transport answers
//!   from a canned response and records every request — it
//!   is the only transport any test constructs. The live
//!   transport POSTs the request plist to Apple's TSS
//!   endpoint through a bounded `curl` subprocess (the tree's
//!   subprocess precedent); it is code-reviewed against both
//!   oracle implementations and is **unexercised** — no test,
//!   fixture, or lane run has ever pointed it at the network
//!   (failure class F4 is structural here, not aspirational).
//! - **The restore conversation** runs over the restored
//!   service stream: the host sends the Restore dict with the
//!   personalized ticket, the device asks for components by
//!   name (`DataRequest`), reports `Progress`, and closes
//!   with a `Status` — success is the device's word, never
//!   assumed.
//!
//! Input contract: an *extracted* IPSW layout — a directory
//! carrying `BuildManifest.plist` plus the component files
//! the manifest names. (The oracles consume the same layout
//! after their own unzip step; no zip implementation is in
//! the offline dependency set, and the container step is
//! mechanical, so it stays outside this client.)

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde_json::{Value, json};

use crate::plist;

use super::lockdown::{encode_frame, recv_frame};
use super::transport::{BoxFuture, ByteStream, UsbError, UsbResult, write_bounded};

/// The restored service name.
pub const SERVICE_NAME: &str = "com.apple.restored";

/// A personalization transport: one request plist in, one
/// response plist out.
pub trait TssTransport: Send + Sync {
    fn request<'a>(&'a self, request: &'a Value) -> BoxFuture<'a, UsbResult<Value>>;
}

/// The fixture transport: canned response, recorded
/// requests. The only transport the suites construct.
pub struct FixtureTssTransport {
    response: Value,
    requests: Mutex<Vec<Value>>,
}

impl FixtureTssTransport {
    pub fn new(response: Value) -> FixtureTssTransport {
        FixtureTssTransport {
            response,
            requests: Mutex::new(Vec::new()),
        }
    }

    /// A response carrying a fixture ticket.
    pub fn with_ticket(ticket: &[u8]) -> FixtureTssTransport {
        FixtureTssTransport::new(json!({
            "STATUS": 0,
            "ApImg4Ticket": plist::data_value(ticket),
        }))
    }

    pub fn requests(&self) -> Vec<Value> {
        self.requests.lock().expect("fixture lock").clone()
    }
}

impl TssTransport for FixtureTssTransport {
    fn request<'a>(&'a self, request: &'a Value) -> BoxFuture<'a, UsbResult<Value>> {
        Box::pin(async move {
            self.requests
                .lock()
                .expect("fixture lock")
                .push(request.clone());
            Ok(self.response.clone())
        })
    }
}

/// The live transport: a bounded curl POST of the request
/// plist to the TSS endpoint, the response scanned for its
/// plist body. **Unexercised by design** (see the module
/// doc): it exists so the production backend has a real
/// route, reviewed against the oracle descriptions of the
/// TSS exchange.
pub struct LiveTssTransport {
    scratch: PathBuf,
}

impl LiveTssTransport {
    pub fn new(home: &Path) -> LiveTssTransport {
        LiveTssTransport {
            scratch: home.join("usb").join("tss-scratch"),
        }
    }
}

impl TssTransport for LiveTssTransport {
    fn request<'a>(&'a self, request: &'a Value) -> BoxFuture<'a, UsbResult<Value>> {
        Box::pin(async move {
            std::fs::create_dir_all(&self.scratch)
                .map_err(|e| UsbError::new("tss_scratch_error", e.to_string()))?;
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let req_path = self.scratch.join(format!("tss-request-{stamp}.plist"));
            let resp_path = self.scratch.join(format!("tss-response-{stamp}.bin"));
            let body = plist::to_string(request)?;
            std::fs::write(&req_path, body)
                .map_err(|e| UsbError::new("tss_scratch_error", e.to_string()))?;
            let outcome = run_curl(&req_path, &resp_path).await;
            let _ = std::fs::remove_file(&req_path);
            outcome?;
            let raw = std::fs::read(&resp_path)
                .map_err(|e| UsbError::new("tss_response_error", e.to_string()))?;
            let _ = std::fs::remove_file(&resp_path);
            parse_tss_body(&raw)
        })
    }
}

/// One bounded curl invocation: fixed program, argv never
/// through a shell, 30-second ceiling, output to a file the
/// caller bounds on read.
async fn run_curl(req_path: &Path, resp_path: &Path) -> UsbResult<()> {
    let mut command = tokio::process::Command::new("curl");
    command
        .arg("-sS")
        .arg("--fail")
        .arg("--max-time")
        .arg("30")
        .arg("-H")
        .arg("Content-Type: text/x-xml-plist")
        .arg("--data-binary")
        .arg(format!("@{}", req_path.display()))
        .arg("-o")
        .arg(resp_path)
        .arg("https://gs.apple.com/TSS/controller?action=2")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let mut child = command
        .spawn()
        .map_err(|e| UsbError::new("tss_unavailable", format!("cannot run curl: {e}")))?;
    match tokio::time::timeout(std::time::Duration::from_secs(35), child.wait()).await {
        Ok(Ok(status)) if status.success() => Ok(()),
        Ok(Ok(status)) => Err(UsbError::new(
            "tss_request_failed",
            format!("curl exited with {status}"),
        )),
        Ok(Err(e)) => Err(UsbError::new("tss_request_failed", e.to_string())),
        Err(_) => {
            let _ = child.kill().await;
            Err(UsbError::new("tss_request_failed", "curl timed out"))
        }
    }
}

/// The TSS body carries a `STATUS=…&MESSAGE=…` preamble ahead
/// of the plist document; the document is what parses.
fn parse_tss_body(raw: &[u8]) -> UsbResult<Value> {
    if raw.len() > 4 * 1024 * 1024 {
        return Err(UsbError::new(
            "tss_response_error",
            "TSS response exceeds the 4 MiB bound",
        ));
    }
    let text = String::from_utf8_lossy(raw);
    if let Some(status) = text
        .split('&')
        .next()
        .and_then(|s| s.strip_prefix("STATUS="))
        && status != "0"
    {
        return Err(UsbError::new(
            "tss_refused",
            format!("TSS answered STATUS={status}"),
        ));
    }
    let start = text.find("<?xml").ok_or_else(|| {
        UsbError::new(
            "tss_response_error",
            "TSS response carries no plist document",
        )
    })?;
    Ok(plist::parse(text[start..].as_bytes())?)
}

/// Build the personalization request from the device ECID
/// and the build manifest's first identity.
pub fn build_tss_request(ecid: u64, manifest: &Value) -> UsbResult<Value> {
    let identity = manifest
        .get("BuildIdentities")
        .and_then(Value::as_array)
        .and_then(|list| list.first())
        .ok_or_else(|| {
            UsbError::new(
                "ipsw_manifest_invalid",
                "manifest carries no build identity",
            )
        })?;
    let mut components = serde_json::Map::new();
    if let Some(entries) = identity.get("Manifest").and_then(Value::as_object) {
        for (name, entry) in entries {
            let digest = entry.get("Digest").cloned().unwrap_or(Value::Null);
            components.insert(name.clone(), json!({"Digest": digest, "Trusted": true}));
        }
    }
    Ok(json!({
        "@ApImg4,Trusted": true,
        "ApECID": ecid,
        "ApChipID": identity.get("ApChipID").cloned().unwrap_or(Value::Null),
        "ApBoardID": identity.get("ApBoardID").cloned().unwrap_or(Value::Null),
        "ApSecurityDomain": 1,
        "ApNonce": plist::data_value(&[0u8; 8]),
        "Components": Value::Object(components),
    }))
}

/// Extract the ticket from a TSS response; a nonzero STATUS
/// or a missing ticket is the refusal, typed.
pub fn ticket_from_response(response: &Value) -> UsbResult<Vec<u8>> {
    if let Some(status) = response.get("STATUS").and_then(Value::as_i64)
        && status != 0
    {
        return Err(UsbError::new(
            "tss_refused",
            format!("TSS answered STATUS={status}"),
        ));
    }
    response
        .get("ApImg4Ticket")
        .and_then(plist::data_bytes)
        .ok_or_else(|| UsbError::new("tss_response_error", "TSS response carries no ApImg4Ticket"))
}

/// Read an extracted IPSW directory's build manifest.
pub fn read_build_manifest(ipsw_dir: &Path) -> UsbResult<Value> {
    let path = ipsw_dir.join("BuildManifest.plist");
    let bytes = std::fs::read(&path).map_err(|e| {
        UsbError::new(
            "ipsw_unreadable",
            format!("cannot read {}: {e}", path.display()),
        )
    })?;
    Ok(plist::parse(&bytes)?)
}

/// Component name → file path, from the manifest's first
/// identity (`Info.Path` per component).
pub fn component_paths(ipsw_dir: &Path, manifest: &Value) -> HashMap<String, PathBuf> {
    let mut out = HashMap::new();
    let identity = manifest
        .get("BuildIdentities")
        .and_then(Value::as_array)
        .and_then(|list| list.first());
    if let Some(entries) = identity
        .and_then(|i| i.get("Manifest"))
        .and_then(Value::as_object)
    {
        for (name, entry) in entries {
            if let Some(rel) = entry
                .get("Info")
                .and_then(|info| info.get("Path"))
                .and_then(Value::as_str)
            {
                out.insert(name.clone(), ipsw_dir.join(rel));
            }
        }
    }
    out
}

/// What a completed restore moved.
pub struct RestoreOutcome {
    /// sha256 hex of the personalized ticket (safe to print;
    /// the ticket itself is a device-bound artefact).
    pub ticket_fingerprint: String,
    pub components_sent: Vec<String>,
    pub final_progress: u32,
}

/// The restore conversation over one service stream.
/// `component` answers a DataRequest name with the payload
/// bytes from the extracted IPSW layout.
pub async fn run_restore(
    stream: Box<dyn ByteStream>,
    options: &Value,
    ticket: &[u8],
    component: &(dyn Fn(&str) -> Option<Vec<u8>> + Sync),
) -> UsbResult<RestoreOutcome> {
    let mut stream = stream;
    let hello = json!({
        "MsgType": "Restore",
        "RestoreProtocolVersion": 14,
        "RestoreOptions": options,
        "ApImg4Ticket": plist::data_value(ticket),
    });
    let frame = encode_frame(&hello)?;
    write_bounded(&mut *stream, &frame).await?;
    let mut sent = Vec::new();
    let mut progress = 0u32;
    loop {
        let message = recv_frame(&mut *stream).await.map_err(|e| {
            if sent.is_empty() && progress == 0 {
                e
            } else {
                UsbError::new(
                    "restore_incomplete",
                    format!("the restore stream ended before a final status: {e}"),
                )
            }
        })?;
        match message.get("MsgType").and_then(Value::as_str) {
            Some("DataRequest") => {
                let name = message
                    .get("DataType")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let bytes = component(&name).ok_or_else(|| {
                    UsbError::new(
                        "restore_component_missing",
                        format!(
                            "the device asked for component {name:?}, absent from the IPSW layout"
                        ),
                    )
                })?;
                sent.push(name.clone());
                let reply = json!({
                    "MsgType": "Data",
                    "DataType": name,
                    "ImageData": plist::data_value(&bytes),
                });
                let frame = encode_frame(&reply)?;
                write_bounded(&mut *stream, &frame).await?;
            }
            Some("Progress") => {
                if let Some(p) = message.get("Progress").and_then(Value::as_u64) {
                    progress = progress.max(p as u32);
                }
            }
            Some("Status") => {
                if let Some(error) = message.get("Error").and_then(Value::as_str) {
                    return Err(UsbError::new(
                        "device_error",
                        format!("restore failed on the device: {error}"),
                    ));
                }
                if message.get("Successful").and_then(Value::as_bool) == Some(true) {
                    return Ok(RestoreOutcome {
                        ticket_fingerprint: crate::plist::hex_encode(&crate::approval::sha256(
                            ticket,
                        )),
                        components_sent: sent,
                        final_progress: progress,
                    });
                }
            }
            _ => continue,
        }
    }
}
