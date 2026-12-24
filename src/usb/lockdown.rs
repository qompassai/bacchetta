//! The lockdown family (DESIGN.md §1, census C-02/C-03): the
//! device's own control channel, reached through a usbmux
//! `Connect` to port 62078.
//!
//! Wire shape (oracle-evidenced; libimobiledevice, go-ios, and
//! pymobiledevice3 agree): each message is a 4-byte big-endian
//! length followed by that many bytes of XML plist. A request
//! dict carries `Label` and `Request`; a response echoes
//! `Request` and carries either `Result: "Success"` plus the
//! operation's payload, or an `Error` string. The client checks
//! both — a response whose `Request` does not echo the request,
//! or whose result is not success, is a typed error, never a
//! partial read.
//!
//! Sessions: `StartSession` answers a `SessionID` and
//! `EnableSessionSSL`. When SSL is enabled the stream upgrades
//! to TLS with the pair-record certificates (the lockdown TLS
//! module carries that half); the value-level protocol above
//! the upgrade is unchanged.

use serde_json::{Value, json};

use crate::plist;

use super::pairrecord::PairRecord;
use super::transport::{
    ByteStream, MAX_MESSAGE_BYTES, UsbError, UsbResult, read_bounded, write_bounded,
};

/// Frame one plist value as a lockdown message.
pub fn encode_frame(payload: &Value) -> UsbResult<Vec<u8>> {
    let body = plist::to_string(payload)?;
    if body.len() > MAX_MESSAGE_BYTES {
        return Err(UsbError::new(
            "message_too_large",
            format!("lockdown message exceeds the {MAX_MESSAGE_BYTES}-byte bound"),
        ));
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body.as_bytes());
    Ok(out)
}

/// Read one framed lockdown message.
pub async fn recv_frame(stream: &mut dyn ByteStream) -> UsbResult<Value> {
    let mut prefix = [0u8; 4];
    read_bounded(stream, &mut prefix).await?;
    let len = u32::from_be_bytes(prefix) as usize;
    if len == 0 || len > MAX_MESSAGE_BYTES {
        return Err(UsbError::new(
            "lockdown_protocol_error",
            format!("lockdown frame length {len} is outside the framed bound"),
        ));
    }
    let mut body = vec![0u8; len];
    read_bounded(stream, &mut body).await?;
    Ok(plist::parse(&body)?)
}

/// What `StartSession` established.
#[derive(Clone, Debug)]
pub struct Session {
    pub session_id: String,
    pub enable_ssl: bool,
}

/// What `StartService` established: connect (through the mux) to
/// this port on the device; TLS first when `enable_ssl`.
#[derive(Clone, Debug)]
pub struct ServiceStart {
    pub name: String,
    pub port: u16,
    pub enable_ssl: bool,
}

/// A lockdown conversation over one byte stream.
pub struct LockdownClient {
    stream: Box<dyn ByteStream>,
    label: String,
}

impl LockdownClient {
    pub fn new(stream: Box<dyn ByteStream>) -> LockdownClient {
        LockdownClient {
            stream,
            label: "bacchetta".to_string(),
        }
    }

    pub fn into_stream(self) -> Box<dyn ByteStream> {
        self.stream
    }

    /// Send one request dict and return the response, with the
    /// family's result discipline applied: the response must
    /// echo the request name, must not carry an `Error`, and —
    /// when it carries `Result` at all — the result must be
    /// `Success`.
    pub async fn request(&mut self, mut body: serde_json::Map<String, Value>) -> UsbResult<Value> {
        let name = body
            .get("Request")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        body.entry("Label".to_string())
            .or_insert_with(|| json!(self.label));
        let frame = encode_frame(&Value::Object(body))?;
        write_bounded(&mut *self.stream, &frame).await?;
        let response = recv_frame(&mut *self.stream).await?;
        if let Some(error) = response.get("Error").and_then(Value::as_str) {
            return Err(UsbError::new(
                "device_error",
                format!("lockdown {name} failed on the device: {error}"),
            ));
        }
        let echoed = response
            .get("Request")
            .and_then(Value::as_str)
            .unwrap_or("");
        if echoed != name {
            return Err(UsbError::new(
                "lockdown_protocol_error",
                format!("lockdown answered Request {echoed:?} for a {name:?} request"),
            ));
        }
        if let Some(result) = response.get("Result").and_then(Value::as_str)
            && result != "Success"
        {
            return Err(UsbError::new(
                "device_error",
                format!("lockdown {name} returned Result {result:?}"),
            ));
        }
        Ok(response)
    }

    /// `QueryType` — the channel's identity handshake.
    pub async fn query_type(&mut self) -> UsbResult<String> {
        let mut body = serde_json::Map::new();
        body.insert("Request".to_string(), json!("QueryType"));
        let response = self.request(body).await?;
        response
            .get("Type")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| {
                UsbError::new(
                    "lockdown_protocol_error",
                    "QueryType response carries no Type",
                )
            })
    }

    /// `GetValue` for one key (C-03).
    pub async fn get_value(&mut self, key: &str) -> UsbResult<Value> {
        let mut body = serde_json::Map::new();
        body.insert("Request".to_string(), json!("GetValue"));
        body.insert("Key".to_string(), json!(key));
        let response = self.request(body).await?;
        response.get("Value").cloned().ok_or_else(|| {
            UsbError::new(
                "lockdown_protocol_error",
                format!("GetValue {key} response carries no Value"),
            )
        })
    }

    /// `GetValue` with no key: the whole lockdown value dict.
    pub async fn get_all_values(&mut self) -> UsbResult<Value> {
        let mut body = serde_json::Map::new();
        body.insert("Request".to_string(), json!("GetValue"));
        let response = self.request(body).await?;
        response.get("Value").cloned().ok_or_else(|| {
            UsbError::new(
                "lockdown_protocol_error",
                "GetValue response carries no Value",
            )
        })
    }

    /// `GetValue` in a domain (the channel several services use
    /// for their own namespaces).
    pub async fn get_value_domain(&mut self, domain: &str, key: &str) -> UsbResult<Value> {
        let mut body = serde_json::Map::new();
        body.insert("Request".to_string(), json!("GetValue"));
        body.insert("Domain".to_string(), json!(domain));
        body.insert("Key".to_string(), json!(key));
        let response = self.request(body).await?;
        response.get("Value").cloned().ok_or_else(|| {
            UsbError::new(
                "lockdown_protocol_error",
                format!("GetValue {domain}/{key} response carries no Value"),
            )
        })
    }

    /// `SetValue` for one key (C-03).
    pub async fn set_value(&mut self, key: &str, value: Value) -> UsbResult<()> {
        let mut body = serde_json::Map::new();
        body.insert("Request".to_string(), json!("SetValue"));
        body.insert("Key".to_string(), json!(key));
        body.insert("Value".to_string(), value);
        self.request(body).await?;
        Ok(())
    }

    /// `Pair` (C-02): present the pair record and ask the device
    /// to trust this host. Returns the escrow bag the device
    /// hands back. The user must confirm on the device — a locked
    /// or unconfirmed device answers with an `Error`, which this
    /// returns as one.
    pub async fn pair(
        &mut self,
        record: &PairRecord,
        device_public_key: &[u8],
    ) -> UsbResult<Option<Vec<u8>>> {
        let mut body = serde_json::Map::new();
        body.insert("Request".to_string(), json!("Pair"));
        body.insert(
            "PairRecord".to_string(),
            record.to_wire_plist(Some(device_public_key)),
        );
        let mut options = serde_json::Map::new();
        options.insert("ExtendedPairingErrors".to_string(), json!(true));
        body.insert("Options".to_string(), Value::Object(options));
        let response = self.request(body).await?;
        Ok(response.get("EscrowBag").and_then(plist::data_bytes))
    }

    /// `ValidatePair`: prove a held record still pairs.
    pub async fn validate_pair(&mut self, record: &PairRecord) -> UsbResult<()> {
        let mut body = serde_json::Map::new();
        body.insert("Request".to_string(), json!("ValidatePair"));
        body.insert("PairRecord".to_string(), record.to_wire_plist(None));
        self.request(body).await?;
        Ok(())
    }

    /// `StartSession` with the pair record's identity.
    pub async fn start_session(&mut self, record: &PairRecord) -> UsbResult<Session> {
        let mut body = serde_json::Map::new();
        body.insert("Request".to_string(), json!("StartSession"));
        body.insert("HostID".to_string(), json!(record.host_id));
        body.insert("SystemBUID".to_string(), json!(record.system_buid));
        let response = self.request(body).await?;
        let session_id = response
            .get("SessionID")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| {
                UsbError::new(
                    "lockdown_protocol_error",
                    "StartSession response carries no SessionID",
                )
            })?;
        let enable_ssl = response
            .get("EnableSessionSSL")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        Ok(Session {
            session_id,
            enable_ssl,
        })
    }

    /// `StopSession`.
    pub async fn stop_session(&mut self, session_id: &str) -> UsbResult<()> {
        let mut body = serde_json::Map::new();
        body.insert("Request".to_string(), json!("StopSession"));
        body.insert("SessionID".to_string(), json!(session_id));
        self.request(body).await?;
        Ok(())
    }

    /// `StartService` (inside a session): where a device service
    /// listens, and whether it wants TLS.
    pub async fn start_service(&mut self, service: &str) -> UsbResult<ServiceStart> {
        let mut body = serde_json::Map::new();
        body.insert("Request".to_string(), json!("StartService"));
        body.insert("Service".to_string(), json!(service));
        let response = self.request(body).await?;
        let port = response
            .get("Port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .ok_or_else(|| {
                UsbError::new(
                    "lockdown_protocol_error",
                    format!("StartService {service} response carries no usable Port"),
                )
            })?;
        Ok(ServiceStart {
            name: service.to_string(),
            port,
            enable_ssl: response
                .get("EnableServiceSSL")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        })
    }
}
