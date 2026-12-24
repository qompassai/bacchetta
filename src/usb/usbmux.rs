//! The usbmux client protocol (DESIGN.md §1, census C-01):
//! bacchetta speaks to the system usbmuxd itself, clean-room —
//! the daemon is host infrastructure, the protocol is ours.
//!
//! Wire shape (oracle-evidenced: libusbmuxd, go-ios, and the
//! published protocol write-ups agree): every message is a
//! 16-byte little-endian header — total length including the
//! header, version 1, message type 8 (plist), and a client-chosen
//! tag the response echoes — followed by an XML plist whose
//! `MessageType` key names the operation. A successful `Connect`
//! ends the mux conversation on that stream: from then on the
//! stream is a raw pipe to the named port on the device, and the
//! lockdown family (4-byte big-endian length + plist) frames it.
//!
//! Two protocol facts are load-bearing and pinned by tests:
//! the `SerialNumber` property of an attachment is the device
//! UDID, and `Connect`'s `PortNumber` is the port with its bytes
//! swapped (network byte order carried in a plist integer —
//! lockdown's 62078 goes on the wire as 32498).

use serde_json::{Value, json};

use crate::plist;

use super::transport::{
    ByteStream, MAX_MESSAGE_BYTES, MuxFactory, UsbError, UsbResult, read_bounded, write_bounded,
};

/// The usbmux port lockdownd listens on.
pub const LOCKDOWN_PORT: u16 = 62078;

const MUX_VERSION: u32 = 1;
const MUX_MESSAGE_PLIST: u32 = 8;
const HEADER_BYTES: usize = 16;

/// One attached device as the mux reports it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttachedDevice {
    /// The mux's runtime index for this attachment. Volatile:
    /// valid only for connections made while it lasts.
    pub device_id: u32,
    /// The device UDID (the attachment's `SerialNumber`).
    pub udid: String,
    /// `USB` or `Network`.
    pub connection_type: String,
    /// USB product id, when the mux reports one.
    pub product_id: Option<u32>,
}

/// Frame one plist payload as a usbmux message.
pub fn encode_message(tag: u32, payload: &Value) -> UsbResult<Vec<u8>> {
    let body = plist::to_string(payload)?;
    let total = HEADER_BYTES
        .checked_add(body.len())
        .filter(|t| *t <= MAX_MESSAGE_BYTES)
        .ok_or_else(|| {
            UsbError::new(
                "message_too_large",
                format!("usbmux message exceeds the {MAX_MESSAGE_BYTES}-byte bound"),
            )
        })?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(&MUX_VERSION.to_le_bytes());
    out.extend_from_slice(&MUX_MESSAGE_PLIST.to_le_bytes());
    out.extend_from_slice(&tag.to_le_bytes());
    out.extend_from_slice(body.as_bytes());
    Ok(out)
}

/// Read one framed usbmux message: `(tag, payload)`.
pub async fn recv_message(stream: &mut dyn ByteStream) -> UsbResult<(u32, Value)> {
    let mut header = [0u8; HEADER_BYTES];
    read_bounded(stream, &mut header).await?;
    let total = u32::from_le_bytes(header[0..4].try_into().expect("4 bytes")) as usize;
    let version = u32::from_le_bytes(header[4..8].try_into().expect("4 bytes"));
    let message = u32::from_le_bytes(header[8..12].try_into().expect("4 bytes"));
    let tag = u32::from_le_bytes(header[12..16].try_into().expect("4 bytes"));
    if version != MUX_VERSION || message != MUX_MESSAGE_PLIST {
        return Err(UsbError::new(
            "mux_protocol_error",
            format!("usbmux header names version {version}, message {message}; expected 1/8"),
        ));
    }
    if !(HEADER_BYTES..=MAX_MESSAGE_BYTES).contains(&total) {
        return Err(UsbError::new(
            "mux_protocol_error",
            format!("usbmux message length {total} is outside the framed bound"),
        ));
    }
    let mut body = vec![0u8; total - HEADER_BYTES];
    read_bounded(stream, &mut body).await?;
    let value = plist::parse(&body)?;
    Ok((tag, value))
}

/// The client identity keys every mux message carries
/// (libusbmuxd's shape; the values are bacchetta's own).
fn mux_envelope(message_type: &str) -> serde_json::Map<String, Value> {
    let mut map = serde_json::Map::new();
    map.insert("MessageType".to_string(), json!(message_type));
    map.insert("BundleID".to_string(), json!("ai.qompass.bacchetta"));
    map.insert("ProgName".to_string(), json!("bacchetta"));
    map.insert(
        "ClientVersionString".to_string(),
        json!(concat!("bacchetta-", env!("CARGO_PKG_VERSION"))),
    );
    map.insert("kLibUSBMuxVersion".to_string(), json!(3));
    map
}

/// A conversation with usbmuxd over one stream.
pub struct MuxClient {
    stream: Box<dyn ByteStream>,
    next_tag: u32,
}

impl MuxClient {
    pub async fn open(factory: &dyn MuxFactory) -> UsbResult<MuxClient> {
        let stream = factory.open_mux().await?;
        Ok(MuxClient {
            stream,
            next_tag: 1,
        })
    }

    async fn round_trip(&mut self, payload: Value) -> UsbResult<Value> {
        let tag = self.next_tag;
        self.next_tag = self.next_tag.wrapping_add(1).max(1);
        let bytes = encode_message(tag, &payload)?;
        write_bounded(&mut *self.stream, &bytes).await?;
        let (echoed, response) = recv_message(&mut *self.stream).await?;
        if echoed != tag {
            return Err(UsbError::new(
                "mux_protocol_error",
                format!("usbmux answered tag {echoed} for request tag {tag}"),
            ));
        }
        Ok(response)
    }

    /// Census the attachments (C-01).
    pub async fn list_devices(&mut self) -> UsbResult<Vec<AttachedDevice>> {
        let payload = mux_envelope("ListDevices");
        let response = self.round_trip(Value::Object(payload)).await?;
        let list = response
            .get("DeviceList")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                UsbError::new(
                    "mux_protocol_error",
                    "ListDevices response carries no DeviceList array",
                )
            })?;
        let mut devices = Vec::with_capacity(list.len());
        for entry in list {
            let Some(props) = entry.get("Properties") else {
                continue;
            };
            let Some(udid) = props.get("SerialNumber").and_then(Value::as_str) else {
                continue;
            };
            let device_id = props
                .get("DeviceID")
                .and_then(Value::as_u64)
                .or_else(|| entry.get("DeviceID").and_then(Value::as_u64))
                .unwrap_or(0) as u32;
            devices.push(AttachedDevice {
                device_id,
                udid: udid.to_string(),
                connection_type: props
                    .get("ConnectionType")
                    .and_then(Value::as_str)
                    .unwrap_or("USB")
                    .to_string(),
                product_id: props
                    .get("ProductID")
                    .and_then(Value::as_u64)
                    .map(|p| p as u32),
            });
        }
        Ok(devices)
    }

    /// The host's SystemBUID as usbmuxd knows it — one half of
    /// the pair-record identity (C-02).
    pub async fn read_buid(&mut self) -> UsbResult<String> {
        let payload = mux_envelope("ReadBUID");
        let response = self.round_trip(Value::Object(payload)).await?;
        response
            .get("BUID")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| UsbError::new("mux_protocol_error", "ReadBUID response carries no BUID"))
    }

    /// Connect to a port on one attachment. On success the mux
    /// conversation is over: the returned stream is a raw pipe
    /// to the device port.
    pub async fn connect(mut self, device_id: u32, port: u16) -> UsbResult<Box<dyn ByteStream>> {
        let mut payload = mux_envelope("Connect");
        payload.insert("DeviceID".to_string(), json!(device_id));
        // Network byte order inside a plist integer: the port
        // with its two bytes swapped.
        payload.insert("PortNumber".to_string(), json!(port.swap_bytes()));
        let tag = self.next_tag;
        let bytes = encode_message(tag, &Value::Object(payload))?;
        write_bounded(&mut *self.stream, &bytes).await?;
        let (_echoed, response) = recv_message(&mut *self.stream).await?;
        let number = response.get("Number").and_then(Value::as_i64).unwrap_or(-1);
        if number != 0 {
            return Err(UsbError::new(
                "mux_connect_refused",
                format!(
                    "usbmuxd refused the connect to device {device_id} port {port} (Number {number})"
                ),
            ));
        }
        Ok(self.stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_port_is_byte_swapped() {
        // The load-bearing fact: lockdown's 62078 (0xF27E) goes
        // on the wire as 32498 (0x7EF2).
        assert_eq!(LOCKDOWN_PORT.swap_bytes(), 32498);
    }

    #[test]
    fn frame_header_is_little_endian_and_complete() {
        let payload = json!({"MessageType": "ListDevices"});
        let bytes = encode_message(7, &payload).expect("encode");
        let total = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
        assert_eq!(total, bytes.len());
        assert_eq!(u32::from_le_bytes(bytes[4..8].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(bytes[8..12].try_into().unwrap()), 8);
        assert_eq!(u32::from_le_bytes(bytes[12..16].try_into().unwrap()), 7);
        let parsed = plist::parse(&bytes[16..]).expect("plist");
        assert_eq!(parsed["MessageType"], "ListDevices");
    }
}
