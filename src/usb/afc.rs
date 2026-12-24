//! The AFC file conduit (`com.apple.afc`): the binary
//! packet protocol the oracles describe — a 40-byte header
//! (magic `CFA6LPAA`, entire length, this length, packet
//! number, operation; all little-endian u64) followed by the
//! operation payload. This client implements the bench subset:
//! open/read/write/close, directory read, mkdir, remove, and
//! file info. Status packets carry the service's own error
//! codes, surfaced typed, never swallowed.

use serde_json::Value;

use super::transport::{ByteStream, UsbError, read_bounded, write_bounded};

pub const SERVICE_NAME: &str = "com.apple.afc";

const MAGIC: &[u8; 8] = b"CFA6LPAA";
const HEADER_BYTES: usize = 40;
const MAX_PACKET_BYTES: usize = 1024 * 1024;
/// Write chunks stay well under the packet bound.
pub const WRITE_CHUNK_BYTES: usize = 256 * 1024;

const OP_STATUS: u64 = 1;
const OP_DATA: u64 = 2;
const OP_READ_DIR: u64 = 3;
const OP_REMOVE_PATH: u64 = 8;
const OP_MAKE_DIR: u64 = 9;
const OP_GET_FILE_INFO: u64 = 10;
const OP_GET_DEVINFO: u64 = 11;
const OP_FILE_OPEN: u64 = 13;
const OP_FILE_OPEN_RES: u64 = 14;
const OP_FILE_READ: u64 = 15;
const OP_FILE_WRITE: u64 = 16;
const OP_FILE_CLOSE: u64 = 20;

const MODE_RDONLY: u64 = 1;
const MODE_WRONLY: u64 = 3;

/// One packet on the wire.
struct Packet {
    operation: u64,
    payload: Vec<u8>,
}

/// An AFC conversation over one service stream.
pub struct AfcClient {
    stream: Box<dyn ByteStream>,
    packet_number: u64,
}

impl AfcClient {
    pub fn new(stream: Box<dyn ByteStream>) -> Self {
        AfcClient {
            stream,
            packet_number: 0,
        }
    }

    async fn send(&mut self, operation: u64, payload: &[u8]) -> Result<(), UsbError> {
        self.packet_number += 1;
        let total = (HEADER_BYTES + payload.len()) as u64;
        let mut frame = Vec::with_capacity(HEADER_BYTES + payload.len());
        frame.extend_from_slice(MAGIC);
        frame.extend_from_slice(&total.to_le_bytes());
        frame.extend_from_slice(&total.to_le_bytes());
        frame.extend_from_slice(&self.packet_number.to_le_bytes());
        frame.extend_from_slice(&operation.to_le_bytes());
        frame.extend_from_slice(payload);
        write_bounded(&mut *self.stream, &frame).await
    }

    async fn recv(&mut self) -> Result<Packet, UsbError> {
        let mut header = [0u8; HEADER_BYTES];
        read_bounded(&mut *self.stream, &mut header).await?;
        if &header[0..8] != MAGIC {
            return Err(UsbError::new(
                "afc_protocol_error",
                "AFC packet does not carry the CFA6LPAA magic",
            ));
        }
        let field = |at: usize| -> u64 {
            u64::from_le_bytes(header[at..at + 8].try_into().unwrap_or([0; 8]))
        };
        let entire = field(8) as usize;
        let operation = field(32);
        if !(HEADER_BYTES..=MAX_PACKET_BYTES + HEADER_BYTES).contains(&entire) {
            return Err(UsbError::new(
                "afc_protocol_error",
                format!("AFC packet length {entire} is outside the bounds"),
            ));
        }
        let mut payload = vec![0u8; entire - HEADER_BYTES];
        if !payload.is_empty() {
            read_bounded(&mut *self.stream, &mut payload).await?;
        }
        Ok(Packet { operation, payload })
    }

    /// Send one operation and read its response, translating a
    /// STATUS packet into success or a typed AFC error.
    async fn roundtrip(&mut self, operation: u64, payload: &[u8]) -> Result<Packet, UsbError> {
        self.send(operation, payload).await?;
        let packet = self.recv().await?;
        if packet.operation == OP_STATUS {
            let code = packet
                .payload
                .get(0..8)
                .map(|b| u64::from_le_bytes(b.try_into().unwrap_or([0; 8])))
                .unwrap_or(0);
            if code != 0 {
                return Err(UsbError::new(
                    "afc_error",
                    format!("AFC operation {operation} failed with status {code}"),
                ));
            }
            return Ok(Packet {
                operation: OP_STATUS,
                payload: Vec::new(),
            });
        }
        Ok(packet)
    }

    /// Device information as key/value pairs.
    pub async fn device_info(&mut self) -> Result<Vec<(String, String)>, UsbError> {
        let packet = self.roundtrip(OP_GET_DEVINFO, &[]).await?;
        Ok(parse_key_values(&packet.payload))
    }

    /// File information as key/value pairs (size rides as
    /// `st_size` among them).
    pub async fn file_info(&mut self, path: &str) -> Result<Vec<(String, String)>, UsbError> {
        let packet = self.roundtrip(OP_GET_FILE_INFO, path.as_bytes()).await?;
        Ok(parse_key_values(&packet.payload))
    }

    /// Directory entries (`.` and `..` filtered out).
    pub async fn read_dir(&mut self, path: &str) -> Result<Vec<String>, UsbError> {
        let packet = self.roundtrip(OP_READ_DIR, path.as_bytes()).await?;
        let names: Vec<String> = packet
            .payload
            .split(|b| *b == 0)
            .filter(|part| !part.is_empty())
            .map(|part| String::from_utf8_lossy(part).into_owned())
            .filter(|name| name != "." && name != "..")
            .collect();
        Ok(names)
    }

    pub async fn make_dir(&mut self, path: &str) -> Result<(), UsbError> {
        self.roundtrip(OP_MAKE_DIR, path.as_bytes()).await?;
        Ok(())
    }

    pub async fn remove_path(&mut self, path: &str) -> Result<(), UsbError> {
        self.roundtrip(OP_REMOVE_PATH, path.as_bytes()).await?;
        Ok(())
    }

    async fn open(&mut self, path: &str, mode: u64) -> Result<u64, UsbError> {
        let mut payload = Vec::with_capacity(8 + path.len());
        payload.extend_from_slice(&mode.to_le_bytes());
        payload.extend_from_slice(path.as_bytes());
        let packet = self.roundtrip(OP_FILE_OPEN, &payload).await?;
        if packet.operation != OP_FILE_OPEN_RES || packet.payload.len() < 8 {
            return Err(UsbError::new(
                "afc_protocol_error",
                "file open was not answered with a handle",
            ));
        }
        Ok(u64::from_le_bytes(
            packet.payload[0..8].try_into().unwrap_or([0; 8]),
        ))
    }

    async fn close(&mut self, handle: u64) -> Result<(), UsbError> {
        self.roundtrip(OP_FILE_CLOSE, &handle.to_le_bytes()).await?;
        Ok(())
    }

    /// Write `bytes` to `path`, chunked; an existing file is
    /// truncated by the write-only open.
    pub async fn write_file(&mut self, path: &str, bytes: &[u8]) -> Result<(), UsbError> {
        let handle = self.open(path, MODE_WRONLY).await?;
        let outcome = self.write_all(handle, bytes).await;
        let closed = self.close(handle).await;
        outcome.and(closed)
    }

    async fn write_all(&mut self, handle: u64, bytes: &[u8]) -> Result<(), UsbError> {
        if bytes.is_empty() {
            // An empty write still proves the conduit.
            let mut payload = Vec::with_capacity(8);
            payload.extend_from_slice(&handle.to_le_bytes());
            self.roundtrip(OP_FILE_WRITE, &payload).await?;
            return Ok(());
        }
        for chunk in bytes.chunks(WRITE_CHUNK_BYTES) {
            let mut payload = Vec::with_capacity(8 + chunk.len());
            payload.extend_from_slice(&handle.to_le_bytes());
            payload.extend_from_slice(chunk);
            self.roundtrip(OP_FILE_WRITE, &payload).await?;
        }
        Ok(())
    }

    /// Read a whole file, bounded by `max_bytes`.
    pub async fn read_file(&mut self, path: &str, max_bytes: usize) -> Result<Vec<u8>, UsbError> {
        let handle = self.open(path, MODE_RDONLY).await?;
        let outcome = self.read_all(handle, max_bytes).await;
        let closed = self.close(handle).await;
        match (outcome, closed) {
            (Ok(bytes), Ok(())) => Ok(bytes),
            (Err(e), _) => Err(e),
            (Ok(_), Err(e)) => Err(e),
        }
    }

    async fn read_all(&mut self, handle: u64, max_bytes: usize) -> Result<Vec<u8>, UsbError> {
        let mut out = Vec::new();
        loop {
            let mut payload = Vec::with_capacity(16);
            payload.extend_from_slice(&handle.to_le_bytes());
            payload.extend_from_slice(&(WRITE_CHUNK_BYTES as u64).to_le_bytes());
            let packet = self.roundtrip(OP_FILE_READ, &payload).await?;
            if packet.operation != OP_DATA {
                return Err(UsbError::new(
                    "afc_protocol_error",
                    "file read was not answered with data",
                ));
            }
            let short = packet.payload.len() < WRITE_CHUNK_BYTES;
            out.extend_from_slice(&packet.payload);
            if out.len() > max_bytes {
                return Err(UsbError::new(
                    "backup_too_large",
                    format!("file exceeds the {max_bytes}-byte read bound"),
                ));
            }
            if short {
                return Ok(out);
            }
        }
    }
}

/// Parse the NUL-separated key/value payload shape AFC uses
/// for info answers.
fn parse_key_values(payload: &[u8]) -> Vec<(String, String)> {
    let parts: Vec<String> = payload
        .split(|b| *b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect();
    parts
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| (pair[0].clone(), pair[1].clone()))
        .collect()
}

/// One value out of an AFC info answer.
pub fn info_value(info: &[(String, String)], key: &str) -> Option<String> {
    info.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
}

/// installation_proxy status answers stream until `Complete`
/// or an `Error` key appears; both oracles describe that
/// discipline. Shared by the services client.
pub(crate) fn check_status(response: &Value) -> Result<(), UsbError> {
    if let Some(error) = response.get("Error").and_then(Value::as_str) {
        let description = response
            .get("ErrorDescription")
            .and_then(Value::as_str)
            .unwrap_or(error);
        return Err(UsbError::new(
            "device_error",
            format!("installation_proxy: {description}"),
        ));
    }
    Ok(())
}
