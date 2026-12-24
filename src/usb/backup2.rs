//! mobilebackup2 (`com.apple.mobilebackup2`, census C-11):
//! the MobileSync backup conversation and the on-host backup
//! store.
//!
//! Conversation shape (both oracles describe it): a Hello
//! version exchange, then a Backup or Restore request, then
//! device-link messages — plist arrays whose first element is
//! the message name — which the host answers until the device
//! closes with `DLMessageProcessMessage` carrying an error
//! code (0 is success). During a backup the device drives
//! `DLMessageDownloadFiles` (it names files, then sends their
//! contents as one data array); during a restore it drives
//! `DLMessageUploadFiles` (it names files, the host answers
//! with one data array).
//!
//! The store is the standard layout under
//! `usb/backups/<UDID>/`: payload files named by the SHA-1 of
//! `domain-relative-path`, plus `Manifest.plist` (the file
//! index), `Info.plist` (device facts), and `Status.plist`
//! (the last run's outcome). `Manifest.db` is not produced:
//! it is a SQLite duplicate of the manifest index and no
//! SQLite implementation is in the offline dependency set —
//! the restore path here reads the plist index, and the
//! omission is recorded in the lane record.
//!
//! Bounds: the framing bound (1 MiB per message) caps a
//! single file's transfer; the store refuses larger payloads
//! typed rather than truncating them.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::{Value, json};

use crate::plist;

use super::lockdown::{encode_frame, recv_frame};
use super::sha1::sha1;
use super::transport::{ByteStream, UsbError, UsbResult, write_bounded};

/// mobilebackup2 service name on the device.
pub const SERVICE_NAME: &str = "com.apple.mobilebackup2";

/// Free space the host reports to the device: ample, and a
/// named constant rather than a probed value (std has no
/// statvfs; the figure is advisory to the device).
const REPORTED_FREE_BYTES: u64 = 1 << 40;
/// One payload file's bound (the framing bound, with slack
/// for the plist wrapper).
pub const MAX_PAYLOAD_BYTES: usize = 1024 * 1024;

/// The on-host store for one device's backup.
pub struct BackupStore {
    dir: PathBuf,
    files: BTreeMap<String, FileRecord>,
}

#[derive(Clone)]
struct FileRecord {
    domain: String,
    relative_path: String,
    size: usize,
}

impl BackupStore {
    /// Open (or create) the store at `home/usb/backups/<udid>`,
    /// loading the manifest index when one exists.
    pub fn open(home: &std::path::Path, udid: &str) -> UsbResult<BackupStore> {
        let dir = home.join("usb").join("backups").join(udid);
        std::fs::create_dir_all(&dir).map_err(io_err)?;
        let mut store = BackupStore {
            dir,
            files: BTreeMap::new(),
        };
        let manifest = store.dir.join("Manifest.plist");
        if manifest.exists() {
            let bytes = std::fs::read(&manifest).map_err(io_err)?;
            let value = plist::parse(&bytes)?;
            if let Some(files) = value.get("Files").and_then(Value::as_object) {
                for (name, record) in files {
                    let domain = record
                        .get("Domain")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let relative_path = record
                        .get("RelativePath")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let size = record.get("Size").and_then(Value::as_u64).unwrap_or(0) as usize;
                    store.files.insert(
                        name.clone(),
                        FileRecord {
                            domain,
                            relative_path,
                            size,
                        },
                    );
                }
            }
        }
        Ok(store)
    }

    /// The payload file name for one device file: SHA-1 of
    /// `domain-relative-path`, lowercase hex.
    pub fn payload_name(domain: &str, relative_path: &str) -> String {
        let key = format!("{domain}-{relative_path}");
        crate::plist::hex_encode(&sha1(key.as_bytes()))
    }

    /// Store one payload file and index it.
    pub fn write_file(&mut self, domain: &str, relative_path: &str, bytes: &[u8]) -> UsbResult<()> {
        if bytes.len() > MAX_PAYLOAD_BYTES {
            return Err(UsbError::new(
                "backup_too_large",
                format!("payload for {relative_path} exceeds the {MAX_PAYLOAD_BYTES}-byte bound"),
            ));
        }
        let name = Self::payload_name(domain, relative_path);
        std::fs::write(self.dir.join(&name), bytes).map_err(io_err)?;
        self.files.insert(
            name,
            FileRecord {
                domain: domain.to_string(),
                relative_path: relative_path.to_string(),
                size: bytes.len(),
            },
        );
        Ok(())
    }

    /// Read one payload file back by its device identity.
    pub fn read_file(&self, domain: &str, relative_path: &str) -> UsbResult<Option<Vec<u8>>> {
        let name = Self::payload_name(domain, relative_path);
        if !self.files.contains_key(&name) {
            return Ok(None);
        }
        let bytes = std::fs::read(self.dir.join(&name)).map_err(io_err)?;
        Ok(Some(bytes))
    }

    /// Persist the manifest, info, and status documents.
    pub fn finish(&self, device_name: &str, product_type: &str, successful: bool) -> UsbResult<()> {
        let mut files = serde_json::Map::new();
        for (name, record) in &self.files {
            files.insert(
                name.clone(),
                json!({
                    "Domain": record.domain,
                    "RelativePath": record.relative_path,
                    "Size": record.size,
                }),
            );
        }
        let manifest = json!({
            "Version": "10.0",
            "IsEncrypted": false,
            "Files": Value::Object(files),
        });
        write_plist(&self.dir.join("Manifest.plist"), &manifest)?;
        let info = json!({
            "Device Name": device_name,
            "Product Type": product_type,
            "Target Type": "Device",
        });
        write_plist(&self.dir.join("Info.plist"), &info)?;
        let status = json!({
            "BackupState": "finished",
            "Successful": successful,
            "IsFullBackup": true,
        });
        write_plist(&self.dir.join("Status.plist"), &status)
    }

    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    pub fn total_bytes(&self) -> u64 {
        self.files.values().map(|r| r.size as u64).sum()
    }

    pub fn dir(&self) -> &std::path::Path {
        &self.dir
    }
}

fn write_plist(path: &std::path::Path, value: &Value) -> UsbResult<()> {
    let text = plist::to_string(value)?;
    std::fs::write(path, text).map_err(io_err)
}

fn io_err(e: std::io::Error) -> UsbError {
    UsbError::new("backup_store_error", e.to_string())
}

/// What a completed backup run moved.
pub struct BackupOutcome {
    pub files: usize,
    pub bytes: u64,
}

/// One file the device named in a device-link message.
struct NamedFile {
    domain: String,
    relative_path: String,
}

fn named_files(message: &Value) -> Vec<NamedFile> {
    let mut out = Vec::new();
    if let Some(list) = message.get(1).and_then(Value::as_array) {
        for entry in list {
            let domain = entry
                .get("Domain")
                .and_then(Value::as_str)
                .unwrap_or("HomeDomain")
                .to_string();
            let relative_path = entry
                .get("Path")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if !relative_path.is_empty() {
                out.push(NamedFile {
                    domain,
                    relative_path,
                });
            }
        }
    }
    out
}

/// The mobilebackup2 conversation.
pub struct MobileBackup2Client {
    stream: Box<dyn ByteStream>,
}

impl MobileBackup2Client {
    pub fn new(stream: Box<dyn ByteStream>) -> Self {
        MobileBackup2Client { stream }
    }

    async fn send(&mut self, message: &Value) -> UsbResult<()> {
        let frame = encode_frame(message)?;
        write_bounded(&mut *self.stream, &frame).await
    }

    async fn recv(&mut self) -> UsbResult<Value> {
        recv_frame(&mut *self.stream).await
    }

    /// The Hello version exchange; returns the negotiated
    /// protocol version.
    pub async fn negotiate(&mut self) -> UsbResult<String> {
        self.send(&json!({
            "MessageName": "Hello",
            "SupportedProtocolVersion": ["2.0", "2.1"],
        }))
        .await?;
        let response = self.recv().await?;
        response
            .get("ProtocolVersion")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| {
                UsbError::new(
                    "device_protocol_error",
                    "version exchange was not answered with a protocol version",
                )
            })
    }

    /// Run a backup into `store`.
    pub async fn backup(
        &mut self,
        store: &mut BackupStore,
        target: &str,
        source: &str,
    ) -> UsbResult<BackupOutcome> {
        self.send(&json!({
            "MessageName": "Backup",
            "TargetIdentifier": target,
            "SourceIdentifier": source,
            "Options": {},
        }))
        .await?;
        loop {
            let message = self.recv().await?;
            match dl_name(&message) {
                Some("DLMessageDownloadFiles") => {
                    let files = named_files(&message);
                    let contents = self.recv().await?;
                    let data = contents.as_array().cloned().unwrap_or_default();
                    for (index, file) in files.iter().enumerate() {
                        let bytes = data
                            .get(index)
                            .and_then(plist::data_bytes)
                            .unwrap_or_default();
                        store.write_file(&file.domain, &file.relative_path, &bytes)?;
                    }
                }
                Some("DLMessageGetFreeDiskSpace") => {
                    self.send(&json!([REPORTED_FREE_BYTES])).await?;
                }
                Some("DLMessageContentsOfDirectory") => {
                    self.send(&json!([[]])).await?;
                }
                Some("DLMessageCreateDirectory")
                | Some("DLMessageMoveItems")
                | Some("DLMessageRemoveItems")
                | Some("DLMessageCopyItem") => {
                    self.send(&json!([0])).await?;
                }
                Some("DLMessageProcessMessage") => {
                    check_process_message(&message)?;
                    return Ok(BackupOutcome {
                        files: store.file_count(),
                        bytes: store.total_bytes(),
                    });
                }
                Some("DLMessageDisconnect") => {
                    return Err(UsbError::new(
                        "device_error",
                        "device disconnected mid-backup without a final status",
                    ));
                }
                _ => continue,
            }
        }
    }

    /// Run a restore out of `store`; returns how many files
    /// the device asked for and received.
    pub async fn restore(
        &mut self,
        store: &BackupStore,
        target: &str,
        source: &str,
    ) -> UsbResult<usize> {
        self.send(&json!({
            "MessageName": "Restore",
            "TargetIdentifier": target,
            "SourceIdentifier": source,
            "RestoreSystemFiles": true,
            "Options": {},
        }))
        .await?;
        let mut restored = 0usize;
        loop {
            let message = self.recv().await?;
            match dl_name(&message) {
                Some("DLMessageUploadFiles") => {
                    let files = named_files(&message);
                    let mut data = Vec::new();
                    for file in &files {
                        let bytes = store
                            .read_file(&file.domain, &file.relative_path)?
                            .unwrap_or_default();
                        if !bytes.is_empty() {
                            restored += 1;
                        }
                        data.push(plist::data_value(&bytes));
                    }
                    self.send(&Value::Array(data)).await?;
                }
                Some("DLMessageGetFreeDiskSpace") => {
                    self.send(&json!([REPORTED_FREE_BYTES])).await?;
                }
                Some("DLMessageContentsOfDirectory") => {
                    self.send(&json!([[]])).await?;
                }
                Some("DLMessageCreateDirectory")
                | Some("DLMessageMoveItems")
                | Some("DLMessageRemoveItems")
                | Some("DLMessageCopyItem") => {
                    self.send(&json!([0])).await?;
                }
                Some("DLMessageProcessMessage") => {
                    check_process_message(&message)?;
                    return Ok(restored);
                }
                Some("DLMessageDisconnect") => {
                    return Err(UsbError::new(
                        "device_error",
                        "device disconnected mid-restore without a final status",
                    ));
                }
                _ => continue,
            }
        }
    }
}

/// The device-link message name, when the message is a DL
/// array.
fn dl_name(message: &Value) -> Option<&str> {
    message.get(0).and_then(Value::as_str)
}

/// The final status: `DLMessageProcessMessage` carries a
/// dict with `ErrorCode`; nonzero is the device's refusal.
fn check_process_message(message: &Value) -> UsbResult<()> {
    let detail = message.get(1).cloned().unwrap_or(Value::Null);
    let code = detail
        .get("ErrorCode")
        .and_then(Value::as_i64)
        .unwrap_or(-1);
    if code == 0 {
        return Ok(());
    }
    let description = detail
        .get("ErrorDescription")
        .and_then(Value::as_str)
        .unwrap_or("no description");
    Err(UsbError::new(
        "device_error",
        format!("device reported error {code}: {description}"),
    ))
}
