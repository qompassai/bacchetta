//! Pair records (DESIGN.md §1/§4, census C-02): the host/device
//! trust material a successful lockdown `Pair` creates.
//!
//! Custody rules, load-bearing:
//!
//! - A pair record lives at `usb/pair-records/<UDID>.plist`
//!   under the bacchetta home, mode 0600 from creation — it
//!   contains the host and root *private* keys, so the file is
//!   created with its final permissions; there is no
//!   create-then-chmod window.
//! - Private keys never appear in a tool result, a log line, or
//!   an error message. [`PairRecord::public_summary`] is the
//!   only projection any surface may print: ids and certificate
//!   fingerprints, never key bytes.
//! - A corrupt record file is a typed error, never a silent
//!   reset: losing trust material quietly would re-pair devices
//!   without anyone deciding that.
//!
//! On the wire the record rides as the lockdown `PairRecord`
//! dict: certificates as plist `<data>` holding the PEM text
//! (the shape both oracle implementations exchange), HostID and
//! SystemBUID as strings.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::plist;

use super::transport::{UsbError, UsbResult};

/// The full host-side pair record. Fields marked custody never
/// leave the home.
#[derive(Clone, Debug)]
pub struct PairRecord {
    pub host_id: String,
    pub system_buid: String,
    /// PEM text bytes, as exchanged on the wire.
    pub host_certificate_pem: Vec<u8>,
    /// Custody: PEM private key. Never serialized to a surface.
    pub host_private_key_pem: Vec<u8>,
    /// PEM text bytes.
    pub device_certificate_pem: Vec<u8>,
    /// PEM text bytes.
    pub root_certificate_pem: Vec<u8>,
    /// Custody: PEM private key. Never serialized to a surface.
    pub root_private_key_pem: Vec<u8>,
    /// Returned by the device at `Pair`; required by some
    /// services. Custody: never printed.
    pub escrow_bag: Option<Vec<u8>>,
    pub wifi_mac_address: Option<String>,
}

impl PairRecord {
    /// The `PairRecord` dict for a lockdown Pair/ValidatePair
    /// request. Carries the public halves and the device public
    /// key the device asked us to bind at pair time — the
    /// private keys are NOT part of the wire record.
    pub fn to_wire_plist(&self, device_public_key: Option<&[u8]>) -> Value {
        let mut dict = serde_json::Map::new();
        dict.insert(
            "DeviceCertificate".to_string(),
            plist::data_value(&self.device_certificate_pem),
        );
        dict.insert(
            "HostCertificate".to_string(),
            plist::data_value(&self.host_certificate_pem),
        );
        dict.insert(
            "RootCertificate".to_string(),
            plist::data_value(&self.root_certificate_pem),
        );
        dict.insert("HostID".to_string(), json!(self.host_id));
        dict.insert("SystemBUID".to_string(), json!(self.system_buid));
        if let Some(key) = device_public_key {
            dict.insert("DevicePublicKey".to_string(), plist::data_value(key));
        }
        Value::Object(dict)
    }

    /// The only projection a surface may print: identifiers and
    /// certificate fingerprints. The output-scan control in the
    /// test suite asserts no key material appears here.
    pub fn public_summary(&self) -> Value {
        json!({
            "host_id": self.host_id,
            "system_buid": self.system_buid,
            "host_certificate_fingerprint": fingerprint(&self.host_certificate_pem),
            "device_certificate_fingerprint": fingerprint(&self.device_certificate_pem),
            "root_certificate_fingerprint": fingerprint(&self.root_certificate_pem),
            "escrow_bag_present": self.escrow_bag.is_some(),
            "wifi_mac_address": self.wifi_mac_address,
        })
    }

    fn to_store_plist(&self) -> Value {
        let mut dict = serde_json::Map::new();
        dict.insert("HostID".to_string(), json!(self.host_id));
        dict.insert("SystemBUID".to_string(), json!(self.system_buid));
        dict.insert(
            "HostCertificate".to_string(),
            plist::data_value(&self.host_certificate_pem),
        );
        dict.insert(
            "HostPrivateKey".to_string(),
            plist::data_value(&self.host_private_key_pem),
        );
        dict.insert(
            "DeviceCertificate".to_string(),
            plist::data_value(&self.device_certificate_pem),
        );
        dict.insert(
            "RootCertificate".to_string(),
            plist::data_value(&self.root_certificate_pem),
        );
        dict.insert(
            "RootPrivateKey".to_string(),
            plist::data_value(&self.root_private_key_pem),
        );
        if let Some(bag) = &self.escrow_bag {
            dict.insert("EscrowBag".to_string(), plist::data_value(bag));
        }
        if let Some(mac) = &self.wifi_mac_address {
            dict.insert("WiFiMACAddress".to_string(), json!(mac));
        }
        Value::Object(dict)
    }

    fn from_store_plist(value: &Value) -> UsbResult<PairRecord> {
        let get_str = |key: &str| -> UsbResult<String> {
            value
                .get(key)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| {
                    UsbError::new("pair_record_corrupt", format!("pair record lacks {key}"))
                })
        };
        let get_data = |key: &str| -> UsbResult<Vec<u8>> {
            value.get(key).and_then(plist::data_bytes).ok_or_else(|| {
                UsbError::new("pair_record_corrupt", format!("pair record lacks {key}"))
            })
        };
        Ok(PairRecord {
            host_id: get_str("HostID")?,
            system_buid: get_str("SystemBUID")?,
            host_certificate_pem: get_data("HostCertificate")?,
            host_private_key_pem: get_data("HostPrivateKey")?,
            device_certificate_pem: get_data("DeviceCertificate")?,
            root_certificate_pem: get_data("RootCertificate")?,
            root_private_key_pem: get_data("RootPrivateKey")?,
            escrow_bag: value.get("EscrowBag").and_then(plist::data_bytes),
            wifi_mac_address: value
                .get("WiFiMACAddress")
                .and_then(Value::as_str)
                .map(str::to_string),
        })
    }
}

/// SHA-256 fingerprint of certificate bytes, hex — the
/// supervision identity's public name.
pub fn fingerprint(bytes: &[u8]) -> String {
    plist::hex_encode(&crate::approval::sha256(bytes))
}

/// The pair-record store: one plist file per UDID under
/// `usb/pair-records/`.
pub struct PairRecordStore {
    dir: PathBuf,
}

impl PairRecordStore {
    pub fn new(home: &Path) -> PairRecordStore {
        PairRecordStore {
            dir: home.join("usb").join("pair-records"),
        }
    }

    fn path_for(&self, udid: &str) -> UsbResult<PathBuf> {
        // The UDID becomes a file name; refuse anything that
        // could walk out of the store directory.
        if udid.is_empty()
            || udid.len() > 128
            || !udid
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(UsbError::new(
                "invalid_udid",
                format!("UDID {udid:?} is not a safe store key"),
            ));
        }
        Ok(self.dir.join(format!("{udid}.plist")))
    }

    pub fn load(&self, udid: &str) -> UsbResult<Option<PairRecord>> {
        let path = self.path_for(udid)?;
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(UsbError::new(
                    "pair_record_unreadable",
                    format!("cannot read {}: {e}", path.display()),
                ));
            }
        };
        let value = plist::parse(&bytes)?;
        PairRecord::from_store_plist(&value).map(Some)
    }

    pub fn save(&self, udid: &str, record: &PairRecord) -> UsbResult<()> {
        let path = self.path_for(udid)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                UsbError::new(
                    "pair_record_unwritable",
                    format!("cannot create {}: {e}", parent.display()),
                )
            })?;
        }
        let text = plist::to_string(&record.to_store_plist())?;
        write_secret_file(&path, text.as_bytes())
    }

    pub fn delete(&self, udid: &str) -> UsbResult<bool> {
        let path = self.path_for(udid)?;
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(UsbError::new(
                "pair_record_unwritable",
                format!("cannot remove {}: {e}", path.display()),
            )),
        }
    }
}

/// Write a custody file with 0600 permissions from creation —
/// no window where a secret sits world-readable.
pub fn write_secret_file(path: &Path, bytes: &[u8]) -> UsbResult<()> {
    use std::io::Write;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| {
                UsbError::new(
                    "pair_record_unwritable",
                    format!("cannot create {}: {e}", path.display()),
                )
            })?;
        file.write_all(bytes).map_err(UsbError::from)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes).map_err(UsbError::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_record() -> PairRecord {
        PairRecord {
            host_id: "11111111-2222-3333-4444-555555555555".to_string(),
            system_buid: "99999999-8888-7777-6666-555555555555".to_string(),
            host_certificate_pem:
                b"-----BEGIN CERTIFICATE-----\nHOSTCERT\n-----END CERTIFICATE-----\n".to_vec(),
            host_private_key_pem:
                b"-----BEGIN PRIVATE KEY-----\nHOSTKEY-SECRET\n-----END PRIVATE KEY-----\n".to_vec(),
            device_certificate_pem:
                b"-----BEGIN CERTIFICATE-----\nDEVCERT\n-----END CERTIFICATE-----\n".to_vec(),
            root_certificate_pem:
                b"-----BEGIN CERTIFICATE-----\nROOTCERT\n-----END CERTIFICATE-----\n".to_vec(),
            root_private_key_pem:
                b"-----BEGIN PRIVATE KEY-----\nROOTKEY-SECRET\n-----END PRIVATE KEY-----\n".to_vec(),
            escrow_bag: Some(vec![0xDE, 0xAD, 0xBE, 0xEF]),
            wifi_mac_address: Some("aa:bb:cc:dd:ee:ff".to_string()),
        }
    }

    #[test]
    fn store_round_trips_and_stays_secret() {
        let home =
            std::env::temp_dir().join(format!("bacchetta-pairrecord-test-{}", std::process::id()));
        let store = PairRecordStore::new(&home);
        let udid = "00008030-001A2B3C4029802E";
        let record = fixture_record();
        store.save(udid, &record).expect("save");
        let loaded = store.load(udid).expect("load").expect("present");
        assert_eq!(loaded.host_id, record.host_id);
        assert_eq!(loaded.escrow_bag, record.escrow_bag);
        assert_eq!(loaded.host_private_key_pem, record.host_private_key_pem);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode =
                std::fs::metadata(home.join("usb/pair-records").join(format!("{udid}.plist")))
                    .expect("metadata")
                    .permissions()
                    .mode();
            assert_eq!(mode & 0o777, 0o600, "pair record must be 0600");
        }
        assert!(store.delete(udid).expect("delete"));
        assert!(store.load(udid).expect("load after delete").is_none());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn public_summary_never_carries_key_material() {
        // F3 control, local form: the only printable projection
        // must not contain key bytes or the escrow bag.
        let record = fixture_record();
        let summary = serde_json::to_string(&record.public_summary()).expect("json");
        assert!(!summary.contains("HOSTKEY-SECRET"));
        assert!(!summary.contains("ROOTKEY-SECRET"));
        assert!(!summary.contains("PRIVATE KEY"));
        assert!(summary.contains("escrow_bag_present"));
    }

    #[test]
    fn wire_plist_omits_private_keys() {
        let record = fixture_record();
        let wire = plist::to_string(&record.to_wire_plist(Some(b"devpub"))).expect("plist");
        assert!(!wire.contains("PRIVATE KEY"));
        assert!(!wire.contains("HOSTKEY-SECRET"));
        assert!(wire.contains("HostID"));
    }

    #[test]
    fn corrupt_store_file_is_a_typed_error_never_a_reset() {
        let home = std::env::temp_dir().join(format!(
            "bacchetta-pairrecord-corrupt-{}",
            std::process::id()
        ));
        let store = PairRecordStore::new(&home);
        let udid = "00008030-CORRUPT";
        store.save(udid, &fixture_record()).expect("save");
        let path = home.join("usb/pair-records").join(format!("{udid}.plist"));
        std::fs::write(&path, b"this is not a plist").expect("corrupt it");
        let err = store.load(udid).expect_err("corrupt must error");
        assert_eq!(err.code, "plist_parse_failed");
        // The corrupt bytes are still there — never silently reset.
        assert_eq!(std::fs::read(&path).expect("read"), b"this is not a plist");
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn path_traversal_udids_are_refused() {
        let store = PairRecordStore::new(Path::new("/nonexistent-home"));
        assert!(store.path_for("../escape").is_err());
        assert!(store.path_for("a/b").is_err());
        assert!(store.path_for("").is_err());
    }
}
