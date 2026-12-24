//! The host identity (DESIGN.md §1, census C-04's host half):
//! the self-signed X.509 keypair a pairing host presents.
//!
//! The recipe is the one the cfgutil man page itself prints —
//! a self-signed root that signs a host certificate, RSA-2048 —
//! re-expressed in this tree's own X.509 idiom: the `openssl`
//! CLI under a bounded subprocess, exactly as `scep::LocalCa`
//! drives it for the SCEP CA (see RECORD §0.5 for why the CLI,
//! not a crypto crate: the estate's offline registry cannot
//! resolve an RSA crate closure). Key files are written 0600
//! by the identity store, and key bytes never appear in a tool
//! result — only certificate fingerprints do.
//!
//! Custody: `usb/host-identity/` under the home holds
//! `root.key.pem` and `host.key.pem` (0600), the two
//! certificates, and `identity.json` (HostID + SystemBUID).
//! The SystemBUID is usbmuxd's own host id, read at pair time;
//! an identity minted against a different BUID is refused, not
//! silently re-minted.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::json;

use super::pairrecord::{PairRecord, write_secret_file};
use super::transport::{UsbError, UsbResult};

const OPENSSL_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_OPENSSL_OUTPUT: usize = 64 * 1024;
const IDENTITY_DAYS: &str = "3650";

pub struct HostIdentity {
    pub host_id: String,
    pub system_buid: String,
    pub root_certificate_pem: Vec<u8>,
    pub root_private_key_pem: Vec<u8>,
    pub host_certificate_pem: Vec<u8>,
    pub host_private_key_pem: Vec<u8>,
}

impl HostIdentity {
    fn dir(home: &Path) -> PathBuf {
        home.join("usb").join("host-identity")
    }

    /// Load the identity for `system_buid`, minting it on first
    /// use. A stored identity bound to a different BUID is a
    /// typed refusal: pairing state belongs to one host id.
    pub fn load_or_create(home: &Path, system_buid: &str) -> UsbResult<HostIdentity> {
        let dir = Self::dir(home);
        let meta_path = dir.join("identity.json");
        if meta_path.exists() {
            let meta: serde_json::Value = std::fs::read(&meta_path)
                .map_err(UsbError::from)
                .and_then(|bytes| {
                    serde_json::from_slice(&bytes).map_err(|e| {
                        UsbError::new("host_identity_corrupt", format!("identity.json: {e}"))
                    })
                })?;
            let stored_buid = meta
                .get("systemBUID")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if stored_buid != system_buid {
                return Err(UsbError::new(
                    "host_identity_buid_mismatch",
                    format!(
                        "the held host identity is bound to SystemBUID {stored_buid}, not {system_buid}; refusing to re-mint over held pairing state"
                    ),
                ));
            }
            let host_id = meta
                .get("hostID")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    UsbError::new("host_identity_corrupt", "identity.json lacks hostID")
                })?
                .to_string();
            let read = |name: &str| -> UsbResult<Vec<u8>> {
                std::fs::read(dir.join(name)).map_err(|e| {
                    UsbError::new("host_identity_corrupt", format!("cannot read {name}: {e}"))
                })
            };
            return Ok(HostIdentity {
                host_id,
                system_buid: system_buid.to_string(),
                root_certificate_pem: read("root.crt.pem")?,
                root_private_key_pem: read("root.key.pem")?,
                host_certificate_pem: read("host.crt.pem")?,
                host_private_key_pem: read("host.key.pem")?,
            });
        }

        std::fs::create_dir_all(&dir).map_err(UsbError::from)?;
        let host_id = new_uuid()?;
        let root_key = dir.join("root.key.pem");
        let root_crt = dir.join("root.crt.pem");
        let host_key = dir.join("host.key.pem");
        let host_csr = dir.join("host.csr.pem");
        let host_crt = dir.join("host.crt.pem");
        // Root: self-signed CA.
        run_openssl(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            path_str(&root_key)?,
            "-out",
            path_str(&root_crt)?,
            "-days",
            IDENTITY_DAYS,
            "-subj",
            "/CN=Bacchetta USB Root/O=Bacchetta",
        ])?;
        // Host key + CSR, then the root signs the host cert.
        run_openssl(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            path_str(&host_key)?,
            "-out",
            path_str(&host_csr)?,
            "-subj",
            "/CN=Bacchetta USB Host/O=Bacchetta",
        ])?;
        run_openssl(&[
            "x509",
            "-req",
            "-in",
            path_str(&host_csr)?,
            "-CA",
            path_str(&root_crt)?,
            "-CAkey",
            path_str(&root_key)?,
            "-CAcreateserial",
            "-out",
            path_str(&host_crt)?,
            "-days",
            IDENTITY_DAYS,
        ])?;
        let _ = std::fs::remove_file(&host_csr);
        let read =
            |path: &Path| -> UsbResult<Vec<u8>> { std::fs::read(path).map_err(UsbError::from) };
        let identity = HostIdentity {
            host_id: host_id.clone(),
            system_buid: system_buid.to_string(),
            root_certificate_pem: read(&root_crt)?,
            root_private_key_pem: read(&root_key)?,
            host_certificate_pem: read(&host_crt)?,
            host_private_key_pem: read(&host_key)?,
        };
        // Keys 0600 from the store side as well as openssl's own
        // umask-dependent result; certificates and the metadata
        // are ordinary files.
        write_secret_file(&root_key, &identity.root_private_key_pem)?;
        write_secret_file(&host_key, &identity.host_private_key_pem)?;
        let meta = json!({"hostID": host_id, "systemBUID": system_buid});
        std::fs::write(
            &meta_path,
            serde_json::to_string_pretty(&meta).expect("json"),
        )
        .map_err(UsbError::from)?;
        Ok(identity)
    }

    /// Assemble the pair record a completed pairing produces.
    pub fn into_pair_record(
        self,
        device_certificate_pem: Vec<u8>,
        escrow_bag: Option<Vec<u8>>,
        wifi_mac_address: Option<String>,
    ) -> PairRecord {
        PairRecord {
            host_id: self.host_id,
            system_buid: self.system_buid,
            host_certificate_pem: self.host_certificate_pem,
            host_private_key_pem: self.host_private_key_pem,
            device_certificate_pem,
            root_certificate_pem: self.root_certificate_pem,
            root_private_key_pem: self.root_private_key_pem,
            escrow_bag,
            wifi_mac_address,
        }
    }
}

fn path_str(path: &Path) -> UsbResult<&str> {
    path.to_str()
        .ok_or_else(|| UsbError::new("host_identity_path", "identity path is not UTF-8"))
}

/// A random UUID (the HostID shape both oracles use).
pub(crate) fn new_uuid() -> UsbResult<String> {
    let mut bytes = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|e| UsbError::new("host_identity_random", format!("no randomness: {e}")))?;
    bytes[6] = (bytes[6] & 0x0F) | 0x40;
    bytes[8] = (bytes[8] & 0x3F) | 0x80;
    Ok(format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    ))
}

/// Run the openssl CLI bounded — fixed program, argv never
/// through a shell, output capped, wall clock capped (the
/// `scep::run_openssl` discipline, restated for this module).
/// Shared crate-wide: the supervision store drives the same
/// CLI for identity minting and challenge signing.
pub(crate) fn run_openssl(args: &[&str]) -> UsbResult<Vec<u8>> {
    let mut child = Command::new("openssl")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| UsbError::new("openssl_unavailable", format!("cannot spawn openssl: {e}")))?;
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if start.elapsed() > OPENSSL_TIMEOUT {
                    let _ = child.kill();
                    return Err(UsbError::new(
                        "openssl_timeout",
                        format!("openssl exceeded the {}s bound", OPENSSL_TIMEOUT.as_secs()),
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                return Err(UsbError::new(
                    "openssl_failed",
                    format!("waiting on openssl: {e}"),
                ));
            }
        }
    };
    let mut stdout = Vec::new();
    if let Some(out) = child.stdout.take() {
        let _ = out
            .take((MAX_OPENSSL_OUTPUT + 1) as u64)
            .read_to_end(&mut stdout);
    }
    let mut stderr = Vec::new();
    if let Some(err) = child.stderr.take() {
        let _ = err
            .take((MAX_OPENSSL_OUTPUT + 1) as u64)
            .read_to_end(&mut stderr);
    }
    if stdout.len() > MAX_OPENSSL_OUTPUT || stderr.len() > MAX_OPENSSL_OUTPUT {
        return Err(UsbError::new(
            "openssl_output_too_large",
            "openssl output exceeded the bound",
        ));
    }
    if !status.success() {
        return Err(UsbError::new(
            "openssl_failed",
            format!(
                "openssl {} failed: {}",
                args.first().copied().unwrap_or(""),
                String::from_utf8_lossy(&stderr).trim()
            ),
        ));
    }
    Ok(stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_mints_loads_and_binds_its_buid() {
        let home = std::env::temp_dir().join(format!(
            "bacchetta-hostidentity-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&home);
        let buid = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";
        let identity = HostIdentity::load_or_create(&home, buid).expect("mint");
        assert!(
            identity
                .host_certificate_pem
                .starts_with(b"-----BEGIN CERTIFICATE-----")
        );
        assert!(identity.root_private_key_pem.starts_with(b"-----BEGIN"));
        let reloaded = HostIdentity::load_or_create(&home, buid).expect("reload");
        assert_eq!(reloaded.host_id, identity.host_id);
        // Adversarial: a different BUID must refuse, not re-mint.
        let err = HostIdentity::load_or_create(&home, "FFFFFFFF-0000-0000-0000-000000000000")
            .err()
            .expect("must refuse");
        assert_eq!(err.code, "host_identity_buid_mismatch");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for name in ["root.key.pem", "host.key.pem"] {
                let mode = std::fs::metadata(HostIdentity::dir(&home).join(name))
                    .expect("metadata")
                    .permissions()
                    .mode();
                assert_eq!(mode & 0o777, 0o600, "{name} must be 0600");
            }
        }
        let _ = std::fs::remove_dir_all(&home);
    }
}
