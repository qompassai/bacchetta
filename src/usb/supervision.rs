//! Supervision identities (DESIGN.md §1, census C-04): the
//! organization identity a prepare installs and an escalation
//! proves.
//!
//! An identity is a self-signed X.509 certificate and its
//! private key — the "keybag" of the oracle implementations,
//! minted by the same recipe the cfgutil man page prints
//! (openssl, RSA-2048; RECORD §0.5 carries the mechanism
//! decision). The device registers the certificate's DER bytes
//! in its cloud configuration at prepare time; afterwards the
//! host proves supervision by signing the MCInstall Escalate
//! challenge with the key — a PKCS#7 detached signature,
//! produced by the openssl CLI under the bounded-subprocess
//! discipline.
//!
//! Custody mirrors the pair records: keys live at
//! `usb/supervision-identities/<org-slug>.key.pem`, mode 0600
//! from creation, and never appear in a tool result. What a
//! surface may print is the organization name and the
//! certificate fingerprint (SHA-256 of the DER).

use std::path::{Path, PathBuf};

use serde_json::json;

use crate::plist;

use super::hostidentity::run_openssl;
use super::pairrecord::{fingerprint, write_secret_file};
use super::transport::{UsbError, UsbResult};

const IDENTITY_DAYS: &str = "3650";

/// One supervision identity, loaded from the store. The key
/// half is custody: it exists so the escalation can sign, and
/// it is never serialized anywhere.
pub struct SupervisionIdentity {
    pub org_name: String,
    pub certificate_pem: Vec<u8>,
    pub private_key_pem: Vec<u8>,
    key_path: PathBuf,
    cert_path: PathBuf,
}

impl SupervisionIdentity {
    /// The certificate in DER — the form the cloud
    /// configuration registers and Escalate presents.
    pub fn certificate_der(&self) -> UsbResult<Vec<u8>> {
        pem_to_der(&self.certificate_pem, "CERTIFICATE")
    }

    /// SHA-256 of the DER certificate: the identity's public
    /// name in results and records.
    pub fn fingerprint(&self) -> UsbResult<String> {
        Ok(fingerprint(&self.certificate_der()?))
    }

    /// Sign an Escalate challenge: a PKCS#7 detached signature
    /// (DER, SHA-256, binary content — the shape both oracle
    /// implementations send). The key never leaves the store:
    /// openssl reads it from its own file.
    pub fn sign_challenge(&self, home: &Path, challenge: &[u8]) -> UsbResult<Vec<u8>> {
        let scratch = home.join("usb").join("escalate-scratch");
        std::fs::create_dir_all(&scratch).map_err(UsbError::from)?;
        let stamp = format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let in_path = scratch.join(format!("challenge-{stamp}.bin"));
        let out_path = scratch.join(format!("signature-{stamp}.der"));
        std::fs::write(&in_path, challenge).map_err(UsbError::from)?;
        let result = run_openssl(&[
            "smime",
            "-sign",
            "-binary",
            "-md",
            "sha256",
            "-outform",
            "DER",
            "-in",
            in_path.to_str().ok_or_else(|| path_err(&in_path))?,
            "-signer",
            self.cert_path
                .to_str()
                .ok_or_else(|| path_err(&self.cert_path))?,
            "-inkey",
            self.key_path
                .to_str()
                .ok_or_else(|| path_err(&self.key_path))?,
            "-out",
            out_path.to_str().ok_or_else(|| path_err(&out_path))?,
        ]);
        let signature = match result {
            Ok(_) => std::fs::read(&out_path).map_err(UsbError::from),
            Err(e) => Err(e),
        };
        let _ = std::fs::remove_file(&in_path);
        let _ = std::fs::remove_file(&out_path);
        signature
    }

    /// The only projection a surface may print.
    pub fn public_summary(&self) -> UsbResult<serde_json::Value> {
        Ok(json!({
            "org_name": self.org_name,
            "certificate_fingerprint": self.fingerprint()?,
        }))
    }
}

fn path_err(path: &Path) -> UsbError {
    UsbError::new(
        "supervision_path",
        format!("path {} is not UTF-8", path.display()),
    )
}

/// The on-disk identity store under
/// `usb/supervision-identities/`.
pub struct SupervisionStore {
    dir: PathBuf,
}

impl SupervisionStore {
    pub fn new(home: &Path) -> SupervisionStore {
        SupervisionStore {
            dir: home.join("usb").join("supervision-identities"),
        }
    }

    /// The file slug for an organization name: lowercased
    /// `[a-z0-9-]`, 1–64 chars. Anything else is refused —
    /// the slug becomes a file name.
    pub fn slug(org_name: &str) -> UsbResult<String> {
        let slug: String = org_name
            .trim()
            .to_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect::<String>()
            .trim_matches('-')
            .to_string();
        if slug.is_empty() || slug.len() > 64 {
            return Err(UsbError::new(
                "invalid_org_name",
                format!("organization name {org_name:?} yields no usable identity slug"),
            ));
        }
        Ok(slug)
    }

    fn paths(&self, org_name: &str) -> UsbResult<(PathBuf, PathBuf, PathBuf)> {
        let slug = Self::slug(org_name)?;
        Ok((
            self.dir.join(format!("{slug}.key.pem")),
            self.dir.join(format!("{slug}.crt.pem")),
            self.dir.join(format!("{slug}.json")),
        ))
    }

    pub fn load(&self, org_name: &str) -> UsbResult<Option<SupervisionIdentity>> {
        let (key_path, cert_path, meta_path) = self.paths(org_name)?;
        if !meta_path.exists() {
            return Ok(None);
        }
        let meta: serde_json::Value =
            std::fs::read(&meta_path)
                .map_err(UsbError::from)
                .and_then(|bytes| {
                    serde_json::from_slice(&bytes).map_err(|e| {
                        UsbError::new("supervision_corrupt", format!("identity metadata: {e}"))
                    })
                })?;
        let stored_org = meta
            .get("org_name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                UsbError::new("supervision_corrupt", "identity metadata lacks org_name")
            })?
            .to_string();
        let certificate_pem = std::fs::read(&cert_path).map_err(|e| {
            UsbError::new(
                "supervision_corrupt",
                format!("cannot read {}: {e}", cert_path.display()),
            )
        })?;
        let private_key_pem = std::fs::read(&key_path).map_err(|e| {
            UsbError::new(
                "supervision_corrupt",
                format!("cannot read {}: {e}", key_path.display()),
            )
        })?;
        Ok(Some(SupervisionIdentity {
            org_name: stored_org,
            certificate_pem,
            private_key_pem,
            key_path,
            cert_path,
        }))
    }

    /// Mint a new identity for an organization. Refuses to
    /// overwrite an existing one: replacing the key a device
    /// trusts is a decision, not an accident.
    pub fn create(&self, org_name: &str) -> UsbResult<SupervisionIdentity> {
        if self.load(org_name)?.is_some() {
            return Err(UsbError::new(
                "supervision_identity_exists",
                format!("a supervision identity for {org_name:?} already exists"),
            ));
        }
        let (key_path, cert_path, meta_path) = self.paths(org_name)?;
        std::fs::create_dir_all(&self.dir).map_err(UsbError::from)?;
        run_openssl(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key_path.to_str().ok_or_else(|| path_err(&key_path))?,
            "-out",
            cert_path.to_str().ok_or_else(|| path_err(&cert_path))?,
            "-days",
            IDENTITY_DAYS,
            "-subj",
            &format!("/CN={org_name}/O={org_name}"),
        ])?;
        let certificate_pem = std::fs::read(&cert_path).map_err(UsbError::from)?;
        let private_key_pem = std::fs::read(&key_path).map_err(UsbError::from)?;
        // The key is custody from the moment it exists.
        write_secret_file(&key_path, &private_key_pem)?;
        let identity = SupervisionIdentity {
            org_name: org_name.to_string(),
            certificate_pem,
            private_key_pem,
            key_path,
            cert_path,
        };
        let meta = json!({
            "org_name": org_name,
            "certificate_fingerprint": identity.fingerprint()?,
        });
        std::fs::write(
            &meta_path,
            serde_json::to_string_pretty(&meta).expect("json"),
        )
        .map_err(UsbError::from)?;
        Ok(identity)
    }

    /// Every held identity's public summary (org + fingerprint).
    pub fn list(&self) -> UsbResult<Vec<serde_json::Value>> {
        let mut out = Vec::new();
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(UsbError::from(e)),
        };
        for entry in entries {
            let entry = entry.map_err(UsbError::from)?;
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(slug) = name.strip_suffix(".json") {
                let meta: serde_json::Value = std::fs::read(entry.path())
                    .map_err(UsbError::from)
                    .and_then(|bytes| {
                    serde_json::from_slice(&bytes)
                        .map_err(|e| UsbError::new("supervision_corrupt", format!("{name}: {e}")))
                })?;
                out.push(json!({
                    "org_slug": slug,
                    "org_name": meta.get("org_name"),
                    "certificate_fingerprint": meta.get("certificate_fingerprint"),
                }));
            }
        }
        out.sort_by(|a, b| a["org_slug"].as_str().cmp(&b["org_slug"].as_str()));
        Ok(out)
    }
}

/// Decode one PEM block to its DER bytes.
pub fn pem_to_der(pem: &[u8], label: &str) -> UsbResult<Vec<u8>> {
    let text = std::str::from_utf8(pem)
        .map_err(|_| UsbError::new("tls_material_invalid", "PEM material is not UTF-8 text"))?;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = text
        .find(&begin)
        .ok_or_else(|| UsbError::new("tls_material_invalid", format!("no {label} PEM block")))?
        + begin.len();
    let stop = text[start..].find(&end).ok_or_else(|| {
        UsbError::new(
            "tls_material_invalid",
            format!("unterminated {label} PEM block"),
        )
    })? + start;
    let b64: String = text[start..stop]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    plist::base64_decode(&b64).map_err(UsbError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_home(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bacchetta-supervision-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn identity_mints_loads_and_signs() {
        let home = temp_home("mint");
        let store = SupervisionStore::new(&home);
        let identity = store.create("Qompass Bench Org").expect("create");
        assert_eq!(identity.org_name, "Qompass Bench Org");
        let der = identity.certificate_der().expect("der");
        assert!(der.len() > 200, "a real X.509 certificate");
        assert_eq!(
            identity.fingerprint().expect("fp"),
            crate::usb::pairrecord::fingerprint(&der)
        );
        // Duplicate creation refuses.
        let err = store.create("Qompass Bench Org").err().expect("refuse");
        assert_eq!(err.code, "supervision_identity_exists");
        // Reload and sign a challenge: the PKCS#7 must verify
        // against the certificate (openssl verifies its own
        // output in the rung suite; here the shape is checked).
        let loaded = store
            .load("Qompass Bench Org")
            .expect("load")
            .expect("present");
        let signature = loaded
            .sign_challenge(&home, b"fixture-challenge-bytes")
            .expect("sign");
        assert!(signature.len() > 100, "a PKCS#7 signature blob");
        // The key file is 0600.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(
                home.join("usb/supervision-identities/qompass-bench-org.key.pem"),
            )
            .expect("metadata")
            .permissions()
            .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let summaries = store.list().expect("list");
        assert_eq!(summaries.len(), 1);
        let printed = serde_json::to_string(&summaries).expect("json");
        assert!(!printed.contains("PRIVATE KEY"));
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn slug_rules() {
        assert_eq!(
            SupervisionStore::slug("Qompass Bench Org").expect("slug"),
            "qompass-bench-org"
        );
        assert!(SupervisionStore::slug("!!!").is_err());
        assert!(SupervisionStore::slug("").is_err());
    }
}
