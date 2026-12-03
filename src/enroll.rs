//! Enrollment: the one route by which a device becomes a
//! fleet client (DESIGN.md §1.1, §5.1).
//!
//! The flow, and the fences on it:
//!
//! 1. An operator mints a one-shot enrollment token. Minting
//!    is itself a mutation and passes the existing `decide()`
//!    gate (`Action::MintEnrollmentToken`) — an agent cannot
//!    mint its own token, and under a verified-approval policy
//!    it cannot forge the operator's channel approval either.
//! 2. The device generates its own key pair and presents a
//!    CSR plus the token. The CA (the estate's existing local
//!    CA in `scep`) verifies the CSR's proof-of-possession and
//!    signs it. The token is consumed in the same act.
//! 3. The registry records the device keyed by the SHA-256
//!    fingerprint of the issued certificate. **The
//!    certificate is the identity**; the self-report that
//!    rides along is evidence, stored as an attributed
//!    evidence row and an enrollment inventory snapshot.
//!
//! Afterwards, `authenticate` is the channel's authorisation
//! decision: a fingerprint resolves to exactly its own device,
//! only while that device is `Active`. Revocation
//! (`Action::RevokeDevice`, also `decide()`-gated) suspends
//! the device and the fingerprint is refused from that
//! moment. Rotation happens over the authenticated channel:
//! the presenting certificate must be the device's current
//! one, and the old certificate is preserved in the history
//! chain.
//!
//! What an enrolled agent cannot do here is the design's
//! §5.2 list, enforced by construction: it holds no token it
//! did not consume, it cannot approve (approvals are the
//! operator's, checked by the gate before this module acts),
//! and its fingerprint names exactly one device record.

use crate::gate::{Action, Approval, ApprovalPolicy, Decision, decide_with_policy};
use crate::plist::hex_encode;
use crate::registry::{
    AuditLog, CapabilityAdvertisement, DeviceStatus, EnrollmentToken, EvidenceRow, EvidenceSource,
    FleetDevice, FleetError, FleetOs, InventorySnapshot, PackageEntry, Provenance, Registry,
    SnapshotTrigger, advertisement_for,
};
use crate::scep::LocalCa;

/// Default enrollment-token lifetime: fifteen minutes. A
/// token authorises issuance only, and only briefly.
pub const DEFAULT_TOKEN_TTL_SECS: u64 = 900;

/// What a device claims about itself at enrollment (and at
/// each later self-report). Every field is evidence
/// (DESIGN.md §1.1): recorded, attributed, never an identity
/// key.
#[derive(Clone, Debug)]
pub struct SelfReport {
    pub os: FleetOs,
    pub agent_version: String,
    pub hardware_uuid: Option<String>,
    pub serial_numbers: Vec<String>,
    pub hostname: Option<String>,
    pub os_name: Option<String>,
    pub os_version: Option<String>,
    pub os_build: Option<String>,
    pub arch: Option<String>,
    pub tailnet_node_id: Option<String>,
    pub wireguard_pubkey: Option<String>,
    pub tailnet_ip: Option<String>,
    pub packages: Vec<PackageEntry>,
    pub os_patch_level: Option<String>,
}

/// The result of a successful enrollment: the registry
/// identity plus the issued certificate (PEM) for the device
/// to install beside its private key.
#[derive(Debug)]
pub struct Enrolled {
    pub device_id: String,
    pub cert_fingerprint: String,
    pub cert_pem: Vec<u8>,
    pub advertisement: CapabilityAdvertisement,
}

/// The enrollment authority: CA + registry + audit log over
/// one server home.
pub struct EnrollmentAuthority {
    ca: LocalCa,
    registry: Registry,
    audit: AuditLog,
}

impl EnrollmentAuthority {
    /// Open (or start) the fleet state under `home`: the
    /// registry at `home/registry.json`, the CA at
    /// `home/ca/`, the audit log at `home/audit.jsonl`.
    pub fn open(home: &std::path::Path) -> Result<EnrollmentAuthority, FleetError> {
        let registry = Registry::load(home.join("registry.json"))?;
        Ok(EnrollmentAuthority {
            ca: LocalCa::new(home),
            registry,
            audit: AuditLog::new(home),
        })
    }

    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    pub fn registry_mut(&mut self) -> &mut Registry {
        &mut self.registry
    }

    pub fn ca_is_initialized(&self) -> bool {
        self.ca.is_initialized()
    }

    /// Mint a one-shot enrollment token. Operator act:
    /// `decide()` runs first, and a denial is returned with
    /// the gate's own code — the token is not minted, and the
    /// attempt is audit-logged either way.
    pub fn mint_token(
        &mut self,
        approval: Option<&Approval>,
        policy: ApprovalPolicy,
        intended_os: Option<FleetOs>,
        provenance: Provenance,
        ttl_secs: u64,
        now: u64,
    ) -> Result<String, FleetError> {
        if let Decision::Deny { code, reason } =
            decide_with_policy(Action::MintEnrollmentToken, None, approval, policy)
        {
            let _ = self.audit.append(
                "enrollment_token_mint_denied",
                approval.map(|a| a.approved_by.as_str()).unwrap_or(""),
                None,
                &format!("{code}: {reason}"),
                now,
            );
            return Err(FleetError::new(code, reason));
        }
        let approver = approval.map(|a| a.approved_by.clone()).unwrap_or_default();
        let token = crate::mdmstate::random_token().map_err(|e| {
            FleetError::new(
                "token_randomness_failed",
                format!("cannot read OS randomness for an enrollment token: {e}"),
            )
        })?;
        let token_id = self.registry.mint_token_id();
        self.registry.add_token(EnrollmentToken {
            token_id: token_id.clone(),
            token_hash: hex_encode(&crate::approval::sha256(token.as_bytes())),
            minted_by: approver.clone(),
            minted_at: now,
            expires_at: now.saturating_add(ttl_secs),
            used_at: None,
            intended_os,
            provenance,
        });
        self.registry.persist()?;
        self.audit.append(
            "enrollment_token_minted",
            &approver,
            None,
            &format!("token {token_id} minted"),
            now,
        )?;
        Ok(token)
    }

    /// Enroll a device: consume a token, verify and sign the
    /// CSR, and record the identity. Any failure leaves the
    /// token unconsumed except where stated (a token presented
    /// after expiry or reuse is refused, not consumed twice).
    pub fn enroll(
        &mut self,
        token: &str,
        csr: &[u8],
        report: &SelfReport,
        now: u64,
    ) -> Result<Enrolled, FleetError> {
        let token_hash = hex_encode(&crate::approval::sha256(token.as_bytes()));
        let (token_id, provenance) = {
            let record = self.registry.token_by_hash(&token_hash).ok_or_else(|| {
                FleetError::new(
                    "enrollment_token_unknown",
                    "no enrollment token matches the presented token",
                )
            })?;
            if record.used_at.is_some() {
                return Err(FleetError::new(
                    "enrollment_token_reused",
                    format!(
                        "enrollment token {} was already consumed; tokens are single-use",
                        record.token_id
                    ),
                ));
            }
            if now > record.expires_at {
                return Err(FleetError::new(
                    "enrollment_token_expired",
                    format!(
                        "enrollment token {} expired at {}; mint a fresh one",
                        record.token_id, record.expires_at
                    ),
                ));
            }
            (record.token_id.clone(), record.provenance)
        };
        // The CA verifies the CSR's proof-of-possession before
        // signing; a bad CSR refuses here and the token stays
        // unconsumed, so an operator can correct and retry
        // within the token's lifetime.
        let issued = self.ca.issue_certificate(csr).map_err(|e| {
            FleetError::new(
                e.code,
                format!("certificate issuance failed: {}", e.message),
            )
        })?;
        let fingerprint = hex_encode(&crate::approval::sha256(&issued.cert_der));
        if self.registry.device_by_fingerprint(&fingerprint).is_some() {
            return Err(FleetError::new(
                "identity_already_enrolled",
                "this certificate is already bound to an enrolled identity",
            ));
        }
        // Consume the token in the same act as the issuance.
        if let Some(record) = self.registry.token_mut_by_hash(&token_hash) {
            record.used_at = Some(now);
        }
        let device_id = self.registry.mint_device_id();
        let device = FleetDevice {
            device_id: device_id.clone(),
            cert_fingerprint: fingerprint.clone(),
            cert_serial: issued.serial.clone(),
            cert_not_after: issued.not_after.clone(),
            os: report.os,
            enrollment_provenance: provenance,
            enrollment_token_id: token_id,
            enrolled_at: now,
            first_seen_at: now,
            last_seen_at: now,
            status: DeviceStatus::Active,
            group_ids: Vec::new(),
            cert_history: Vec::new(),
        };
        self.registry.add_device(device)?;
        self.record_report(&device_id, report, SnapshotTrigger::Enrollment, now)?;
        let advertisement = advertisement_for(report.os, &device_id, &report.agent_version, now);
        self.registry.set_advertisement(advertisement.clone());
        self.registry.persist()?;
        self.audit.append(
            "enrollment",
            "device-agent",
            Some(&device_id),
            &format!("enrolled via {}", provenance.as_str()),
            now,
        )?;
        self.audit.append(
            "cert_issuance",
            "ca",
            Some(&device_id),
            &format!("serial {}", issued.serial),
            now,
        )?;
        Ok(Enrolled {
            device_id,
            cert_fingerprint: fingerprint,
            cert_pem: issued.cert_pem,
            advertisement,
        })
    }

    /// The channel authorisation decision: a presenting
    /// certificate fingerprint resolves to its device, and
    /// only while the device is active. This is the check the
    /// mTLS handshake's registry side reduces to — a suspended
    /// (revoked) or retired device is refused here, by name.
    /// Successful authentication counts as contact and
    /// refreshes `last_seen_at`.
    pub fn authenticate(&mut self, cert_fingerprint: &str, now: u64) -> Result<String, FleetError> {
        let device = self
            .registry
            .device_by_fingerprint(cert_fingerprint)
            .ok_or_else(|| {
                FleetError::new(
                    "identity_unknown",
                    "no enrolled identity holds this certificate",
                )
            })?;
        // A fingerprint from the history chain is a superseded
        // certificate: the device is itself, but that cert no
        // longer speaks for it.
        if device.cert_fingerprint != cert_fingerprint {
            return Err(FleetError::new(
                "certificate_superseded",
                format!(
                    "this certificate was rotated away for {}; present the current certificate",
                    device.device_id
                ),
            ));
        }
        let device_id = device.device_id.clone();
        match device.status {
            DeviceStatus::Active => {}
            DeviceStatus::Suspended => {
                return Err(FleetError::new(
                    "device_suspended",
                    format!("device {device_id} is suspended (certificate revoked)"),
                ));
            }
            DeviceStatus::Retired => {
                return Err(FleetError::new(
                    "device_retired",
                    format!("device {device_id} is retired"),
                ));
            }
        }
        if let Some(device) = self.registry.device_mut(&device_id) {
            device.last_seen_at = now;
        }
        self.registry.persist()?;
        Ok(device_id)
    }

    /// Record an authenticated self-report: a fresh evidence
    /// row plus an inventory snapshot. This is the reimage
    /// path — the same certificate reporting new hardware
    /// claims keeps the same `device_id`, and the
    /// discontinuity is visible as a new evidence row and
    /// snapshot under the continuing identity.
    pub fn record_self_report(
        &mut self,
        cert_fingerprint: &str,
        report: &SelfReport,
        trigger: SnapshotTrigger,
        now: u64,
    ) -> Result<String, FleetError> {
        let device_id = self.authenticate(cert_fingerprint, now)?;
        self.record_report(&device_id, report, trigger, now)?;
        self.registry.persist()?;
        Ok(device_id)
    }

    fn record_report(
        &mut self,
        device_id: &str,
        report: &SelfReport,
        trigger: SnapshotTrigger,
        now: u64,
    ) -> Result<(), FleetError> {
        self.registry.append_evidence(EvidenceRow {
            device_id: device_id.to_string(),
            observed_at: now,
            source: EvidenceSource::SelfReport,
            hardware_uuid: report.hardware_uuid.clone(),
            serial_numbers: report.serial_numbers.clone(),
            hostname: report.hostname.clone(),
            os_name: report.os_name.clone(),
            os_version: report.os_version.clone(),
            os_build: report.os_build.clone(),
            arch: report.arch.clone(),
            tailnet_node_id: report.tailnet_node_id.clone(),
            wireguard_pubkey: report.wireguard_pubkey.clone(),
            tailnet_ip: report.tailnet_ip.clone(),
            lan_mac_addrs: Vec::new(),
            last_lan_ip: None,
            mdm_udid: None,
            supervised: None,
        });
        let snapshot_id = self.registry.mint_snapshot_id();
        self.registry.append_snapshot(InventorySnapshot {
            snapshot_id,
            device_id: device_id.to_string(),
            taken_at: now,
            trigger,
            packages: report.packages.clone(),
            os_patch_level: report.os_patch_level.clone(),
        })?;
        Ok(())
    }

    /// Revoke a device. Operator act through `decide()`
    /// (`Action::RevokeDevice`): the device is suspended, its
    /// current certificate is recorded in the history chain
    /// as revoked, and `authenticate` refuses the fingerprint
    /// from this moment. This is the response to a lost or
    /// stolen device (DESIGN.md §5.1).
    pub fn revoke(
        &mut self,
        device_id: &str,
        approval: Option<&Approval>,
        policy: ApprovalPolicy,
        now: u64,
    ) -> Result<(), FleetError> {
        if let Decision::Deny { code, reason } =
            decide_with_policy(Action::RevokeDevice, None, approval, policy)
        {
            let _ = self.audit.append(
                "revocation_denied",
                approval.map(|a| a.approved_by.as_str()).unwrap_or(""),
                Some(device_id),
                &format!("{code}: {reason}"),
                now,
            );
            return Err(FleetError::new(code, reason));
        }
        let device = self.registry.device_mut(device_id).ok_or_else(|| {
            FleetError::new(
                "device_not_enrolled",
                format!("no enrolled device {device_id}"),
            )
        })?;
        if device.status != DeviceStatus::Active {
            return Err(FleetError::new(
                "device_not_active",
                format!(
                    "device {device_id} is {}; only an active device can be revoked",
                    device.status.as_str()
                ),
            ));
        }
        let history_entry = crate::registry::CertHistoryEntry {
            cert_fingerprint: device.cert_fingerprint.clone(),
            cert_serial: device.cert_serial.clone(),
            cert_not_after: device.cert_not_after.clone(),
            issued_at: device.enrolled_at,
            superseded_at: now,
            revoked: true,
        };
        device.cert_history.push(history_entry);
        device.status = DeviceStatus::Suspended;
        self.registry.persist()?;
        self.audit.append(
            "revocation",
            approval.map(|a| a.approved_by.as_str()).unwrap_or(""),
            Some(device_id),
            "certificate revoked; device suspended",
            now,
        )?;
        Ok(())
    }

    /// Rotate a device's certificate over the authenticated
    /// channel: the presenting certificate must be the
    /// device's current one (so a revoked or superseded cert
    /// cannot rotate), the CA signs the new CSR, and the old
    /// certificate is preserved in the history chain —
    /// identity is continuous across the rotation.
    pub fn rotate(
        &mut self,
        presenting_fingerprint: &str,
        csr: &[u8],
        now: u64,
    ) -> Result<Vec<u8>, FleetError> {
        let device_id = self.authenticate(presenting_fingerprint, now)?;
        let issued = self.ca.issue_certificate(csr).map_err(|e| {
            FleetError::new(
                e.code,
                format!("certificate issuance failed: {}", e.message),
            )
        })?;
        let new_fingerprint = hex_encode(&crate::approval::sha256(&issued.cert_der));
        if let Some(other) = self.registry.device_by_fingerprint(&new_fingerprint)
            && other.device_id != device_id
        {
            return Err(FleetError::new(
                "identity_already_enrolled",
                "the new certificate is already bound to another identity",
            ));
        }
        let device = self
            .registry
            .device_mut(&device_id)
            .expect("authenticated device exists");
        let history_entry = crate::registry::CertHistoryEntry {
            cert_fingerprint: device.cert_fingerprint.clone(),
            cert_serial: device.cert_serial.clone(),
            cert_not_after: device.cert_not_after.clone(),
            issued_at: device.enrolled_at,
            superseded_at: now,
            revoked: false,
        };
        device.cert_history.push(history_entry);
        device.cert_fingerprint = new_fingerprint;
        device.cert_serial = issued.serial.clone();
        device.cert_not_after = issued.not_after.clone();
        self.registry.persist()?;
        self.audit.append(
            "cert_rotation",
            "device-agent",
            Some(&device_id),
            &format!("rotated to serial {}", issued.serial),
            now,
        )?;
        Ok(issued.cert_pem)
    }
}
