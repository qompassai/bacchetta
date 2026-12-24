//! The USB provisioning backend (Phase 2): bacchetta's own
//! clean-room implementation of the usbmux + lockdown family
//! and the services above it, behind the server's gate.
//!
//! Module map (DESIGN.md §1):
//!
//! - `transport` — the byte-stream and mux-factory seams.
//! - `usbmux` — the mux client protocol: census, connect.
//! - `lockdown` — the lockdown channel: values, pairing,
//!   sessions, service starts; `tls` carries the session
//!   upgrade a `StartSession` can demand.
//! - `pairrecord` — pair-record custody under the home.
//! - `hostidentity` — the host's pairing identity.
//! - `mcinstall` — profiles, cloud configuration, prepare,
//!   the supervised escalation, erase (Rung 2).
//! - `services` — installation_proxy, AFC, misagent (Rung 3).
//! - `backup2` — mobilebackup2 (Rung 3).
//! - `restore` — the IPSW restore conversation (Rung 4).
//!
//! The backend struct is the server's one handle on all of it.
//! It owns no gate logic: the server decides, the backend does.

pub mod afc;
pub mod backup2;
pub mod hostidentity;
pub mod lockdown;
pub mod mcinstall;
pub mod pairrecord;
pub mod restore;
pub mod services;
pub mod sha1;
pub mod supervision;
pub mod tls;
pub mod transport;
pub mod usbmux;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::capability::UsbState;

use hostidentity::HostIdentity;
use lockdown::LockdownClient;
use mcinstall::McInstallClient;
use pairrecord::{PairRecord, PairRecordStore};
use supervision::SupervisionIdentity;
use transport::{MuxFactory, SystemMuxFactory, UsbError, UsbResult};
use usbmux::{AttachedDevice, LOCKDOWN_PORT, MuxClient};

/// One device's read state, as the census tools serve it.
pub struct DeviceStateView {
    pub udid: String,
    pub attached: bool,
    pub state: UsbState,
}

/// The backend. Cheap to construct; every operation opens the
/// connections it needs and closes them when done — devices
/// come and go, and a held connection would go stale.
pub struct UsbLockdownBackend {
    home: PathBuf,
    mux: Arc<dyn MuxFactory>,
    tss: Arc<dyn restore::TssTransport>,
}

impl UsbLockdownBackend {
    /// Production construction: the system usbmuxd.
    pub fn new(home: &Path) -> UsbLockdownBackend {
        UsbLockdownBackend {
            home: home.to_path_buf(),
            mux: Arc::new(SystemMuxFactory::from_env()),
            tss: Arc::new(restore::LiveTssTransport::new(home)),
        }
    }

    /// Construction over a caller-supplied mux factory — the
    /// simulated peer in the fixture suites, a nonstandard
    /// socket in the field.
    pub fn with_factory(home: &Path, mux: Arc<dyn MuxFactory>) -> UsbLockdownBackend {
        UsbLockdownBackend {
            home: home.to_path_buf(),
            mux,
            tss: Arc::new(restore::LiveTssTransport::new(home)),
        }
    }

    /// Substitute the TSS transport — the fixture suites'
    /// seam; production keeps the live transport.
    pub fn with_tss(mut self, tss: Arc<dyn restore::TssTransport>) -> UsbLockdownBackend {
        self.tss = tss;
        self
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    /// The attach census: every device usbmuxd can see.
    pub async fn attach_census(&self) -> UsbResult<Vec<AttachedDevice>> {
        let mut mux = MuxClient::open(&*self.mux).await?;
        mux.list_devices().await
    }

    /// Open a lockdown conversation with one attached device.
    async fn lockdown_for(&self, udid: &str) -> UsbResult<LockdownClient> {
        let mut mux = MuxClient::open(&*self.mux).await?;
        let devices = mux.list_devices().await?;
        let device = devices.iter().find(|d| d.udid == udid).ok_or_else(|| {
            UsbError::new(
                "device_not_attached",
                format!("no attached device carries UDID {udid}"),
            )
        })?;
        let device_id = device.device_id;
        let stream = mux.connect(device_id, LOCKDOWN_PORT).await?;
        let mut client = LockdownClient::new(stream);
        let kind = client.query_type().await?;
        if kind != "com.apple.mobile.lockdown" {
            return Err(UsbError::new(
                "lockdown_protocol_error",
                format!("port {LOCKDOWN_PORT} answered QueryType {kind:?}, not lockdown"),
            ));
        }
        Ok(client)
    }

    /// Read one device's attachment state (the §2 ladder inputs)
    /// from the device itself: pair-record presence from the
    /// store, the rest from lockdown values inside a session
    /// when a record exists.
    pub async fn device_state(&self, udid: &str) -> UsbResult<DeviceStateView> {
        let store = PairRecordStore::new(&self.home);
        let record = store.load(udid)?;
        let mut state = UsbState {
            paired: record.is_some(),
            ..UsbState::default()
        };
        let attached = {
            let mut mux = MuxClient::open(&*self.mux).await?;
            mux.list_devices().await?.iter().any(|d| d.udid == udid)
        };
        if !attached {
            return Ok(DeviceStateView {
                udid: udid.to_string(),
                attached: false,
                state,
            });
        }
        let mut client = self.lockdown_for(udid).await?;
        if let Some(record) = &record {
            client.validate_pair(record).await?;
            let session = client.start_session(record).await?;
            if session.enable_ssl {
                client = client.upgrade_session_tls(record).await?;
            }
            if let Ok(name) = client.get_value("DeviceName").await {
                state.device_name = name.as_str().map(str::to_string);
            }
            if let Ok(product) = client.get_value("ProductType").await {
                state.product_type = product.as_str().map(str::to_string);
            }
            if let Ok(build) = client.get_value("BuildVersion").await {
                state.build_version = build.as_str().map(str::to_string);
            }
            if let Ok(supervised) = client.get_value("IsSupervised").await {
                state.supervised = supervised.as_bool().unwrap_or(false);
            }
            let _ = client.stop_session(&session.session_id).await;
            // The cloud configuration settles the Setup
            // Assistant window and names the supervising
            // organization (C-15): no applied configuration on
            // an activated device means it still sits in Setup
            // Assistant; an applied one carrying IsSupervised
            // confirms supervision and its first host
            // certificate fingerprints the organization.
            if let Ok(mut mc) = self.mcinstall(udid).await {
                match mc.get_cloud_configuration().await {
                    Ok(Some(cc)) => {
                        let applied = cc
                            .get("ConfigurationWasApplied")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        state.in_setup_assistant = !applied;
                        if cc.get("IsSupervised").and_then(|v| v.as_bool()) == Some(true) {
                            state.supervised = true;
                        }
                        if let Some(cert) = cc
                            .get("SupervisorHostCertificates")
                            .and_then(|v| v.as_array())
                            .and_then(|a| a.first())
                            .and_then(crate::plist::data_bytes)
                        {
                            state.supervision_org_fingerprint =
                                Some(pairrecord::fingerprint(&cert));
                        }
                    }
                    Ok(None) => {
                        state.in_setup_assistant = true;
                    }
                    Err(_) => {}
                }
            }
        } else {
            // Unpaired: the public values still name the device.
            if let Ok(all) = client.get_all_values().await {
                state.device_name = all
                    .get("DeviceName")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                state.product_type = all
                    .get("ProductType")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                state.build_version = all
                    .get("BuildVersion")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
            }
        }
        Ok(DeviceStateView {
            udid: udid.to_string(),
            attached: true,
            state,
        })
    }

    /// Pair with one attached device (C-02): read its public
    /// key, present the host identity, and store the record
    /// the device trusts. The user confirms on the device; a
    /// refusal comes back as the device's own error.
    pub async fn pair(&self, udid: &str) -> UsbResult<PairRecord> {
        let store = PairRecordStore::new(&self.home);
        if let Some(existing) = store.load(udid)? {
            // Already paired: prove it rather than re-pairing.
            let mut client = self.lockdown_for(udid).await?;
            client.validate_pair(&existing).await?;
            return Ok(existing);
        }
        let buid = {
            let mut mux = MuxClient::open(&*self.mux).await?;
            mux.read_buid().await?
        };
        let identity = HostIdentity::load_or_create(&self.home, &buid)?;
        let mut client = self.lockdown_for(udid).await?;
        let all = client.get_all_values().await?;
        let device_public_key = all
            .get("DevicePublicKey")
            .and_then(crate::plist::data_bytes)
            .ok_or_else(|| {
                UsbError::new(
                    "lockdown_protocol_error",
                    "the device offered no DevicePublicKey to pair against",
                )
            })?;
        let wifi = all
            .get("WiFiMACAddress")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        // The wire record at Pair time carries the host halves;
        // the device certificate exists only after the device
        // mints it, so the pre-pair record's device slot is the
        // host root's placeholder — replaced below from the
        // values the device serves once paired.
        let pre_pair = PairRecord {
            host_id: identity.host_id.clone(),
            system_buid: identity.system_buid.clone(),
            host_certificate_pem: identity.host_certificate_pem.clone(),
            host_private_key_pem: Vec::new(),
            device_certificate_pem: Vec::new(),
            root_certificate_pem: identity.root_certificate_pem.clone(),
            root_private_key_pem: Vec::new(),
            escrow_bag: None,
            wifi_mac_address: wifi.clone(),
        };
        let escrow_bag = client.pair(&pre_pair, &device_public_key).await?;
        let device_certificate = match client.get_value("DeviceCertificate").await {
            Ok(value) => crate::plist::data_bytes(&value).ok_or_else(|| {
                UsbError::new(
                    "lockdown_protocol_error",
                    "the paired device served a non-data DeviceCertificate",
                )
            })?,
            Err(e) => return Err(e),
        };
        let record = identity.into_pair_record(device_certificate, escrow_bag, wifi);
        store.save(udid, &record)?;
        // Prove the stored record before reporting success.
        let mut client = self.lockdown_for(udid).await?;
        client.validate_pair(&record).await?;
        Ok(record)
    }

    /// Remove a held pair record (unpair on the host side).
    pub fn unpair(&self, udid: &str) -> UsbResult<bool> {
        PairRecordStore::new(&self.home).delete(udid)
    }

    /// The held pair record for a device, if any.
    pub fn pair_record(&self, udid: &str) -> UsbResult<Option<PairRecord>> {
        PairRecordStore::new(&self.home).load(udid)
    }

    /// Open a conversation with one named device service: a
    /// lockdown session (when a pair record exists) starts the
    /// service, then a fresh mux connection reaches its port.
    pub async fn open_service(
        &self,
        udid: &str,
        service: &str,
    ) -> UsbResult<Box<dyn transport::ByteStream>> {
        let record = self.pair_record(udid)?;
        let mut lockdown = self.lockdown_for(udid).await?;
        let started = if let Some(record) = &record {
            lockdown.validate_pair(record).await?;
            let session = lockdown.start_session(record).await?;
            if session.enable_ssl {
                lockdown = lockdown.upgrade_session_tls(record).await?;
            }
            let started = lockdown.start_service(service).await;
            let _ = lockdown.stop_session(&session.session_id).await;
            started?
        } else {
            lockdown.start_service(service).await?
        };
        let mut mux = MuxClient::open(&*self.mux).await?;
        let devices = mux.list_devices().await?;
        let device = devices.iter().find(|d| d.udid == udid).ok_or_else(|| {
            UsbError::new(
                "device_not_attached",
                format!("no attached device carries UDID {udid}"),
            )
        })?;
        let device_id = device.device_id;
        mux.connect(device_id, started.port).await
    }

    /// An MCInstall conversation with one device, hello said.
    pub async fn mcinstall(&self, udid: &str) -> UsbResult<McInstallClient> {
        let stream = self.open_service(udid, mcinstall::SERVICE_NAME).await?;
        let mut client = McInstallClient::new(stream, self.home.clone());
        client.hello().await?;
        Ok(client)
    }

    /// Stage an .ipa over AFC and install it through
    /// installation_proxy (C-09/C-10). Returns the on-device
    /// staging path. The package is read whole, bounded: the
    /// AFC conduit writes it in chunks from memory.
    pub async fn install_app(&self, udid: &str, app_path: &Path) -> UsbResult<String> {
        const MAX_APP_BYTES: u64 = 64 * 1024 * 1024;
        let file_name = app_path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty() && !n.contains('/'))
            .ok_or_else(|| {
                UsbError::new("invalid_argument", "app path must end in a plain file name")
            })?
            .to_string();
        let meta = std::fs::metadata(app_path).map_err(|e| {
            UsbError::new("app_unreadable", format!("cannot stat app package: {e}"))
        })?;
        if meta.len() > MAX_APP_BYTES {
            return Err(UsbError::new(
                "app_too_large",
                format!("app package exceeds the {MAX_APP_BYTES}-byte bound"),
            ));
        }
        let bytes = std::fs::read(app_path).map_err(|e| {
            UsbError::new("app_unreadable", format!("cannot read app package: {e}"))
        })?;
        let mut afc = afc::AfcClient::new(self.open_service(udid, afc::SERVICE_NAME).await?);
        // The staging directory may already exist; its
        // refusal is not fatal, the write below is the proof.
        let _ = afc.make_dir("/PublicStaging").await;
        let device_path = format!("/PublicStaging/{file_name}");
        afc.write_file(&device_path, &bytes).await?;
        let mut proxy = services::InstallationProxyClient::new(
            self.open_service(udid, services::INSTPROXY_SERVICE).await?,
        );
        proxy.install(&device_path).await?;
        Ok(device_path)
    }

    /// Back one device up into the home store (C-11).
    pub async fn backup_device(&self, udid: &str) -> UsbResult<backup2::BackupOutcome> {
        let view = self.device_state(udid).await?;
        let mut store = backup2::BackupStore::open(&self.home, udid)?;
        let mut client = backup2::MobileBackup2Client::new(
            self.open_service(udid, backup2::SERVICE_NAME).await?,
        );
        client.negotiate().await?;
        let outcome = client.backup(&mut store, udid, udid).await?;
        store.finish(
            view.state.device_name.as_deref().unwrap_or_default(),
            view.state.product_type.as_deref().unwrap_or_default(),
            true,
        )?;
        Ok(outcome)
    }

    /// Restore the home store's backup onto the device
    /// (C-12); returns the number of files the device took.
    pub async fn restore_backup(&self, udid: &str) -> UsbResult<usize> {
        let store = backup2::BackupStore::open(&self.home, udid)?;
        if store.file_count() == 0 {
            return Err(UsbError::new(
                "no_backup",
                format!("no backup is held for {udid}"),
            ));
        }
        let mut client = backup2::MobileBackup2Client::new(
            self.open_service(udid, backup2::SERVICE_NAME).await?,
        );
        client.negotiate().await?;
        client.restore(&store, udid, udid).await
    }

    /// Restore an extracted IPSW layout onto the device
    /// (C-14): personalize through the TSS transport, then
    /// run the restored conversation, serving the components
    /// the device asks for from the layout.
    pub async fn restore_os(
        &self,
        udid: &str,
        ipsw_dir: &Path,
    ) -> UsbResult<restore::RestoreOutcome> {
        let manifest = restore::read_build_manifest(ipsw_dir)?;
        let mut lockdown = self.lockdown_for(udid).await?;
        let ecid = lockdown
            .get_value("UniqueChipID")
            .await?
            .as_u64()
            .ok_or_else(|| {
                UsbError::new(
                    "device_protocol_error",
                    "the device reported no UniqueChipID to personalize for",
                )
            })?;
        drop(lockdown);
        let request = restore::build_tss_request(ecid, &manifest)?;
        let response = self.tss.request(&request).await?;
        let ticket = restore::ticket_from_response(&response)?;
        let paths = restore::component_paths(ipsw_dir, &manifest);
        let component = move |name: &str| -> Option<Vec<u8>> {
            let path = paths.get(name)?;
            std::fs::read(path).ok()
        };
        let stream = self.open_service(udid, restore::SERVICE_NAME).await?;
        let options = serde_json::json!({
            "CreateFilesystemPartitions": true,
            "FlashNOR": true,
            "RestoreSystemPartition": true,
        });
        restore::run_restore(stream, &options, &ticket, &component).await
    }

    /// Set the device's name (lockdown DeviceName, C-03's
    /// write side). The name is validated here as well as at
    /// the gate: 1–128 chars, no control characters.
    pub async fn set_device_name(&self, udid: &str, name: &str) -> UsbResult<()> {
        if name.is_empty() || name.chars().count() > 128 || name.chars().any(char::is_control) {
            return Err(UsbError::new(
                "invalid_argument",
                "device name must be 1-128 characters without control characters",
            ));
        }
        let record = self
            .pair_record(udid)?
            .ok_or_else(|| UsbError::new("not_paired", format!("{udid} is not paired")))?;
        let mut lockdown = self.lockdown_for(udid).await?;
        lockdown.validate_pair(&record).await?;
        let session = lockdown.start_session(&record).await?;
        if session.enable_ssl {
            lockdown = lockdown.upgrade_session_tls(&record).await?;
        }
        let outcome = lockdown
            .set_value("DeviceName", serde_json::json!(name))
            .await;
        let _ = lockdown.stop_session(&session.session_id).await;
        outcome
    }

    /// Prepare a device in its Setup Assistant window (C-05):
    /// write the cloud configuration naming the organization
    /// and its supervision identity. The caller (the server)
    /// has already decided; this does.
    pub async fn prepare(
        &self,
        udid: &str,
        org_name: &str,
        skip_setup: &[String],
    ) -> UsbResult<SupervisionIdentity> {
        let store = supervision::SupervisionStore::new(&self.home);
        let identity = store.load(org_name)?.ok_or_else(|| {
            UsbError::new(
                "supervision_identity_missing",
                format!("no supervision identity held for {org_name:?}; create one first"),
            )
        })?;
        let der = identity.certificate_der()?;
        let magic = hostidentity::new_uuid()?;
        let config = mcinstall::prepare_cloud_configuration(org_name, &magic, &der, skip_setup);
        let mut client = self.mcinstall(udid).await?;
        client.set_cloud_configuration(config).await?;
        Ok(identity)
    }

    /// Install a profile (C-08). Silent when the device's
    /// state allows: supervised devices escalate with the
    /// identity their cloud configuration names; devices in
    /// the Setup Assistant window accept the silent verb
    /// directly. Otherwise the interactive verb (the device
    /// asks its user).
    pub async fn install_profile(&self, udid: &str, payload: &[u8]) -> UsbResult<&'static str> {
        let view = self.device_state(udid).await?;
        let mut client = self.mcinstall(udid).await?;
        if view.state.supervised {
            let identity = self.supervision_identity_for(&view).ok_or_else(|| {
                UsbError::new(
                    "supervision_identity_missing",
                    "the device is supervised by an organization whose identity is not held",
                )
            })?;
            client.escalate(&identity).await?;
            client.install_profile_silent(payload).await?;
            Ok("silent")
        } else if view.state.in_setup_assistant {
            client.install_profile_silent(payload).await?;
            Ok("silent")
        } else {
            client.install_profile(payload).await?;
            Ok("interactive")
        }
    }

    /// Remove a profile by identifier (C-08), through the
    /// installed metadata as the service expects.
    pub async fn remove_profile(&self, udid: &str, identifier: &str) -> UsbResult<()> {
        let mut client = self.mcinstall(udid).await?;
        let metadata = client.get_profile_list().await?;
        let entry = metadata.get(identifier).ok_or_else(|| {
            UsbError::new(
                "profile_not_installed",
                format!("no installed profile carries identifier {identifier}"),
            )
        })?;
        let uuid = entry
            .get("PayloadUUID")
            .and_then(|v| v.as_str())
            .unwrap_or(identifier)
            .to_string();
        let version = entry
            .get("PayloadVersion")
            .and_then(|v| v.as_i64())
            .unwrap_or(1);
        client.remove_profile(identifier, &uuid, version).await
    }

    /// Erase the device (C-13).
    pub async fn erase_device(
        &self,
        udid: &str,
        preserve_data_plan: bool,
        disallow_proximity_setup: bool,
    ) -> UsbResult<()> {
        let mut client = self.mcinstall(udid).await?;
        client
            .erase_device(preserve_data_plan, disallow_proximity_setup)
            .await
    }

    /// The held supervision identity matching a device's
    /// recorded organization fingerprint, if one is held.
    pub fn supervision_identity_for(&self, view: &DeviceStateView) -> Option<SupervisionIdentity> {
        let fingerprint_of_device = view.state.supervision_org_fingerprint.as_ref()?;
        let store = supervision::SupervisionStore::new(&self.home);
        let summaries = store.list().ok()?;
        for summary in summaries {
            if summary
                .get("certificate_fingerprint")
                .and_then(|v| v.as_str())
                == Some(fingerprint_of_device.as_str())
            {
                let org = summary.get("org_name").and_then(|v| v.as_str())?;
                if let Ok(Some(identity)) = store.load(org) {
                    return Some(identity);
                }
            }
        }
        None
    }
}

/// The plan string and hash a gated USB call records in its
/// audit body (RECORD §0.5.4): canonical over the action, the
/// device, and a digest of the call's remaining arguments, so
/// the hash an approver sees binds what will run.
pub fn plan_for(action: &str, device_id: &str, args: &serde_json::Value) -> (String, String) {
    let mut scrubbed = args.clone();
    if let Some(obj) = scrubbed.as_object_mut() {
        obj.remove("operator_approval");
        obj.remove("device_id");
    }
    let args_text = serde_json::to_string(&scrubbed).unwrap_or_default();
    let args_digest = pairrecord::fingerprint(args_text.as_bytes());
    let plan = format!("usb/{action}|{device_id}|{args_digest}");
    let hash = pairrecord::fingerprint(plan.as_bytes());
    (plan, hash)
}
