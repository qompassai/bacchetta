//! The MCInstall service (DESIGN.md §1, census C-05/C-06/
//! C-08/C-13/C-15): `com.apple.mobile.MCInstall`, reached by a
//! lockdown `StartService` + mux `Connect`.
//!
//! Wire shape (oracle-evidenced; pymobiledevice3 and go-ios
//! agree): the same length-prefixed plist framing as lockdown,
//! but the vocabulary is `RequestType` dicts and the response
//! discipline is a `Status` field — `"Acknowledged"` is
//! success; anything else carries an `ErrorChain` whose first
//! entry names the refusal. Cloud-configuration error 2 in
//! the MCInstallation domain ("already present") is surfaced
//! by its own code.
//!
//! Escalate is the supervised handshake: the client presents
//! the supervision certificate (DER), the device answers a
//! `Challenge`, the client returns a PKCS#7 signature over
//! the challenge (`EscalateResponse`/`SignedRequest`), then
//! asks the device to proceed with keybag migration. A wrong
//! keybag fails closed at the device: the migration request
//! is refused, and this client surfaces that refusal rather
//! than reporting an escalation that did not happen.

use serde_json::{Value, json};

use crate::plist;

use super::lockdown::{encode_frame, recv_frame};
use super::supervision::SupervisionIdentity;
use super::transport::{ByteStream, UsbError, UsbResult, write_bounded};

pub const SERVICE_NAME: &str = "com.apple.mobile.MCInstall";

/// MCInstallation ErrorChain code for "cloud configuration
/// already present" (pymobiledevice3's named constant).
const ERROR_CLOUD_CONFIGURATION_ALREADY_PRESENT: i64 = 2;

/// A conversation with the MCInstall service.
pub struct McInstallClient {
    stream: Box<dyn ByteStream>,
    home: std::path::PathBuf,
}

impl McInstallClient {
    pub fn new(stream: Box<dyn ByteStream>, home: std::path::PathBuf) -> McInstallClient {
        McInstallClient { stream, home }
    }

    /// Send one `RequestType` dict and return the response,
    /// applying the service's status discipline.
    pub async fn request(&mut self, body: serde_json::Map<String, Value>) -> UsbResult<Value> {
        let name = body
            .get("RequestType")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let frame = encode_frame(&Value::Object(body))?;
        write_bounded(&mut *self.stream, &frame).await?;
        let response = recv_frame(&mut *self.stream).await?;
        check_status(&name, &response)?;
        Ok(response)
    }

    /// Send a request whose response may never arrive: erase
    /// makes the device drop the connection as it begins. A
    /// clean send is the success signal there; a response, if
    /// one arrives, still has to acknowledge.
    pub async fn request_allowing_drop(
        &mut self,
        body: serde_json::Map<String, Value>,
    ) -> UsbResult<()> {
        let name = body
            .get("RequestType")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let frame = encode_frame(&Value::Object(body))?;
        write_bounded(&mut *self.stream, &frame).await?;
        match recv_frame(&mut *self.stream).await {
            Ok(response) => check_status(&name, &response),
            Err(_) => Ok(()),
        }
    }

    /// `HelloHostIdentifier` — the handshake every MCInstall
    /// conversation opens with.
    pub async fn hello(&mut self) -> UsbResult<()> {
        let mut body = serde_json::Map::new();
        body.insert("RequestType".to_string(), json!("HelloHostIdentifier"));
        self.request(body).await?;
        Ok(())
    }

    /// `GetCloudConfiguration` (C-15): the device's cloud
    /// configuration, or None when none is applied.
    pub async fn get_cloud_configuration(&mut self) -> UsbResult<Option<Value>> {
        let mut body = serde_json::Map::new();
        body.insert("RequestType".to_string(), json!("GetCloudConfiguration"));
        let response = self.request(body).await?;
        Ok(response.get("CloudConfiguration").cloned())
    }

    /// `SetCloudConfiguration` (C-05/C-15).
    pub async fn set_cloud_configuration(&mut self, config: Value) -> UsbResult<()> {
        let mut body = serde_json::Map::new();
        body.insert("RequestType".to_string(), json!("SetCloudConfiguration"));
        body.insert("CloudConfiguration".to_string(), config);
        self.request(body).await?;
        Ok(())
    }

    /// `Escalate` (C-06): prove supervision with the held
    /// identity. Fails closed: any refusal in the three steps
    /// is the call's error.
    pub async fn escalate(&mut self, identity: &SupervisionIdentity) -> UsbResult<()> {
        let der = identity.certificate_der()?;
        let mut body = serde_json::Map::new();
        body.insert("RequestType".to_string(), json!("Escalate"));
        body.insert("SupervisorCertificate".to_string(), plist::data_value(&der));
        let response = self.request(body).await?;
        let challenge = response
            .get("Challenge")
            .and_then(plist::data_bytes)
            .ok_or_else(|| {
                UsbError::new(
                    "mcinstall_protocol_error",
                    "the Escalate response carries no Challenge",
                )
            })?;
        let signed = identity.sign_challenge(&self.home, &challenge)?;
        let mut body = serde_json::Map::new();
        body.insert("RequestType".to_string(), json!("EscalateResponse"));
        body.insert("SignedRequest".to_string(), plist::data_value(&signed));
        self.request(body).await?;
        let mut body = serde_json::Map::new();
        body.insert(
            "RequestType".to_string(),
            json!("ProceedWithKeybagMigration"),
        );
        self.request(body).await?;
        Ok(())
    }

    /// `GetProfileList`: the installed profiles' metadata,
    /// keyed by payload identifier.
    pub async fn get_profile_list(&mut self) -> UsbResult<Value> {
        let mut body = serde_json::Map::new();
        body.insert("RequestType".to_string(), json!("GetProfileList"));
        let response = self.request(body).await?;
        Ok(response
            .get("ProfileMetadata")
            .cloned()
            .unwrap_or_else(|| json!({})))
    }

    /// `InstallProfile` (C-08, interactive): the device asks
    /// its user to confirm.
    pub async fn install_profile(&mut self, payload: &[u8]) -> UsbResult<()> {
        let mut body = serde_json::Map::new();
        body.insert("RequestType".to_string(), json!("InstallProfile"));
        body.insert("Payload".to_string(), plist::data_value(payload));
        self.request(body).await?;
        Ok(())
    }

    /// `InstallProfileSilent` (C-08): only meaningful on an
    /// escalated connection; the caller escalates first.
    pub async fn install_profile_silent(&mut self, payload: &[u8]) -> UsbResult<()> {
        let mut body = serde_json::Map::new();
        body.insert("RequestType".to_string(), json!("InstallProfileSilent"));
        body.insert("Payload".to_string(), plist::data_value(payload));
        self.request(body).await?;
        Ok(())
    }

    /// `RemoveProfile` (C-08): the request names the profile
    /// by a small plist document carrying its identifier,
    /// UUID, and version from the installed metadata.
    pub async fn remove_profile(
        &mut self,
        identifier: &str,
        payload_uuid: &str,
        payload_version: i64,
    ) -> UsbResult<()> {
        let doc = json!({
            "PayloadType": "Configuration",
            "PayloadIdentifier": identifier,
            "PayloadUUID": payload_uuid,
            "PayloadVersion": payload_version,
        });
        let doc_bytes = plist::to_string(&doc)?.into_bytes();
        let mut body = serde_json::Map::new();
        body.insert("RequestType".to_string(), json!("RemoveProfile"));
        body.insert(
            "ProfileIdentifier".to_string(),
            plist::data_value(&doc_bytes),
        );
        self.request(body).await?;
        Ok(())
    }

    /// `EraseDevice` (C-13): erase all content and settings,
    /// with the two preparation flags. Find My sign-out is the
    /// owner's precondition (census C-20 stays out of scope);
    /// this verb never touches it.
    pub async fn erase_device(
        &mut self,
        preserve_data_plan: bool,
        disallow_proximity_setup: bool,
    ) -> UsbResult<()> {
        let mut body = serde_json::Map::new();
        body.insert("RequestType".to_string(), json!("EraseDevice"));
        body.insert("PreserveDataPlan".to_string(), json!(preserve_data_plan));
        body.insert(
            "DisallowProximitySetup".to_string(),
            json!(disallow_proximity_setup),
        );
        self.request_allowing_drop(body).await
    }
}

/// The status discipline, in one place: `Status` must be
/// `"Acknowledged"`; an ErrorChain's first entry names the
/// refusal otherwise.
fn check_status(request: &str, response: &Value) -> UsbResult<()> {
    let status = response.get("Status").and_then(Value::as_str);
    if status == Some("Acknowledged") {
        return Ok(());
    }
    if let Some(chain) = response.get("ErrorChain").and_then(Value::as_array)
        && let Some(first) = chain.first()
    {
        let domain = first
            .get("ErrorDomain")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let code = first.get("ErrorCode").and_then(Value::as_i64).unwrap_or(-1);
        let description = first
            .get("LocalizedDescription")
            .and_then(Value::as_str)
            .unwrap_or("");
        if code == ERROR_CLOUD_CONFIGURATION_ALREADY_PRESENT {
            return Err(UsbError::new(
                "cloud_configuration_already_present",
                format!("{request}: a cloud configuration is already present on the device"),
            ));
        }
        return Err(UsbError::new(
            "device_error",
            format!("{request} refused by the device: {domain}({code}): {description}"),
        ));
    }
    Err(UsbError::new(
        "mcinstall_protocol_error",
        format!("{request} response carries Status {status:?} and no ErrorChain"),
    ))
}

/// The cloud configuration a prepare writes (C-05): the
/// organization, its supervision certificate (DER), and the
/// Setup Assistant panes to skip. Field set follows the
/// oracle-evidenced supervise shape.
pub fn prepare_cloud_configuration(
    org_name: &str,
    org_magic: &str,
    supervisor_cert_der: &[u8],
    skip_setup: &[String],
) -> Value {
    json!({
        "AllowPairing": true,
        "CloudConfigurationUIComplete": true,
        "ConfigurationSource": 2,
        "ConfigurationWasApplied": true,
        "IsMDMUnremovable": false,
        "IsMandatory": true,
        "IsMultiUser": false,
        "IsSupervised": true,
        "OrganizationMagic": org_magic,
        "OrganizationName": org_name,
        "PostSetupProfileWasInstalled": true,
        "SkipSetup": skip_setup,
        "SupervisorHostCertificates": [plist::data_value(supervisor_cert_der)],
    })
}

/// The default SkipSetup pane list a prepare asks for when
/// the caller names none — the panes a bench provisioning
/// run has no use for. (The full pane vocabulary is the
/// device's own; unknown entries are the caller's to name
/// through the tool argument.)
pub fn default_skip_setup() -> Vec<String> {
    [
        "Location",
        "Restore",
        "SIMSetup",
        "Android",
        "AppleID",
        "TOS",
        "Siri",
        "ScreenTime",
        "Diagnostics",
        "SoftwareUpdate",
        "Passcode",
        "Biometric",
        "Payment",
        "Privacy",
        "iMessageAndFaceTime",
        "AppStore",
        "WatchMigration",
        "OnBoarding",
        "Keyboard",
        "PreferredLanguage",
        "SpokenLanguage",
        "Appearance",
        "WiFi",
        "Display",
        "Language",
        "Region",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}
