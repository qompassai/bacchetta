//! The plist-shaped bench services: installation_proxy
//! (app browse / lookup / install / uninstall) and misagent
//! (provisioning-profile install / remove / copy). Both ride
//! the lockdown length-prefixed plist framing; both oracles
//! describe the same command dictionaries used here.

use serde_json::{Value, json};

use crate::plist;

use super::afc::check_status;
use super::lockdown::{encode_frame, recv_frame};
use super::transport::{ByteStream, UsbError, write_bounded};

/// installation_proxy service name on the device.
pub const INSTPROXY_SERVICE: &str = "com.apple.mobile.installation_proxy";
/// misagent service name on the device.
pub const MISAGENT_SERVICE: &str = "com.apple.misagent";

/// One service conversation over a framed plist stream.
pub struct ServiceClient {
    stream: Box<dyn ByteStream>,
}

impl ServiceClient {
    pub fn new(stream: Box<dyn ByteStream>) -> Self {
        ServiceClient { stream }
    }

    pub async fn request(&mut self, request: &Value) -> Result<Value, UsbError> {
        let frame = encode_frame(request)?;
        write_bounded(&mut *self.stream, &frame).await?;
        recv_frame(&mut *self.stream).await
    }
}

/// installation_proxy (`com.apple.mobile.installation_proxy`).
pub struct InstallationProxyClient {
    service: ServiceClient,
}

impl InstallationProxyClient {
    pub fn new(stream: Box<dyn ByteStream>) -> Self {
        InstallationProxyClient {
            service: ServiceClient::new(stream),
        }
    }

    /// Browse installed applications of one type ("User",
    /// "System", "Any"); answers accumulate until the service
    /// reports `Complete`.
    pub async fn browse(&mut self, application_type: &str) -> Result<Vec<Value>, UsbError> {
        let mut apps = Vec::new();
        loop {
            let response = self
                .service
                .request(&json!({
                    "Command": "Browse",
                    "ApplicationType": application_type,
                }))
                .await?;
            check_status(&response)?;
            if let Some(list) = response.get("Applications").and_then(Value::as_array) {
                apps.extend(list.iter().cloned());
            }
            match response.get("Status").and_then(Value::as_str) {
                Some("Complete") => return Ok(apps),
                Some(_) => continue,
                None => {
                    return Err(UsbError::new(
                        "device_protocol_error",
                        "browse answer carries no status",
                    ));
                }
            }
        }
    }

    /// Look up one application by bundle identifier; `None`
    /// when the device does not have it.
    pub async fn lookup(&mut self, bundle_id: &str) -> Result<Option<Value>, UsbError> {
        let response = self
            .service
            .request(&json!({
                "Command": "Lookup",
                "ApplicationIdentifier": bundle_id,
            }))
            .await?;
        check_status(&response)?;
        Ok(response
            .get("LookupResult")
            .and_then(|r| r.get(bundle_id))
            .cloned())
    }

    /// Install a package already staged on the device (via
    /// AFC) at `device_path`; status answers stream until
    /// `Complete`.
    pub async fn install(&mut self, device_path: &str) -> Result<(), UsbError> {
        loop {
            let response = self
                .service
                .request(&json!({
                    "Command": "Install",
                    "PackageType": "Developer",
                    "Path": device_path,
                }))
                .await?;
            check_status(&response)?;
            match response.get("Status").and_then(Value::as_str) {
                Some("Complete") => return Ok(()),
                Some(_) => continue,
                None => {
                    return Err(UsbError::new(
                        "device_protocol_error",
                        "install answer carries no status",
                    ));
                }
            }
        }
    }

    /// Uninstall by bundle identifier.
    pub async fn uninstall(&mut self, bundle_id: &str) -> Result<(), UsbError> {
        let response = self
            .service
            .request(&json!({
                "Command": "Uninstall",
                "ApplicationIdentifier": bundle_id,
            }))
            .await?;
        check_status(&response)?;
        match response.get("Status").and_then(Value::as_str) {
            Some("Complete") => Ok(()),
            _ => Err(UsbError::new(
                "device_protocol_error",
                "uninstall did not complete",
            )),
        }
    }
}

/// misagent (`com.apple.misagent`): provisioning profiles.
/// Status 0 is success; anything else is the refusal.
pub struct MisagentClient {
    service: ServiceClient,
}

impl MisagentClient {
    pub fn new(stream: Box<dyn ByteStream>) -> Self {
        MisagentClient {
            service: ServiceClient::new(stream),
        }
    }

    fn check(&self, response: &Value) -> Result<(), UsbError> {
        match response.get("Status").and_then(Value::as_i64) {
            Some(0) => Ok(()),
            Some(code) => Err(UsbError::new(
                "device_error",
                format!("misagent refused with status {code}"),
            )),
            None => Err(UsbError::new(
                "device_protocol_error",
                "misagent answer carries no status",
            )),
        }
    }

    pub async fn install(&mut self, profile: &[u8]) -> Result<(), UsbError> {
        let response = self
            .service
            .request(&json!({
                "Action": "Install",
                "Profile": plist::data_value(profile),
            }))
            .await?;
        self.check(&response)
    }

    /// Remove by profile payload identifier; the service
    /// wants the identifier document MCInstall uses.
    pub async fn remove(&mut self, identifier: &str) -> Result<(), UsbError> {
        let doc = plist::to_string(&json!({
            "PayloadType": "Configuration",
            "PayloadIdentifier": identifier,
        }))?;
        let response = self
            .service
            .request(&json!({
                "Action": "Remove",
                "ProfileIdentifier": plist::data_value(doc.as_bytes()),
            }))
            .await?;
        self.check(&response)
    }

    /// Copy the installed provisioning profiles:
    /// identifier → payload bytes.
    pub async fn copy(&mut self) -> Result<Vec<(String, Vec<u8>)>, UsbError> {
        let response = self.service.request(&json!({"Action": "Copy"})).await?;
        self.check(&response)?;
        let mut out = Vec::new();
        if let Some(profiles) = response.get("Profiles").and_then(Value::as_object) {
            for (identifier, payload) in profiles {
                if let Some(bytes) = plist::data_bytes(payload) {
                    out.push((identifier.clone(), bytes));
                }
            }
        }
        Ok(out)
    }
}
