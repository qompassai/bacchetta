//! The Intune-for-Apple module: an operator surface over the
//! Microsoft Graph Intune API (EVAL.md / PLAN.md in the intake
//! record `intune-bacchetta-intake-20261225`).
//!
//! Bacchetta does not replace Intune: Intune stays the tenant-side
//! MDM authority, and this module operates it — inventory,
//! configuration/compliance policy, app assignment, and the remote
//! actions Graph v1.0 surfaces for iOS/iPadOS — behind the house
//! gate. The module's own capability ladder (PLAN §3) derives from
//! the Intune device record (`isSupervised`, `deviceEnrollmentType`)
//! and is checked before the gate's approval check, mirroring
//! `gate::decide`'s order: capability first, then approval.
//!
//! Transport discipline: every Graph call goes through the
//! `GraphTransport` trait. `MockGraphTransport` (recorded fixtures)
//! is the default and the only transport this build's tests run;
//! `HttpGraphTransport` exists for the day an Owner/tenant act
//! supplies credentials through the config slot (PLAN §2) — the
//! slot is built, the secret is never created here.

use std::collections::BTreeMap;
use std::sync::Mutex;

use serde_json::{Value, json};

/// A typed module error. `code` is stable and part of the tool
/// contract, like the gate's denial codes.
#[derive(Clone, Debug)]
pub struct IntuneError {
    pub code: &'static str,
    pub message: String,
}

impl IntuneError {
    fn new(code: &'static str, message: impl Into<String>) -> IntuneError {
        IntuneError {
            code,
            message: message.into(),
        }
    }

    pub fn to_json(&self) -> Value {
        json!({"error": {"code": self.code, "message": self.message}})
    }
}

type IntuneResult<T> = Result<T, IntuneError>;

/// The managedDevice projection Bacchetta serves (PLAN §1).
#[derive(Clone, Debug)]
pub struct IntuneDevice {
    pub id: String,
    pub name: String,
    pub serial: String,
    pub model: String,
    pub os_version: String,
    pub compliance: String,
    pub is_supervised: bool,
    /// Graph `deviceEnrollmentType`, verbatim (e.g.
    /// `deviceEnrollmentManager`, `userEnrollment`,
    /// `appleDeviceEnrollmentProgram`).
    pub enrollment_type: String,
    pub owner_type: String,
    pub last_sync: String,
    pub user: String,
}

impl IntuneDevice {
    pub fn from_graph(v: &Value) -> IntuneResult<IntuneDevice> {
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let id = s("id");
        if id.is_empty() {
            return Err(IntuneError::new(
                "invalid_graph_payload",
                "managedDevice record without an id",
            ));
        }
        Ok(IntuneDevice {
            id,
            name: s("deviceName"),
            serial: s("serialNumber"),
            model: s("model"),
            os_version: s("osVersion"),
            compliance: s("complianceState"),
            is_supervised: v
                .get("isSupervised")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            enrollment_type: s("deviceEnrollmentType"),
            owner_type: s("managedDeviceOwnerType"),
            last_sync: s("lastSyncDateTime"),
            user: s("userPrincipalName"),
        })
    }

    pub fn is_user_enrolled(&self) -> bool {
        self.enrollment_type == "userEnrollment"
    }

    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "serial": self.serial,
            "model": self.model,
            "os_version": self.os_version,
            "compliance": self.compliance,
            "is_supervised": self.is_supervised,
            "enrollment_type": self.enrollment_type,
            "owner_type": self.owner_type,
            "last_sync": self.last_sync,
            "user": self.user,
            "capabilities": capabilities_for(self),
        })
    }
}

/// The Intune capability ladder (PLAN §3), reusing the house
/// model's shape: enrolled ⊂ unsupervised ⊂ supervised, with
/// user-enrollment the most restricted rung. iOS passcode actions
/// are never derived — the gate refuses them by construction
/// because no action names them.
pub fn capabilities_for(device: &IntuneDevice) -> Vec<&'static str> {
    let mut caps = vec!["intune_read", "intune_sync", "intune_lock"];
    if !device.is_user_enrolled() {
        caps.push("intune_wipe");
    }
    caps.extend(["intune_retire", "intune_delete"]);
    if device.is_supervised {
        caps.extend([
            "intune_reboot",
            "intune_shutdown",
            "intune_locate",
            "intune_lost_mode",
            "intune_activation_lock_code",
        ]);
    }
    caps
}

pub fn has_capability(device: &IntuneDevice, capability: &str) -> bool {
    capabilities_for(device).contains(&capability)
}

/// One gated Intune mutation (PLAN §1). Each variant knows the
/// capability it needs, whether it belongs to the destructive
/// class (PLAN §4), and the exact Graph request it makes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IntuneAction {
    Sync,
    Lock,
    Reboot,
    Shutdown,
    Locate,
    LostModeEnable,
    LostModeDisable,
    Retire,
    Wipe,
    Delete,
    PolicySave,
    AppAssign,
    FlowRun,
}

impl IntuneAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            IntuneAction::Sync => "intune_sync",
            IntuneAction::Lock => "intune_lock",
            IntuneAction::Reboot => "intune_reboot",
            IntuneAction::Shutdown => "intune_shutdown",
            IntuneAction::Locate => "intune_locate",
            IntuneAction::LostModeEnable => "intune_lost_mode_enable",
            IntuneAction::LostModeDisable => "intune_lost_mode_disable",
            IntuneAction::Retire => "intune_retire",
            IntuneAction::Wipe => "intune_wipe",
            IntuneAction::Delete => "intune_delete",
            IntuneAction::PolicySave => "intune_policy_save",
            IntuneAction::AppAssign => "intune_app_assign",
            IntuneAction::FlowRun => "intune_flow_run",
        }
    }

    /// The Intune capability the target device must declare, or
    /// `None` for the actions that target policy/app documents
    /// rather than a device (their guard is the approval).
    pub fn required_capability(&self) -> Option<&'static str> {
        match self {
            IntuneAction::Sync => Some("intune_sync"),
            IntuneAction::Lock => Some("intune_lock"),
            IntuneAction::Reboot => Some("intune_reboot"),
            IntuneAction::Shutdown => Some("intune_shutdown"),
            IntuneAction::Locate => Some("intune_locate"),
            IntuneAction::LostModeEnable | IntuneAction::LostModeDisable => {
                Some("intune_lost_mode")
            }
            IntuneAction::Retire => Some("intune_retire"),
            IntuneAction::Wipe => Some("intune_wipe"),
            IntuneAction::Delete => Some("intune_delete"),
            IntuneAction::PolicySave | IntuneAction::AppAssign | IntuneAction::FlowRun => None,
        }
    }

    /// The destructive class (PLAN §4): retire, wipe, delete.
    pub fn is_destructive(&self) -> bool {
        matches!(
            self,
            IntuneAction::Retire | IntuneAction::Wipe | IntuneAction::Delete
        )
    }

    /// Lost-mode enable is Graph beta (EVAL §6); everything else
    /// here is v1.0.
    pub fn is_beta(&self) -> bool {
        matches!(self, IntuneAction::LostModeEnable)
    }

    /// The exact Graph request for a device action:
    /// (method, path under graph.microsoft.com, JSON body).
    pub fn device_request(&self, device: &IntuneDevice) -> (String, String, Value) {
        let base = format!("/v1.0/deviceManagement/managedDevices/{}", device.id);
        let beta = format!("/beta/deviceManagement/managedDevices/{}", device.id);
        match self {
            IntuneAction::Sync => ("POST".into(), format!("{base}/syncDevice"), json!({})),
            IntuneAction::Lock => ("POST".into(), format!("{base}/remoteLock"), json!({})),
            IntuneAction::Reboot => ("POST".into(), format!("{base}/rebootNow"), json!({})),
            IntuneAction::Shutdown => ("POST".into(), format!("{base}/shutDown"), json!({})),
            IntuneAction::Locate => ("POST".into(), format!("{base}/locateDevice"), json!({})),
            IntuneAction::LostModeEnable => {
                ("POST".into(), format!("{beta}/enableLostMode"), json!({}))
            }
            IntuneAction::LostModeDisable => {
                ("POST".into(), format!("{base}/disableLostMode"), json!({}))
            }
            IntuneAction::Retire => ("POST".into(), format!("{base}/retire"), json!({})),
            IntuneAction::Wipe => (
                "POST".into(),
                format!("{base}/wipe"),
                json!({"keepEnrollmentData": false, "keepUserData": false, "persistEsimDataPlan": true}),
            ),
            IntuneAction::Delete => ("DELETE".into(), base, json!(null)),
            IntuneAction::PolicySave | IntuneAction::AppAssign | IntuneAction::FlowRun => {
                unreachable!("document actions have no device request")
            }
        }
    }
}

/// Capability check, run before the gate's approval check (the
/// house order). A refusal here is structural: no approval can
/// cure it.
pub fn check_capability(action: IntuneAction, device: &IntuneDevice) -> IntuneResult<()> {
    if let Some(cap) = action.required_capability()
        && !has_capability(device, cap)
    {
        return Err(IntuneError::new(
            "capability_not_declared",
            format!(
                "device {} (supervised={}, enrollment={}) does not declare capability {}",
                device.id, device.is_supervised, device.enrollment_type, cap
            ),
        ));
    }
    Ok(())
}

/// The destructive-class confirmation (PLAN §4.2): the call must
/// carry `destructive_confirmation` with the device's serial
/// re-typed by the operator plus the action name. Mismatch or
/// absence denies before any transport call.
pub fn check_destructive(
    action: IntuneAction,
    device: &IntuneDevice,
    args: &Value,
) -> IntuneResult<()> {
    if !action.is_destructive() {
        return Ok(());
    }
    let conf = args.get("destructive_confirmation");
    let serial_ok = conf
        .and_then(|c| c.get("serial"))
        .and_then(Value::as_str)
        .map(|s| s == device.serial)
        .unwrap_or(false);
    let action_ok = conf
        .and_then(|c| c.get("action"))
        .and_then(Value::as_str)
        .map(|s| s == action.as_str())
        .unwrap_or(false);
    if serial_ok && action_ok {
        Ok(())
    } else {
        Err(IntuneError::new(
            "destructive_confirmation_mismatch",
            format!(
                "{} is destructive-class: the call must carry destructive_confirmation \
                 with the target device's serial re-typed and action={:?}",
                action.as_str(),
                action.as_str()
            ),
        ))
    }
}

/// One Graph response as the transport returns it.
#[derive(Clone, Debug)]
pub struct GraphResponse {
    pub status: u16,
    pub body: Value,
}

/// The transport seam (PLAN §1). Sync by design: the mock is
/// in-memory and the HTTP implementation shells to curl (the
/// estate's APNs push transport precedent).
pub trait GraphTransport: Send + Sync {
    fn kind(&self) -> &'static str;
    fn request(&self, method: &str, path: &str, body: &Value) -> IntuneResult<GraphResponse>;
}

/// One request the mock transport served, kept for tests and for
/// the audit trail's request shapes.
#[derive(Clone, Debug)]
pub struct RecordedRequest {
    pub method: String,
    pub path: String,
    pub body: Value,
}

/// The recorded-fixture transport. Devices, policies, and apps
/// are the fixtures in `fixtures()`; action POSTs answer 204 with
/// an empty body, as Graph does; `locateDevice` answers with a
/// fixture location payload.
pub struct MockGraphTransport {
    recorded: Mutex<Vec<RecordedRequest>>,
}

impl Default for MockGraphTransport {
    fn default() -> Self {
        MockGraphTransport::new()
    }
}

impl MockGraphTransport {
    pub fn new() -> MockGraphTransport {
        MockGraphTransport {
            recorded: Mutex::new(Vec::new()),
        }
    }

    pub fn recorded(&self) -> Vec<RecordedRequest> {
        self.recorded.lock().expect("mock transport lock").clone()
    }

    fn fixture_devices() -> Vec<Value> {
        vec![
            json!({
                "id": "md-supervised-001",
                "deviceName": "iPhone — Field Ops 1",
                "serialNumber": "F2LX0001J1R0",
                "model": "iPhone16,2",
                "osVersion": "26.1",
                "complianceState": "compliant",
                "isSupervised": true,
                "deviceEnrollmentType": "appleDeviceEnrollmentProgram",
                "managedDeviceOwnerType": "company",
                "lastSyncDateTime": "2026-12-25T10:15:00Z",
                "userPrincipalName": "field.ops@example.invalid"
            }),
            json!({
                "id": "md-unsupervised-002",
                "deviceName": "iPad — Reception",
                "serialNumber": "DMPR0002K4T1",
                "model": "iPad14,5",
                "osVersion": "26.0",
                "complianceState": "noncompliant",
                "isSupervised": false,
                "deviceEnrollmentType": "deviceEnrollmentManager",
                "managedDeviceOwnerType": "company",
                "lastSyncDateTime": "2026-12-24T22:03:00Z",
                "userPrincipalName": "reception@example.invalid"
            }),
            json!({
                "id": "md-user-003",
                "deviceName": "iPhone — BYOD",
                "serialNumber": "F9HN0003M8Q2",
                "model": "iPhone15,4",
                "osVersion": "26.1",
                "complianceState": "compliant",
                "isSupervised": false,
                "deviceEnrollmentType": "userEnrollment",
                "managedDeviceOwnerType": "personal",
                "lastSyncDateTime": "2026-12-25T08:41:00Z",
                "userPrincipalName": "byod.user@example.invalid"
            }),
        ]
    }

    fn fixture_policies() -> Vec<Value> {
        vec![
            json!({
                "id": "pol-config-001",
                "@odata.type": "#microsoft.graph.iosGeneralDeviceConfiguration",
                "displayName": "iOS restrictions — field devices",
                "assignments": [{"target": {"groupId": "grp-field"}}],
                "deviceStatusSummary": {"compliantDeviceCount": 12, "nonCompliantDeviceCount": 1}
            }),
            json!({
                "id": "pol-compliance-001",
                "@odata.type": "#microsoft.graph.iosCompliancePolicy",
                "displayName": "iOS compliance — baseline",
                "assignments": [{"target": {"groupId": "grp-all-ios"}}],
                "deviceStatusSummary": {"compliantDeviceCount": 13, "nonCompliantDeviceCount": 1}
            }),
        ]
    }

    fn fixture_apps() -> Vec<Value> {
        vec![
            json!({
                "id": "app-store-001",
                "@odata.type": "#microsoft.graph.iosStoreApp",
                "displayName": "Example Field App",
                "assignments": [{"intent": "required", "target": {"groupId": "grp-field"}}]
            }),
            json!({
                "id": "app-vpp-001",
                "@odata.type": "#microsoft.graph.iosVppApp",
                "displayName": "Example Handbook",
                "assignments": [{"intent": "available", "target": {"groupId": "grp-all-ios"}}]
            }),
        ]
    }
}

impl GraphTransport for MockGraphTransport {
    fn kind(&self) -> &'static str {
        "mock"
    }

    fn request(&self, method: &str, path: &str, body: &Value) -> IntuneResult<GraphResponse> {
        self.recorded
            .lock()
            .expect("mock transport lock")
            .push(RecordedRequest {
                method: method.to_string(),
                path: path.to_string(),
                body: body.clone(),
            });
        let ok = |status: u16, body: Value| -> IntuneResult<GraphResponse> {
            Ok(GraphResponse { status, body })
        };
        // Device collection + item reads.
        if path == "/v1.0/deviceManagement/managedDevices" && method == "GET" {
            return ok(200, json!({"value": Self::fixture_devices()}));
        }
        if let Some(id) = path
            .strip_prefix("/v1.0/deviceManagement/managedDevices/")
            .filter(|rest| !rest.contains('/'))
        {
            if method == "GET" {
                return match Self::fixture_devices()
                    .iter()
                    .find(|d| d["id"].as_str() == Some(id))
                {
                    Some(d) => ok(200, d.clone()),
                    None => ok(
                        404,
                        json!({"error": {"code": "ResourceNotFound", "message": "device not found (fixture)"}}),
                    ),
                };
            }
            if method == "DELETE" {
                return ok(204, json!(null));
            }
        }
        // Device actions.
        if method == "POST" && path.contains("/managedDevices/") {
            if path.ends_with("/locateDevice") {
                return ok(
                    200,
                    json!({
                        "deviceGeoLocation": {
                            "latitude": 47.6588,
                            "longitude": -117.426,
                            "altitude": 562.0,
                            "lastCollectedDateTime": "2026-12-25T10:16:00Z"
                        }
                    }),
                );
            }
            return ok(204, json!(null));
        }
        // Policies.
        if path == "/v1.0/deviceManagement/deviceConfigurations"
            || path == "/v1.0/deviceManagement/deviceCompliancePolicies"
        {
            if method == "GET" {
                let all = Self::fixture_policies();
                let value: Vec<Value> = all
                    .into_iter()
                    .filter(|p| {
                        let t = p["@odata.type"].as_str().unwrap_or("");
                        if path.ends_with("deviceConfigurations") {
                            t.contains("DeviceConfiguration")
                        } else {
                            t.contains("CompliancePolicy")
                        }
                    })
                    .collect();
                return ok(200, json!({"value": value}));
            }
            if method == "POST" {
                let mut created = body.clone();
                created["id"] = json!("pol-created-fixture");
                return ok(201, created);
            }
        }
        if method == "PATCH"
            && (path.contains("/deviceConfigurations/")
                || path.contains("/deviceCompliancePolicies/"))
        {
            return ok(200, body.clone());
        }
        // Apps.
        if path == "/v1.0/deviceAppManagement/mobileApps" && method == "GET" {
            return ok(200, json!({"value": Self::fixture_apps()}));
        }
        if method == "POST" && path.contains("/mobileApps/") && path.ends_with("/assign") {
            return ok(204, json!(null));
        }
        ok(
            404,
            json!({"error": {"code": "fixture_no_route", "message": format!("no fixture route for {method} {path}")}}),
        )
    }
}

/// The live transport (PLAN §2). Constructed only when the full
/// credential set is present in the config slot — resolution
/// refuses otherwise, fail closed. Requests run through curl
/// (the estate's APNs push-transport precedent); the token is
/// fetched with the client-credentials flow and cached in memory
/// only, never persisted, never logged.
pub struct HttpGraphTransport {
    tenant_id: String,
    client_id: String,
    client_secret: String,
    token: Mutex<Option<(String, std::time::Instant)>>,
}

impl HttpGraphTransport {
    pub fn new(tenant_id: String, client_id: String, client_secret: String) -> HttpGraphTransport {
        HttpGraphTransport {
            tenant_id,
            client_id,
            client_secret,
            token: Mutex::new(None),
        }
    }

    fn curl(&self, args: &[&str]) -> IntuneResult<String> {
        let out = std::process::Command::new("curl")
            .args(["-sS", "--fail-with-body", "--max-time", "30"])
            .args(args)
            .output()
            .map_err(|e| IntuneError::new("live_transport_spawn_failed", e.to_string()))?;
        if !out.status.success() {
            return Err(IntuneError::new(
                "live_transport_http_error",
                String::from_utf8_lossy(&out.stderr).trim().to_string(),
            ));
        }
        String::from_utf8(out.stdout)
            .map_err(|e| IntuneError::new("live_transport_bad_utf8", e.to_string()))
    }

    fn access_token(&self) -> IntuneResult<String> {
        {
            let guard = self.token.lock().expect("token lock");
            if let Some((tok, at)) = guard.as_ref()
                && at.elapsed() < std::time::Duration::from_secs(3000)
            {
                return Ok(tok.clone());
            }
        }
        let url = format!(
            "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
            self.tenant_id
        );
        let form = format!(
            "client_id={}&client_secret={}&scope=https%3A%2F%2Fgraph.microsoft.com%2F.default&grant_type=client_credentials",
            self.client_id, self.client_secret
        );
        let raw = self.curl(&["-X", "POST", "-d", &form, &url])?;
        let parsed: Value = serde_json::from_str(&raw)
            .map_err(|e| IntuneError::new("live_transport_bad_token_json", e.to_string()))?;
        let tok = parsed["access_token"]
            .as_str()
            .ok_or_else(|| {
                IntuneError::new(
                    "live_transport_no_token",
                    "token response carried no access_token",
                )
            })?
            .to_string();
        *self.token.lock().expect("token lock") = Some((tok.clone(), std::time::Instant::now()));
        Ok(tok)
    }
}

impl GraphTransport for HttpGraphTransport {
    fn kind(&self) -> &'static str {
        "live"
    }

    fn request(&self, method: &str, path: &str, body: &Value) -> IntuneResult<GraphResponse> {
        let token = self.access_token()?;
        let url = format!("https://graph.microsoft.com{path}");
        let auth = format!("Authorization: Bearer {token}");
        let mut args: Vec<String> = vec![
            "-X".into(),
            method.into(),
            "-H".into(),
            auth,
            "-H".into(),
            "Content-Type: application/json".into(),
            "-w".into(),
            "\n%{http_code}".into(),
        ];
        if method != "GET" && method != "DELETE" {
            args.push("-d".into());
            args.push(body.to_string());
        }
        args.push(url);
        let raw = self.curl(&args.iter().map(String::as_str).collect::<Vec<_>>())?;
        let (text, code) = raw
            .rsplit_once('\n')
            .ok_or_else(|| IntuneError::new("live_transport_bad_response", "no status line"))?;
        let status: u16 = code
            .trim()
            .parse()
            .map_err(|_| IntuneError::new("live_transport_bad_status", code.to_string()))?;
        let parsed: Value = if text.trim().is_empty() {
            json!(null)
        } else {
            serde_json::from_str(text)
                .map_err(|e| IntuneError::new("live_transport_bad_json", e.to_string()))?
        };
        Ok(GraphResponse {
            status,
            body: parsed,
        })
    }
}

/// Module configuration (PLAN §2): the `BACCHETTA_INTUNE_*`
/// family, env over the `[intune]` file table. `live` transport
/// without the full credential set is a typed refusal at
/// resolution — fail closed, never a silent mock fallback.
#[derive(Clone, Debug)]
pub struct IntuneConfig {
    pub transport: String,
    pub beta: bool,
    pub tenant_id: Option<String>,
    pub client_id: Option<String>,
    /// Path to the 0600 secret file; the secret itself is read
    /// only when the live transport is constructed.
    pub client_secret_file: Option<std::path::PathBuf>,
}

impl IntuneConfig {
    pub fn resolve(
        file: &crate::config::FileIntune,
    ) -> Result<IntuneConfig, crate::config::ConfigError> {
        let env = |name: &str| std::env::var(name).ok().filter(|v| !v.trim().is_empty());
        let transport = env("BACCHETTA_INTUNE_TRANSPORT")
            .or_else(|| file.transport.clone())
            .unwrap_or_else(|| "mock".to_string());
        let beta = env("BACCHETTA_INTUNE_BETA")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(file.beta.unwrap_or(false));
        let tenant_id = env("BACCHETTA_INTUNE_TENANT_ID").or_else(|| file.tenant_id.clone());
        let client_id = env("BACCHETTA_INTUNE_CLIENT_ID").or_else(|| file.client_id.clone());
        let client_secret_file = env("BACCHETTA_INTUNE_CLIENT_SECRET_FILE")
            .map(std::path::PathBuf::from)
            .or_else(|| file.client_secret_file.clone());
        let cfg = IntuneConfig {
            transport,
            beta,
            tenant_id,
            client_id,
            client_secret_file,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), crate::config::ConfigError> {
        match self.transport.as_str() {
            "mock" => Ok(()),
            "live" => {
                let missing: Vec<&str> = [
                    ("tenant", self.tenant_id.is_some()),
                    ("client", self.client_id.is_some()),
                    ("secret_file", self.client_secret_file.is_some()),
                ]
                .iter()
                .filter(|(_, present)| !present)
                .map(|(name, _)| *name)
                .collect();
                if !missing.is_empty() {
                    return Err(crate::config::ConfigError::new(
                        "intune_live_credentials_incomplete",
                        format!(
                            "BACCHETTA_INTUNE_TRANSPORT=live requires tenant id, client id, and client secret file; missing: {}",
                            missing.join(", ")
                        ),
                    ));
                }
                let path = self.client_secret_file.as_ref().expect("checked above");
                if !path.is_file() {
                    return Err(crate::config::ConfigError::new(
                        "intune_secret_file_missing",
                        format!(
                            "BACCHETTA_INTUNE_CLIENT_SECRET_FILE {} is not a file",
                            path.display()
                        ),
                    ));
                }
                Ok(())
            }
            other => Err(crate::config::ConfigError::new(
                "intune_transport_unknown",
                format!("BACCHETTA_INTUNE_TRANSPORT must be mock or live, got {other:?}"),
            )),
        }
    }

    pub fn configured(&self) -> bool {
        self.transport == "live"
    }
}

/// The module service: config + one transport + the audit trail.
/// Audit events record approver, device, action, and outcome —
/// never locate coordinates (PLAN §4 rider).
pub struct IntuneService {
    pub config: IntuneConfig,
    transport: Box<dyn GraphTransport>,
    audit: Mutex<Vec<Value>>,
}

impl IntuneService {
    pub fn from_config(config: IntuneConfig) -> IntuneResult<IntuneService> {
        let transport: Box<dyn GraphTransport> = match config.transport.as_str() {
            "mock" => Box::new(MockGraphTransport::new()),
            "live" => {
                let secret_path = config.client_secret_file.clone().expect("validated");
                let secret = std::fs::read_to_string(&secret_path)
                    .map_err(|e| IntuneError::new("intune_secret_read_failed", e.to_string()))?
                    .trim()
                    .to_string();
                Box::new(HttpGraphTransport::new(
                    config.tenant_id.clone().expect("validated"),
                    config.client_id.clone().expect("validated"),
                    secret,
                ))
            }
            other => {
                return Err(IntuneError::new(
                    "intune_transport_unknown",
                    format!("unknown transport {other:?}"),
                ));
            }
        };
        Ok(IntuneService {
            config,
            transport,
            audit: Mutex::new(Vec::new()),
        })
    }

    pub fn transport_kind(&self) -> &'static str {
        self.transport.kind()
    }

    pub fn request(&self, method: &str, path: &str, body: &Value) -> IntuneResult<GraphResponse> {
        self.transport.request(method, path, body)
    }

    pub fn status(&self) -> Value {
        json!({
            "configured": self.config.configured(),
            "transport": self.transport_kind(),
            "beta": self.config.beta,
            "granted_scope_summary": if self.config.configured() {
                "app-only client credentials configured (scopes are the Entra app registration's; see README)"
            } else {
                "mock transport: no tenant scopes exist"
            },
            "ade_token_status": if self.config.beta { "beta surface: read-modelled only in v1" } else { "beta off" },
        })
    }

    pub fn list_devices(&self, args: &Value) -> IntuneResult<Vec<IntuneDevice>> {
        let resp = self.request("GET", "/v1.0/deviceManagement/managedDevices", &json!(null))?;
        let mut devices: Vec<IntuneDevice> = resp
            .body
            .get("value")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
            .iter()
            .map(IntuneDevice::from_graph)
            .collect::<IntuneResult<Vec<_>>>()?;
        if let Some(want) = args.get("compliance").and_then(Value::as_str) {
            devices.retain(|d| d.compliance == want);
        }
        if args
            .get("supervised_only")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            devices.retain(|d| d.is_supervised);
        }
        if let Some(needle) = args.get("query").and_then(Value::as_str) {
            let needle = needle.to_lowercase();
            devices.retain(|d| {
                d.name.to_lowercase().contains(&needle) || d.serial.to_lowercase().contains(&needle)
            });
        }
        Ok(devices)
    }

    pub fn get_device(&self, id: &str) -> IntuneResult<IntuneDevice> {
        let resp = self.request(
            "GET",
            &format!("/v1.0/deviceManagement/managedDevices/{id}"),
            &json!(null),
        )?;
        if resp.status == 404 {
            return Err(IntuneError::new(
                "device_not_found",
                format!("no Intune managed device with id {id}"),
            ));
        }
        IntuneDevice::from_graph(&resp.body)
    }

    /// Resolve a device by exact id, else by a unique
    /// name/serial substring match (the diver rock's
    /// `:BacchettaIntuneDevice` contract). Ambiguity is an
    /// error; absence stays `device_not_found`.
    pub fn resolve_device(&self, query: &str) -> IntuneResult<IntuneDevice> {
        match self.get_device(query) {
            Ok(device) => Ok(device),
            Err(e) if e.code == "device_not_found" => {
                let matches = self.list_devices(&json!({"query": query}))?;
                match matches.len() {
                    1 => Ok(matches.into_iter().next().expect("len checked")),
                    0 => Err(e),
                    n => Err(IntuneError::new(
                        "device_ambiguous",
                        format!("query {query} matches {n} devices; use the exact device id"),
                    )),
                }
            }
            Err(e) => Err(e),
        }
    }

    pub fn list_policies(&self, kind: &str) -> IntuneResult<Vec<Value>> {
        let path = if kind == "compliance" {
            "/v1.0/deviceManagement/deviceCompliancePolicies"
        } else {
            "/v1.0/deviceManagement/deviceConfigurations"
        };
        let resp = self.request("GET", path, &json!(null))?;
        Ok(resp
            .body
            .get("value")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default())
    }

    pub fn list_apps(&self) -> IntuneResult<Vec<Value>> {
        let resp = self.request("GET", "/v1.0/deviceAppManagement/mobileApps", &json!(null))?;
        Ok(resp
            .body
            .get("value")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default())
    }

    /// Record one audit event. Locate events carry the action
    /// and timestamp only — coordinates never enter the trail.
    pub fn audit(&self, mut event: Value) {
        if event.get("action").and_then(Value::as_str) == Some("intune_locate")
            && let Some(obj) = event.as_object_mut()
        {
            obj.remove("result");
        }
        self.audit.lock().expect("audit lock").push(event);
    }

    pub fn audit_trail(&self) -> Vec<Value> {
        self.audit.lock().expect("audit lock").clone()
    }

    /// Perform one device action through the transport. The
    /// caller (server) has already run capability, gate, and
    /// destructive checks; `dry_run` returns the exact request
    /// without sending it.
    pub fn perform_device_action(
        &self,
        action: IntuneAction,
        device: &IntuneDevice,
        dry_run: bool,
    ) -> IntuneResult<Value> {
        if action.is_beta() && !self.config.beta {
            return Err(IntuneError::new(
                "beta_surface_disabled",
                format!(
                    "{} is a Graph beta surface; set BACCHETTA_INTUNE_BETA=1 to enable it",
                    action.as_str()
                ),
            ));
        }
        let (method, path, body) = action.device_request(device);
        if dry_run {
            return Ok(json!({
                "dry_run": true,
                "action": action.as_str(),
                "device_id": device.id,
                "request": {"method": method, "path": path, "body": body},
            }));
        }
        let resp = self.request(&method, &path, &body)?;
        Ok(json!({
            "dry_run": false,
            "action": action.as_str(),
            "device_id": device.id,
            "graph_status": resp.status,
            "result": resp.body,
        }))
    }
}

/// The iOS `@odata.type` allow-list for policy authoring
/// (PLAN §1): the document is data, but its type must be one of
/// the iOS configuration/compliance types the census verified.
pub const IOS_POLICY_TYPES: &[&str] = &[
    "#microsoft.graph.iosGeneralDeviceConfiguration",
    "#microsoft.graph.iosDeviceFeaturesConfiguration",
    "#microsoft.graph.iosCustomConfiguration",
    "#microsoft.graph.iosWiFiConfiguration",
    "#microsoft.graph.iosEnterpriseWiFiConfiguration",
    "#microsoft.graph.iosVpnConfiguration",
    "#microsoft.graph.iosEasEmailProfileConfiguration",
    "#microsoft.graph.iosUpdateConfiguration",
    "#microsoft.graph.iosEducationDeviceConfiguration",
    "#microsoft.graph.iosCompliancePolicy",
];

pub const MAX_POLICY_BYTES: usize = 256 * 1024;

pub fn validate_policy_document(doc: &Value) -> IntuneResult<()> {
    let text = doc.to_string();
    if text.len() > MAX_POLICY_BYTES {
        return Err(IntuneError::new(
            "policy_document_too_large",
            format!(
                "policy document is {} bytes; the bound is {}",
                text.len(),
                MAX_POLICY_BYTES
            ),
        ));
    }
    let ty = doc.get("@odata.type").and_then(Value::as_str).unwrap_or("");
    if !IOS_POLICY_TYPES.contains(&ty) {
        return Err(IntuneError::new(
            "policy_type_not_allowlisted",
            format!("@odata.type {ty:?} is not an allow-listed iOS policy type"),
        ));
    }
    Ok(())
}

/// A small ordered map helper kept for flow/policy code that
/// needs deterministic key order in rendered output.
pub fn ordered_map(pairs: &[(&str, Value)]) -> Value {
    let mut map = BTreeMap::new();
    for (k, v) in pairs {
        map.insert((*k).to_string(), v.clone());
    }
    Value::Object(map.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(id: &str) -> IntuneDevice {
        MockGraphTransport::fixture_devices()
            .iter()
            .map(|v| IntuneDevice::from_graph(v).expect("fixture parses"))
            .find(|d| d.id == id)
            .expect("fixture device exists")
    }

    #[test]
    fn capability_ladder_matches_the_plan() {
        let supervised = device("md-supervised-001");
        let caps = capabilities_for(&supervised);
        for want in [
            "intune_read",
            "intune_sync",
            "intune_lock",
            "intune_wipe",
            "intune_retire",
            "intune_delete",
            "intune_reboot",
            "intune_locate",
            "intune_lost_mode",
            "intune_activation_lock_code",
        ] {
            assert!(caps.contains(&want), "supervised missing {want}");
        }
        let unsupervised = device("md-unsupervised-002");
        let caps = capabilities_for(&unsupervised);
        assert!(caps.contains(&"intune_wipe"));
        assert!(!caps.contains(&"intune_locate"));
        assert!(!caps.contains(&"intune_reboot"));
        // User enrollment: retire is the designed exit, wipe withheld.
        let byod = device("md-user-003");
        let caps = capabilities_for(&byod);
        assert!(caps.contains(&"intune_retire"));
        assert!(!caps.contains(&"intune_wipe"));
    }

    #[test]
    fn capability_check_refuses_locate_on_unsupervised() {
        let unsupervised = device("md-unsupervised-002");
        let err =
            check_capability(IntuneAction::Locate, &unsupervised).expect_err("locate must refuse");
        assert_eq!(err.code, "capability_not_declared");
        let supervised = device("md-supervised-001");
        assert!(check_capability(IntuneAction::Locate, &supervised).is_ok());
        // Wipe on a user-enrolled device refuses by construction.
        let byod = device("md-user-003");
        assert!(check_capability(IntuneAction::Wipe, &byod).is_err());
    }

    #[test]
    fn destructive_confirmation_requires_serial_and_action() {
        let d = device("md-supervised-001");
        let good =
            json!({"destructive_confirmation": {"serial": d.serial, "action": "intune_wipe"}});
        assert!(check_destructive(IntuneAction::Wipe, &d, &good).is_ok());
        let wrong_serial =
            json!({"destructive_confirmation": {"serial": "NOPE", "action": "intune_wipe"}});
        let err = check_destructive(IntuneAction::Wipe, &d, &wrong_serial)
            .expect_err("wrong serial must deny");
        assert_eq!(err.code, "destructive_confirmation_mismatch");
        let absent = json!({});
        assert!(check_destructive(IntuneAction::Retire, &d, &absent).is_err());
        let wrong_action =
            json!({"destructive_confirmation": {"serial": d.serial, "action": "intune_retire"}});
        assert!(check_destructive(IntuneAction::Wipe, &d, &wrong_action).is_err());
        // Non-destructive actions never demand confirmation.
        assert!(check_destructive(IntuneAction::Sync, &d, &absent).is_ok());
    }

    #[test]
    fn mock_transport_records_action_request_shapes() {
        let svc = IntuneService::from_config(IntuneConfig {
            transport: "mock".into(),
            beta: false,
            tenant_id: None,
            client_id: None,
            client_secret_file: None,
        })
        .expect("mock service");
        let d = svc.get_device("md-supervised-001").expect("device");
        let out = svc
            .perform_device_action(IntuneAction::Sync, &d, false)
            .expect("sync");
        assert_eq!(out["graph_status"], 204);
        let dry = svc
            .perform_device_action(IntuneAction::Wipe, &d, true)
            .expect("dry wipe");
        assert_eq!(dry["request"]["method"], "POST");
        assert_eq!(
            dry["request"]["path"],
            "/v1.0/deviceManagement/managedDevices/md-supervised-001/wipe"
        );
    }

    #[test]
    fn beta_action_refused_without_beta_flag() {
        let svc = IntuneService::from_config(IntuneConfig {
            transport: "mock".into(),
            beta: false,
            tenant_id: None,
            client_id: None,
            client_secret_file: None,
        })
        .expect("mock service");
        let d = svc.get_device("md-supervised-001").expect("device");
        let err = svc
            .perform_device_action(IntuneAction::LostModeEnable, &d, false)
            .expect_err("beta must refuse");
        assert_eq!(err.code, "beta_surface_disabled");
    }

    #[test]
    fn locate_audit_never_carries_coordinates() {
        let svc = IntuneService::from_config(IntuneConfig {
            transport: "mock".into(),
            beta: false,
            tenant_id: None,
            client_id: None,
            client_secret_file: None,
        })
        .expect("mock service");
        svc.audit(json!({"action": "intune_locate", "result": {"latitude": 1.0}}));
        let trail = svc.audit_trail();
        assert_eq!(trail.len(), 1);
        assert!(trail[0].get("result").is_none());
    }

    #[test]
    fn policy_document_allowlist_enforced() {
        assert!(
            validate_policy_document(
                &json!({"@odata.type": "#microsoft.graph.iosCompliancePolicy", "displayName": "x"})
            )
            .is_ok()
        );
        let err = validate_policy_document(
            &json!({"@odata.type": "#microsoft.graph.windows10GeneralConfiguration"}),
        )
        .expect_err("windows type must refuse");
        assert_eq!(err.code, "policy_type_not_allowlisted");
    }

    #[test]
    fn live_config_without_credentials_fails_closed() {
        let cfg = IntuneConfig {
            transport: "live".into(),
            beta: false,
            tenant_id: None,
            client_id: None,
            client_secret_file: None,
        };
        let err = cfg
            .validate()
            .expect_err("live without credentials must refuse");
        assert_eq!(err.code, "intune_live_credentials_incomplete");
    }
}
