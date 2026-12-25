//! The rmcp server: tool dispatch over the declared catalog.
//!
//! Dispatch contract:
//!
//! 1. `bacchetta_gate_check` answers the gate's verdict directly —
//!    it IS the gate, exposed so the gate is demonstrable without
//!    attempting a mutation (the meister pattern).
//! 2. Read tools resolve the device, check the declared
//!    capability, and call the platform backend. They never pass
//!    through the gate: diagnostics are read-only by construction.
//! 3. Mutation tools pass through `gate::decide` FIRST. A denial
//!    returns before the store or any backend is touched; an
//!    allow proceeds to the backend (or, for registration, the
//!    store).
//! 4. An unknown name returns `unknown tool` as an `isError`
//!    result — an execution failure, never a protocol error
//!    (Tiger Style MCP Rule 6).
//! 5. Curriculum reads (group `curriculum`) resolve the
//!    configured artefact root and run the pure dispatch in
//!    `curriculum`. A root that is not a directory answers a
//!    typed `curriculum_root_unavailable` error — the tools
//!    never serve an empty artefact set.
//! 6. Registry tools (group `registry`) dispatch to the pure
//!    `registry` core over the `registrystore` file beside the
//!    inventory. Mutations pass through `gate::decide` first,
//!    with no device in scope; an allow builds the `Acceptance`
//!    the core stores as the act's audit record. A registry
//!    that failed to load answers `registry_unavailable` —
//!    never a panic, never a silent reset.
//! 7. Workflow tools (group `workflow`) dispatch to the pure
//!    `workflow` core over the `workflowstore` file beside the
//!    inventory, in the registry's pattern: reads ungated,
//!    mutations through `gate::decide` first with no device in
//!    scope, an allow building the `Acceptance` whose plan
//!    hash each step record carries. A workflow store that
//!    failed to load answers `workflow_unavailable`.
//!
//! Modern era only: the era guard (see `guard`) owns the stdio
//! front door, and `supported_protocol_versions` pins this
//! handler to 2026-07-28.

use std::borrow::Cow;
use std::sync::Arc;

use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    InitializeResult, ListToolsResult, PaginatedRequestParams, ProtocolVersion, ServerCapabilities,
};
use rmcp::service::RequestContext;
use rmcp::{ErrorData, RoleServer, ServerHandler};
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::apns::{self, ApnsConfig, PushRequest, PushTransportKind};
use crate::approval::{self, ApprovalKey};
use crate::backend::Backends;
use crate::capability::{Capability, DeviceRecord, Enrollment, Platform};
use crate::catalog::{self, Kind};
use crate::config::MdmConfig;
use crate::curriculum::ArtefactRoot;
use crate::gate::{self, Action, Approval, ApprovalPolicy, Decision};
use crate::mdmstate::MdmState;
use crate::profile;
use crate::registrystore::RegistryStore;
use crate::scep::LocalCa;
use crate::store::Store;
use crate::workflowstore::WorkflowStore;

fn text_result(value: &Value, is_error: bool) -> CallToolResult {
    let content = vec![ContentBlock::text(value.to_string())];
    if is_error {
        CallToolResult::error(content)
    } else {
        CallToolResult::success(content)
    }
}

fn typed_error(code: &str, message: &str) -> CallToolResult {
    text_result(&json!({"error": {"code": code, "message": message}}), true)
}

fn str_arg<'a>(args: &'a Value, name: &str) -> Option<&'a str> {
    args.get(name).and_then(Value::as_str)
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The current UTC instant as an ISO 8601 string, for registry
/// event timestamps. Built from the crate's civil-date type so
/// the registry core itself stays clock-free.
fn now_iso() -> String {
    let secs = now_unix();
    let days = secs.div_euclid(86_400) as i64;
    let tod = secs.rem_euclid(86_400);
    let date = crate::curriculum::Date::from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        date.year,
        date.month,
        date.day,
        tod / 3600,
        (tod / 60) % 60,
        tod % 60
    )
}

fn today_rendered() -> String {
    let date = crate::curriculum::Date::today();
    format!("{:04}-{:02}-{:02}", date.year, date.month, date.day)
}

fn req_str<'a>(args: &'a Value, name: &str) -> Result<&'a str, CallToolResult> {
    str_arg(args, name)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            typed_error(
                "invalid_argument",
                &format!("requires a non-empty `{name}`"),
            )
        })
}

fn core_err(e: crate::registry::RegistryError) -> CallToolResult {
    typed_error(e.code, &e.message)
}

fn wf_err(e: crate::workflow::WorkflowError) -> CallToolResult {
    typed_error(e.code, &e.message)
}

fn holder_arg(args: &Value) -> Result<crate::registry::Holder, CallToolResult> {
    let kind_raw = req_str(args, "holder_kind")?;
    let kind = crate::registry::HolderKind::parse(kind_raw).ok_or_else(|| {
        typed_error(
            "invalid_argument",
            &format!("unknown holder_kind {kind_raw:?}"),
        )
    })?;
    Ok(crate::registry::Holder {
        kind,
        id: req_str(args, "holder_id")?.to_string(),
    })
}

/// Read a configuration profile payload from a host path,
/// bounded: profiles are documents, not disk images.
fn read_profile_payload(path: &str) -> Result<Vec<u8>, CallToolResult> {
    const MAX_PROFILE_BYTES: u64 = 1024 * 1024;
    let meta = std::fs::metadata(path)
        .map_err(|e| typed_error("profile_unreadable", &format!("cannot stat {path}: {e}")))?;
    if meta.len() > MAX_PROFILE_BYTES {
        return Err(typed_error(
            "profile_too_large",
            &format!("profile at {path} exceeds the {MAX_PROFILE_BYTES}-byte bound"),
        ));
    }
    std::fs::read(path)
        .map_err(|e| typed_error("profile_unreadable", &format!("cannot read {path}: {e}")))
}

fn acceptance_for(approval: &Approval, plan: String, at: &str) -> crate::registry::Acceptance {
    crate::registry::Acceptance::new(
        &approval.approved_by,
        approval.note.as_deref(),
        approval.verified,
        plan,
        at,
    )
}

/// Apply one gated registry mutation to the pure core and
/// render the affected record. Argument problems and core
/// refusals both answer as typed in-band errors; nothing here
/// persists — the caller saves after a successful apply.
fn registry_apply(
    registry: &mut crate::registry::Registry,
    action: Action,
    args: &Value,
    approval: &Approval,
    at: &str,
) -> Result<Value, CallToolResult> {
    use crate::registry as reg;
    match action {
        Action::RegistryDefine => {
            let kind = req_str(args, "kind")?;
            let Some(definition) = args.get("definition").filter(|d| d.is_object()) else {
                return Err(typed_error(
                    "invalid_argument",
                    "registry_define requires a `definition` object",
                ));
            };
            let id = req_str(definition, "id")?;
            let acceptance = acceptance_for(approval, reg::plan_define(kind, id), at);
            match kind {
                "category" => {
                    let mut fields = Vec::new();
                    if let Some(raw_fields) = definition.get("fields").and_then(Value::as_array) {
                        for raw in raw_fields {
                            let Some(name) = raw.get("name").and_then(Value::as_str) else {
                                return Err(typed_error(
                                    "invalid_argument",
                                    "each fieldset field requires a `name`",
                                ));
                            };
                            let kind_raw =
                                raw.get("kind").and_then(Value::as_str).unwrap_or("text");
                            let Some(field_kind) = reg::FieldKind::parse(kind_raw) else {
                                return Err(typed_error(
                                    "invalid_argument",
                                    &format!("unknown field kind {kind_raw:?}"),
                                ));
                            };
                            let required = raw
                                .get("required")
                                .and_then(Value::as_bool)
                                .unwrap_or(false);
                            fields.push(reg::FieldSpec {
                                name: name.to_string(),
                                kind: field_kind,
                                required,
                            });
                        }
                    }
                    let category = reg::Category {
                        id: id.to_string(),
                        name: req_str(definition, "name")?.to_string(),
                        fields,
                    };
                    registry
                        .define_category(category, &acceptance, at)
                        .map_err(core_err)?;
                    Ok(
                        serde_json::to_value(registry.category(id).expect("just defined"))
                            .expect("serializes"),
                    )
                }
                "model" => {
                    let model = reg::Model {
                        id: id.to_string(),
                        name: req_str(definition, "name")?.to_string(),
                        category_id: req_str(definition, "category_id")?.to_string(),
                        manufacturer: str_arg(definition, "manufacturer").map(str::to_string),
                    };
                    registry
                        .define_model(model, &acceptance, at)
                        .map_err(core_err)?;
                    Ok(
                        serde_json::to_value(registry.model(id).expect("just defined"))
                            .expect("serializes"),
                    )
                }
                "licence" => {
                    let Some(seat_count) = definition.get("seat_count").and_then(Value::as_u64)
                    else {
                        return Err(typed_error(
                            "invalid_argument",
                            "licence definition requires an integer `seat_count`",
                        ));
                    };
                    let Ok(seat_count) = u32::try_from(seat_count) else {
                        return Err(typed_error("invalid_argument", "seat_count is too large"));
                    };
                    let licence = reg::Licence {
                        id: id.to_string(),
                        name: req_str(definition, "name")?.to_string(),
                        vendor: str_arg(definition, "vendor").map(str::to_string),
                        seat_count,
                        expires_on: str_arg(definition, "expires_on").map(str::to_string),
                    };
                    registry
                        .define_licence(licence, &acceptance, at)
                        .map_err(core_err)?;
                    Ok(reg::licence_json(
                        registry,
                        registry.licence(id).expect("just defined"),
                    ))
                }
                "kit" => {
                    let Some(raw_members) = definition.get("member_keys").and_then(Value::as_array)
                    else {
                        return Err(typed_error(
                            "invalid_argument",
                            "kit definition requires a `member_keys` array",
                        ));
                    };
                    let mut member_keys = Vec::new();
                    for raw in raw_members {
                        let Some(key) = raw.as_str() else {
                            return Err(typed_error(
                                "invalid_argument",
                                "kit member_keys must be strings",
                            ));
                        };
                        member_keys.push(key.to_string());
                    }
                    let kit = reg::Kit {
                        id: id.to_string(),
                        name: req_str(definition, "name")?.to_string(),
                        member_keys,
                    };
                    registry
                        .define_kit(kit, &acceptance, at)
                        .map_err(core_err)?;
                    Ok(reg::kit_json(
                        registry,
                        registry.kit(id).expect("just defined"),
                    ))
                }
                other => Err(typed_error(
                    "invalid_argument",
                    &format!("unknown define kind {other:?}"),
                )),
            }
        }
        Action::RegistryEnroll => {
            let key = req_str(args, "key")?;
            let kind_raw = req_str(args, "key_kind")?;
            let Some(key_kind) = reg::KeyKind::parse(kind_raw) else {
                return Err(typed_error(
                    "invalid_argument",
                    &format!("unknown key_kind {kind_raw:?}"),
                ));
            };
            let fields = match args.get("fields") {
                None => serde_json::Map::new(),
                Some(Value::Object(map)) => map.clone(),
                Some(_) => {
                    return Err(typed_error(
                        "invalid_argument",
                        "`fields` must be an object",
                    ));
                }
            };
            let asset = reg::Asset {
                key: key.to_string(),
                key_kind,
                label: req_str(args, "label")?.to_string(),
                model_id: str_arg(args, "model_id").map(str::to_string),
                status: reg::Lifecycle::Enrolled,
                location: str_arg(args, "location").map(str::to_string),
                fields,
                enrolled_on: today_rendered(),
                warranty_until: str_arg(args, "warranty_until").map(str::to_string),
                cert_expires_on: str_arg(args, "cert_expires_on").map(str::to_string),
            };
            let acceptance = acceptance_for(approval, reg::plan_enroll(key), at);
            registry
                .enroll_asset(asset, &acceptance, at)
                .map_err(core_err)?;
            Ok(reg::asset_json(
                registry,
                registry.asset(key).expect("just enrolled"),
            ))
        }
        Action::CustodyIssue => {
            let holder = holder_arg(args)?;
            if let Some(licence_id) = str_arg(args, "licence_id") {
                let seat_id = req_str(args, "seat_id")?;
                let acceptance = acceptance_for(
                    approval,
                    reg::plan_assign_seat(licence_id, seat_id, &holder),
                    at,
                );
                registry
                    .assign_seat(
                        licence_id,
                        seat_id,
                        holder,
                        str_arg(args, "expires_on"),
                        &acceptance,
                        at,
                    )
                    .map_err(core_err)?;
                Ok(reg::licence_json(
                    registry,
                    registry
                        .licence(licence_id)
                        .expect("licence checked by core"),
                ))
            } else if let Some(kit_id) = str_arg(args, "kit_id") {
                let Some(kit) = registry.kit(kit_id).cloned() else {
                    return Err(typed_error(
                        "kit_not_found",
                        &format!("no kit with id {kit_id}"),
                    ));
                };
                let acceptance = acceptance_for(
                    approval,
                    reg::plan_issue_kit(&kit, &holder, str_arg(args, "expected_return")),
                    at,
                );
                registry
                    .issue_kit(
                        kit_id,
                        holder,
                        str_arg(args, "expected_return"),
                        &acceptance,
                        at,
                    )
                    .map_err(core_err)?;
                Ok(reg::kit_json(
                    registry,
                    registry.kit(kit_id).expect("kit checked above"),
                ))
            } else {
                let key = req_str(args, "asset_key")?;
                let acceptance = acceptance_for(
                    approval,
                    reg::plan_issue_asset(key, &holder, str_arg(args, "expected_return")),
                    at,
                );
                registry
                    .issue_asset(
                        key,
                        holder,
                        str_arg(args, "expected_return"),
                        &acceptance,
                        at,
                    )
                    .map_err(core_err)?;
                Ok(reg::asset_json(
                    registry,
                    registry.asset(key).expect("asset checked by core"),
                ))
            }
        }
        Action::CustodyReturn => {
            if let Some(licence_id) = str_arg(args, "licence_id") {
                let seat_id = req_str(args, "seat_id")?;
                let acceptance =
                    acceptance_for(approval, reg::plan_release_seat(licence_id, seat_id), at);
                registry
                    .release_seat(licence_id, seat_id, &acceptance, at)
                    .map_err(core_err)?;
                Ok(reg::licence_json(
                    registry,
                    registry
                        .licence(licence_id)
                        .expect("licence checked by core"),
                ))
            } else if let Some(kit_id) = str_arg(args, "kit_id") {
                if registry.kit(kit_id).is_none() {
                    return Err(typed_error(
                        "kit_not_found",
                        &format!("no kit with id {kit_id}"),
                    ));
                }
                let acceptance = acceptance_for(approval, reg::plan_return_kit(kit_id), at);
                registry
                    .return_kit(kit_id, &acceptance, at)
                    .map_err(core_err)?;
                Ok(reg::kit_json(
                    registry,
                    registry.kit(kit_id).expect("kit checked above"),
                ))
            } else {
                let key = req_str(args, "asset_key")?;
                let acceptance = acceptance_for(approval, reg::plan_return_asset(key), at);
                registry
                    .return_asset(key, &acceptance, at)
                    .map_err(core_err)?;
                Ok(reg::asset_json(
                    registry,
                    registry.asset(key).expect("asset checked by core"),
                ))
            }
        }
        Action::CustodyTransfer => {
            let key = req_str(args, "asset_key")?;
            let holder = holder_arg(args)?;
            let Some(from) = registry.custody_of(key).map(|c| c.holder.clone()) else {
                return Err(typed_error(
                    "asset_not_issued",
                    &format!("asset {key} is not in custody"),
                ));
            };
            let acceptance = acceptance_for(approval, reg::plan_transfer(key, &from, &holder), at);
            registry
                .transfer_asset(
                    key,
                    holder,
                    str_arg(args, "expected_return"),
                    &acceptance,
                    at,
                )
                .map_err(core_err)?;
            Ok(reg::asset_json(
                registry,
                registry.asset(key).expect("asset checked by core"),
            ))
        }
        Action::RegistryLifecycle => {
            let key = req_str(args, "key")?;
            let transition = req_str(args, "transition")?;
            let acceptance = acceptance_for(approval, reg::plan_lifecycle(key, transition), at);
            let result = match transition {
                "snapshot" => registry.record_snapshot(key, &acceptance, at),
                "maintain_start" => registry.maintain(key, true, &acceptance, at),
                "maintain_end" => registry.maintain(key, false, &acceptance, at),
                "retire" => registry.retire(key, &acceptance, at),
                other => {
                    return Err(typed_error(
                        "invalid_argument",
                        &format!("unknown transition {other:?}"),
                    ));
                }
            };
            result.map_err(core_err)?;
            Ok(reg::asset_json(
                registry,
                registry.asset(key).expect("asset checked by core"),
            ))
        }
        _ => Err(typed_error("invalid_action", "not a registry action")),
    }
}

/// Apply one gated workflow mutation to the pure core and
/// render the affected run. Argument problems and core
/// refusals both answer as typed in-band errors; nothing here
/// persists — the caller saves after a successful apply.
fn workflow_apply(
    workflows: &mut crate::workflow::Workflows,
    action: Action,
    args: &Value,
    approval: &Approval,
    at: &str,
) -> Result<Value, CallToolResult> {
    use crate::workflow as wf;
    match action {
        Action::WorkflowStart => {
            let template_id = req_str(args, "template_id")?;
            let subject = req_str(args, "subject")?;
            let acceptance = acceptance_for(approval, wf::plan_start(template_id, subject), at);
            workflows
                .start(
                    template_id,
                    subject,
                    str_arg(args, "device_id"),
                    str_arg(args, "asset_key"),
                    &acceptance,
                    at,
                )
                .map(|run| wf::run_json(&run))
                .map_err(wf_err)
        }
        Action::WorkflowStep => {
            let run_id = req_str(args, "run_id")?;
            let step_id = req_str(args, "step_id")?;
            let decision = req_str(args, "decision")?;
            let evidence = req_str(args, "evidence")?;
            let acceptance = acceptance_for(approval, wf::plan_step(run_id, step_id, decision), at);
            workflows
                .decide_step(run_id, step_id, decision, evidence, &acceptance, at)
                .map(|run| wf::run_json(&run))
                .map_err(wf_err)
        }
        Action::WorkflowAbandon => {
            let run_id = req_str(args, "run_id")?;
            let acceptance = acceptance_for(approval, wf::plan_abandon(run_id), at);
            workflows
                .abandon(run_id, &acceptance, at)
                .map(|run| wf::run_json(&run))
                .map_err(wf_err)
        }
        _ => Err(typed_error("invalid_action", "not a workflow action")),
    }
}

/// The Stage 1 MDM runtime the MCP process shares with the
/// `mdm-serve` process through the home directory: config, the
/// approval channel's key (when one exists), and the push
/// transport. Config and key problems are recorded, not hidden:
/// the MDM tools surface them as typed errors and the approval
/// policy fails closed.
struct MdmRuntime {
    home: std::path::PathBuf,
    config: MdmConfig,
    config_error: Option<String>,
    approval_key: Option<ApprovalKey>,
    approval_error: Option<String>,
    push: PushTransportKind,
}

impl MdmRuntime {
    fn new(home: std::path::PathBuf) -> MdmRuntime {
        let (config, config_error) = match MdmConfig::from_env(&home) {
            Ok(c) => (c, None),
            Err(e) => (
                MdmConfig::for_test(&home, "127.0.0.1:8443".parse().expect("static addr")),
                Some(format!("{}: {}", e.code, e.message)),
            ),
        };
        let (approval_key, approval_error) = match ApprovalKey::load(&config.approval_key_file) {
            Ok(k) => (k, None),
            Err(e) => (None, Some(format!("{}: {}", e.code, e.message))),
        };
        let push = apns::transport_from_env(&home);
        MdmRuntime {
            home,
            config,
            config_error,
            approval_key,
            approval_error,
            push,
        }
    }

    /// The gate policy for this deployment: verified approvals
    /// are required whenever a key exists — and also when a key
    /// file exists but failed to load, so a broken key file
    /// fails closed instead of silently reopening the presented
    /// channel.
    fn policy(&self) -> ApprovalPolicy {
        if self.approval_key.is_some() || self.approval_error.is_some() {
            ApprovalPolicy::RequireVerified
        } else {
            ApprovalPolicy::PresentedAccepted
        }
    }

    /// Run the approval channel's check: if this deployment
    /// holds a key and the approval carries a token, verify the
    /// token against (action, device, approver, now) and mark
    /// the approval. Anything else leaves it unverified.
    fn verify(&self, action: Action, device_id: Option<&str>, approval: &mut Approval) {
        approval.verified = false;
        let (Some(key), Some(proof)) = (&self.approval_key, &approval.proof) else {
            return;
        };
        if approval::verify(
            key,
            proof,
            action.as_str(),
            device_id,
            &approval.approved_by,
            now_unix(),
        ) {
            approval.verified = true;
        }
    }
}

/// The server state: the inventory plus one backend per platform.
pub struct BacchettaServer {
    store: Arc<Mutex<Store>>,
    backends: Arc<Backends>,
    mdm: MdmRuntime,
    artefacts: ArtefactRoot,
    registry: Arc<Mutex<Option<RegistryStore>>>,
    registry_error: Option<String>,
    workflows: Arc<Mutex<Option<WorkflowStore>>>,
    workflows_error: Option<String>,
    usb: Arc<crate::usb::UsbLockdownBackend>,
    intune: Option<Arc<crate::intune::IntuneService>>,
    intune_error: Option<String>,
    mac_endpoint_configured: bool,
}

impl BacchettaServer {
    pub fn new(store: Store) -> BacchettaServer {
        BacchettaServer::with_artefact_root(store, ArtefactRoot::resolve(None))
    }

    /// As `new`, with the curriculum artefact root resolved from
    /// an explicit override (the binary's `--root`).
    pub fn with_artefact_root(store: Store, artefacts: ArtefactRoot) -> BacchettaServer {
        let home = store.home_dir();
        let usb = Arc::new(crate::usb::UsbLockdownBackend::new(&home));
        BacchettaServer::assemble(store, artefacts, usb)
    }

    /// As `with_artefact_root`, with a caller-supplied USB
    /// backend — the fixture suites serve the server against
    /// the simulated device stack through this constructor.
    pub fn with_usb_backend(
        store: Store,
        artefacts: ArtefactRoot,
        usb: crate::usb::UsbLockdownBackend,
    ) -> BacchettaServer {
        BacchettaServer::assemble(store, artefacts, Arc::new(usb))
    }

    fn assemble(
        store: Store,
        artefacts: ArtefactRoot,
        usb: Arc<crate::usb::UsbLockdownBackend>,
    ) -> BacchettaServer {
        let home = store.home_dir();
        // The registry loads beside the inventory. A load
        // failure is recorded, not hidden: the registry tools
        // then refuse in-band with `registry_unavailable` (the
        // curriculum-root precedent), and nothing is reset.
        let (registry, registry_error) =
            match RegistryStore::load(RegistryStore::path_in_home(&home)) {
                Ok(store) => (Some(store), None),
                Err(e) => (None, Some(format!("{}: {}", e.code, e.message))),
            };
        // The workflow store loads beside the registry, under
        // the same discipline: a failure is recorded and the
        // workflow tools refuse in-band; nothing is reset.
        let (workflows, workflows_error) =
            match WorkflowStore::load(WorkflowStore::path_in_home(&home)) {
                Ok(store) => (Some(store), None),
                Err(e) => (None, Some(format!("{}: {}", e.code, e.message))),
            };
        // The Intune module resolves beside the registry,
        // under the same discipline: a resolution failure is
        // recorded and the intune tools refuse in-band; a live
        // transport without its full credential set fails
        // closed at this resolution, never at first use.
        let (intune, intune_error) = match crate::config::file_config() {
            Ok(file) => match crate::intune::IntuneConfig::resolve(&file.intune) {
                Ok(cfg) => match crate::intune::IntuneService::from_config(cfg) {
                    Ok(svc) => (Some(Arc::new(svc)), None),
                    Err(e) => (None, Some(format!("{}: {}", e.code, e.message))),
                },
                Err(e) => (None, Some(format!("{}: {}", e.code, e.message))),
            },
            Err(e) => (None, Some(format!("{}: {}", e.code, e.message))),
        };
        // A Mac endpoint is "configured" when the operator named
        // one; in this build its executor replays recorded
        // cfgutil transcripts (PLAN §9 — no Mac exists in the
        // estate yet).
        let mac_endpoint_configured = std::env::var("BACCHETTA_MAC_ENDPOINT")
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);
        BacchettaServer {
            store: Arc::new(Mutex::new(store)),
            backends: Arc::new(Backends::new(home.clone())),
            mdm: MdmRuntime::new(home),
            artefacts,
            registry: Arc::new(Mutex::new(registry)),
            registry_error,
            workflows: Arc::new(Mutex::new(workflows)),
            workflows_error,
            usb,
            intune,
            intune_error,
            mac_endpoint_configured,
        }
    }

    /// The one dispatch every tool call runs — the protocol
    /// handler calls it, and the fixture suites call it to
    /// exercise tools end to end without a transport.
    pub async fn call_tool(&self, name: &str, args: &Value) -> CallToolResult {
        let Some(spec) = catalog::spec_named(name) else {
            return text_result(&json!({"error": "unknown tool"}), true);
        };
        match spec.kind {
            Kind::GateCheck => self.gate_check(args).await,
            Kind::Read => self.read_tool(name, args).await,
            Kind::Mutation(action) => self.mutation(action, args).await,
        }
    }

    /// The Intune service, or the in-band refusal when its
    /// configuration failed to resolve (fail closed at assembly,
    /// named here — the registry pattern).
    fn intune_service(&self) -> Result<&crate::intune::IntuneService, CallToolResult> {
        self.intune.as_deref().ok_or_else(|| {
            typed_error(
                "intune_unavailable",
                self.intune_error
                    .as_deref()
                    .unwrap_or("intune module failed to resolve its configuration"),
            )
        })
    }

    /// The Intune reads: ungated, over the module's transport
    /// (mock fixtures in this build; live only with credentials
    /// an Owner/tenant act supplies).
    async fn intune_read(&self, name: &str, args: &Value) -> CallToolResult {
        use crate::intuneflow;
        match name {
            "bacchetta_intune_flow_list" => {
                let flows: Vec<Value> = intuneflow::canonical_flows()
                    .iter()
                    .map(|f| {
                        json!({
                            "id": f.id,
                            "version": f.version,
                            "destructive": f.destructive,
                            "summary": f.summary,
                            "steps": f.steps.len(),
                        })
                    })
                    .collect();
                return text_result(&json!({"flows": flows}), false);
            }
            "bacchetta_intune_flow_get" => {
                let Some(id) = str_arg(args, "flow_id") else {
                    return typed_error("invalid_argument", "intune_flow_get requires `flow_id`");
                };
                return match intuneflow::flow_named(id) {
                    Some(flow) => text_result(&flow.to_json(), false),
                    None => typed_error("flow_not_found", &format!("no flow named {id}")),
                };
            }
            _ => {}
        }
        let svc = match self.intune_service() {
            Ok(s) => s,
            Err(e) => return e,
        };
        let result: Result<Value, crate::intune::IntuneError> = (|| match name {
            "bacchetta_intune_status" => Ok(svc.status()),
            "bacchetta_intune_device_list" => svc.list_devices(args).map(|devices| {
                json!({
                    "total": devices.len(),
                    "devices": devices.iter().map(|d| d.to_json()).collect::<Vec<_>>(),
                })
            }),
            "bacchetta_intune_device_get" => {
                let Some(id) = str_arg(args, "device_id") else {
                    return Ok(
                        json!({"error": {"code": "invalid_argument", "message": "intune_device_get requires `device_id`"}}),
                    );
                };
                svc.resolve_device(id).map(|d| d.to_json())
            }
            "bacchetta_intune_policy_list" => {
                let kind = str_arg(args, "kind").unwrap_or("configuration");
                svc.list_policies(kind)
                    .map(|policies| json!({"kind": kind, "policies": policies}))
            }
            "bacchetta_intune_policy_get" => {
                let kind = str_arg(args, "kind").unwrap_or("configuration");
                let Some(id) = str_arg(args, "policy_id") else {
                    return Ok(
                        json!({"error": {"code": "invalid_argument", "message": "intune_policy_get requires `policy_id`"}}),
                    );
                };
                svc.list_policies(kind).and_then(|policies| {
                    policies
                        .iter()
                        .find(|p| p["id"].as_str() == Some(id))
                        .cloned()
                        .ok_or_else(|| crate::intune::IntuneError {
                            code: "policy_not_found",
                            message: format!("no {kind} policy with id {id}"),
                        })
                })
            }
            "bacchetta_intune_app_list" => svc
                .list_apps()
                .map(|apps| json!({"total": apps.len(), "apps": apps})),
            _ => Ok(json!({"error": {"code": "unknown_tool", "message": name}})),
        })();
        match result {
            Ok(v) => {
                let is_err = v.get("error").is_some();
                text_result(&v, is_err)
            }
            Err(e) => text_result(&e.to_json(), true),
        }
    }

    /// The Intune mutations. Order is the house order, extended
    /// by PLAN §4: capability (the module's ladder) → the gate's
    /// approval verdict → the destructive-class confirmation →
    /// transport. A denial at any step means no transport call.
    async fn intune_mutation(&self, action: Action, args: &Value) -> CallToolResult {
        use crate::intune::{IntuneAction, check_capability, check_destructive};
        let svc = match self.intune_service() {
            Ok(s) => s,
            Err(e) => return e,
        };
        let mut approval = Approval::from_args(args);
        let dry_run = args
            .get("dry_run")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        // Document actions: no device target; the guard is the
        // approval, plus the module's own validation.
        if matches!(action, Action::IntunePolicySave | Action::IntuneAppAssign) {
            if let Some(a) = &mut approval {
                self.mdm.verify(action, None, a);
            }
            let verdict =
                gate::decide_with_policy(action, None, approval.as_ref(), self.mdm.policy());
            if let Decision::Deny { code, reason } = verdict {
                return text_result(&json!({"error": {"code": code, "message": reason}}), true);
            }
            return self
                .intune_document_mutation(action, args, svc, dry_run)
                .await;
        }
        if action == Action::IntuneFlowRun {
            if let Some(a) = &mut approval {
                self.mdm.verify(action, str_arg(args, "device_id"), a);
            }
            let verdict =
                gate::decide_with_policy(action, None, approval.as_ref(), self.mdm.policy());
            if let Decision::Deny { code, reason } = verdict {
                return text_result(&json!({"error": {"code": code, "message": reason}}), true);
            }
            return self.intune_flow_run(args, svc, dry_run).await;
        }

        // Device actions.
        let iaction = match action {
            Action::IntuneSync => IntuneAction::Sync,
            Action::IntuneLock => IntuneAction::Lock,
            Action::IntuneReboot => match str_arg(args, "mode") {
                Some("shutdown") => IntuneAction::Shutdown,
                _ => IntuneAction::Reboot,
            },
            Action::IntuneShutdown => IntuneAction::Shutdown,
            Action::IntuneLocate => IntuneAction::Locate,
            Action::IntuneLostMode => match str_arg(args, "mode") {
                Some("enable") => IntuneAction::LostModeEnable,
                _ => IntuneAction::LostModeDisable,
            },
            Action::IntuneRetire => IntuneAction::Retire,
            Action::IntuneWipe => IntuneAction::Wipe,
            Action::IntuneDelete => IntuneAction::Delete,
            _ => unreachable!("intune_mutation routes only intune actions"),
        };
        // Reboot/shutdown share one catalog tool; the gate
        // action for a shutdown call is the shutdown action.
        let gate_action = match iaction {
            IntuneAction::Shutdown => Action::IntuneShutdown,
            IntuneAction::LostModeEnable | IntuneAction::LostModeDisable => Action::IntuneLostMode,
            _ => action,
        };
        let Some(device_id) = str_arg(args, "device_id") else {
            return typed_error(
                "invalid_argument",
                "intune device actions require `device_id`",
            );
        };
        let device = match svc.get_device(device_id) {
            Ok(d) => d,
            Err(e) => return text_result(&e.to_json(), true),
        };
        if let Err(e) = check_capability(iaction, &device) {
            return text_result(&e.to_json(), true);
        }
        if let Some(a) = &mut approval {
            self.mdm.verify(gate_action, Some(&device.id), a);
        }
        let verdict =
            gate::decide_with_policy(gate_action, None, approval.as_ref(), self.mdm.policy());
        if let Decision::Deny { code, reason } = &verdict {
            svc.audit(json!({
                "action": iaction.as_str(),
                "device_id": device.id,
                "serial": device.serial,
                "approved_by": approval.as_ref().map(|a| a.approved_by.clone()),
                "outcome": "denied",
                "code": code,
                "at": now_iso(),
            }));
            if dry_run {
                // PLAN §4: a dry-run renders the exact request
                // plus the gate's verdict — including a deny —
                // and never touches the transport.
                let (method, path, body) = iaction.device_request(&device);
                return text_result(
                    &json!({
                        "dry_run": true,
                        "action": iaction.as_str(),
                        "device_id": device.id,
                        "request": {"method": method, "path": path, "body": body},
                        "verdict": {"decision": "deny", "code": code, "reason": reason},
                    }),
                    false,
                );
            }
            return text_result(&json!({"error": {"code": code, "message": reason}}), true);
        }
        if let Err(e) = check_destructive(iaction, &device, args) {
            svc.audit(json!({
                "action": iaction.as_str(),
                "device_id": device.id,
                "serial": device.serial,
                "approved_by": approval.as_ref().map(|a| a.approved_by.clone()),
                "outcome": "denied",
                "code": e.code,
                "at": now_iso(),
            }));
            return text_result(&e.to_json(), true);
        }
        match svc.perform_device_action(iaction, &device, dry_run) {
            Ok(mut out) => {
                out["gate"] = verdict.to_json(gate_action, approval.as_ref());
                svc.audit(json!({
                    "action": iaction.as_str(),
                    "device_id": device.id,
                    "serial": device.serial,
                    "approved_by": approval.as_ref().map(|a| a.approved_by.clone()),
                    "outcome": if dry_run { "dry_run" } else { "sent" },
                    "graph_status": out["graph_status"],
                    "result": out["result"],
                    "at": now_iso(),
                }));
                text_result(&out, false)
            }
            Err(e) => text_result(&e.to_json(), true),
        }
    }

    /// Policy save + app assign: validated document actions over
    /// the transport.
    async fn intune_document_mutation(
        &self,
        action: Action,
        args: &Value,
        svc: &crate::intune::IntuneService,
        dry_run: bool,
    ) -> CallToolResult {
        use crate::intune::validate_policy_document;
        if action == Action::IntunePolicySave {
            let kind = str_arg(args, "kind").unwrap_or("configuration");
            let collection = if kind == "compliance" {
                "/v1.0/deviceManagement/deviceCompliancePolicies"
            } else {
                "/v1.0/deviceManagement/deviceConfigurations"
            };
            let Some(doc) = args.get("document") else {
                return typed_error(
                    "invalid_argument",
                    "intune_policy_save requires a `document` object",
                );
            };
            if let Err(e) = validate_policy_document(doc) {
                return text_result(&e.to_json(), true);
            }
            let (method, path) = match str_arg(args, "policy_id") {
                Some(id) => ("PATCH", format!("{collection}/{id}")),
                None => ("POST", collection.to_string()),
            };
            if dry_run {
                return text_result(
                    &json!({
                        "dry_run": true,
                        "action": "intune_policy_save",
                        "request": {"method": method, "path": path, "body": doc},
                    }),
                    false,
                );
            }
            return match svc.request(method, &path, doc) {
                Ok(resp) => text_result(
                    &json!({"action": "intune_policy_save", "graph_status": resp.status, "result": resp.body}),
                    false,
                ),
                Err(e) => text_result(&e.to_json(), true),
            };
        }
        // App assign.
        let (Some(app_id), Some(group_id), Some(intent)) = (
            str_arg(args, "app_id"),
            str_arg(args, "group_id"),
            str_arg(args, "intent"),
        ) else {
            return typed_error(
                "invalid_argument",
                "intune_app_assign requires `app_id`, `group_id`, and `intent`",
            );
        };
        let assignments = if intent == "none" {
            json!([])
        } else {
            json!([{
                "@odata.type": "#microsoft.graph.mobileAppAssignment",
                "intent": intent,
                "target": {"@odata.type": "#microsoft.graph.groupAssignmentTarget", "groupId": group_id},
            }])
        };
        let body = json!({"mobileAppAssignments": assignments});
        let path = format!("/v1.0/deviceAppManagement/mobileApps/{app_id}/assign");
        if dry_run {
            return text_result(
                &json!({
                    "dry_run": true,
                    "action": "intune_app_assign",
                    "request": {"method": "POST", "path": path, "body": body},
                }),
                false,
            );
        }
        match svc.request("POST", &path, &body) {
            Ok(resp) => text_result(
                &json!({"action": "intune_app_assign", "graph_status": resp.status, "result": resp.body}),
                false,
            ),
            Err(e) => text_result(&e.to_json(), true),
        }
    }

    /// Flow runs (PLAN §9 + the seamless-enrollment amendment).
    /// Destructive flows carry PLAN §4 per device: the serial
    /// re-type, with the flow id as the confirmed action.
    async fn intune_flow_run(
        &self,
        args: &Value,
        svc: &crate::intune::IntuneService,
        dry_run: bool,
    ) -> CallToolResult {
        use crate::intuneflow::{FlowContext, MockMacTransport, flow_named, run_flow};
        let Some(flow_id) = str_arg(args, "flow_id") else {
            return typed_error("invalid_argument", "intune_flow_run requires `flow_id`");
        };
        let Some(flow) = flow_named(flow_id) else {
            return typed_error("flow_not_found", &format!("no flow named {flow_id}"));
        };
        let ctx = FlowContext {
            device_id: str_arg(args, "device_id").map(str::to_string),
            serial: str_arg(args, "serial").map(str::to_string),
            staged: args.get("staged").cloned().unwrap_or(json!({})),
            operator_confirmations: args
                .get("operator_confirmations")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default(),
            fail_mac_steps: false,
        };
        if flow.destructive && !dry_run {
            let conf = args.get("destructive_confirmation");
            let ok = conf
                .and_then(|c| c.get("serial"))
                .and_then(Value::as_str)
                .map(|s| Some(s) == ctx.serial.as_deref())
                .unwrap_or(false)
                && conf
                    .and_then(|c| c.get("action"))
                    .and_then(Value::as_str)
                    .map(|s| s == flow.id)
                    .unwrap_or(false);
            if !ok {
                return typed_error(
                    "destructive_confirmation_mismatch",
                    "this flow is destructive (Prepare wipes): the call must carry destructive_confirmation with the target serial re-typed and action set to the flow id",
                );
            }
        }
        let mac = MockMacTransport;
        let mac_ref: Option<&dyn crate::intuneflow::MacTransport> = if self.mac_endpoint_configured
        {
            Some(&mac)
        } else {
            None
        };
        match run_flow(&flow, &ctx, svc, mac_ref, dry_run) {
            Ok(mut out) => {
                out["mac_transport"] = json!(if self.mac_endpoint_configured {
                    "mock (recorded cfgutil transcripts)"
                } else {
                    "none configured"
                });
                svc.audit(json!({
                    "action": "intune_flow_run",
                    "device_id": ctx.device_id,
                    "serial": ctx.serial,
                    "outcome": out["status"],
                    "at": now_iso(),
                }));
                text_result(&out, false)
            }
            Err(e) => text_result(&e.to_json(), true),
        }
    }

    async fn gate_check(&self, args: &Value) -> CallToolResult {
        let Some(action_name) = str_arg(args, "action") else {
            return typed_error("invalid_argument", "gate_check requires an `action` string");
        };
        let Some(action) = Action::parse(action_name) else {
            return typed_error("invalid_action", &format!("unknown action {action_name:?}"));
        };
        let mut approval = Approval::from_args(args);
        let store = self.store.lock().await;
        let device = match str_arg(args, "device_id") {
            Some(id) => match store.get(id) {
                Some(d) => {
                    let mut d = d.clone();
                    self.overlay_enrollment(&mut d);
                    Some(d)
                }
                None => {
                    return text_result(
                        &json!({
                            "action": action.as_str(),
                            "decision": "deny",
                            "code": "device_not_found",
                            "reason": format!("no device registered with id {id}"),
                        }),
                        false,
                    );
                }
            },
            None => None,
        };
        drop(store);
        if let Some(a) = &mut approval {
            self.mdm
                .verify(action, device.as_ref().map(|d| d.id.as_str()), a);
        }
        let verdict = gate::decide_with_policy(
            action,
            device.as_ref(),
            approval.as_ref(),
            self.mdm.policy(),
        );
        text_result(&verdict.to_json(action, approval.as_ref()), false)
    }

    /// The registry reads: ungated, over the registry store.
    async fn registry_read(&self, name: &str, args: &Value) -> CallToolResult {
        use crate::registry as reg;
        let guard = self.registry.lock().await;
        let Some(store) = guard.as_ref() else {
            return typed_error(
                "registry_unavailable",
                self.registry_error
                    .as_deref()
                    .unwrap_or("registry failed to load"),
            );
        };
        let registry = &store.registry;
        match name {
            "bacchetta_registry_assets" => {
                let view = str_arg(args, "view").unwrap_or("assets");
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(50)
                    .clamp(1, 256) as usize;
                match view {
                    "assets" => {
                        let status = match str_arg(args, "status") {
                            Some(raw) => match reg::Lifecycle::parse(raw) {
                                Some(s) => Some(s),
                                None => {
                                    return typed_error(
                                        "invalid_argument",
                                        &format!("unknown lifecycle status {raw:?}"),
                                    );
                                }
                            },
                            None => None,
                        };
                        let all: Vec<&reg::Asset> = registry
                            .assets
                            .iter()
                            .filter(|a| status.is_none_or(|s| a.status == s))
                            .collect();
                        let page: Vec<Value> = all
                            .iter()
                            .take(limit)
                            .map(|a| reg::asset_json(registry, a))
                            .collect();
                        text_result(
                            &json!({"view": "assets", "total": all.len(), "returned": page.len(), "assets": page}),
                            false,
                        )
                    }
                    "licences" => {
                        let page: Vec<Value> = registry
                            .licences
                            .iter()
                            .take(limit)
                            .map(|l| reg::licence_json(registry, l))
                            .collect();
                        text_result(
                            &json!({"view": "licences", "total": registry.licences.len(), "returned": page.len(), "licences": page}),
                            false,
                        )
                    }
                    "kits" => {
                        let page: Vec<Value> = registry
                            .kits
                            .iter()
                            .take(limit)
                            .map(|k| reg::kit_json(registry, k))
                            .collect();
                        text_result(
                            &json!({"view": "kits", "total": registry.kits.len(), "returned": page.len(), "kits": page}),
                            false,
                        )
                    }
                    other => typed_error(
                        "invalid_argument",
                        &format!("unknown registry view {other:?}"),
                    ),
                }
            }
            "bacchetta_registry_asset" => {
                let Some(key) = str_arg(args, "key") else {
                    return typed_error("invalid_argument", "registry_asset requires `key`");
                };
                let Some(asset) = registry.asset(key) else {
                    return typed_error("asset_not_found", &format!("no asset with key {key}"));
                };
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(50)
                    .clamp(1, 256) as usize;
                let mut view = reg::asset_json(registry, asset);
                let events = registry.events_for(key);
                let tail: Vec<Value> = events
                    .iter()
                    .rev()
                    .take(limit)
                    .rev()
                    .map(|e| reg::event_json(e))
                    .collect();
                view["events"] = json!(tail);
                view["events_total"] = json!(events.len());
                view["chain_valid"] = json!(registry.verify_event_chain(key));
                text_result(&view, false)
            }
            "bacchetta_registry_alerts" => {
                let as_of = match str_arg(args, "as_of") {
                    Some(raw) => match crate::curriculum::Date::parse(raw) {
                        Some(d) => d,
                        None => {
                            return typed_error(
                                "invalid_argument",
                                &format!("as_of {raw:?} is not a yyyy-mm-dd date"),
                            );
                        }
                    },
                    None => crate::curriculum::Date::today(),
                };
                let window_days = match args.get("window_days") {
                    None => 30,
                    Some(v) => match v.as_i64() {
                        Some(n) if (0..=3660).contains(&n) => n,
                        _ => {
                            return typed_error(
                                "invalid_argument",
                                "window_days must be an integer in 0..=3660",
                            );
                        }
                    },
                };
                let found = reg::alerts(registry, as_of, window_days);
                let rendered: Vec<Value> = found.iter().map(reg::alert_json).collect();
                text_result(
                    &json!({
                        "as_of": format!("{:04}-{:02}-{:02}", as_of.year, as_of.month, as_of.day),
                        "window_days": window_days,
                        "alerts": rendered,
                    }),
                    false,
                )
            }
            _ => text_result(&json!({"error": "unknown tool"}), true),
        }
    }

    /// The registry mutations. The gate runs FIRST, exactly as
    /// for device mutations; an allow builds the `Acceptance`
    /// the core stores, applies the transition, and persists.
    /// A denial — or a core refusal — changes nothing on disk.
    /// The USB provisioning mutations (Phase 2). The gate
    /// discipline is identical to every other family's:
    /// capability first (against the device's freshly overlaid
    /// attachment state), then the approval, verified when the
    /// server holds a key. Only an Allow reaches the backend.
    /// Each success records its acceptance — plan string and
    /// hash — in the result, and refreshes the stored USB
    /// block from the device.
    async fn usb_mutation(&self, action: Action, args: &Value) -> CallToolResult {
        let mut approval = Approval::from_args(args);
        if action == Action::SupervisionIdentityCreate {
            // Device-less: the subject is the organization.
            let Some(org) = str_arg(args, "org_name").filter(|s| !s.trim().is_empty()) else {
                return typed_error(
                    "invalid_argument",
                    "supervision_identity_create requires `org_name`",
                );
            };
            if let Some(a) = &mut approval {
                self.mdm.verify(action, Some(org), a);
            }
            let verdict =
                gate::decide_with_policy(action, None, approval.as_ref(), self.mdm.policy());
            if let Decision::Deny { code, reason } = verdict {
                return text_result(&json!({"error": {"code": code, "message": reason}}), true);
            }
            let approved = approval.expect("an Allow implies a presented approval");
            let (plan, _hash) = crate::usb::plan_for(action.as_str(), org, args);
            let acceptance = acceptance_for(&approved, plan, &now_iso());
            let store = crate::usb::supervision::SupervisionStore::new(self.usb.home());
            return match store.create(org) {
                Ok(identity) => match identity.public_summary() {
                    Ok(summary) => text_result(
                        &json!({"identity": summary, "acceptance": acceptance}),
                        false,
                    ),
                    Err(e) => text_result(&e.to_json(), true),
                },
                Err(e) => text_result(&e.to_json(), true),
            };
        }
        let Some(device) = self.resolve(args).await else {
            return typed_error(
                "device_not_found",
                "no device registered with the given device_id",
            );
        };
        if let Some(a) = &mut approval {
            self.mdm.verify(action, Some(&device.id), a);
        }
        let verdict =
            gate::decide_with_policy(action, Some(&device), approval.as_ref(), self.mdm.policy());
        if let Decision::Deny { code, reason } = verdict {
            return text_result(&json!({"error": {"code": code, "message": reason}}), true);
        }
        let approved = approval.expect("an Allow implies a presented approval");
        let (plan, _hash) = crate::usb::plan_for(action.as_str(), &device.id, args);
        let acceptance = acceptance_for(&approved, plan, &now_iso());
        let udid = device.transport.clone();
        let outcome: Result<Value, crate::usb::transport::UsbError> = match action {
            Action::UsbPair => match self.usb.pair(&udid).await {
                Ok(record) => Ok(json!({
                    "paired": true,
                    "pair_record": record.public_summary(),
                })),
                Err(e) => Err(e),
            },
            Action::UsbPrepare => {
                let Some(org) = str_arg(args, "org_name").filter(|s| !s.trim().is_empty()) else {
                    return typed_error("invalid_argument", "usb_prepare requires `org_name`");
                };
                let skip: Vec<String> = args
                    .get("skip_setup")
                    .and_then(Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_else(crate::usb::mcinstall::default_skip_setup);
                match self.usb.prepare(&udid, org, &skip).await {
                    Ok(identity) => match identity.public_summary() {
                        Ok(summary) => Ok(json!({
                            "prepared": true,
                            "organization": org,
                            "identity": summary,
                        })),
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(e),
                }
            }
            Action::UsbProfileInstall => {
                let Some(path) = str_arg(args, "profile_path").filter(|s| !s.trim().is_empty())
                else {
                    return typed_error(
                        "invalid_argument",
                        "usb_profile_install requires `profile_path`",
                    );
                };
                match read_profile_payload(path) {
                    Ok(payload) => match self.usb.install_profile(&udid, &payload).await {
                        Ok(mode) => Ok(json!({"installed": true, "mode": mode})),
                        Err(e) => Err(e),
                    },
                    Err(result) => return result,
                }
            }
            Action::UsbProfileRemove => {
                let Some(identifier) = str_arg(args, "identifier").filter(|s| !s.trim().is_empty())
                else {
                    return typed_error(
                        "invalid_argument",
                        "usb_profile_remove requires `identifier`",
                    );
                };
                match self.usb.remove_profile(&udid, identifier).await {
                    Ok(()) => Ok(json!({"removed": true, "identifier": identifier})),
                    Err(e) => Err(e),
                }
            }
            Action::UsbErase => {
                let preserve = args
                    .get("preserve_data_plan")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let disallow = args
                    .get("disallow_proximity_setup")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                match self.usb.erase_device(&udid, preserve, disallow).await {
                    Ok(()) => Ok(json!({"erased": true})),
                    Err(e) => Err(e),
                }
            }
            Action::UsbInstallApp => {
                let Some(path) = str_arg(args, "app_path").filter(|s| !s.trim().is_empty()) else {
                    return typed_error("invalid_argument", "usb_install_app requires `app_path`");
                };
                match self
                    .usb
                    .install_app(&udid, std::path::Path::new(path))
                    .await
                {
                    Ok(device_path) => Ok(json!({"installed": true, "device_path": device_path})),
                    Err(e) => Err(e),
                }
            }
            Action::UsbBackup => match self.usb.backup_device(&udid).await {
                Ok(outcome) => Ok(json!({
                    "backed_up": true,
                    "files": outcome.files,
                    "bytes": outcome.bytes,
                })),
                Err(e) => Err(e),
            },
            Action::UsbRestoreBackup => match self.usb.restore_backup(&udid).await {
                Ok(files) => Ok(json!({"restored": true, "files": files})),
                Err(e) => Err(e),
            },
            Action::UsbSetName => {
                let Some(name) = str_arg(args, "name").filter(|s| !s.trim().is_empty()) else {
                    return typed_error("invalid_argument", "usb_set_name requires `name`");
                };
                match self.usb.set_device_name(&udid, name).await {
                    Ok(()) => Ok(json!({"named": true, "device_name": name})),
                    Err(e) => Err(e),
                }
            }
            Action::UsbOsRestore => {
                let Some(path) = str_arg(args, "ipsw_path").filter(|s| !s.trim().is_empty()) else {
                    return typed_error("invalid_argument", "usb_os_restore requires `ipsw_path`");
                };
                match self.usb.restore_os(&udid, std::path::Path::new(path)).await {
                    Ok(outcome) => Ok(json!({
                        "restored": true,
                        "ticket_fingerprint": outcome.ticket_fingerprint,
                        "components_sent": outcome.components_sent,
                        "final_progress": outcome.final_progress,
                    })),
                    Err(e) => Err(e),
                }
            }
            _ => {
                return typed_error(
                    "invalid_action",
                    "the action is not a USB mutation this rung serves",
                );
            }
        };
        match outcome {
            Ok(mut body) => {
                // Refresh the stored USB block from the device
                // the verb just changed.
                if let Ok(view) = self.usb.device_state(&udid).await {
                    let mut store = self.store.lock().await;
                    let _ = store.update_usb(&device.id, view.state);
                }
                body["acceptance"] =
                    serde_json::to_value(&acceptance).expect("acceptance serializes");
                text_result(&body, false)
            }
            Err(e) => text_result(&e.to_json(), true),
        }
    }

    async fn registry_mutation(&self, action: Action, args: &Value) -> CallToolResult {
        let mut approval = Approval::from_args(args);
        // The verified channel binds a token to its subject:
        // for a registry act that is the asset key, kit id, or
        // licence id the call names.
        let subject = str_arg(args, "asset_key")
            .or_else(|| str_arg(args, "kit_id"))
            .or_else(|| str_arg(args, "licence_id"))
            .or_else(|| str_arg(args, "key"));
        if let Some(a) = &mut approval {
            self.mdm.verify(action, subject, a);
        }
        let verdict = gate::decide_with_policy(action, None, approval.as_ref(), self.mdm.policy());
        if let Decision::Deny { code, reason } = verdict {
            return text_result(&json!({"error": {"code": code, "message": reason}}), true);
        }
        let Some(approval) = approval else {
            // An allow without an approval cannot happen (the
            // gate denies it); refuse rather than proceed.
            return typed_error(
                "operator_approval_required",
                "the gate allowed without an approval on record",
            );
        };
        let mut guard = self.registry.lock().await;
        let Some(store) = guard.as_mut() else {
            return typed_error(
                "registry_unavailable",
                self.registry_error
                    .as_deref()
                    .unwrap_or("registry failed to load"),
            );
        };
        let at = now_iso();
        match registry_apply(&mut store.registry, action, args, &approval, &at) {
            Ok(value) => match store.save() {
                Ok(()) => text_result(&value, false),
                Err(e) => typed_error(e.code, &e.message),
            },
            Err(result) => result,
        }
    }

    /// The workflow reads: ungated, over the workflow store.
    async fn workflow_read(&self, name: &str, args: &Value) -> CallToolResult {
        use crate::workflow as wf;
        let guard = self.workflows.lock().await;
        let Some(store) = guard.as_ref() else {
            return typed_error(
                "workflow_unavailable",
                self.workflows_error
                    .as_deref()
                    .unwrap_or("workflow store failed to load"),
            );
        };
        let workflows = &store.workflows;
        match name {
            "bacchetta_workflow_templates" => {
                let all: Vec<Value> = wf::templates().iter().map(wf::template_json).collect();
                text_result(&json!({"total": all.len(), "templates": all}), false)
            }
            "bacchetta_workflow_template" => {
                let Some(id) = str_arg(args, "template_id") else {
                    return typed_error(
                        "invalid_argument",
                        "workflow_template requires `template_id`",
                    );
                };
                match wf::template(id) {
                    Some(t) => text_result(&wf::template_json(&t), false),
                    None => typed_error(
                        "workflow_unknown_template",
                        &format!("no workflow template with id {id:?}"),
                    ),
                }
            }
            "bacchetta_workflow_runs" => {
                let status = match str_arg(args, "status") {
                    Some(raw) => match wf::RunStatus::parse(raw) {
                        Some(s) => Some(s),
                        None => {
                            return typed_error(
                                "invalid_argument",
                                &format!("unknown run status {raw:?}"),
                            );
                        }
                    },
                    None => None,
                };
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(50)
                    .clamp(1, 256) as usize;
                let all: Vec<&wf::WorkflowRun> = workflows
                    .runs
                    .iter()
                    .filter(|r| status.is_none_or(|s| r.status == s))
                    .collect();
                let page: Vec<Value> = all.iter().take(limit).map(|r| wf::run_json(r)).collect();
                text_result(
                    &json!({"total": all.len(), "returned": page.len(), "runs": page}),
                    false,
                )
            }
            "bacchetta_workflow_run" => {
                let Some(id) = str_arg(args, "run_id") else {
                    return typed_error("invalid_argument", "workflow_run requires `run_id`");
                };
                match workflows.run(id) {
                    Some(run) => text_result(&wf::run_json(run), false),
                    None => typed_error(
                        "workflow_run_not_found",
                        &format!("no workflow run with id {id:?}"),
                    ),
                }
            }
            _ => text_result(&json!({"error": "unknown tool"}), true),
        }
    }

    async fn workflow_mutation(&self, action: Action, args: &Value) -> CallToolResult {
        let mut approval = Approval::from_args(args);
        // The verified channel binds a token to its subject:
        // for a workflow act that is the template a run starts
        // from, or the run a step decision or abandonment names.
        let subject = match action {
            Action::WorkflowStart => str_arg(args, "template_id"),
            _ => str_arg(args, "run_id"),
        };
        if let Some(a) = &mut approval {
            self.mdm.verify(action, subject, a);
        }
        let verdict = gate::decide_with_policy(action, None, approval.as_ref(), self.mdm.policy());
        if let Decision::Deny { code, reason } = verdict {
            return text_result(&json!({"error": {"code": code, "message": reason}}), true);
        }
        let Some(approval) = approval else {
            // An allow without an approval cannot happen (the
            // gate denies it); refuse rather than proceed.
            return typed_error(
                "operator_approval_required",
                "the gate allowed without an approval on record",
            );
        };
        let mut guard = self.workflows.lock().await;
        let Some(store) = guard.as_mut() else {
            return typed_error(
                "workflow_unavailable",
                self.workflows_error
                    .as_deref()
                    .unwrap_or("workflow store failed to load"),
            );
        };
        let at = now_iso();
        match workflow_apply(&mut store.workflows, action, args, &approval, &at) {
            Ok(value) => match store.save() {
                Ok(()) => text_result(&value, false),
                Err(e) => typed_error(e.code, &e.message),
            },
            Err(result) => result,
        }
    }

    async fn read_tool(&self, name: &str, args: &Value) -> CallToolResult {
        if name.starts_with("bacchetta_intune_") {
            return self.intune_read(name, args).await;
        }
        match name {
            "bacchetta_workflow_templates"
            | "bacchetta_workflow_template"
            | "bacchetta_workflow_runs"
            | "bacchetta_workflow_run" => return self.workflow_read(name, args).await,
            "bacchetta_registry_assets"
            | "bacchetta_registry_asset"
            | "bacchetta_registry_alerts" => return self.registry_read(name, args).await,
            "bacchetta_usb_devices" => match self.usb.attach_census().await {
                Ok(devices) => {
                    let pair_store = crate::usb::pairrecord::PairRecordStore::new(self.usb.home());
                    let entries: Vec<Value> = devices
                        .iter()
                        .map(|d| {
                            let mut entry = json!({
                                "device_id": d.device_id,
                                "udid": d.udid,
                                "connection_type": d.connection_type,
                                "product_id": d.product_id,
                            });
                            match pair_store.load(&d.udid) {
                                Ok(record) => {
                                    entry["paired"] = json!(record.is_some());
                                }
                                Err(e) => {
                                    entry["paired"] = json!(false);
                                    entry["pair_record_error"] = json!(e.code);
                                }
                            }
                            entry
                        })
                        .collect();
                    text_result(&json!({"total": entries.len(), "devices": entries}), false)
                }
                Err(e) => text_result(&e.to_json(), true),
            },
            "bacchetta_usb_device_get" => {
                let Some(udid) = str_arg(args, "udid") else {
                    return typed_error("invalid_argument", "usb_device_get requires `udid`");
                };
                match self.usb.device_state(udid).await {
                    Ok(view) => {
                        let caps: Vec<&str> = crate::capability::usb_capabilities_for(&view.state)
                            .iter()
                            .map(crate::capability::Capability::as_str)
                            .collect();
                        text_result(
                            &json!({
                                "udid": view.udid,
                                "attached": view.attached,
                                "paired": view.state.paired,
                                "in_setup_assistant": view.state.in_setup_assistant,
                                "supervised": view.state.supervised,
                                "supervision_org_fingerprint": view.state.supervision_org_fingerprint,
                                "device_name": view.state.device_name,
                                "product_type": view.state.product_type,
                                "build_version": view.state.build_version,
                                "capabilities": caps,
                            }),
                            false,
                        )
                    }
                    Err(e) => text_result(&e.to_json(), true),
                }
            }
            "bacchetta_supervision_identities" => {
                let store = crate::usb::supervision::SupervisionStore::new(self.usb.home());
                match store.list() {
                    Ok(list) => {
                        text_result(&json!({"total": list.len(), "identities": list}), false)
                    }
                    Err(e) => text_result(&e.to_json(), true),
                }
            }
            "bacchetta_device_list" => {
                let limit =
                    args.get("limit")
                        .and_then(Value::as_u64)
                        .unwrap_or(50)
                        .clamp(1, crate::store::MAX_DEVICES as u64) as usize;
                let store = self.store.lock().await;
                let all = store.list();
                let page: Vec<Value> = all.iter().take(limit).map(DeviceRecord::to_json).collect();
                text_result(
                    &json!({"total": all.len(), "returned": page.len(), "devices": page}),
                    false,
                )
            }
            "bacchetta_device_get" => {
                let Some(id) = str_arg(args, "device_id") else {
                    return typed_error("invalid_argument", "device_get requires `device_id`");
                };
                match self.resolve(args).await {
                    Some(d) => text_result(&d.to_json(), false),
                    None => typed_error(
                        "device_not_found",
                        &format!("no device registered with id {id}"),
                    ),
                }
            }
            "bacchetta_mdm_queue" => {
                let state = match MdmState::load(&self.mdm.home) {
                    Ok(s) => s,
                    Err(e) => return typed_error(e.code, &e.message),
                };
                // An optional device filter resolves to the
                // device's UDID through the inventory.
                let udid_filter = match str_arg(args, "device_id") {
                    Some(id) => {
                        let store = self.store.lock().await;
                        match store.get(id) {
                            Some(d) => Some(d.transport.clone()),
                            None => {
                                return typed_error(
                                    "device_not_found",
                                    &format!("no device registered with id {id}"),
                                );
                            }
                        }
                    }
                    None => None,
                };
                let devices: Vec<Value> = state
                    .devices()
                    .iter()
                    .filter(|d| udid_filter.as_deref().is_none_or(|u| u == d.udid))
                    .map(|d| d.to_json())
                    .collect();
                let commands: Vec<Value> = state
                    .all_commands()
                    .iter()
                    .filter(|c| udid_filter.as_deref().is_none_or(|u| u == c.device_udid))
                    .map(|c| c.to_json())
                    .collect();
                text_result(&json!({"devices": devices, "commands": commands}), false)
            }
            "bacchetta_device_diagnostics" | "bacchetta_package_list" => {
                let capability = if name == "bacchetta_device_diagnostics" {
                    Capability::Diagnostics
                } else {
                    Capability::PackageList
                };
                let Some(device) = self.resolve(args).await else {
                    return typed_error(
                        "device_not_found",
                        "no device registered with the given device_id",
                    );
                };
                if !device.has(capability) {
                    return typed_error(
                        "capability_not_declared",
                        &format!(
                            "device {} ({}) does not declare capability {}",
                            device.id,
                            device.platform.as_str(),
                            capability.as_str()
                        ),
                    );
                }
                let outcome = if name == "bacchetta_device_diagnostics" {
                    self.backends.diagnostics(&device).await
                } else {
                    self.backends.package_list(&device).await
                };
                match outcome {
                    Ok(v) => text_result(&v, false),
                    Err(e) => text_result(&e.to_json(), true),
                }
            }
            "bacchetta_curriculum_obligations"
            | "bacchetta_curriculum_risks"
            | "bacchetta_curriculum_evidence"
            | "bacchetta_curriculum_tasks" => self.curriculum_tool(name, args),
            _ => text_result(&json!({"error": "unknown tool"}), true),
        }
    }

    /// The curriculum artefact reads: pure dispatch over the
    /// artefact root (see `curriculum`). Argument and artefact
    /// failures both answer in-band in the host's typed-error
    /// dialect; success payloads are the standalone server's,
    /// unchanged.
    fn curriculum_tool(&self, wire_name: &str, args: &Value) -> CallToolResult {
        let root = match self.artefacts.require() {
            Ok(root) => root,
            Err(message) => return typed_error("curriculum_root_unavailable", &message),
        };
        let short = wire_name.strip_prefix("bacchetta_").unwrap_or(wire_name);
        match crate::curriculum::call_tool(root, short, args) {
            Ok(value) => text_result(&value, false),
            Err(crate::curriculum::CallError::Args(e)) => typed_error("invalid_argument", &e.0),
            Err(crate::curriculum::CallError::Tool(e)) => typed_error("artefact", &e.0),
        }
    }

    async fn mutation(&self, action: Action, args: &Value) -> CallToolResult {
        if matches!(
            action,
            Action::UsbPair
                | Action::SupervisionIdentityCreate
                | Action::UsbPrepare
                | Action::UsbProfileInstall
                | Action::UsbProfileRemove
                | Action::UsbErase
                | Action::UsbInstallApp
                | Action::UsbBackup
                | Action::UsbRestoreBackup
                | Action::UsbSetName
                | Action::UsbOsRestore
        ) {
            return self.usb_mutation(action, args).await;
        }
        if matches!(
            action,
            Action::RegistryDefine
                | Action::RegistryEnroll
                | Action::CustodyIssue
                | Action::CustodyReturn
                | Action::CustodyTransfer
                | Action::RegistryLifecycle
        ) {
            return self.registry_mutation(action, args).await;
        }
        if matches!(
            action,
            Action::WorkflowStart | Action::WorkflowStep | Action::WorkflowAbandon
        ) {
            return self.workflow_mutation(action, args).await;
        }
        if matches!(
            action,
            Action::IntuneSync
                | Action::IntuneLock
                | Action::IntuneReboot
                | Action::IntuneShutdown
                | Action::IntuneLocate
                | Action::IntuneLostMode
                | Action::IntuneRetire
                | Action::IntuneWipe
                | Action::IntuneDelete
                | Action::IntunePolicySave
                | Action::IntuneAppAssign
                | Action::IntuneFlowRun
        ) {
            return self.intune_mutation(action, args).await;
        }
        let mut approval = Approval::from_args(args);
        if action == Action::RegisterDevice {
            if let Some(a) = &mut approval {
                self.mdm.verify(action, str_arg(args, "id"), a);
            }
            let verdict =
                gate::decide_with_policy(action, None, approval.as_ref(), self.mdm.policy());
            if let Decision::Deny { code, reason } = verdict {
                return text_result(&json!({"error": {"code": code, "message": reason}}), true);
            }
            return self.register(args).await;
        }
        let Some(device) = self.resolve(args).await else {
            return typed_error(
                "device_not_found",
                "no device registered with the given device_id",
            );
        };
        if let Some(a) = &mut approval {
            self.mdm.verify(action, Some(&device.id), a);
        }
        let verdict =
            gate::decide_with_policy(action, Some(&device), approval.as_ref(), self.mdm.policy());
        if let Decision::Deny { code, reason } = verdict {
            return text_result(&json!({"error": {"code": code, "message": reason}}), true);
        }
        if action == Action::EnrollDevice {
            return self.enroll_device(&device, args).await;
        }
        if action == Action::PushWake {
            return self.send_push(&device).await;
        }
        let outcome = match action {
            Action::PackageInstall => {
                let Some(package) = str_arg(args, "package").filter(|p| !p.trim().is_empty())
                else {
                    return typed_error(
                        "invalid_argument",
                        "package_install requires a non-empty `package`",
                    );
                };
                self.backends.package_install(&device, package).await
            }
            Action::PackageUpdate => {
                let package = str_arg(args, "package").filter(|p| !p.trim().is_empty());
                self.backends.package_update(&device, package).await
            }
            Action::Reboot => self.backends.reboot(&device).await,
            Action::RegisterDevice | Action::EnrollDevice | Action::PushWake => {
                unreachable!("handled above")
            }
            Action::RegistryDefine
            | Action::RegistryEnroll
            | Action::CustodyIssue
            | Action::CustodyReturn
            | Action::CustodyTransfer
            | Action::RegistryLifecycle => {
                unreachable!("registry actions branch at the top of mutation()")
            }
            Action::WorkflowStart | Action::WorkflowStep | Action::WorkflowAbandon => {
                unreachable!("workflow actions branch at the top of mutation()")
            }
            Action::IntuneSync
            | Action::IntuneLock
            | Action::IntuneReboot
            | Action::IntuneShutdown
            | Action::IntuneLocate
            | Action::IntuneLostMode
            | Action::IntuneRetire
            | Action::IntuneWipe
            | Action::IntuneDelete
            | Action::IntunePolicySave
            | Action::IntuneAppAssign
            | Action::IntuneFlowRun => {
                unreachable!("intune actions branch at the top of mutation()")
            }
            Action::UsbPair
            | Action::SupervisionIdentityCreate
            | Action::UsbPrepare
            | Action::UsbProfileInstall
            | Action::UsbProfileRemove
            | Action::UsbInstallApp
            | Action::UsbBackup
            | Action::UsbRestoreBackup
            | Action::UsbErase
            | Action::UsbOsRestore
            | Action::UsbSetName => {
                unreachable!("USB actions branch at the top of mutation()")
            }
        };
        match outcome {
            Ok(v) => text_result(&v, false),
            Err(e) => text_result(&e.to_json(), true),
        }
    }

    /// Generate an enrollment profile for an inventoried iOS
    /// device and open its one-shot session. The gate has
    /// already allowed the call.
    async fn enroll_device(&self, device: &DeviceRecord, args: &Value) -> CallToolResult {
        if device.platform != Platform::Ios {
            return typed_error(
                "invalid_argument",
                "enrollment profiles are an iOS MDM artifact",
            );
        }
        let enrollment = match str_arg(args, "enrollment") {
            Some("enrolled_unsupervised") => Enrollment::EnrolledUnsupervised,
            Some("enrolled_supervised") => Enrollment::EnrolledSupervised,
            _ => {
                return typed_error(
                    "invalid_argument",
                    "enrollment must be enrolled_unsupervised or enrolled_supervised",
                );
            }
        };
        if let Some(err) = &self.mdm.config_error {
            return typed_error("mdm_config_invalid", err);
        }
        let token = match crate::mdmstate::random_token() {
            Ok(t) => t,
            Err(e) => {
                return typed_error(
                    "rng_unavailable",
                    &format!("cannot mint an enrollment session token: {e}"),
                );
            }
        };
        let mut state = match MdmState::load(&self.mdm.home) {
            Ok(s) => s,
            Err(e) => return typed_error(e.code, &e.message),
        };
        if let Err(e) = state.create_session(token.clone(), &device.id, enrollment, now_unix()) {
            return typed_error(e.code, &e.message);
        }
        if let Err(e) = state.save() {
            return typed_error(e.code, &e.message);
        }
        let ca = LocalCa::new(&self.mdm.home);
        let fingerprint = if ca.is_initialized() {
            ca.ca_fingerprint_sha1().ok()
        } else {
            None
        };
        let text = match profile::render_profile(
            &self.mdm.config,
            &token,
            enrollment,
            fingerprint.as_deref(),
        ) {
            Ok(t) => t,
            Err(e) => return typed_error(e.code, &e.message),
        };
        let dir = self.mdm.home.join("profiles");
        let path = dir.join(format!("{token}.mobileconfig"));
        let written = std::fs::create_dir_all(&dir)
            .and_then(|()| std::fs::write(&path, &text))
            .map(|()| path.display().to_string());
        text_result(
            &json!({
                "device_id": device.id,
                "enrollment": enrollment.as_str(),
                "session_token": token,
                "profile_path": written.ok(),
                "download_url": self.mdm.config.enroll_url(&token),
                "checkin_url": self.mdm.config.checkin_url(&token),
                "topic": self.mdm.config.profile_topic(),
                "profile": text,
                "note": "install the profile on the device (or serve the download URL); its first Authenticate spends the session and binds the device at the declared enrollment",
            }),
            false,
        )
    }

    /// Send one APNs wake-up to an enrolled iOS device. The gate
    /// has already allowed the call.
    async fn send_push(&self, device: &DeviceRecord) -> CallToolResult {
        if device.platform != Platform::Ios {
            return typed_error("invalid_argument", "APNs push applies to iOS devices only");
        }
        let state = match MdmState::load(&self.mdm.home) {
            Ok(s) => s,
            Err(e) => return typed_error(e.code, &e.message),
        };
        let Some(mdm_device) = state.device(&device.transport) else {
            return typed_error(
                "push_not_ready",
                "the device has not checked in, so no push credentials are stored for it",
            );
        };
        if !mdm_device.push_ready() {
            return typed_error(
                "push_not_ready",
                "the device has not stored a push token and magic (TokenUpdate), or it has checked out",
            );
        }
        let Some(apns_config) = ApnsConfig::from_config(&self.mdm.config) else {
            return typed_error(
                "push_not_configured",
                "BACCHETTA_MDM_PUSH_CERT and BACCHETTA_MDM_PUSH_KEY are not configured on this server",
            );
        };
        let request = PushRequest {
            device_token_hex: mdm_device.push_token_hex.clone().unwrap_or_default(),
            push_magic: mdm_device.push_magic.clone().unwrap_or_default(),
        };
        match apns::push_wake(&self.mdm.push, &apns_config, &request).await {
            Ok(outcome) if outcome.status == 200 => text_result(
                &json!({
                    "device_id": device.id,
                    "pushed": true,
                    "apns_id": outcome.apns_id,
                    "note": "APNs accepted the wake-up; the device checks in on its own schedule and picks up queued commands",
                }),
                false,
            ),
            Ok(outcome) => typed_error(
                "apns_rejected",
                &format!(
                    "APNs answered status {} ({})",
                    outcome.status,
                    outcome.reason.as_deref().unwrap_or("no reason given")
                ),
            ),
            Err(e) => typed_error(e.code, &e.message),
        }
    }

    async fn resolve(&self, args: &Value) -> Option<DeviceRecord> {
        let id = str_arg(args, "device_id")?;
        let mut record = {
            let store = self.store.lock().await;
            store.get(id).cloned()?
        };
        self.overlay_enrollment(&mut record);
        self.overlay_usb(&mut record).await;
        Some(record)
    }

    /// The device is authoritative for a USB-managed record's
    /// attachment state (the `overlay_enrollment` discipline,
    /// one channel over): the stored block is the last read,
    /// this refreshes it when the device answers. Applies to
    /// iOS records whose transport names an attached device —
    /// including records the USB backend has not censused yet,
    /// whose first attachment is what makes the pair verb's
    /// census capability declarable. A device that does not
    /// answer leaves the stored state standing — the live read
    /// tool (`bacchetta_usb_device_get`) is the surface that
    /// reports transport failures.
    async fn overlay_usb(&self, record: &mut DeviceRecord) {
        if record.platform != Platform::Ios {
            return;
        }
        if let Ok(view) = self.usb.device_state(&record.transport).await
            && view.attached
        {
            record.usb = Some(view.state);
        }
    }

    /// The MDM state is authoritative for an iOS device's
    /// enrollment once it has checked in: the inventory keeps
    /// the enrollment the operator *registered*, the state holds
    /// the one the device *enacted*. The overlay applies only
    /// when the state's binding names this record and the device
    /// has not checked out.
    fn overlay_enrollment(&self, record: &mut DeviceRecord) {
        if record.platform != Platform::Ios {
            return;
        }
        if let Ok(state) = MdmState::load(&self.mdm.home)
            && let Some(d) = state.device(&record.transport)
            && d.inventory_id.as_deref() == Some(record.id.as_str())
            && !d.checked_out
        {
            record.enrollment = d.enrollment;
        }
    }

    async fn register(&self, args: &Value) -> CallToolResult {
        let (Some(id), Some(label), Some(platform_raw), Some(transport)) = (
            str_arg(args, "id"),
            str_arg(args, "label"),
            str_arg(args, "platform"),
            str_arg(args, "transport"),
        ) else {
            return typed_error(
                "invalid_argument",
                "register requires id, label, platform, and transport",
            );
        };
        if id.is_empty()
            || id.len() > 64
            || !id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return typed_error(
                "invalid_argument",
                "device id must be 1-64 chars of [a-z0-9-]",
            );
        }
        if label.is_empty() || label.len() > 128 {
            return typed_error("invalid_argument", "label must be 1-128 chars");
        }
        if transport.is_empty() || transport.len() > 256 {
            return typed_error("invalid_argument", "transport must be 1-256 chars");
        }
        let Some(platform) = Platform::parse(platform_raw) else {
            return typed_error(
                "invalid_argument",
                &format!("unknown platform {platform_raw:?}"),
            );
        };
        let enrollment_raw = str_arg(args, "enrollment");
        let enrollment = match (platform, enrollment_raw) {
            (Platform::Ios, Some(raw)) => match Enrollment::parse(raw) {
                Some(e) if e != Enrollment::NotApplicable => e,
                _ => {
                    return typed_error(
                        "invalid_argument",
                        "iOS enrollment must be unenrolled, enrolled_unsupervised, or enrolled_supervised",
                    );
                }
            },
            (Platform::Ios, None) => Enrollment::Unenrolled,
            (_, Some(raw)) if raw != "not_applicable" => {
                return typed_error(
                    "invalid_argument",
                    "enrollment applies to iOS only; omit it for android/windows",
                );
            }
            _ => Enrollment::NotApplicable,
        };
        let record = DeviceRecord {
            id: id.to_string(),
            label: label.to_string(),
            platform,
            transport: transport.to_string(),
            enrollment,
            usb: None,
        };
        let mut store = self.store.lock().await;
        match store.register(record.clone()) {
            Ok(()) => text_result(&record.to_json(), false),
            Err(e) => typed_error(e.code, &e.message),
        }
    }
}

impl ServerHandler for BacchettaServer {
    fn get_info(&self) -> InitializeResult {
        let mut server_info = Implementation::default();
        server_info.name = "bacchetta".to_string();
        server_info.version = env!("CARGO_PKG_VERSION").to_string();
        let mut info = InitializeResult::default();
        info.protocol_version = ProtocolVersion::V_2026_07_28;
        info.capabilities = ServerCapabilities::builder().enable_tools().build();
        info.server_info = server_info;
        info
    }

    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Borrowed(&[ProtocolVersion::V_2026_07_28])
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult {
            tools: catalog::tool_definitions(),
            ..Default::default()
        })
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let name = request.name.to_string();
        let arguments = Value::Object(request.arguments.unwrap_or_default());
        Ok(self.call_tool(&name, &arguments).await.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server_dir(devices: &[DeviceRecord]) -> (std::path::PathBuf, Store) {
        // Unique directory per call: tests in one process run in
        // parallel threads and must not share a store path.
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("bacchetta-server-test-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut store = Store::load(dir.join("inventory.json")).expect("fresh store");
        for d in devices {
            store.register(d.clone()).expect("register fixture");
        }
        (dir, store)
    }

    fn server_with(devices: &[DeviceRecord]) -> BacchettaServer {
        BacchettaServer::new(server_dir(devices).1)
    }

    fn server_with_home(devices: &[DeviceRecord]) -> (BacchettaServer, std::path::PathBuf) {
        let (dir, store) = server_dir(devices);
        (BacchettaServer::new(store), dir)
    }

    fn result_json(result: &CallToolResult) -> Value {
        let ContentBlock::Text(text) = &result.content[0] else {
            panic!("expected text content");
        };
        serde_json::from_str(&text.text).expect("result text is JSON")
    }

    fn android() -> DeviceRecord {
        DeviceRecord {
            id: "pixel-test".into(),
            label: "Test Android".into(),
            platform: Platform::Android,
            transport: "192.0.2.1:5555".into(),
            enrollment: Enrollment::NotApplicable,
            usb: None,
        }
    }

    fn ios_unsupervised() -> DeviceRecord {
        DeviceRecord {
            id: "iphone-test".into(),
            label: "Test iPhone".into(),
            platform: Platform::Ios,
            transport: "00008030-TESTUDID".into(),
            enrollment: Enrollment::EnrolledUnsupervised,
            usb: None,
        }
    }

    #[tokio::test]
    async fn unknown_tool_is_an_error_result() {
        let server = server_with(&[]);
        let result = server.call_tool("bacchetta_nope", &json!({})).await;
        assert!(result.is_error.unwrap_or(false));
        assert_eq!(result_json(&result)["error"], "unknown tool");
    }

    #[tokio::test]
    async fn gate_check_reports_the_verdict_without_acting() {
        let server = server_with(&[android()]);
        let denied = server
            .call_tool(
                "bacchetta_gate_check",
                &json!({"action": "package_install", "device_id": "pixel-test"}),
            )
            .await;
        assert!(!denied.is_error.unwrap_or(false));
        assert_eq!(result_json(&denied)["code"], "operator_approval_required");
        let allowed = server
            .call_tool(
                "bacchetta_gate_check",
                &json!({"action": "package_install", "device_id": "pixel-test",
                        "operator_approval": {"approved_by": "op"}}),
            )
            .await;
        assert_eq!(result_json(&allowed)["decision"], "allow");
    }

    #[tokio::test]
    async fn mutation_without_approval_never_reaches_a_backend() {
        // If the gate leaked, this call would attempt an adb
        // connection to a TEST-NET address and take seconds or
        // fail with a transport code; the gate denial is instant
        // and typed.
        let server = server_with(&[android()]);
        let result = server
            .call_tool(
                "bacchetta_package_install",
                &json!({"device_id": "pixel-test", "package": "x.apk"}),
            )
            .await;
        assert!(result.is_error.unwrap_or(false));
        assert_eq!(
            result_json(&result)["error"]["code"],
            "operator_approval_required"
        );
    }

    #[tokio::test]
    async fn approved_install_on_unsupervised_ios_is_capability_denied() {
        let server = server_with(&[ios_unsupervised()]);
        let result = server
            .call_tool(
                "bacchetta_package_install",
                &json!({"device_id": "iphone-test", "package": "12345",
                        "operator_approval": {"approved_by": "op"}}),
            )
            .await;
        assert_eq!(
            result_json(&result)["error"]["code"],
            "capability_not_declared"
        );
    }

    #[tokio::test]
    async fn ios_diagnostics_queues_device_information() {
        // Stage 1: an iOS diagnostics call queues DeviceInformation
        // against the UDID and says so; the answer arrives at the
        // device's next check-in.
        let server = server_with(&[ios_unsupervised()]);
        let result = server
            .call_tool(
                "bacchetta_device_diagnostics",
                &json!({"device_id": "iphone-test"}),
            )
            .await;
        assert!(!result.is_error.unwrap_or(false));
        let body = result_json(&result);
        assert_eq!(body["delivery"], "queued");
        assert!(
            body["command_uuid"]
                .as_str()
                .is_some_and(|u| u.starts_with("bacchetta-cmd-"))
        );
        // And the record is readable through the queue tool.
        let queue = server
            .call_tool("bacchetta_mdm_queue", &json!({"device_id": "iphone-test"}))
            .await;
        let queue = result_json(&queue);
        assert_eq!(queue["commands"].as_array().map(Vec::len), Some(1));
        assert_eq!(queue["commands"][0]["request_type"], "DeviceInformation");
        assert_eq!(queue["commands"][0]["state"], "queued");
    }

    #[tokio::test]
    async fn enrollment_profile_opens_a_one_shot_session() {
        let (server, home) = server_with_home(&[ios_unsupervised()]);
        // Without approval the gate refuses before any session.
        let denied = server
            .call_tool(
                "bacchetta_mdm_enrollment_profile",
                &json!({"device_id": "iphone-test", "enrollment": "enrolled_supervised"}),
            )
            .await;
        assert_eq!(
            result_json(&denied)["error"]["code"],
            "operator_approval_required"
        );
        let ok = server
            .call_tool(
                "bacchetta_mdm_enrollment_profile",
                &json!({"device_id": "iphone-test", "enrollment": "enrolled_supervised",
                        "operator_approval": {"approved_by": "op"}}),
            )
            .await;
        assert!(!ok.is_error.unwrap_or(false));
        let body = result_json(&ok);
        let token = body["session_token"]
            .as_str()
            .expect("session token")
            .to_string();
        assert!(
            body["profile"]
                .as_str()
                .expect("profile text")
                .contains("com.apple.mdm")
        );
        // The session is live in the MDM state, bound to the device.
        let state = MdmState::load(&home).expect("state");
        let session = state.session(&token).expect("session stored");
        assert_eq!(session.device_id, "iphone-test");
        assert_eq!(session.enrollment, Enrollment::EnrolledSupervised);
    }

    #[tokio::test]
    async fn verified_channel_denies_presented_and_allows_token() {
        // A home with an approval key: the Stage 0 presented
        // approval no longer suffices; a channel token does. The
        // key must exist before the server is constructed (the
        // runtime loads it at startup).
        let (home, store) = server_dir(&[android()]);
        ApprovalKey::create(&home.join("approval.key")).expect("create key");
        let server = BacchettaServer::new(store);
        let key = ApprovalKey::load(&home.join("approval.key"))
            .expect("load")
            .expect("key exists");
        let now = now_unix();
        let token =
            crate::approval::mint(&key, "package_install", Some("pixel-test"), "op", now + 300);
        let presented = server
            .call_tool(
                "bacchetta_gate_check",
                &json!({"action": "package_install", "device_id": "pixel-test",
                        "operator_approval": {"approved_by": "op"}}),
            )
            .await;
        assert_eq!(result_json(&presented)["code"], "approval_not_verified");
        let verified = server
            .call_tool(
                "bacchetta_gate_check",
                &json!({"action": "package_install", "device_id": "pixel-test",
                        "operator_approval": {"approved_by": "op", "token": token}}),
            )
            .await;
        let body = result_json(&verified);
        assert_eq!(body["decision"], "allow");
        assert_eq!(body["approval_verified"], true);
        // Adversarial: the same token presented by another name
        // does not verify.
        let replayed = server
            .call_tool(
                "bacchetta_gate_check",
                &json!({"action": "package_install", "device_id": "pixel-test",
                        "operator_approval": {"approved_by": "eve", "token": token}}),
            )
            .await;
        assert_eq!(result_json(&replayed)["code"], "approval_not_verified");
    }

    #[tokio::test]
    async fn device_list_counts_from_the_store() {
        let server = server_with(&[android(), ios_unsupervised()]);
        let result = server.call_tool("bacchetta_device_list", &json!({})).await;
        let body = result_json(&result);
        assert_eq!(body["total"], 2);
        assert_eq!(body["returned"], 2);
        let capped = server
            .call_tool("bacchetta_device_list", &json!({"limit": 1}))
            .await;
        assert_eq!(result_json(&capped)["returned"], 1);
    }

    #[tokio::test]
    async fn registration_validates_the_enrollment_model() {
        let server = server_with(&[]);
        // Android with an iOS enrollment state: refused.
        let bad = server
            .call_tool(
                "bacchetta_device_register",
                &json!({"id": "d1", "label": "D1", "platform": "android", "transport": "x",
                        "enrollment": "enrolled_supervised",
                        "operator_approval": {"approved_by": "op"}}),
            )
            .await;
        assert_eq!(result_json(&bad)["error"]["code"], "invalid_argument");
        // iOS without approval: the gate refuses before validation.
        let gated = server
            .call_tool(
                "bacchetta_device_register",
                &json!({"id": "d2", "label": "D2", "platform": "ios", "transport": "udid"}),
            )
            .await;
        assert_eq!(
            result_json(&gated)["error"]["code"],
            "operator_approval_required"
        );
        // iOS with approval: registers as unenrolled by default.
        let ok = server
            .call_tool(
                "bacchetta_device_register",
                &json!({"id": "d2", "label": "D2", "platform": "ios", "transport": "udid",
                        "operator_approval": {"approved_by": "op"}}),
            )
            .await;
        assert!(!ok.is_error.unwrap_or(false));
        assert_eq!(result_json(&ok)["enrollment"], "unenrolled");
    }

    const OP: &str = "op";

    async fn registry_define_category(server: &BacchettaServer) {
        let defined = server
            .call_tool(
                "bacchetta_registry_define",
                &json!({"kind": "category",
                        "definition": {"id": "laptop", "name": "Laptops",
                                       "fields": [{"name": "serial", "kind": "text", "required": true}]},
                        "operator_approval": {"approved_by": OP}}),
            )
            .await;
        assert!(!defined.is_error.unwrap_or(false), "{defined:?}");
    }

    #[tokio::test]
    async fn registry_flow_through_the_tools() {
        let server = server_with(&[]);
        registry_define_category(&server).await;
        let model = server
            .call_tool(
                "bacchetta_registry_define",
                &json!({"kind": "model",
                        "definition": {"id": "x1", "name": "X1", "category_id": "laptop"},
                        "operator_approval": {"approved_by": OP}}),
            )
            .await;
        assert!(!model.is_error.unwrap_or(false));
        let enrolled = server
            .call_tool(
                "bacchetta_registry_enroll",
                &json!({"key": "TAG-1", "key_kind": "asset_tag", "label": "Bench laptop",
                        "model_id": "x1", "fields": {"serial": "SN-1"},
                        "operator_approval": {"approved_by": OP}}),
            )
            .await;
        assert!(!enrolled.is_error.unwrap_or(false));
        assert_eq!(result_json(&enrolled)["status"], "enrolled");
        let snapped = server
            .call_tool(
                "bacchetta_registry_lifecycle",
                &json!({"key": "TAG-1", "transition": "snapshot",
                        "operator_approval": {"approved_by": OP}}),
            )
            .await;
        assert_eq!(result_json(&snapped)["status"], "ready");
        let issued = server
            .call_tool(
                "bacchetta_registry_issue",
                &json!({"asset_key": "TAG-1", "holder_kind": "person", "holder_id": "ada",
                        "expected_return": "2027-01-01",
                        "operator_approval": {"approved_by": OP}}),
            )
            .await;
        assert_eq!(result_json(&issued)["status"], "issued");
        let read = server
            .call_tool("bacchetta_registry_asset", &json!({"key": "TAG-1"}))
            .await;
        let body = result_json(&read);
        assert_eq!(body["custody"]["holder"]["kind"], "person");
        assert_eq!(body["custody"]["holder"]["id"], "ada");
        assert_eq!(body["chain_valid"], true);
        assert_eq!(body["events_total"], 3);
        let returned = server
            .call_tool(
                "bacchetta_registry_return",
                &json!({"asset_key": "TAG-1", "operator_approval": {"approved_by": OP}}),
            )
            .await;
        assert_eq!(result_json(&returned)["status"], "ready");
    }

    #[tokio::test]
    async fn registry_issue_without_approval_is_refused_and_changes_nothing() {
        // Adversarial: the gate refuses before the core is
        // touched, and the refusal leaves no trace in the log.
        let server = server_with(&[]);
        registry_define_category(&server).await;
        let enrolled = server
            .call_tool(
                "bacchetta_registry_enroll",
                &json!({"key": "TAG-9", "key_kind": "asset_tag", "label": "Spare",
                        "operator_approval": {"approved_by": OP}}),
            )
            .await;
        assert!(!enrolled.is_error.unwrap_or(false));
        let denied = server
            .call_tool(
                "bacchetta_registry_issue",
                &json!({"asset_key": "TAG-9", "holder_kind": "person", "holder_id": "ada"}),
            )
            .await;
        assert!(denied.is_error.unwrap_or(false));
        assert_eq!(
            result_json(&denied)["error"]["code"],
            "operator_approval_required"
        );
        let read = server
            .call_tool("bacchetta_registry_asset", &json!({"key": "TAG-9"}))
            .await;
        let body = result_json(&read);
        assert_eq!(body["status"], "enrolled");
        assert_eq!(body["custody"], Value::Null);
        assert_eq!(body["events_total"], 1);
    }

    #[tokio::test]
    async fn registry_seat_flow_and_alerts_through_the_tools() {
        let server = server_with(&[]);
        let licence = server
            .call_tool(
                "bacchetta_registry_define",
                &json!({"kind": "licence",
                        "definition": {"id": "ide", "name": "IDE", "seat_count": 1,
                                       "expires_on": "2026-12-20"},
                        "operator_approval": {"approved_by": OP}}),
            )
            .await;
        assert!(!licence.is_error.unwrap_or(false));
        let assigned = server
            .call_tool(
                "bacchetta_registry_issue",
                &json!({"licence_id": "ide", "seat_id": "seat-1", "holder_kind": "person",
                        "holder_id": "ada", "operator_approval": {"approved_by": OP}}),
            )
            .await;
        assert!(!assigned.is_error.unwrap_or(false));
        assert_eq!(result_json(&assigned)["seats_assigned"], 1);
        let alerts = server
            .call_tool(
                "bacchetta_registry_alerts",
                &json!({"as_of": "2027-01-01", "window_days": 30}),
            )
            .await;
        let body = result_json(&alerts);
        assert_eq!(body["alerts"].as_array().map(Vec::len), Some(1));
        assert_eq!(body["alerts"][0]["kind"], "licence_expiry");
        assert_eq!(body["alerts"][0]["state"], "overdue");
    }

    #[tokio::test]
    async fn gate_check_covers_the_registry_actions() {
        let server = server_with(&[]);
        let denied = server
            .call_tool("bacchetta_gate_check", &json!({"action": "custody_issue"}))
            .await;
        assert_eq!(result_json(&denied)["code"], "operator_approval_required");
        let allowed = server
            .call_tool(
                "bacchetta_gate_check",
                &json!({"action": "custody_issue",
                        "operator_approval": {"approved_by": OP}}),
            )
            .await;
        assert_eq!(result_json(&allowed)["decision"], "allow");
    }

    #[tokio::test]
    async fn workflow_templates_read_without_a_gate() {
        let server = server_with(&[]);
        let listed = server
            .call_tool("bacchetta_workflow_templates", &json!({}))
            .await;
        assert!(!listed.is_error.unwrap_or(false));
        let body = result_json(&listed);
        assert_eq!(body["total"], 11);
        let one = server
            .call_tool(
                "bacchetta_workflow_template",
                &json!({"template_id": "user_offboarding"}),
            )
            .await;
        assert!(!one.is_error.unwrap_or(false));
        assert_eq!(result_json(&one)["step_count"], 18);
        let missing = server
            .call_tool(
                "bacchetta_workflow_template",
                &json!({"template_id": "nope"}),
            )
            .await;
        assert!(missing.is_error.unwrap_or(false));
        assert_eq!(
            result_json(&missing)["error"]["code"],
            "workflow_unknown_template"
        );
    }

    #[tokio::test]
    async fn workflow_start_without_approval_is_refused_and_creates_nothing() {
        let server = server_with(&[]);
        let refused = server
            .call_tool(
                "bacchetta_workflow_start",
                &json!({"template_id": "password_reset", "subject": "user label"}),
            )
            .await;
        assert!(refused.is_error.unwrap_or(false));
        assert_eq!(
            result_json(&refused)["error"]["code"],
            "operator_approval_required"
        );
        let runs = server
            .call_tool("bacchetta_workflow_runs", &json!({}))
            .await;
        assert_eq!(result_json(&runs)["total"], 0);
    }

    #[tokio::test]
    async fn workflow_run_walks_to_completion_through_the_tools() {
        let server = server_with(&[]);
        let started = server
            .call_tool(
                "bacchetta_workflow_start",
                &json!({"template_id": "iphone_enrollment", "subject": "batch of two",
                        "operator_approval": {"approved_by": OP}}),
            )
            .await;
        assert!(!started.is_error.unwrap_or(false));
        let run = result_json(&started);
        assert_eq!(run["status"], "in_progress");
        let run_id = run["id"].as_str().expect("run id").to_string();
        // An automated step refuses a skip through the tools too.
        let skip = server
            .call_tool(
                "bacchetta_workflow_step",
                &json!({"run_id": run_id, "step_id": "verify_checked_in",
                        "decision": "skipped", "evidence": "looked fine",
                        "operator_approval": {"approved_by": OP}}),
            )
            .await;
        assert!(skip.is_error.unwrap_or(false));
        assert_eq!(
            result_json(&skip)["error"]["code"],
            "workflow_step_not_skippable"
        );
        let mut last = started;
        for step_id in [
            "build_device_csv",
            "upload_devices",
            "configurator_run",
            "verify_checked_in",
        ] {
            last = server
                .call_tool(
                    "bacchetta_workflow_step",
                    &json!({"run_id": run_id, "step_id": step_id,
                            "decision": "completed", "evidence": "done, per record",
                            "operator_approval": {"approved_by": OP}}),
                )
                .await;
            assert!(!last.is_error.unwrap_or(false), "{step_id}");
        }
        let done = result_json(&last);
        assert_eq!(done["status"], "completed");
        assert_eq!(done["steps_decided"], 4);
        // The run persisted beside the inventory in the server home.
        let read = server
            .call_tool("bacchetta_workflow_run", &json!({"run_id": run_id}))
            .await;
        assert_eq!(result_json(&read)["status"], "completed");
    }

    #[tokio::test]
    async fn workflow_abandon_closes_a_run_through_the_tools() {
        let server = server_with(&[]);
        let started = server
            .call_tool(
                "bacchetta_workflow_start",
                &json!({"template_id": "account_generation", "subject": "hire label",
                        "operator_approval": {"approved_by": OP}}),
            )
            .await;
        let run_id = result_json(&started)["id"]
            .as_str()
            .expect("run id")
            .to_string();
        let closed = server
            .call_tool(
                "bacchetta_workflow_abandon",
                &json!({"run_id": run_id, "operator_approval": {"approved_by": OP}}),
            )
            .await;
        assert!(!closed.is_error.unwrap_or(false));
        assert_eq!(result_json(&closed)["status"], "abandoned");
    }

    #[tokio::test]
    async fn gate_check_covers_the_workflow_actions() {
        let server = server_with(&[]);
        let denied = server
            .call_tool("bacchetta_gate_check", &json!({"action": "workflow_start"}))
            .await;
        assert_eq!(result_json(&denied)["decision"], "deny");
        assert_eq!(result_json(&denied)["code"], "operator_approval_required");
        let allowed = server
            .call_tool(
                "bacchetta_gate_check",
                &json!({"action": "workflow_step",
                        "operator_approval": {"approved_by": OP}}),
            )
            .await;
        assert_eq!(result_json(&allowed)["decision"], "allow");
    }
}
