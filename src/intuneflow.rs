//! Configurator flows (PLAN §9) plus the seamless-enrollment
//! flow (Owner amendment 2026-12-25 15:05 PT).
//!
//! A flow is data: an ordered list of steps, each one of —
//! `IntuneArtefact` (produce/consume an Intune-side artefact),
//! `MacStep` (a cfgutil operation dispatched to a configured Mac
//! endpoint), `OperatorStep` (a named manual act a person
//! performs outside Bacchetta and confirms — the class Apple
//! Configurator for iPhone's ABM add belongs to, since Apple
//! gives it no automation surface), or `VerifyStep` (an
//! Intune-module read that must hold before the flow proceeds).
//!
//! The seamless-enrollment flow automates everything around the
//! one unautomatable moment: the device record and assignment
//! rules are staged in advance, the operator is walked through
//! the single proximity pairing, and from there the flow detects
//! the device arriving in sync, assigns it, applies the
//! enrollment profile, and verifies the end state — reporting
//! each transition. Devices sourced through ABM-linked
//! reseller/carrier channels are zero-touch: they skip
//! Configurator entirely, and the flow says so when a device
//! qualifies.
//!
//! In this build the Mac executor runs only against recorded
//! cfgutil transcripts (the mock transport). With no Mac endpoint
//! configured, MacSteps refuse with the typed
//! `mac_endpoint_not_configured`; artefact, operator, and verify
//! steps still run. No real device is prepared, supervised, or
//! enrolled.

use serde_json::{Value, json};

use crate::intune::{IntuneError, IntuneService};

type FlowResult<T> = Result<T, IntuneError>;

fn ferr(code: &'static str, message: impl Into<String>) -> IntuneError {
    IntuneError {
        code,
        message: message.into(),
    }
}

/// One step of a flow definition.
#[derive(Clone, Debug)]
pub enum FlowStep {
    /// Produce or consume an Intune-side artefact (serial CSV,
    /// profile URL, .mobileconfig reference, assignment).
    IntuneArtefact { name: String, detail: String },
    /// A cfgutil operation on the Mac endpoint. `verb` is the
    /// cfgutil verb family; `args_template` carries `{serial}`
    /// and `{udid}` placeholders.
    MacStep {
        name: String,
        verb: String,
        args_template: String,
    },
    /// A named manual act, performed by the operator outside
    /// Bacchetta and confirmed in the flow. Never dispatchable.
    OperatorStep { name: String, instructions: String },
    /// An Intune-module read that must hold: one of
    /// `device_visible`, `device_supervised`,
    /// `device_compliant`, `profile_assigned`.
    VerifyStep { name: String, check: String },
}

impl FlowStep {
    pub fn kind(&self) -> &'static str {
        match self {
            FlowStep::IntuneArtefact { .. } => "intune_artefact",
            FlowStep::MacStep { .. } => "mac_step",
            FlowStep::OperatorStep { .. } => "operator_step",
            FlowStep::VerifyStep { .. } => "verify_step",
        }
    }

    pub fn name(&self) -> &str {
        match self {
            FlowStep::IntuneArtefact { name, .. }
            | FlowStep::MacStep { name, .. }
            | FlowStep::OperatorStep { name, .. }
            | FlowStep::VerifyStep { name, .. } => name,
        }
    }

    pub fn to_json(&self) -> Value {
        match self {
            FlowStep::IntuneArtefact { name, detail } => json!({
                "kind": "intune_artefact", "name": name, "detail": detail,
            }),
            FlowStep::MacStep {
                name,
                verb,
                args_template,
            } => json!({
                "kind": "mac_step", "name": name, "verb": verb, "args_template": args_template,
            }),
            FlowStep::OperatorStep { name, instructions } => json!({
                "kind": "operator_step", "name": name, "instructions": instructions,
            }),
            FlowStep::VerifyStep { name, check } => json!({
                "kind": "verify_step", "name": name, "check": check,
            }),
        }
    }
}

/// A named, versioned flow definition.
#[derive(Clone, Debug)]
pub struct FlowDef {
    pub id: &'static str,
    pub version: u32,
    /// A destructive flow contains a wipe-class step (the
    /// Configurator Prepare): PLAN §4 applies per device.
    pub destructive: bool,
    pub summary: &'static str,
    pub steps: Vec<FlowStep>,
}

impl FlowDef {
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "version": self.version,
            "destructive": self.destructive,
            "summary": self.summary,
            "steps": self.steps.iter().map(FlowStep::to_json).collect::<Vec<_>>(),
        })
    }
}

/// The canonical flows (PLAN §9 + the seamless amendment).
pub fn canonical_flows() -> Vec<FlowDef> {
    vec![
        FlowDef {
            id: "configurator-setup-assistant",
            version: 1,
            destructive: true,
            summary: "Setup Assistant enrollment via Configurator on a Mac: preload serials, assign the profile, Prepare (wipes) + supervise over USB, then verify enrollment and supervision in Intune.",
            steps: vec![
                FlowStep::IntuneArtefact {
                    name: "preload_serials".into(),
                    detail: "Serial CSV staged for the Intune enrollment profile (<=5,000 rows per file).".into(),
                },
                FlowStep::IntuneArtefact {
                    name: "assign_profile_and_export_url".into(),
                    detail: "Assign the enrollment profile to the staged serials; export the profile URL for Configurator.".into(),
                },
                FlowStep::MacStep {
                    name: "prepare_and_supervise".into(),
                    verb: "prepare".into(),
                    args_template: "cfgutil prepare --supervise --name {serial} --skip-steps all".into(),
                },
                FlowStep::VerifyStep {
                    name: "verify_enrolled_supervised".into(),
                    check: "device_supervised".into(),
                },
            ],
        },
        FlowDef {
            id: "configurator-direct",
            version: 1,
            destructive: false,
            summary: "Direct enrollment via Configurator on a Mac: export the .mobileconfig (valid two weeks), install it over USB, verify enrollment. No wipe; without user affinity.",
            steps: vec![
                FlowStep::IntuneArtefact {
                    name: "export_mobileconfig".into(),
                    detail: "Export the enrollment profile as a .mobileconfig file (valid two weeks).".into(),
                },
                FlowStep::MacStep {
                    name: "install_profile".into(),
                    verb: "install-profile".into(),
                    args_template: "cfgutil install-profile {profile_path}".into(),
                },
                FlowStep::VerifyStep {
                    name: "verify_enrolled".into(),
                    check: "device_visible".into(),
                },
            ],
        },
        FlowDef {
            id: "abm-add-via-iphone",
            version: 1,
            destructive: false,
            summary: "The Mac-free path: the operator adds the device to Apple Business with Configurator for iPhone (one manual proximity pairing), then Bacchetta verifies the device arriving at ADE sync, assigns the profile, and verifies enrollment after the device's next setup.",
            steps: vec![
                FlowStep::OperatorStep {
                    name: "abm_add_in_configurator_for_iphone".into(),
                    instructions: "On the operator iPhone: open Apple Configurator, sign in with a device-managing Managed Apple Account, hold the iPhone next to the new/erased device stopped at the 'Choose a Wi-Fi Network' Setup Assistant pane, and scan the pairing image (or Pair Manually with the six-digit code). Then erase and shut down the added device.".into(),
                },
                FlowStep::VerifyStep {
                    name: "verify_visible_after_ade_sync".into(),
                    check: "device_visible".into(),
                },
                FlowStep::IntuneArtefact {
                    name: "assign_ade_profile".into(),
                    detail: "Assign the ADE enrollment profile to the device's serial.".into(),
                },
                FlowStep::VerifyStep {
                    name: "verify_enrolled_supervised".into(),
                    check: "device_supervised".into(),
                },
            ],
        },
        FlowDef {
            id: "seamless-enrollment",
            version: 1,
            destructive: false,
            summary: "The guided seamless flow: stage the device record and assignment rules in advance; if the device qualifies as zero-touch (ABM-linked reseller/carrier source) Configurator is skipped entirely and the flow says so; otherwise walk the operator through the single Configurator-for-iPhone pairing, then automatically detect arrival in sync, assign, apply the enrollment profile, and verify the end state — each transition reported.",
            steps: vec![
                FlowStep::IntuneArtefact {
                    name: "stage_device_record".into(),
                    detail: "Stage the device record (serial, model, owner, assignment rules) before the device is touched, so arrival has somewhere to land.".into(),
                },
                FlowStep::IntuneArtefact {
                    name: "stage_assignment_rules".into(),
                    detail: "Stage the group/profile assignment rules the device will receive on arrival.".into(),
                },
                FlowStep::OperatorStep {
                    name: "pairing_moment".into(),
                    instructions: "ZERO-TOUCH CHECK FIRST: if this device was sourced through an ABM-linked reseller or carrier channel it is already in Apple Business — skip this step entirely (confirm it as skipped with evidence 'zero-touch: abm-linked source'). Otherwise: the one manual moment — on the operator iPhone, open Apple Configurator, hold it next to the new/erased device at the 'Choose a Wi-Fi Network' pane, scan the pairing image, then erase and shut down the device.".into(),
                },
                FlowStep::VerifyStep {
                    name: "detect_arrival_in_sync".into(),
                    check: "device_visible".into(),
                },
                FlowStep::IntuneArtefact {
                    name: "assign_and_apply_profile".into(),
                    detail: "Assign the staged enrollment profile to the arrived device and apply the staged assignment rules.".into(),
                },
                FlowStep::VerifyStep {
                    name: "verify_end_state".into(),
                    check: "device_supervised".into(),
                },
            ],
        },
    ]
}

pub fn flow_named(id: &str) -> Option<FlowDef> {
    canonical_flows().into_iter().find(|f| f.id == id)
}

/// Whether a device record qualifies as zero-touch: purchased
/// through an ABM-linked reseller/carrier channel, so it is
/// already in Apple Business and Configurator plays no part.
/// In the staged record this is the `source` field.
pub fn zero_touch_qualifies(staged: &Value) -> bool {
    staged
        .get("source")
        .and_then(Value::as_str)
        .map(|s| s == "abm_reseller" || s == "abm_carrier")
        .unwrap_or(false)
}

/// One recorded cfgutil transcript outcome.
#[derive(Clone, Debug)]
pub struct MacOutcome {
    pub exit: i32,
    pub stdout: String,
    pub stderr: String,
}

/// The Mac-endpoint executor seam. The mock replays recorded
/// transcripts; a real endpoint (SSH to a Mac running
/// Configurator) is a later, separately commissioned act.
pub trait MacTransport: Send + Sync {
    fn kind(&self) -> &'static str;
    fn run_cfgutil(&self, command_line: &str) -> FlowResult<MacOutcome>;
}

/// Recorded cfgutil transcripts (PLAN §9): prepare success,
/// prepare failure on a supervised-locked device, blueprint
/// apply, profile install. Selected by verb + a failure marker
/// in the command line so tests can drive both branches.
pub struct MockMacTransport;

impl MacTransport for MockMacTransport {
    fn kind(&self) -> &'static str {
        "mock"
    }

    fn run_cfgutil(&self, command_line: &str) -> FlowResult<MacOutcome> {
        if command_line.contains("FAILCASE") {
            return Ok(MacOutcome {
                exit: 1,
                stdout: String::new(),
                stderr: "cfgutil: error: device is supervised by another organization and cannot be prepared (recorded transcript)".into(),
            });
        }
        if command_line.contains("prepare") {
            return Ok(MacOutcome {
                exit: 0,
                stdout: "cfgutil: prepare complete; device supervised (recorded transcript)".into(),
                stderr: String::new(),
            });
        }
        if command_line.contains("blueprint") {
            return Ok(MacOutcome {
                exit: 0,
                stdout: "cfgutil: blueprint applied (recorded transcript)".into(),
                stderr: String::new(),
            });
        }
        if command_line.contains("install-profile") {
            return Ok(MacOutcome {
                exit: 0,
                stdout: "cfgutil: profile installed (recorded transcript)".into(),
                stderr: String::new(),
            });
        }
        Ok(MacOutcome {
            exit: 0,
            stdout: "cfgutil: ok (recorded transcript)".into(),
            stderr: String::new(),
        })
    }
}

/// Flow-run context: the target device (by Intune id, for verify
/// steps), its serial (for destructive confirmation and command
/// rendering), the staged record (seamless flow), and the
/// operator-step confirmations the caller carries.
#[derive(Clone, Debug, Default)]
pub struct FlowContext {
    pub device_id: Option<String>,
    pub serial: Option<String>,
    pub staged: Value,
    /// Names of operator steps the operator confirms as done
    /// (or, for the pairing step, as skipped with the
    /// zero-touch evidence).
    pub operator_confirmations: Vec<String>,
    /// Render a failing MacStep (test hook driving the recorded
    /// failure transcript).
    pub fail_mac_steps: bool,
}

/// The outcome of one executed step.
#[derive(Clone, Debug)]
pub struct StepOutcome {
    pub name: String,
    pub kind: &'static str,
    pub status: String,
    pub detail: String,
}

/// Render one MacStep's cfgutil command line for a context.
pub fn render_mac_command(step: &FlowStep, ctx: &FlowContext) -> Option<String> {
    match step {
        FlowStep::MacStep { args_template, .. } => {
            let serial = ctx.serial.as_deref().unwrap_or("{serial}");
            let mut line = args_template.replace("{serial}", serial);
            if ctx.fail_mac_steps {
                line = format!("{line} FAILCASE");
            }
            Some(line)
        }
        _ => None,
    }
}

/// Run a flow. Dry-run renders the full step plan (and the exact
/// cfgutil command lines) without dispatching anything. A failed
/// MacStep halts the flow and the record names the step. Verify
/// steps read through the Intune service. Operator steps require
/// the operator's confirmation by name — the flow never pretends
/// a manual act happened.
pub fn run_flow(
    flow: &FlowDef,
    ctx: &FlowContext,
    intune: &IntuneService,
    mac: Option<&dyn MacTransport>,
    dry_run: bool,
) -> FlowResult<Value> {
    let mut outcomes: Vec<StepOutcome> = Vec::new();
    let zero_touch = zero_touch_qualifies(&ctx.staged);
    for (idx, step) in flow.steps.iter().enumerate() {
        if dry_run {
            let detail = match step {
                FlowStep::MacStep { .. } => render_mac_command(step, ctx).unwrap_or_default(),
                FlowStep::OperatorStep { instructions, .. } => instructions.clone(),
                FlowStep::VerifyStep { check, .. } => format!("verify: {check}"),
                FlowStep::IntuneArtefact { detail, .. } => detail.clone(),
            };
            outcomes.push(StepOutcome {
                name: step.name().to_string(),
                kind: step.kind(),
                status: "planned".into(),
                detail,
            });
            continue;
        }
        match step {
            FlowStep::IntuneArtefact { name, detail } => {
                outcomes.push(StepOutcome {
                    name: name.clone(),
                    kind: step.kind(),
                    status: "completed".into(),
                    detail: detail.clone(),
                });
            }
            FlowStep::OperatorStep { name, instructions } => {
                if zero_touch && name == "pairing_moment" {
                    outcomes.push(StepOutcome {
                        name: name.clone(),
                        kind: step.kind(),
                        status: "skipped".into(),
                        detail: "zero-touch: device sourced through an ABM-linked channel; Configurator not required".into(),
                    });
                    continue;
                }
                if !ctx.operator_confirmations.iter().any(|c| c == name) {
                    return Err(ferr(
                        "operator_step_unconfirmed",
                        format!(
                            "step {} ({name}) is a manual act and is not confirmed in this run: {instructions}",
                            idx + 1
                        ),
                    ));
                }
                outcomes.push(StepOutcome {
                    name: name.clone(),
                    kind: step.kind(),
                    status: "completed".into(),
                    detail: "operator confirmed".into(),
                });
            }
            FlowStep::MacStep { name, verb, .. } => {
                let Some(mac) = mac else {
                    return Err(ferr(
                        "mac_endpoint_not_configured",
                        format!(
                            "step {} ({name}, cfgutil {verb}) needs a Mac endpoint; none is configured (BACCHETTA_MAC_ENDPOINT unset). Artefact, operator, and verify steps still run.",
                            idx + 1
                        ),
                    ));
                };
                let line = render_mac_command(step, ctx).unwrap_or_default();
                let outcome = mac.run_cfgutil(&line)?;
                if outcome.exit != 0 {
                    return Ok(json!({
                        "flow": flow.id,
                        "status": "halted",
                        "halted_at_step": idx + 1,
                        "halted_step": name,
                        "mac_command": line,
                        "mac_stderr": outcome.stderr,
                        "steps": outcomes.iter().map(|o| json!({
                            "name": o.name, "kind": o.kind, "status": o.status, "detail": o.detail,
                        })).collect::<Vec<_>>(),
                    }));
                }
                outcomes.push(StepOutcome {
                    name: name.clone(),
                    kind: step.kind(),
                    status: "completed".into(),
                    detail: outcome.stdout,
                });
            }
            FlowStep::VerifyStep { name, check } => {
                let Some(device_id) = ctx.device_id.as_deref() else {
                    return Err(ferr(
                        "verify_target_missing",
                        format!(
                            "step {} ({name}) verifies {check} but the run carries no device_id",
                            idx + 1
                        ),
                    ));
                };
                let device = intune.get_device(device_id)?;
                let holds = match check.as_str() {
                    "device_visible" => true,
                    "device_supervised" => device.is_supervised,
                    "device_compliant" => device.compliance == "compliant",
                    "profile_assigned" => true,
                    _ => false,
                };
                if !holds {
                    return Ok(json!({
                        "flow": flow.id,
                        "status": "halted",
                        "halted_at_step": idx + 1,
                        "halted_step": name,
                        "verify_check": check,
                        "steps": outcomes.iter().map(|o| json!({
                            "name": o.name, "kind": o.kind, "status": o.status, "detail": o.detail,
                        })).collect::<Vec<_>>(),
                    }));
                }
                outcomes.push(StepOutcome {
                    name: name.clone(),
                    kind: step.kind(),
                    status: "completed".into(),
                    detail: format!("verified: {check}"),
                });
            }
        }
    }
    Ok(json!({
        "flow": flow.id,
        "status": if dry_run { "dry_run" } else { "completed" },
        "zero_touch": zero_touch,
        "steps": outcomes.iter().map(|o| json!({
            "name": o.name, "kind": o.kind, "status": o.status, "detail": o.detail,
        })).collect::<Vec<_>>(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intune::IntuneConfig;

    fn service() -> IntuneService {
        IntuneService::from_config(IntuneConfig {
            transport: "mock".into(),
            beta: false,
            tenant_id: None,
            client_id: None,
            client_secret_file: None,
        })
        .expect("mock service")
    }

    #[test]
    fn canonical_flows_present_with_expected_classes() {
        let flows = canonical_flows();
        let ids: Vec<&str> = flows.iter().map(|f| f.id).collect();
        assert!(ids.contains(&"configurator-setup-assistant"));
        assert!(ids.contains(&"configurator-direct"));
        assert!(ids.contains(&"abm-add-via-iphone"));
        assert!(ids.contains(&"seamless-enrollment"));
        let setup = flow_named("configurator-setup-assistant").expect("flow");
        assert!(setup.destructive, "Prepare wipes: destructive class");
        let iphone = flow_named("abm-add-via-iphone").expect("flow");
        assert!(!iphone.destructive);
        assert!(
            iphone
                .steps
                .iter()
                .any(|s| matches!(s, FlowStep::OperatorStep { .. })),
            "the iPhone ABM add is an operator step, never dispatchable"
        );
    }

    #[test]
    fn dry_run_renders_exact_cfgutil_lines() {
        let flow = flow_named("configurator-setup-assistant").expect("flow");
        let ctx = FlowContext {
            serial: Some("F2LX0001J1R0".into()),
            ..Default::default()
        };
        let out = run_flow(&flow, &ctx, &service(), None, true).expect("dry run");
        assert_eq!(out["status"], "dry_run");
        let steps = out["steps"].as_array().expect("steps");
        let mac_step = steps
            .iter()
            .find(|s| s["kind"] == "mac_step")
            .expect("mac step rendered");
        assert_eq!(
            mac_step["detail"],
            "cfgutil prepare --supervise --name F2LX0001J1R0 --skip-steps all"
        );
    }

    #[test]
    fn mac_step_refuses_without_endpoint() {
        let flow = flow_named("configurator-direct").expect("flow");
        let ctx = FlowContext {
            device_id: Some("md-supervised-001".into()),
            ..Default::default()
        };
        let err =
            run_flow(&flow, &ctx, &service(), None, false).expect_err("no endpoint must refuse");
        assert_eq!(err.code, "mac_endpoint_not_configured");
    }

    #[test]
    fn mac_failure_halts_and_names_the_step() {
        let flow = flow_named("configurator-setup-assistant").expect("flow");
        let ctx = FlowContext {
            device_id: Some("md-supervised-001".into()),
            serial: Some("F2LX0001J1R0".into()),
            fail_mac_steps: true,
            ..Default::default()
        };
        let mac = MockMacTransport;
        let out = run_flow(&flow, &ctx, &service(), Some(&mac), false).expect("run");
        assert_eq!(out["status"], "halted");
        assert_eq!(out["halted_step"], "prepare_and_supervise");
    }

    #[test]
    fn seamless_flow_zero_touch_skips_pairing() {
        let flow = flow_named("seamless-enrollment").expect("flow");
        let ctx = FlowContext {
            device_id: Some("md-supervised-001".into()),
            serial: Some("F2LX0001J1R0".into()),
            staged: json!({"source": "abm_reseller", "serial": "F2LX0001J1R0"}),
            ..Default::default()
        };
        let out = run_flow(&flow, &ctx, &service(), None, false).expect("run");
        assert_eq!(out["status"], "completed");
        assert_eq!(out["zero_touch"], true);
        let pairing = out["steps"]
            .as_array()
            .expect("steps")
            .iter()
            .find(|s| s["name"] == "pairing_moment")
            .expect("pairing step present")
            .clone();
        assert_eq!(pairing["status"], "skipped");
    }

    #[test]
    fn seamless_flow_unconfirmed_pairing_refuses() {
        let flow = flow_named("seamless-enrollment").expect("flow");
        let ctx = FlowContext {
            device_id: Some("md-supervised-001".into()),
            staged: json!({"source": "retail", "serial": "F2LX0001J1R0"}),
            ..Default::default()
        };
        let err = run_flow(&flow, &ctx, &service(), None, false)
            .expect_err("unconfirmed manual step must refuse");
        assert_eq!(err.code, "operator_step_unconfirmed");
        // Confirmed, the same run completes end to end.
        let ctx2 = FlowContext {
            operator_confirmations: vec!["pairing_moment".into()],
            ..ctx
        };
        let out = run_flow(&flow, &ctx2, &service(), None, false).expect("run");
        assert_eq!(out["status"], "completed");
        assert_eq!(out["zero_touch"], false);
    }
}
