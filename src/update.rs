//! The update protocol, at T1 depth (DESIGN.md §4): the
//! plan artefact, its approval, and verification — the types
//! and the state machine, with no backend behind them yet.
//!
//! The protocol steps and where they live:
//!
//! 1. Desired state in — `registry::DesiredState`, authored
//!    as a versioned document.
//! 2. Pre-update snapshot — an `InventorySnapshot` with
//!    trigger `pre-update`, appended through the registry.
//! 3. Dry-run diff — `diff_snapshot_against_desired`, a pure
//!    function producing an `UpdatePlan`: the exact changes
//!    plus explicit exclusions (packages a backend could not
//!    manage are named, never silently skipped).
//! 4. Approval — `decide_plan`, the fleet-side gate: the
//!    device's capability advertisement is checked *first*
//!    (an operator cannot approve a device into a capability
//!    it does not declare), then the operator approval, with
//!    the same denial codes and verified-channel policy as
//!    `gate::decide`. At T1 every advertisement declared
//!    `can_apply: false`, so no plan could be approved —
//!    the machine was complete and honest about it; T2's
//!    Linux backends flipped the flag by implementing the
//!    step (the advertisement in `registry` is the switch).
//! 5. Apply — the `PlanExecutor` trait. T1 shipped no
//!    executor; T2's backends in `linuxbackend` implement it.
//! 6. Verify by re-read — `verify_against`: a fresh snapshot
//!    is compared against the plan. An update is done when
//!    the re-read matches, never because an apply exited 0.
//!    Mismatches are typed per DESIGN.md §4.
//! 7. Staged rollout — `Rollout`: canary tranche first, and
//!    a diverged verification *halts* the rollout; widening
//!    past a failure is a refusal, not a report.

use serde::{Deserialize, Serialize};

use crate::gate::{Approval, ApprovalPolicy, Decision};
use crate::registry::{
    CapabilityAdvertisement, Constraint, DesiredState, FleetError, InventorySnapshot,
};

/// The kind of one planned package change.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Install,
    Upgrade,
    Downgrade,
    Remove,
}

impl ChangeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ChangeKind::Install => "install",
            ChangeKind::Upgrade => "upgrade",
            ChangeKind::Downgrade => "downgrade",
            ChangeKind::Remove => "remove",
        }
    }
}

/// One planned change to one package.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PlannedChange {
    pub name: String,
    pub kind: ChangeKind,
    pub from_version: Option<String>,
    pub to_version: Option<String>,
    pub source: String,
}

/// A package the plan explicitly does not touch, with the
/// reason. Exclusions are part of the plan the operator
/// approves — never a silent skip (DESIGN.md §4 step 3).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PlanExclusion {
    pub name: String,
    pub code: String,
    pub reason: String,
}

/// Where a plan stands. Transitions happen only through this
/// module's functions; the state is stored with the plan so a
/// plan's history is inspectable after the fact.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanState {
    /// Diffed, awaiting an operator verdict.
    Proposed,
    /// `decide_plan` allowed; ready for an executor.
    Approved,
    /// Approval refused; terminal.
    Denied,
    /// An executor ran the plan.
    Applied,
    /// The executor reported failure; terminal at T1 depth
    /// (a retry is a new plan against a fresh snapshot).
    ApplyFailed,
    /// Post-update re-read matched the plan; terminal.
    Verified,
    /// Post-update re-read diverged from the plan; terminal,
    /// and it halts any rollout the plan belongs to.
    Diverged,
}

impl PlanState {
    pub fn as_str(&self) -> &'static str {
        match self {
            PlanState::Proposed => "proposed",
            PlanState::Approved => "approved",
            PlanState::Denied => "denied",
            PlanState::Applied => "applied",
            PlanState::ApplyFailed => "apply_failed",
            PlanState::Verified => "verified",
            PlanState::Diverged => "diverged",
        }
    }
}

/// The stored, named plan artefact (DESIGN.md §4 step 3).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct UpdatePlan {
    pub plan_id: String,
    pub device_id: String,
    pub backend: String,
    pub desired_revision: u64,
    /// The snapshot the diff was computed against. Diffs are
    /// never computed against stale inventory, and the plan
    /// names its basis.
    pub base_snapshot_id: String,
    pub changes: Vec<PlannedChange>,
    pub exclusions: Vec<PlanExclusion>,
    pub state: PlanState,
    pub created_at: u64,
    pub decided_by: Option<String>,
    pub decided_at: Option<u64>,
    pub verify: Option<VerifyReport>,
}

/// One way a post-update re-read can disagree with a plan
/// (DESIGN.md §4 step 6).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Mismatch {
    pub name: String,
    pub code: String,
    pub detail: String,
}

/// The verification outcome: the re-read snapshot's id, and
/// every mismatch found. `mismatches.is_empty()` is the only
/// path to `Verified`.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct VerifyReport {
    pub post_snapshot_id: String,
    pub mismatches: Vec<Mismatch>,
}

impl VerifyReport {
    pub fn is_clean(&self) -> bool {
        self.mismatches.is_empty()
    }
}

/// Compare two dotted version strings segment by segment.
/// Numeric segments compare numerically; anything else
/// compares lexically. This is skeleton-grade ordering for
/// the diff's `at-least` checks — the real backends (T2+)
/// defer to their platform tools' own version semantics.
pub fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let mut ai = a.split('.');
    let mut bi = b.split('.');
    loop {
        match (ai.next(), bi.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) => {
                let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
                    (Ok(xn), Ok(yn)) => xn.cmp(&yn),
                    _ => x.cmp(y),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

/// Step 3: diff a fresh snapshot against a desired-state
/// document. Pure. Packages present in the snapshot but
/// absent from the desired state are untouched — desired
/// state is a set of requirements, not a system closure
/// (the NixOS backend's closure semantics are T3's).
pub fn diff_snapshot_against_desired(
    plan_id: &str,
    snapshot: &InventorySnapshot,
    desired: &DesiredState,
    now: u64,
) -> UpdatePlan {
    let mut changes = Vec::new();
    let mut exclusions = Vec::new();
    for entry in &desired.entries {
        let installed = snapshot.packages.iter().find(|p| p.name == entry.name);
        // Source discipline: where the desired entry pins a
        // source, an installed package from a different source
        // is not manageable through it — an exclusion, named.
        if let (Some(want_source), Some(pkg)) = (&entry.source, installed)
            && pkg.source != *want_source
        {
            exclusions.push(PlanExclusion {
                name: entry.name.clone(),
                code: "source_mismatch_not_manageable".to_string(),
                reason: format!(
                    "{} is installed from source {} but the desired state pins {}; not manageable via this plan",
                    entry.name, pkg.source, want_source
                ),
            });
            continue;
        }
        let source = entry
            .source
            .clone()
            .or_else(|| installed.map(|p| p.source.clone()))
            .unwrap_or_else(|| "manual".to_string());
        match (&entry.constraint, installed) {
            (Constraint::Absent, Some(pkg)) => changes.push(PlannedChange {
                name: entry.name.clone(),
                kind: ChangeKind::Remove,
                from_version: Some(pkg.version.clone()),
                to_version: None,
                source,
            }),
            (Constraint::Absent, None) => {}
            (Constraint::Present, None) => changes.push(PlannedChange {
                name: entry.name.clone(),
                kind: ChangeKind::Install,
                from_version: None,
                to_version: None,
                source,
            }),
            (Constraint::Present, Some(_)) => {}
            (Constraint::Exact(want), None) => changes.push(PlannedChange {
                name: entry.name.clone(),
                kind: ChangeKind::Install,
                from_version: None,
                to_version: Some(want.clone()),
                source,
            }),
            (Constraint::Exact(want), Some(pkg)) => {
                if pkg.version != *want {
                    let kind = if compare_versions(want, &pkg.version) == std::cmp::Ordering::Less {
                        ChangeKind::Downgrade
                    } else {
                        ChangeKind::Upgrade
                    };
                    changes.push(PlannedChange {
                        name: entry.name.clone(),
                        kind,
                        from_version: Some(pkg.version.clone()),
                        to_version: Some(want.clone()),
                        source,
                    });
                }
            }
            (Constraint::AtLeast(want), None) => changes.push(PlannedChange {
                name: entry.name.clone(),
                kind: ChangeKind::Install,
                from_version: None,
                to_version: Some(want.clone()),
                source,
            }),
            (Constraint::AtLeast(want), Some(pkg)) => {
                if compare_versions(&pkg.version, want) == std::cmp::Ordering::Less {
                    changes.push(PlannedChange {
                        name: entry.name.clone(),
                        kind: ChangeKind::Upgrade,
                        from_version: Some(pkg.version.clone()),
                        to_version: Some(want.clone()),
                        source,
                    });
                }
            }
        }
    }
    UpdatePlan {
        plan_id: plan_id.to_string(),
        device_id: snapshot.device_id.clone(),
        backend: desired.backend.as_str().to_string(),
        desired_revision: desired.revision,
        base_snapshot_id: snapshot.snapshot_id.clone(),
        changes,
        exclusions,
        state: PlanState::Proposed,
        created_at: now,
        decided_by: None,
        decided_at: None,
        verify: None,
    }
}

/// Steps 2–3 as one server-side entry: propose a plan for an
/// enrolled, active device from a named fresh snapshot and
/// the current desired-state revision for its scope. The
/// refusals are the registry's boundary made executable: a
/// discovered-but-unenrolled device has no record and gets
/// `device_not_enrolled`; a suspended device gets
/// `device_not_active`. Discovery alone never reaches this
/// function with a device to act on (DESIGN.md §1.3).
pub fn propose_plan(
    registry: &mut crate::registry::Registry,
    device_id: &str,
    backend: crate::registry::Backend,
    snapshot_id: &str,
    now: u64,
) -> Result<UpdatePlan, FleetError> {
    let device = registry.device(device_id).ok_or_else(|| {
        FleetError::new(
            "device_not_enrolled",
            format!("no enrolled device {device_id}; discovery is not enrollment"),
        )
    })?;
    if device.status != crate::registry::DeviceStatus::Active {
        return Err(FleetError::new(
            "device_not_active",
            format!(
                "device {device_id} is {}; plans are proposed only for active devices",
                device.status.as_str()
            ),
        ));
    }
    let snapshot = registry
        .snapshot(snapshot_id)
        .ok_or_else(|| {
            FleetError::new(
                "snapshot_unknown",
                format!("no snapshot {snapshot_id} in the registry"),
            )
        })?
        .clone();
    if snapshot.device_id != device_id {
        return Err(FleetError::new(
            "snapshot_device_mismatch",
            format!(
                "snapshot {snapshot_id} belongs to {}, not {device_id}",
                snapshot.device_id
            ),
        ));
    }
    // Device scope overrides group scope (DESIGN.md §2.5).
    let desired = registry
        .desired_state(
            &crate::registry::Scope::Device(device_id.to_string()),
            backend,
        )
        .or_else(|| {
            let groups = registry
                .device(device_id)
                .map(|d| d.group_ids.clone())
                .unwrap_or_default();
            groups.iter().find_map(|g| {
                registry.desired_state(&crate::registry::Scope::Group(g.clone()), backend)
            })
        })
        .ok_or_else(|| {
            FleetError::new(
                "desired_state_missing",
                format!(
                    "no desired-state revision for device {device_id} on backend {}",
                    backend.as_str()
                ),
            )
        })?
        .clone();
    let plan_id = registry.mint_plan_id();
    let plan = diff_snapshot_against_desired(&plan_id, &snapshot, &desired, now);
    registry.add_plan(plan.clone());
    registry.persist()?;
    Ok(plan)
}

/// Step 4: the fleet-side approval gate. Same order and same
/// denial codes as `gate::decide`: capability first, then the
/// operator approval, with the verified-channel policy
/// honoured. The advertisement is the device's declared
/// reality (DESIGN.md §2.4) — checked before approval, so an
/// operator cannot approve a device into a capability it does
/// not have, and an agent cannot approve its own update: it
/// is not the operator, and under `RequireVerified` it cannot
/// produce a verified approval at all.
pub fn decide_plan(
    advertisement: &CapabilityAdvertisement,
    approval: Option<&Approval>,
    policy: ApprovalPolicy,
) -> Decision {
    if !advertisement.can_apply {
        return Decision::Deny {
            code: "capability_not_declared",
            reason: format!(
                "device {} does not declare the apply capability on any backend",
                advertisement.device_id
            ),
        };
    }
    match approval {
        None => Decision::Deny {
            code: "operator_approval_required",
            reason:
                "applying an update plan is a mutation; the call must carry operator_approval with a non-empty approved_by"
                    .to_string(),
        },
        Some(a) if policy == ApprovalPolicy::RequireVerified && !a.verified => Decision::Deny {
            code: "approval_not_verified",
            reason:
                "applying an update plan requires a channel-verified approval on this server"
                    .to_string(),
        },
        Some(_) => Decision::Allow,
    }
}

/// Record a verdict on a plan. Only a `Proposed` plan can be
/// decided; the verdict, its approver, and its time are part
/// of the plan artefact.
pub fn record_decision(
    plan: &mut UpdatePlan,
    verdict: &Decision,
    approval: Option<&Approval>,
    now: u64,
) -> Result<(), FleetError> {
    if plan.state != PlanState::Proposed {
        return Err(FleetError::new(
            "plan_not_proposed",
            format!(
                "plan {} is {}; only a proposed plan can be decided",
                plan.plan_id,
                plan.state.as_str()
            ),
        ));
    }
    match verdict {
        Decision::Allow => {
            plan.state = PlanState::Approved;
            plan.decided_by = approval.map(|a| a.approved_by.clone());
            plan.decided_at = Some(now);
        }
        Decision::Deny { .. } => {
            plan.state = PlanState::Denied;
            plan.decided_at = Some(now);
        }
    }
    Ok(())
}

/// A backend's apply step (DESIGN.md §3), the trait T2's
/// backends will implement. T1 ships no production executor.
pub trait PlanExecutor {
    /// Execute an approved plan; return the backend's output
    /// summary, or an error string. Verification is a
    /// separate step and never inferred from this result.
    fn apply(&mut self, plan: &UpdatePlan) -> Result<String, String>;
}

/// Step 5: run an executor against an approved plan. The
/// plan must be `Approved`; anything else is a refusal, so
/// an unapproved plan cannot reach a backend by any path
/// through this module.
pub fn apply_plan<E: PlanExecutor>(
    plan: &mut UpdatePlan,
    executor: &mut E,
) -> Result<String, FleetError> {
    if plan.state != PlanState::Approved {
        return Err(FleetError::new(
            "plan_not_approved",
            format!(
                "plan {} is {}; only an approved plan can be applied",
                plan.plan_id,
                plan.state.as_str()
            ),
        ));
    }
    match executor.apply(plan) {
        Ok(output) => {
            plan.state = PlanState::Applied;
            Ok(output)
        }
        Err(e) => {
            plan.state = PlanState::ApplyFailed;
            Err(FleetError::new(
                "apply_failed",
                format!("applying plan {} failed: {e}", plan.plan_id),
            ))
        }
    }
}

/// Step 6: verify by re-read. Compares the post-update
/// snapshot against the plan, and the pre-update snapshot
/// for drift: a package the plan did not name that changed
/// anyway is `unmanageable-drift` (something outside
/// Bacchetta changed the device — an OS auto-updater, a
/// user, a store). Sets the plan's terminal state.
pub fn verify_against(
    plan: &mut UpdatePlan,
    pre: &InventorySnapshot,
    post: &InventorySnapshot,
) -> Result<VerifyReport, FleetError> {
    if plan.state != PlanState::Applied {
        return Err(FleetError::new(
            "plan_not_applied",
            format!(
                "plan {} is {}; only an applied plan can be verified",
                plan.plan_id,
                plan.state.as_str()
            ),
        ));
    }
    let mut mismatches = Vec::new();
    for change in &plan.changes {
        let found = post.packages.iter().find(|p| p.name == change.name);
        match change.kind {
            ChangeKind::Install | ChangeKind::Upgrade | ChangeKind::Downgrade => {
                match (found, &change.to_version) {
                    (None, _) => mismatches.push(Mismatch {
                        name: change.name.clone(),
                        code: "missing".to_string(),
                        detail: format!(
                            "{} should be present after the apply but is absent from the re-read",
                            change.name
                        ),
                    }),
                    (Some(pkg), Some(want)) if pkg.version != *want => {
                        mismatches.push(Mismatch {
                            name: change.name.clone(),
                            code: "wrong_version".to_string(),
                            detail: format!(
                                "{} is at {} in the re-read; the plan required {want}",
                                change.name, pkg.version
                            ),
                        });
                    }
                    _ => {}
                }
            }
            ChangeKind::Remove => {
                if found.is_some() {
                    mismatches.push(Mismatch {
                        name: change.name.clone(),
                        code: "unexpected_present".to_string(),
                        detail: format!(
                            "{} should have been removed but is present in the re-read",
                            change.name
                        ),
                    });
                }
            }
        }
    }
    let planned: Vec<&str> = plan.changes.iter().map(|c| c.name.as_str()).collect();
    for pkg in &post.packages {
        if planned.contains(&pkg.name.as_str()) {
            continue;
        }
        match pre.packages.iter().find(|p| p.name == pkg.name) {
            Some(before) if before.version != pkg.version || before.source != pkg.source => {
                mismatches.push(Mismatch {
                    name: pkg.name.clone(),
                    code: "unmanageable_drift".to_string(),
                    detail: format!(
                        "{} changed from {} ({}) to {} ({}) outside the plan",
                        pkg.name, before.version, before.source, pkg.version, pkg.source
                    ),
                });
            }
            None => mismatches.push(Mismatch {
                name: pkg.name.clone(),
                code: "unmanageable_drift".to_string(),
                detail: format!(
                    "{} appeared at {} ({}) outside the plan",
                    pkg.name, pkg.version, pkg.source
                ),
            }),
            _ => {}
        }
    }
    let report = VerifyReport {
        post_snapshot_id: post.snapshot_id.clone(),
        mismatches,
    };
    plan.state = if report.is_clean() {
        PlanState::Verified
    } else {
        PlanState::Diverged
    };
    plan.verify = Some(report.clone());
    Ok(report)
}

/// A staged rollout (DESIGN.md §4 step 4): plans grouped
/// into tranches, canary first. The rollout advances one
/// tranche at a time and only over clean verifications.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Rollout {
    pub rollout_id: String,
    /// Plan ids, tranche by tranche.
    pub tranches: Vec<Vec<String>>,
    pub current_tranche: usize,
    pub state: RolloutState,
    pub halt_reason: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloutState {
    InProgress,
    Halted,
    Complete,
}

impl Rollout {
    pub fn new(rollout_id: &str, tranches: Vec<Vec<String>>) -> Rollout {
        Rollout {
            rollout_id: rollout_id.to_string(),
            tranches,
            current_tranche: 0,
            state: RolloutState::InProgress,
            halt_reason: None,
        }
    }

    /// Advance past the current tranche, given the plans'
    /// states. Every plan in the tranche must be `Verified`;
    /// a `Diverged` plan halts the rollout (the failure is
    /// the outcome, not a detail), and any other state means
    /// the tranche is not finished — both are refusals, with
    /// different codes.
    pub fn advance(&mut self, plan_states: &[(&str, PlanState)]) -> Result<(), FleetError> {
        if self.state != RolloutState::InProgress {
            return Err(FleetError::new(
                "rollout_not_in_progress",
                format!(
                    "rollout {} is {:?}; it cannot advance",
                    self.rollout_id, self.state
                ),
            ));
        }
        let tranche = &self.tranches[self.current_tranche];
        for plan_id in tranche {
            let state = plan_states
                .iter()
                .find(|(id, _)| id == plan_id)
                .map(|(_, s)| *s)
                .ok_or_else(|| {
                    FleetError::new(
                        "rollout_plan_state_missing",
                        format!("no state supplied for plan {plan_id}"),
                    )
                })?;
            if state == PlanState::Diverged {
                self.state = RolloutState::Halted;
                self.halt_reason = Some(format!(
                    "plan {plan_id} diverged on verification; rollout halted before widening"
                ));
                return Err(FleetError::new(
                    "rollout_halted_on_divergence",
                    self.halt_reason.clone().unwrap_or_default(),
                ));
            }
            if state != PlanState::Verified {
                return Err(FleetError::new(
                    "rollout_tranche_incomplete",
                    format!(
                        "plan {plan_id} is {}; every plan in a tranche must verify before the rollout widens",
                        state.as_str()
                    ),
                ));
            }
        }
        self.current_tranche += 1;
        if self.current_tranche >= self.tranches.len() {
            self.state = RolloutState::Complete;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{Backend, DesiredEntry, PackageEntry};

    fn pkg(name: &str, version: &str, source: &str) -> PackageEntry {
        PackageEntry {
            name: name.to_string(),
            version: version.to_string(),
            source: source.to_string(),
            architecture: None,
        }
    }

    fn snapshot(id: &str, packages: Vec<PackageEntry>) -> InventorySnapshot {
        InventorySnapshot {
            snapshot_id: id.to_string(),
            device_id: "dev-0001".to_string(),
            taken_at: 100,
            trigger: crate::registry::SnapshotTrigger::PreUpdate,
            packages,
            os_patch_level: None,
        }
    }

    fn desired(entries: Vec<DesiredEntry>) -> DesiredState {
        DesiredState {
            scope: crate::registry::Scope::Device("dev-0001".to_string()),
            backend: Backend::Pacman,
            entries,
            os_policy: None,
            revision: 3,
            authored_by: "operator".to_string(),
            authored_at: 90,
        }
    }

    #[test]
    fn version_ordering_is_segmentwise() {
        use std::cmp::Ordering::*;
        assert_eq!(compare_versions("1.2.3", "1.2.3"), Equal);
        assert_eq!(compare_versions("1.10", "1.9"), Greater);
        assert_eq!(compare_versions("2.0", "10.0"), Less);
        assert_eq!(compare_versions("1.2", "1.2.1"), Less);
    }

    #[test]
    fn diff_names_changes_and_exclusions() {
        let snap = snapshot(
            "snap-0001",
            vec![
                pkg("ripgrep", "14.0", "pacman"),
                pkg("spotify", "1.2", "manual"),
                pkg("oldtool", "0.9", "pacman"),
            ],
        );
        let want = desired(vec![
            DesiredEntry {
                name: "ripgrep".to_string(),
                constraint: Constraint::Exact("15.0".to_string()),
                source: None,
            },
            DesiredEntry {
                name: "spotify".to_string(),
                constraint: Constraint::Exact("1.3".to_string()),
                source: Some("pacman".to_string()),
            },
            DesiredEntry {
                name: "oldtool".to_string(),
                constraint: Constraint::Absent,
                source: None,
            },
            DesiredEntry {
                name: "fd".to_string(),
                constraint: Constraint::Present,
                source: None,
            },
        ]);
        let plan = diff_snapshot_against_desired("plan-0001", &snap, &want, 100);
        assert_eq!(plan.state, PlanState::Proposed);
        assert_eq!(plan.desired_revision, 3);
        // spotify: installed from `manual`, desired pins
        // pacman — excluded by name, not changed.
        assert_eq!(plan.exclusions.len(), 1);
        assert_eq!(plan.exclusions[0].code, "source_mismatch_not_manageable");
        let kinds: Vec<(&str, ChangeKind)> = plan
            .changes
            .iter()
            .map(|c| (c.name.as_str(), c.kind))
            .collect();
        assert_eq!(
            kinds,
            vec![
                ("ripgrep", ChangeKind::Upgrade),
                ("oldtool", ChangeKind::Remove),
                ("fd", ChangeKind::Install),
            ]
        );
    }

    #[test]
    fn decide_plan_checks_capability_before_approval() {
        let mut adv = advertisement_for_test(true);
        let approval = Approval {
            approved_by: "operator".to_string(),
            note: None,
            proof: None,
            verified: false,
        };
        assert!(decide_plan(&adv, Some(&approval), ApprovalPolicy::PresentedAccepted).is_allow());
        assert!(matches!(
            decide_plan(&adv, None, ApprovalPolicy::PresentedAccepted),
            Decision::Deny {
                code: "operator_approval_required",
                ..
            }
        ));
        assert!(matches!(
            decide_plan(&adv, Some(&approval), ApprovalPolicy::RequireVerified),
            Decision::Deny {
                code: "approval_not_verified",
                ..
            }
        ));
        adv.can_apply = false;
        // Even a verified approval cannot create the
        // capability — the structural denial comes first.
        let verified = Approval {
            verified: true,
            ..approval
        };
        assert!(matches!(
            decide_plan(&adv, Some(&verified), ApprovalPolicy::RequireVerified),
            Decision::Deny {
                code: "capability_not_declared",
                ..
            }
        ));
    }

    fn advertisement_for_test(can_apply: bool) -> CapabilityAdvertisement {
        CapabilityAdvertisement {
            device_id: "dev-0001".to_string(),
            backends: vec![Backend::Pacman],
            can_inventory: true,
            can_diff: true,
            can_apply,
            can_reboot: false,
            can_rollback: crate::registry::RollbackSupport::BestEffort,
            declared_at: 100,
            agent_version: "0.2.0".to_string(),
        }
    }

    struct StubExecutor {
        fail: bool,
    }

    impl PlanExecutor for StubExecutor {
        fn apply(&mut self, _plan: &UpdatePlan) -> Result<String, String> {
            if self.fail {
                Err("backend exploded".to_string())
            } else {
                Ok("applied".to_string())
            }
        }
    }

    fn approved_plan() -> UpdatePlan {
        let snap = snapshot("snap-0001", vec![pkg("ripgrep", "14.0", "pacman")]);
        let want = desired(vec![DesiredEntry {
            name: "ripgrep".to_string(),
            constraint: Constraint::Exact("15.0".to_string()),
            source: None,
        }]);
        let mut plan = diff_snapshot_against_desired("plan-0001", &snap, &want, 100);
        let approval = Approval {
            approved_by: "operator".to_string(),
            note: None,
            proof: None,
            verified: false,
        };
        let verdict = decide_plan(
            &advertisement_for_test(true),
            Some(&approval),
            ApprovalPolicy::PresentedAccepted,
        );
        record_decision(&mut plan, &verdict, Some(&approval), 101).expect("record");
        plan
    }

    #[test]
    fn apply_requires_approval_and_verify_catches_a_lying_re_read() {
        // The full machine: propose → approve → apply →
        // verify. The post-update snapshot *lies* (the apply
        // claimed success, the re-read shows the old version):
        // verification, not the exit path, carries the verdict.
        let mut plan = approved_plan();
        assert_eq!(plan.state, PlanState::Approved);
        let mut executor = StubExecutor { fail: false };
        apply_plan(&mut plan, &mut executor).expect("apply");
        assert_eq!(plan.state, PlanState::Applied);
        let pre = snapshot("snap-0001", vec![pkg("ripgrep", "14.0", "pacman")]);
        let lying_post = snapshot("snap-0002", vec![pkg("ripgrep", "14.0", "pacman")]);
        let report = verify_against(&mut plan, &pre, &lying_post).expect("verify");
        assert_eq!(plan.state, PlanState::Diverged);
        assert_eq!(report.mismatches.len(), 1);
        assert_eq!(report.mismatches[0].code, "wrong_version");
    }

    #[test]
    fn verify_passes_on_a_truthful_re_read_and_flags_drift() {
        let mut plan = approved_plan();
        let mut executor = StubExecutor { fail: false };
        apply_plan(&mut plan, &mut executor).expect("apply");
        let pre = snapshot(
            "snap-0001",
            vec![
                pkg("ripgrep", "14.0", "pacman"),
                pkg("tmux", "3.4", "pacman"),
            ],
        );
        let truthful_post = snapshot(
            "snap-0002",
            vec![
                pkg("ripgrep", "15.0", "pacman"),
                pkg("tmux", "3.4", "pacman"),
            ],
        );
        let report = verify_against(&mut plan, &pre, &truthful_post).expect("verify");
        assert!(report.is_clean());
        assert_eq!(plan.state, PlanState::Verified);

        // Drift: an unnamed package changed underneath the
        // plan — caught even though the planned change landed.
        let mut plan2 = approved_plan();
        let mut executor2 = StubExecutor { fail: false };
        apply_plan(&mut plan2, &mut executor2).expect("apply 2");
        let drifted_post = snapshot(
            "snap-0003",
            vec![
                pkg("ripgrep", "15.0", "pacman"),
                pkg("tmux", "3.5", "pacman"),
            ],
        );
        let report2 = verify_against(&mut plan2, &pre, &drifted_post).expect("verify 2");
        assert_eq!(plan2.state, PlanState::Diverged);
        assert_eq!(report2.mismatches[0].code, "unmanageable_drift");
    }

    #[test]
    fn unapproved_plan_cannot_be_applied() {
        let snap = snapshot("snap-0001", vec![pkg("ripgrep", "14.0", "pacman")]);
        let want = desired(vec![DesiredEntry {
            name: "ripgrep".to_string(),
            constraint: Constraint::Exact("15.0".to_string()),
            source: None,
        }]);
        let mut plan = diff_snapshot_against_desired("plan-0001", &snap, &want, 100);
        let mut executor = StubExecutor { fail: false };
        let err = apply_plan(&mut plan, &mut executor).expect_err("proposed plan must not apply");
        assert_eq!(err.code, "plan_not_approved");
        assert_eq!(plan.state, PlanState::Proposed);
    }

    #[test]
    fn rollout_halts_on_divergence_and_refuses_early_widening() {
        let mut rollout = Rollout::new(
            "rollout-0001",
            vec![vec!["plan-0001".to_string()], vec!["plan-0002".to_string()]],
        );
        // Tranche not finished: widening refuses.
        let err = rollout
            .advance(&[("plan-0001", PlanState::Applied)])
            .expect_err("incomplete tranche must refuse");
        assert_eq!(err.code, "rollout_tranche_incomplete");
        assert_eq!(rollout.state, RolloutState::InProgress);
        // Canary diverged: the rollout halts, permanently.
        let err = rollout
            .advance(&[("plan-0001", PlanState::Diverged)])
            .expect_err("diverged canary must halt");
        assert_eq!(err.code, "rollout_halted_on_divergence");
        assert_eq!(rollout.state, RolloutState::Halted);
        assert!(rollout.halt_reason.is_some());
        // And a clean run completes.
        let mut clean = Rollout::new(
            "rollout-0002",
            vec![vec!["plan-0001".to_string()], vec!["plan-0002".to_string()]],
        );
        clean
            .advance(&[("plan-0001", PlanState::Verified)])
            .expect("canary verified");
        clean
            .advance(&[("plan-0002", PlanState::Verified)])
            .expect("second tranche verified");
        assert_eq!(clean.state, RolloutState::Complete);
    }
}
