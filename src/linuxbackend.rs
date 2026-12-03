//! The Linux package backends (DESIGN.md §3.1, §3.2) — the
//! T2 tranche. apt (Linux Mint) and pacman (Arch) behind the
//! §3 contract: `inventory` reads the device's package state,
//! `diff` produces the §4 plan, the backend itself is the
//! plan's `PlanExecutor`, and verification is `update`'s
//! re-read comparison fed by a fresh `inventory` — an update
//! is done when the re-read matches the plan, never because
//! an apply command exited 0.
//!
//! Every device command runs through the `CommandRunner`
//! seam: production runs the platform tools on the device
//! (agent-local, per §3.1 — Bacchetta never holds raw shell
//! on the fleet as its normal mode; the runner is the one
//! place that seam lives), and tests drive a scripted runner
//! whose package state the apply step mutates, so the full
//! protocol is exercised without a sacrificial machine.
//!
//! The platform honesty rules are enforced here, by name:
//!
//! - **pacman: full `-Syu` or nothing.** A plan that would
//!   upgrade or downgrade an installed package against a
//!   system that is not being fully upgraded is refused at
//!   diff time with `pacman_partial_upgrade_refused` — and
//!   again at apply time, so a hand-built plan cannot sneak
//!   past the diff. A full upgrade is declared by the
//!   desired state's `os_policy` being
//!   [`PACMAN_FULL_UPGRADE_POLICY`]; the executor then runs
//!   one `pacman -Syu` for the plan's upgrade changes.
//! - **apt rollback is a new plan** (§3.1): downgrade changes
//!   are expressed as `apt-get install name=<pinned>`, the
//!   same shape as any other exact-version change; nothing
//!   here pretends apt has transactions.
//! - Foreign/AUR packages on Arch are inventoried with
//!   source `manual` (visible, never managed, §3.2) unless an
//!   AUR helper is deliberately in scope — at T2, none is.

use crate::registry::{Backend, DesiredState, FleetError, InventorySnapshot, PackageEntry};
use crate::update::{ChangeKind, PlanExecutor, UpdatePlan, diff_snapshot_against_desired};

/// The desired-state `os_policy` value that declares a full
/// system upgrade for the pacman backend (DESIGN.md §3.2).
pub const PACMAN_FULL_UPGRADE_POLICY: &str = "full-upgrade";

/// One finished device command: what it printed and whether
/// it exited successfully. The exit status is evidence for
/// the apply record; it is never the verdict (§4 step 6).
#[derive(Clone, Debug)]
pub struct CommandOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub success: bool,
}

/// The seam between the backends and the device's tools.
pub trait CommandRunner {
    fn run(&mut self, program: &str, args: &[&str]) -> Result<CommandOutput, String>;
}

/// The production runner: the platform's own tools, spawned
/// directly (no shell), output captured.
pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn run(&mut self, program: &str, args: &[&str]) -> Result<CommandOutput, String> {
        let output = std::process::Command::new(program)
            .args(args)
            .output()
            .map_err(|e| format!("cannot run {program}: {e}"))?;
        Ok(CommandOutput {
            stdout: output.stdout,
            stderr: output.stderr,
            success: output.status.success(),
        })
    }
}

/// The §3 backend contract, Linux shape. `diff` defaults to
/// the protocol's pure snapshot-vs-desired diff; a backend
/// overrides it only to add its platform refusals (pacman).
/// Apply is the `PlanExecutor` trait from `update`, so a
/// backend value is passed straight to `update::apply_plan`.
pub trait PackageBackend: PlanExecutor {
    fn backend(&self) -> Backend;

    /// Read the device's current package state (DESIGN.md
    /// §3: `dpkg-query` on apt, `pacman -Q` on Arch).
    fn inventory(&mut self) -> Result<Vec<PackageEntry>, FleetError>;

    /// Dry-run diff of a fresh snapshot against the desired
    /// state (DESIGN.md §4 step 3).
    fn diff(
        &mut self,
        snapshot: &InventorySnapshot,
        desired: &DesiredState,
        plan_id: &str,
        now: u64,
    ) -> Result<UpdatePlan, FleetError> {
        let _ = self;
        Ok(diff_snapshot_against_desired(
            plan_id, snapshot, desired, now,
        ))
    }
}

fn run_ok<R: CommandRunner>(
    runner: &mut R,
    program: &str,
    args: &[&str],
) -> Result<CommandOutput, FleetError> {
    let output = runner
        .run(program, args)
        .map_err(|e| FleetError::new("backend_command_failed", e))?;
    if !output.success {
        return Err(FleetError::new(
            "backend_command_failed",
            format!(
                "{program} {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        ));
    }
    Ok(output)
}

/// Parse `dpkg-query -W` output in the backend's format
/// (`Package\tVersion\tArchitecture\tStatus-Abbrev` per
/// line). Only lines whose status abbrev marks the package
/// installed and ok (`ii`) are inventory; known-but-removed
/// and never-installed lines are not.
pub fn parse_dpkg_query(stdout: &[u8]) -> Vec<PackageEntry> {
    let text = String::from_utf8_lossy(stdout);
    let mut packages = Vec::new();
    for line in text.lines() {
        let mut fields = line.split('\t');
        let (Some(name), Some(version), Some(arch), Some(status)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if !status.starts_with("ii") {
            continue;
        }
        packages.push(PackageEntry {
            name: name.to_string(),
            version: version.to_string(),
            source: "apt".to_string(),
            architecture: Some(arch.to_string()),
        });
    }
    packages
}

/// Parse `pacman -Q` output (`name version` per line).
/// Names also present in the `pacman -Qm` (foreign) listing
/// are source `manual`; the rest are source `pacman`
/// (DESIGN.md §3.2). `pacman -Q` reports no architecture in
/// this form, so the field is honestly absent.
pub fn parse_pacman_query(stdout: &[u8], foreign: &[u8]) -> Vec<PackageEntry> {
    let foreign_text = String::from_utf8_lossy(foreign);
    let foreign_names: Vec<&str> = foreign_text
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    let text = String::from_utf8_lossy(stdout);
    let mut packages = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(name), Some(version)) = (parts.next(), parts.next()) else {
            continue;
        };
        packages.push(PackageEntry {
            name: name.to_string(),
            version: version.to_string(),
            source: if foreign_names.contains(&name) {
                "manual".to_string()
            } else {
                "pacman".to_string()
            },
            architecture: None,
        });
    }
    packages
}

/// The apt backend (DESIGN.md §3.1): Linux Mint.
pub struct AptBackend<R: CommandRunner> {
    runner: R,
}

impl<R: CommandRunner> AptBackend<R> {
    pub fn new(runner: R) -> AptBackend<R> {
        AptBackend { runner }
    }

    /// Whether `unattended-upgrades` is armed on the device
    /// (DESIGN.md §3.1): if it is, the machine changes
    /// underneath the registry's snapshots and desired state
    /// must account for it — so the backend reads and reports
    /// the state rather than discovering it by drift. `None`
    /// is "apt-config did not say", reported as unknown, not
    /// as off.
    pub fn unattended_upgrades_enabled(&mut self) -> Result<Option<bool>, FleetError> {
        let output = run_ok(&mut self.runner, "apt-config", &["dump"])?;
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with("APT::Periodic::Unattended-Upgrade") {
                return Ok(Some(line.contains("\"1\"")));
            }
        }
        Ok(None)
    }
}

impl<R: CommandRunner> PackageBackend for AptBackend<R> {
    fn backend(&self) -> Backend {
        Backend::Apt
    }

    fn inventory(&mut self) -> Result<Vec<PackageEntry>, FleetError> {
        let output = run_ok(
            &mut self.runner,
            "dpkg-query",
            &[
                "-W",
                "-f=${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\n",
            ],
        )?;
        Ok(parse_dpkg_query(&output.stdout))
    }
}

impl<R: CommandRunner> PlanExecutor for AptBackend<R> {
    fn apply(&mut self, plan: &UpdatePlan) -> Result<String, String> {
        let mut log = Vec::new();
        for change in &plan.changes {
            let target = match change.kind {
                ChangeKind::Install | ChangeKind::Upgrade | ChangeKind::Downgrade => {
                    match &change.to_version {
                        Some(version) => format!("{}={version}", change.name),
                        None => change.name.clone(),
                    }
                }
                ChangeKind::Remove => change.name.clone(),
            };
            let args: Vec<&str> = match change.kind {
                ChangeKind::Remove => vec!["remove", "-y", &target],
                _ => vec!["install", "-y", &target],
            };
            let output = self
                .runner
                .run("apt-get", &args)
                .map_err(|e| format!("apt-get for {}: {e}", change.name))?;
            if !output.success {
                return Err(format!(
                    "apt-get {} {} failed: {}",
                    args[0],
                    target,
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
            log.push(format!("apt-get {} {}: ok", args[0], target));
        }
        Ok(log.join("\n"))
    }
}

/// The pacman backend (DESIGN.md §3.2): Arch. Construct with
/// [`PacmanBackend::new`] for a targeted plan, or
/// [`PacmanBackend::full_upgrade`] when the desired state's
/// `os_policy` declares [`PACMAN_FULL_UPGRADE_POLICY`] — the
/// executor runs one `pacman -Syu` for the plan's upgrade
/// changes and refuses targeted upgrades outright.
pub struct PacmanBackend<R: CommandRunner> {
    runner: R,
    full_upgrade: bool,
}

impl<R: CommandRunner> PacmanBackend<R> {
    pub fn new(runner: R) -> PacmanBackend<R> {
        PacmanBackend {
            runner,
            full_upgrade: false,
        }
    }

    pub fn full_upgrade(runner: R) -> PacmanBackend<R> {
        PacmanBackend {
            runner,
            full_upgrade: true,
        }
    }

    fn plan_has_targeted_upgrade(plan: &UpdatePlan) -> bool {
        plan.changes
            .iter()
            .any(|c| matches!(c.kind, ChangeKind::Upgrade | ChangeKind::Downgrade))
    }
}

impl<R: CommandRunner> PackageBackend for PacmanBackend<R> {
    fn backend(&self) -> Backend {
        Backend::Pacman
    }

    fn inventory(&mut self) -> Result<Vec<PackageEntry>, FleetError> {
        let all = run_ok(&mut self.runner, "pacman", &["-Q"])?;
        let foreign = run_ok(&mut self.runner, "pacman", &["-Qm"])?;
        Ok(parse_pacman_query(&all.stdout, &foreign.stdout))
    }

    /// The pacman diff adds the platform refusal to the pure
    /// diff (DESIGN.md §3.2): a plan carrying an upgrade or
    /// downgrade of an installed package is a partial upgrade
    /// unless the desired state declares a full upgrade, and
    /// partial upgrades are refused here — at diff time, with
    /// a typed reason — not attempted.
    fn diff(
        &mut self,
        snapshot: &InventorySnapshot,
        desired: &DesiredState,
        plan_id: &str,
        now: u64,
    ) -> Result<UpdatePlan, FleetError> {
        let plan = diff_snapshot_against_desired(plan_id, snapshot, desired, now);
        let declared_full = desired.os_policy.as_deref() == Some(PACMAN_FULL_UPGRADE_POLICY);
        if Self::plan_has_targeted_upgrade(&plan) && !declared_full {
            let names: Vec<&str> = plan
                .changes
                .iter()
                .filter(|c| matches!(c.kind, ChangeKind::Upgrade | ChangeKind::Downgrade))
                .map(|c| c.name.as_str())
                .collect();
            return Err(FleetError::new(
                "pacman_partial_upgrade_refused",
                format!(
                    "plan would upgrade {} against an un-upgraded system; partial upgrades are unsupported on Arch — declare os_policy \"{PACMAN_FULL_UPGRADE_POLICY}\" for a full -Syu plan, or pin the packages as holds",
                    names.join(", ")
                ),
            ));
        }
        Ok(plan)
    }
}

impl<R: CommandRunner> PlanExecutor for PacmanBackend<R> {
    fn apply(&mut self, plan: &UpdatePlan) -> Result<String, String> {
        let mut log = Vec::new();
        if Self::plan_has_targeted_upgrade(plan) {
            if !self.full_upgrade {
                // Belt and braces behind the diff refusal: a
                // hand-built plan reaches the same wall here.
                return Err(format!(
                    "pacman_partial_upgrade_refused: plan {} carries targeted upgrades but this executor was not constructed for a full -Syu",
                    plan.plan_id
                ));
            }
            let output = self
                .runner
                .run("pacman", &["-Syu", "--noconfirm"])
                .map_err(|e| format!("pacman -Syu: {e}"))?;
            if !output.success {
                return Err(format!(
                    "pacman -Syu failed: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
            log.push("pacman -Syu --noconfirm: ok".to_string());
        }
        for change in &plan.changes {
            let args: Vec<&str> = match change.kind {
                ChangeKind::Install => vec!["-S", "--noconfirm", &change.name],
                ChangeKind::Remove => vec!["-R", "--noconfirm", &change.name],
                // Upgrade/downgrade changes were the -Syu
                // above; nothing per-package remains for them.
                ChangeKind::Upgrade | ChangeKind::Downgrade => continue,
            };
            let output = self
                .runner
                .run("pacman", &args)
                .map_err(|e| format!("pacman for {}: {e}", change.name))?;
            if !output.success {
                return Err(format!(
                    "pacman {} {} failed: {}",
                    args[0],
                    change.name,
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
            log.push(format!("pacman {} {}: ok", args[0], change.name));
        }
        Ok(log.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{Constraint, DesiredEntry, Scope, SnapshotTrigger};
    use std::collections::VecDeque;

    /// A runner that answers from a script of (program,
    /// output) pairs and records every invocation.
    struct ScriptedRunner {
        answers: VecDeque<(String, CommandOutput)>,
        invocations: Vec<(String, Vec<String>)>,
    }

    impl ScriptedRunner {
        fn new(answers: Vec<(&str, &str)>) -> ScriptedRunner {
            ScriptedRunner {
                answers: answers
                    .into_iter()
                    .map(|(program, stdout)| {
                        (
                            program.to_string(),
                            CommandOutput {
                                stdout: stdout.as_bytes().to_vec(),
                                stderr: Vec::new(),
                                success: true,
                            },
                        )
                    })
                    .collect(),
                invocations: Vec::new(),
            }
        }
    }

    impl CommandRunner for ScriptedRunner {
        fn run(&mut self, program: &str, args: &[&str]) -> Result<CommandOutput, String> {
            self.invocations.push((
                program.to_string(),
                args.iter().map(|a| a.to_string()).collect(),
            ));
            match self.answers.pop_front() {
                Some((want, output)) if want == program => Ok(output),
                Some((want, _)) => Err(format!("scripted {want}, called {program}")),
                None => Err(format!("no scripted answer for {program}")),
            }
        }
    }

    #[test]
    fn dpkg_parse_keeps_only_installed_ok_packages() {
        let out = b"curl\t8.5.0\tamd64\tii \noldpkg\t1.0\tamd64\trc \nghost\t2.0\tamd64\tun \n";
        let packages = parse_dpkg_query(out);
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "curl");
        assert_eq!(packages[0].version, "8.5.0");
        assert_eq!(packages[0].source, "apt");
        assert_eq!(packages[0].architecture.as_deref(), Some("amd64"));
    }

    #[test]
    fn pacman_parse_marks_foreign_packages_manual() {
        let all = b"ripgrep 14.1.1-1\nspotify 1.2.31-1\nlinux 6.12.1-1\n";
        let foreign = b"spotify 1.2.31-1\n";
        let packages = parse_pacman_query(all, foreign);
        assert_eq!(packages.len(), 3);
        assert_eq!(packages[0].source, "pacman");
        assert_eq!(packages[1].source, "manual");
        assert_eq!(packages[2].name, "linux");
    }

    fn plan(changes: Vec<crate::update::PlannedChange>) -> UpdatePlan {
        UpdatePlan {
            plan_id: "plan-0001".to_string(),
            device_id: "dev-0001".to_string(),
            backend: "apt".to_string(),
            desired_revision: 1,
            base_snapshot_id: "snap-0001".to_string(),
            changes,
            exclusions: Vec::new(),
            state: crate::update::PlanState::Approved,
            created_at: 100,
            decided_by: Some("operator".to_string()),
            decided_at: Some(101),
            verify: None,
        }
    }

    fn change(name: &str, kind: ChangeKind, to: Option<&str>) -> crate::update::PlannedChange {
        crate::update::PlannedChange {
            name: name.to_string(),
            kind,
            from_version: None,
            to_version: to.map(str::to_string),
            source: "apt".to_string(),
        }
    }

    #[test]
    fn apt_apply_maps_changes_to_apt_get_commands() {
        let mut backend = AptBackend::new(ScriptedRunner::new(vec![
            ("apt-get", ""),
            ("apt-get", ""),
            ("apt-get", ""),
        ]));
        let p = plan(vec![
            change("curl", ChangeKind::Upgrade, Some("8.0")),
            change("htop", ChangeKind::Install, None),
            change("oldtool", ChangeKind::Remove, None),
        ]);
        backend.apply(&p).expect("apply");
        let invocations = &backend.runner.invocations;
        assert_eq!(
            invocations,
            &vec![
                (
                    "apt-get".to_string(),
                    vec!["install".into(), "-y".into(), "curl=8.0".into()]
                ),
                (
                    "apt-get".to_string(),
                    vec!["install".into(), "-y".into(), "htop".into()]
                ),
                (
                    "apt-get".to_string(),
                    vec!["remove".into(), "-y".into(), "oldtool".into()]
                ),
            ]
        );
    }

    #[test]
    fn pacman_apply_refuses_targeted_upgrades_without_full_upgrade() {
        let mut backend = PacmanBackend::new(ScriptedRunner::new(vec![]));
        let p = plan(vec![change("ripgrep", ChangeKind::Upgrade, Some("15.0"))]);
        let err = backend.apply(&p).expect_err("targeted upgrade must refuse");
        assert!(err.contains("pacman_partial_upgrade_refused"), "{err}");
        // And the full-upgrade executor runs exactly one -Syu.
        let mut backend = PacmanBackend::full_upgrade(ScriptedRunner::new(vec![("pacman", "")]));
        backend.apply(&p).expect("full upgrade applies");
        assert_eq!(
            backend.runner.invocations,
            vec![(
                "pacman".to_string(),
                vec!["-Syu".into(), "--noconfirm".into()]
            )]
        );
    }

    #[test]
    fn apt_unattended_upgrades_state_is_read_not_assumed() {
        let mut backend = AptBackend::new(ScriptedRunner::new(vec![(
            "apt-config",
            "APT::Periodic::Unattended-Upgrade \"1\";\n",
        )]));
        assert_eq!(
            backend.unattended_upgrades_enabled().expect("read"),
            Some(true)
        );
        let mut backend = AptBackend::new(ScriptedRunner::new(vec![(
            "apt-config",
            "APT::Get \"1\";\n",
        )]));
        assert_eq!(backend.unattended_upgrades_enabled().expect("read"), None);
    }

    #[test]
    fn pacman_diff_refusal_names_the_partial_upgrade() {
        let snapshot = InventorySnapshot {
            snapshot_id: "snap-0001".to_string(),
            device_id: "dev-0001".to_string(),
            taken_at: 100,
            trigger: SnapshotTrigger::PreUpdate,
            packages: vec![PackageEntry {
                name: "ripgrep".to_string(),
                version: "14.0".to_string(),
                source: "pacman".to_string(),
                architecture: None,
            }],
            os_patch_level: None,
        };
        let mut desired = DesiredState {
            scope: Scope::Device("dev-0001".to_string()),
            backend: Backend::Pacman,
            entries: vec![DesiredEntry {
                name: "ripgrep".to_string(),
                constraint: Constraint::Exact("15.0".to_string()),
                source: None,
            }],
            os_policy: None,
            revision: 1,
            authored_by: "operator".to_string(),
            authored_at: 90,
        };
        let mut backend = PacmanBackend::new(ScriptedRunner::new(vec![]));
        let err = backend
            .diff(&snapshot, &desired, "plan-0001", 100)
            .expect_err("partial upgrade must refuse at diff");
        assert_eq!(err.code, "pacman_partial_upgrade_refused");
        desired.os_policy = Some(PACMAN_FULL_UPGRADE_POLICY.to_string());
        let plan = backend
            .diff(&snapshot, &desired, "plan-0001", 100)
            .expect("full-upgrade plan diffs");
        assert_eq!(plan.changes.len(), 1);
    }
}
