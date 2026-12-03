//! The T1 gate battery: the fleet design's identity tranche,
//! exercised end-to-end against the real CA, the real
//! registry, and the real gate — with planted attacks as the
//! positive controls (verifier clause: a clean result without
//! its control in the same session is unverified).
//!
//! Gates, per DESIGN.md §7 (T1) and the tranche commission:
//! - an unenrolled agent is refused (unknown fingerprint,
//!   unknown token, and no plan for a merely-discovered peer);
//! - a revoked cert is refused at authentication;
//! - a compromised agent — valid cert, lying inventory —
//!   cannot mint identity (no token minting, no token reuse,
//!   no second enrollment) and cannot approve its own update
//!   (unverified self-approval refused; a lying post-update
//!   re-read is caught by verification, not by exit code);
//! - twin enrollment runs produce identical registry state
//!   modulo the certificate material itself;
//! - a reimage under the same certificate is the same
//!   device_id, with the discontinuity on the record.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use bacchetta::enroll::{EnrollmentAuthority, SelfReport};
use bacchetta::gate::{Approval, ApprovalPolicy};
use bacchetta::registry::{
    Backend, Constraint, DesiredEntry, DesiredState, DeviceStatus, FleetOs, PackageEntry,
    Provenance, Scope, SnapshotTrigger,
};
use bacchetta::scep::LocalCa;
use bacchetta::update::{
    PlanExecutor, PlanState, UpdatePlan, apply_plan, decide_plan, propose_plan, record_decision,
    verify_against,
};

const NOW: u64 = 1_800_000_000;

fn temp_home(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("bacchetta-fleet-gate-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir home");
    dir
}

fn authority(home: &Path) -> EnrollmentAuthority {
    LocalCa::new(home).init().expect("ca init");
    EnrollmentAuthority::open(home).expect("open authority")
}

fn openssl(args: &[&str], stdin: Option<&[u8]>) -> Vec<u8> {
    let mut cmd = Command::new("openssl");
    cmd.args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("openssl spawns");
    if let Some(input) = stdin {
        use std::io::Write;
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(input)
            .expect("write stdin");
    }
    let out = child.wait_with_output().expect("openssl finishes");
    assert!(
        out.status.success(),
        "openssl {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn make_csr(dir: &Path, name: &str) -> Vec<u8> {
    let key = dir.join(format!("{name}.key"));
    let csr = dir.join(format!("{name}.csr"));
    openssl(
        &[
            "req",
            "-newkey",
            "rsa:2048",
            "-keyout",
            key.to_str().expect("key path"),
            "-out",
            csr.to_str().expect("csr path"),
            "-nodes",
            "-subj",
            "/CN=Bacchetta Fleet Device",
        ],
        None,
    );
    std::fs::read(&csr).expect("csr readable")
}

fn operator() -> Approval {
    Approval {
        approved_by: "operator".to_string(),
        note: None,
        proof: None,
        verified: false,
    }
}

fn verified_operator() -> Approval {
    Approval {
        verified: true,
        ..operator()
    }
}

fn pkg(name: &str, version: &str, source: &str) -> PackageEntry {
    PackageEntry {
        name: name.to_string(),
        version: version.to_string(),
        source: source.to_string(),
        architecture: None,
    }
}

fn report(os: FleetOs, packages: Vec<PackageEntry>) -> SelfReport {
    SelfReport {
        os,
        agent_version: "0.2.0".to_string(),
        hardware_uuid: Some("uuid-1".to_string()),
        serial_numbers: vec!["SN-1".to_string()],
        hostname: Some("fleet-box".to_string()),
        os_name: Some("Arch Linux".to_string()),
        os_version: Some("rolling".to_string()),
        os_build: None,
        arch: Some("x86_64".to_string()),
        tailnet_node_id: Some("node-1".to_string()),
        wireguard_pubkey: Some("wg-key-1".to_string()),
        tailnet_ip: Some("100.64.0.1".to_string()),
        packages,
        os_patch_level: None,
    }
}

fn enroll_one(
    auth: &mut EnrollmentAuthority,
    dir: &Path,
    name: &str,
    os: FleetOs,
) -> (String, String) {
    let token = auth
        .mint_token(
            Some(&verified_operator()),
            ApprovalPolicy::RequireVerified,
            Some(os),
            Provenance::PhysicalTouch,
            900,
            NOW,
        )
        .expect("mint token");
    let csr = make_csr(dir, name);
    let enrolled = auth
        .enroll(
            &token,
            &csr,
            &report(os, vec![pkg("ripgrep", "14.0", "pacman")]),
            NOW,
        )
        .expect("enroll");
    (enrolled.device_id, enrolled.cert_fingerprint)
}

#[test]
fn unenrolled_agents_and_tokens_are_refused() {
    let home = temp_home("unenrolled");
    let mut auth = authority(&home);

    // A fingerprint nobody enrolled resolves to nothing.
    let err = auth
        .authenticate("deadbeef", NOW)
        .expect_err("unknown fingerprint must refuse");
    assert_eq!(err.code, "identity_unknown");

    // A fabricated token enrolls nothing.
    let csr = make_csr(&home, "rogue");
    let err = auth
        .enroll(
            "forged-token-value",
            &csr,
            &report(FleetOs::Arch, vec![]),
            NOW,
        )
        .expect_err("forged token must refuse");
    assert_eq!(err.code, "enrollment_token_unknown");
    assert_eq!(auth.registry().devices().len(), 0);

    // An expired token enrolls nothing.
    let token = auth
        .mint_token(
            Some(&verified_operator()),
            ApprovalPolicy::RequireVerified,
            Some(FleetOs::Arch),
            Provenance::PhysicalTouch,
            10,
            NOW,
        )
        .expect("mint");
    let err = auth
        .enroll(&token, &csr, &report(FleetOs::Arch, vec![]), NOW + 11)
        .expect_err("expired token must refuse");
    assert_eq!(err.code, "enrollment_token_expired");
    std::fs::remove_dir_all(&home).ok();
}

#[test]
fn revoked_cert_is_refused_at_authentication() {
    let home = temp_home("revoked");
    let mut auth = authority(&home);
    let (device_id, fingerprint) = enroll_one(&mut auth, &home, "dev", FleetOs::Arch);
    assert_eq!(
        auth.authenticate(&fingerprint, NOW).expect("auth before"),
        device_id
    );

    // Revocation without an operator approval is refused and
    // changes nothing.
    let err = auth
        .revoke(&device_id, None, ApprovalPolicy::PresentedAccepted, NOW)
        .expect_err("unapproved revocation must refuse");
    assert_eq!(err.code, "operator_approval_required");
    assert_eq!(
        auth.registry().device(&device_id).map(|d| d.status),
        Some(DeviceStatus::Active)
    );

    // With approval: suspended, and the cert is refused from
    // this moment — including as a rotation presenter.
    auth.revoke(
        &device_id,
        Some(&verified_operator()),
        ApprovalPolicy::RequireVerified,
        NOW + 1,
    )
    .expect("revoke");
    let err = auth
        .authenticate(&fingerprint, NOW + 2)
        .expect_err("revoked cert must refuse");
    assert_eq!(err.code, "device_suspended");
    let csr = make_csr(&home, "dev2");
    let err = auth
        .rotate(&fingerprint, &csr, NOW + 3)
        .expect_err("revoked cert must not rotate");
    assert_eq!(err.code, "device_suspended");
    std::fs::remove_dir_all(&home).ok();
}

#[test]
fn compromised_agent_cannot_mint_identity_or_approve_itself() {
    let home = temp_home("compromised");
    let mut auth = authority(&home);
    let (device_id, fingerprint) = enroll_one(&mut auth, &home, "dev", FleetOs::Arch);
    let (_other_id, other_fingerprint) = enroll_one(&mut auth, &home, "other", FleetOs::LinuxMint);

    // (a) Minting is an operator act: the agent, presenting
    // no approval, is refused; presenting an unverified one
    // on a verified-channel server is refused by name.
    let err = auth
        .mint_token(
            None,
            ApprovalPolicy::PresentedAccepted,
            None,
            Provenance::PhysicalTouch,
            900,
            NOW,
        )
        .expect_err("agent must not mint tokens");
    assert_eq!(err.code, "operator_approval_required");
    let err = auth
        .mint_token(
            Some(&operator()),
            ApprovalPolicy::RequireVerified,
            None,
            Provenance::PhysicalTouch,
            900,
            NOW,
        )
        .expect_err("unverified approval must not mint tokens");
    assert_eq!(err.code, "approval_not_verified");

    // (b) Token reuse: a consumed token enrolls no second
    // identity.
    let token = auth
        .mint_token(
            Some(&verified_operator()),
            ApprovalPolicy::RequireVerified,
            Some(FleetOs::Arch),
            Provenance::PhysicalTouch,
            900,
            NOW,
        )
        .expect("mint");
    let csr = make_csr(&home, "third");
    auth.enroll(&token, &csr, &report(FleetOs::Arch, vec![]), NOW)
        .expect("first use enrolls");
    let err = auth
        .enroll(&token, &csr, &report(FleetOs::Arch, vec![]), NOW)
        .expect_err("second use must refuse");
    assert_eq!(err.code, "enrollment_token_reused");

    // (c) The agent's fingerprint names exactly its own
    // device: it cannot speak for the other device, and
    // rotating its own cert leaves the other untouched.
    assert_eq!(
        auth.authenticate(&fingerprint, NOW).expect("auth"),
        device_id
    );
    let csr2 = make_csr(&home, "dev-rot");
    auth.rotate(&fingerprint, &csr2, NOW + 1).expect("rotate");
    let err = auth
        .authenticate(&fingerprint, NOW + 2)
        .expect_err("superseded cert must refuse");
    assert_eq!(err.code, "certificate_superseded");
    assert_eq!(
        auth.authenticate(&other_fingerprint, NOW + 2)
            .expect("other auth"),
        _other_id
    );

    // (d) Self-approval of an update: even with an
    // apply-capable advertisement (as a future backend would
    // declare), the device's own presented approval is not
    // the operator's verified approval.
    let mut adv = auth
        .registry()
        .advertisement(&device_id)
        .expect("advertisement")
        .clone();
    adv.can_diff = true;
    adv.can_apply = true;
    let self_approval = Approval {
        approved_by: device_id.clone(),
        note: Some("trust me".to_string()),
        proof: None,
        verified: false,
    };
    let verdict = decide_plan(&adv, Some(&self_approval), ApprovalPolicy::RequireVerified);
    assert!(matches!(
        verdict,
        bacchetta::gate::Decision::Deny {
            code: "approval_not_verified",
            ..
        }
    ));
    std::fs::remove_dir_all(&home).ok();
}

#[test]
fn lying_inventory_is_caught_by_verification_not_exit_code() {
    let home = temp_home("lying");
    let mut auth = authority(&home);
    let (device_id, fingerprint) = enroll_one(&mut auth, &home, "dev", FleetOs::Arch);

    // Desired state: ripgrep must be exactly 15.0.
    auth.registry_mut()
        .author_desired_state(DesiredState {
            scope: Scope::Device(device_id.clone()),
            backend: Backend::Pacman,
            entries: vec![DesiredEntry {
                name: "ripgrep".to_string(),
                constraint: Constraint::Exact("15.0".to_string()),
                source: None,
            }],
            os_policy: None,
            revision: 1,
            authored_by: "operator".to_string(),
            authored_at: NOW,
        })
        .expect("author desired state");

    // Declare (as a T2 backend would) that this device can
    // diff and apply, then run the whole protocol.
    let mut adv = auth
        .registry()
        .advertisement(&device_id)
        .expect("advertisement")
        .clone();
    adv.can_diff = true;
    adv.can_apply = true;
    auth.registry_mut().set_advertisement(adv.clone());

    let pre = auth
        .record_self_report(
            &fingerprint,
            &report(FleetOs::Arch, vec![pkg("ripgrep", "14.0", "pacman")]),
            SnapshotTrigger::PreUpdate,
            NOW + 1,
        )
        .expect("pre-update report");
    assert_eq!(pre, device_id);
    let pre_snapshot = {
        let snaps = auth.registry().snapshots_for(&device_id);
        (*snaps.last().expect("pre snapshot")).clone()
    };
    let mut plan = propose_plan(
        auth.registry_mut(),
        &device_id,
        Backend::Pacman,
        &pre_snapshot.snapshot_id,
        NOW + 2,
    )
    .expect("propose");
    assert_eq!(plan.changes.len(), 1);

    let verdict = decide_plan(
        &adv,
        Some(&verified_operator()),
        ApprovalPolicy::RequireVerified,
    );
    record_decision(&mut plan, &verdict, Some(&verified_operator()), NOW + 3).expect("decide");
    assert_eq!(plan.state, PlanState::Approved);

    struct CheerfulExecutor;
    impl PlanExecutor for CheerfulExecutor {
        fn apply(&mut self, _plan: &UpdatePlan) -> Result<String, String> {
            // The backend claims success. It is lying: nothing
            // on the device changed.
            Ok("all packages updated (exit 0)".to_string())
        }
    }
    let mut executor = CheerfulExecutor;
    apply_plan(&mut plan, &mut executor).expect("apply claims success");

    // The agent's post-update report repeats the lie in
    // inventory form: still 14.0. Verification by re-read —
    // not the exit code — carries the verdict.
    auth.record_self_report(
        &fingerprint,
        &report(FleetOs::Arch, vec![pkg("ripgrep", "14.0", "pacman")]),
        SnapshotTrigger::PostUpdate,
        NOW + 4,
    )
    .expect("post-update report");
    let post_snapshot = {
        let snaps = auth.registry().snapshots_for(&device_id);
        (*snaps.last().expect("post snapshot")).clone()
    };
    let report_out = verify_against(&mut plan, &pre_snapshot, &post_snapshot).expect("verify");
    assert_eq!(plan.state, PlanState::Diverged);
    assert_eq!(report_out.mismatches.len(), 1);
    assert_eq!(report_out.mismatches[0].code, "wrong_version");
    std::fs::remove_dir_all(&home).ok();
}

#[test]
fn discovered_but_unenrolled_is_a_finding_never_a_client() {
    let home = temp_home("discovery");
    let mut auth = authority(&home);
    let (device_id, _fp) = enroll_one(&mut auth, &home, "dev", FleetOs::Arch);

    let known = bacchetta::registry::DiscoveredPeer {
        tailnet_node_id: Some("node-1".to_string()),
        wireguard_pubkey: Some("wg-key-1".to_string()),
        tailnet_ip: None,
        hostname: None,
    };
    let rogue = bacchetta::registry::DiscoveredPeer {
        tailnet_node_id: Some("node-9".to_string()),
        wireguard_pubkey: Some("wg-key-9".to_string()),
        tailnet_ip: None,
        hostname: Some("definitely-not-a-printer".to_string()),
    };
    let outcome = auth.registry().reconcile(&[known, rogue]);
    assert_eq!(outcome.corroborated.len(), 1);
    assert_eq!(outcome.corroborated[0].device_id, device_id);
    assert_eq!(outcome.unknown.len(), 1);

    // The unknown peer has no device record, and the update
    // protocol refuses to propose anything for it by name.
    let err = propose_plan(
        auth.registry_mut(),
        "dev-9999",
        Backend::Pacman,
        "snap-0001",
        NOW,
    )
    .expect_err("unenrolled device must refuse a plan");
    assert_eq!(err.code, "device_not_enrolled");
    std::fs::remove_dir_all(&home).ok();
}

#[test]
fn reimage_under_the_same_cert_is_the_same_device() {
    let home = temp_home("reimage");
    let mut auth = authority(&home);
    let (device_id, fingerprint) = enroll_one(&mut auth, &home, "dev", FleetOs::Arch);

    // The machine is reimaged; the certificate survives (or
    // is re-issued under operator approval — here it simply
    // survives). The self-report changes wholesale: new
    // hostname, new package set. Identity continues.
    let mut after = report(FleetOs::Arch, vec![pkg("fd", "10.0", "pacman")]);
    after.hostname = Some("fleet-box-reimaged".to_string());
    let resolved = auth
        .record_self_report(&fingerprint, &after, SnapshotTrigger::OnDemand, NOW + 10)
        .expect("reimage report");
    assert_eq!(resolved, device_id);
    assert_eq!(auth.registry().evidence_for(&device_id).len(), 2);
    let snapshots = auth.registry().snapshots_for(&device_id);
    assert_eq!(snapshots.len(), 2);
    assert_eq!(snapshots[1].packages[0].name, "fd");
    std::fs::remove_dir_all(&home).ok();
}

/// The full T1 scenario, run twice by the twin-run gate.
/// Every timestamp is a parameter, every ID is
/// counter-minted, so the two runs must agree on everything
/// except certificate material and token secrets — which the
/// deterministic projection strips.
fn run_scenario(tag: &str) -> serde_json::Value {
    let home = temp_home(tag);
    let mut auth = authority(&home);
    let (device_a, fp_a) = enroll_one(&mut auth, &home, "a", FleetOs::Arch);
    let (device_b, _fp_b) = enroll_one(&mut auth, &home, "b", FleetOs::LinuxMint);

    // Reimage A, rotate A, author desired state for A,
    // propose a plan, revoke B.
    let mut after = report(FleetOs::Arch, vec![pkg("ripgrep", "14.1", "pacman")]);
    after.hostname = Some("a-reimaged".to_string());
    auth.record_self_report(&fp_a, &after, SnapshotTrigger::OnDemand, NOW + 10)
        .expect("reimage");
    let csr = make_csr(&home, "a-rot");
    auth.rotate(&fp_a, &csr, NOW + 20).expect("rotate");
    auth.registry_mut()
        .author_desired_state(DesiredState {
            scope: Scope::Device(device_a.clone()),
            backend: Backend::Pacman,
            entries: vec![DesiredEntry {
                name: "ripgrep".to_string(),
                constraint: Constraint::AtLeast("15.0".to_string()),
                source: None,
            }],
            os_policy: None,
            revision: 1,
            authored_by: "operator".to_string(),
            authored_at: NOW + 30,
        })
        .expect("desired");
    let snapshot_id = auth
        .registry()
        .snapshots_for(&device_a)
        .last()
        .expect("snapshot")
        .snapshot_id
        .clone();
    propose_plan(
        auth.registry_mut(),
        &device_a,
        Backend::Pacman,
        &snapshot_id,
        NOW + 40,
    )
    .expect("propose");
    auth.revoke(
        &device_b,
        Some(&verified_operator()),
        ApprovalPolicy::RequireVerified,
        NOW + 50,
    )
    .expect("revoke b");

    let projection = auth.registry().deterministic_projection();
    std::fs::remove_dir_all(&home).ok();
    projection
}

#[test]
fn twin_enrollment_runs_produce_identical_registry_state() {
    let first = run_scenario("twin-1");
    let second = run_scenario("twin-2");
    assert_eq!(
        first, second,
        "two runs of the same enrollment scenario must produce identical registry state modulo certificate material"
    );
    // And the projection is not vacuous: it carries the two
    // devices, the rotation history, the plan, and B's
    // suspension.
    let devices = first["devices"].as_array().expect("devices array");
    assert_eq!(devices.len(), 2);
    assert_eq!(
        devices[0]["cert_history"].as_array().map(|h| h.len()),
        Some(1)
    );
    assert_eq!(devices[1]["status"], "suspended");
    assert_eq!(first["plans"].as_array().map(|p| p.len()), Some(1));
}
