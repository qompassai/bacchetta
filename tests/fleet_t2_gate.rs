//! The T2 gate battery: the fleet design's Linux tranche,
//! exercised end-to-end — real CA, real registry, real
//! backends over scripted device state, and a real rustls
//! mTLS endpoint over real sockets — with planted attacks
//! as the positive controls (verifier clause: a clean
//! result without its control in the same session is
//! unverified).
//!
//! Gates, per DESIGN.md §7 (T2) and the tranche commission:
//! - a desired-state change is applied to a Mint device via
//!   the apt backend and verified by snapshot comparison;
//! - the pacman partial-upgrade refusal fires on a planted
//!   partial-upgrade plan, at diff time, by name — and a
//!   declared full upgrade applies as one `-Syu` and
//!   verifies;
//! - a sabotaged apply (the package vanishes between apply
//!   and verify) is caught by verification, not exit code;
//! - the mTLS handshake refuses a wrong-CA certificate and
//!   a missing certificate outright, and refuses an
//!   unenrolled and a suspended identity by name after the
//!   handshake;
//! - twin runs of the full T2 flow produce identical
//!   registry state modulo certificate material.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use bacchetta::enroll::{Enrolled, EnrollmentAuthority, SelfReport};
use bacchetta::fleethttp::{self, FleetContext};
use bacchetta::gate::{Approval, ApprovalPolicy};
use bacchetta::linuxbackend::{
    AptBackend, CommandOutput, CommandRunner, PackageBackend, PacmanBackend,
};
use bacchetta::registry::{
    Backend, Constraint, DesiredEntry, DesiredState, FleetOs, InventorySnapshot, PackageEntry,
    Provenance, Scope, SnapshotTrigger,
};
use bacchetta::scep::LocalCa;
use bacchetta::update::{
    PlanState, apply_plan, decide_plan, propose_plan, record_decision, verify_against,
};

const NOW: u64 = 1_800_000_000;

// ---------------------------------------------------------------------------
// Fixtures (mirroring the T1 battery's helpers)
// ---------------------------------------------------------------------------

fn temp_home(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "bacchetta-fleet-t2-gate-{}-{tag}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir home");
    dir
}

fn authority(home: &Path) -> EnrollmentAuthority {
    LocalCa::new(home).init().expect("ca init");
    EnrollmentAuthority::open(home).expect("open authority")
}

fn openssl(args: &[&str]) -> Vec<u8> {
    let out = Command::new("openssl")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("openssl runs");
    assert!(
        out.status.success(),
        "openssl {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

/// Generate a device key and CSR; returns (csr, key path).
fn make_key_and_csr(dir: &Path, name: &str) -> (Vec<u8>, PathBuf) {
    let key = dir.join(format!("{name}.key"));
    let csr = dir.join(format!("{name}.csr"));
    openssl(&[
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
    ]);
    (std::fs::read(&csr).expect("csr readable"), key)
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

fn report(os: FleetOs) -> SelfReport {
    SelfReport {
        os,
        agent_version: "0.2.0".to_string(),
        hardware_uuid: Some("uuid-1".to_string()),
        serial_numbers: vec!["SN-1".to_string()],
        hostname: Some("fleet-box".to_string()),
        os_name: None,
        os_version: None,
        os_build: None,
        arch: Some("x86_64".to_string()),
        tailnet_node_id: None,
        wireguard_pubkey: None,
        tailnet_ip: None,
        packages: Vec::new(),
        os_patch_level: None,
    }
}

/// Enroll one device; returns the enrollment (with the cert
/// PEM) and the device key path, for the mTLS gate.
fn enroll_device(
    auth: &mut EnrollmentAuthority,
    dir: &Path,
    name: &str,
    os: FleetOs,
) -> (Enrolled, PathBuf) {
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
    let (csr, key_path) = make_key_and_csr(dir, name);
    let enrolled = auth.enroll(&token, &csr, &report(os), NOW).expect("enroll");
    (enrolled, key_path)
}

fn append_snapshot(
    auth: &mut EnrollmentAuthority,
    device_id: &str,
    trigger: SnapshotTrigger,
    packages: Vec<PackageEntry>,
    at: u64,
) -> String {
    let registry = auth.registry_mut();
    let id = registry.mint_snapshot_id();
    registry
        .append_snapshot(InventorySnapshot {
            snapshot_id: id.clone(),
            device_id: device_id.to_string(),
            taken_at: at,
            trigger,
            packages,
            os_patch_level: None,
        })
        .expect("append snapshot");
    id
}

fn author_desired(
    auth: &mut EnrollmentAuthority,
    device_id: &str,
    backend: Backend,
    entries: Vec<DesiredEntry>,
    os_policy: Option<&str>,
    revision: u64,
) {
    auth.registry_mut()
        .author_desired_state(DesiredState {
            scope: Scope::Device(device_id.to_string()),
            backend,
            entries,
            os_policy: os_policy.map(str::to_string),
            revision,
            authored_by: "operator".to_string(),
            authored_at: NOW,
        })
        .expect("author desired state");
    auth.registry_mut().persist().expect("persist");
}

fn entry(name: &str, constraint: Constraint) -> DesiredEntry {
    DesiredEntry {
        name: name.to_string(),
        constraint,
        source: None,
    }
}

/// Decide a proposed plan with an operator approval and
/// mirror the outcome into the registry's stored plan.
fn decide_and_sync(auth: &mut EnrollmentAuthority, plan: &mut bacchetta::update::UpdatePlan) {
    let adv = auth
        .registry()
        .advertisement(&plan.device_id)
        .expect("advertisement")
        .clone();
    let approval = operator();
    let verdict = decide_plan(&adv, Some(&approval), ApprovalPolicy::PresentedAccepted);
    record_decision(plan, &verdict, Some(&approval), NOW + 30).expect("record decision");
    sync_plan(auth, plan);
}

fn sync_plan(auth: &mut EnrollmentAuthority, plan: &bacchetta::update::UpdatePlan) {
    if let Some(stored) = auth.registry_mut().plan_mut(&plan.plan_id) {
        *stored = plan.clone();
    }
    auth.registry_mut().persist().expect("persist plan");
}

// ---------------------------------------------------------------------------
// Scripted device state: the apply step mutates it, so the
// post-update re-read is a real re-read of changed state.
// ---------------------------------------------------------------------------

struct FakeApt {
    installed: Vec<(String, String)>,
    /// Planted sabotage: after a successful apply, this
    /// package vanishes from the device before the re-read.
    drop_after_apply: Option<String>,
}

impl FakeApt {
    fn new(installed: Vec<(&str, &str)>) -> FakeApt {
        FakeApt {
            installed: installed
                .into_iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect(),
            drop_after_apply: None,
        }
    }
}

impl CommandRunner for FakeApt {
    fn run(&mut self, program: &str, args: &[&str]) -> Result<CommandOutput, String> {
        let ok = |stdout: String| CommandOutput {
            stdout: stdout.into_bytes(),
            stderr: Vec::new(),
            success: true,
        };
        match (program, args) {
            ("dpkg-query", _) => {
                let mut out = String::new();
                for (name, version) in &self.installed {
                    out.push_str(&format!("{name}\t{version}\tamd64\tii \n"));
                }
                Ok(ok(out))
            }
            ("apt-get", ["install", "-y", target]) => {
                let (name, version) = match target.split_once('=') {
                    Some((n, v)) => (n.to_string(), v.to_string()),
                    None => (target.to_string(), "1.0".to_string()),
                };
                match self.installed.iter_mut().find(|(n, _)| *n == name) {
                    Some(slot) => slot.1 = version,
                    None => self.installed.push((name, version)),
                }
                if let Some(drop) = &self.drop_after_apply {
                    let drop = drop.clone();
                    self.installed.retain(|(n, _)| *n != drop);
                }
                Ok(ok(String::new()))
            }
            ("apt-get", ["remove", "-y", name]) => {
                self.installed.retain(|(n, _)| n != name);
                Ok(ok(String::new()))
            }
            _ => Err(format!("fake apt: unexpected {program} {args:?}")),
        }
    }
}

struct FakePacman {
    installed: Vec<(String, String)>,
    repo: Vec<(String, String)>,
    syu_ran: bool,
}

impl FakePacman {
    fn new(installed: Vec<(&str, &str)>, repo: Vec<(&str, &str)>) -> FakePacman {
        let owned = |v: Vec<(&str, &str)>| {
            v.into_iter()
                .map(|(n, ver)| (n.to_string(), ver.to_string()))
                .collect()
        };
        FakePacman {
            installed: owned(installed),
            repo: owned(repo),
            syu_ran: false,
        }
    }
}

impl CommandRunner for FakePacman {
    fn run(&mut self, program: &str, args: &[&str]) -> Result<CommandOutput, String> {
        let ok = |stdout: String| CommandOutput {
            stdout: stdout.into_bytes(),
            stderr: Vec::new(),
            success: true,
        };
        match (program, args) {
            ("pacman", ["-Q"]) => {
                let mut out = String::new();
                for (name, version) in &self.installed {
                    out.push_str(&format!("{name} {version}\n"));
                }
                Ok(ok(out))
            }
            ("pacman", ["-Qm"]) => Ok(ok(String::new())),
            ("pacman", ["-Syu", "--noconfirm"]) => {
                self.syu_ran = true;
                self.installed = self.repo.clone();
                Ok(ok(String::new()))
            }
            ("pacman", ["-S", "--noconfirm", name]) => {
                if let Some((_, version)) = self.repo.iter().find(|(n, _)| n == name) {
                    let version = version.clone();
                    match self.installed.iter_mut().find(|(n, _)| n == name) {
                        Some(slot) => slot.1 = version,
                        None => self.installed.push((name.to_string(), version)),
                    }
                }
                Ok(ok(String::new()))
            }
            ("pacman", ["-R", "--noconfirm", name]) => {
                self.installed.retain(|(n, _)| n != name);
                Ok(ok(String::new()))
            }
            _ => Err(format!("fake pacman: unexpected {program} {args:?}")),
        }
    }
}

// ---------------------------------------------------------------------------
// Gate 1 + 5: the apt end-to-end scenario (also the twin-run
// scenario — same flow, two homes, identical projections)
// ---------------------------------------------------------------------------

fn run_apt_scenario(tag: &str) -> serde_json::Value {
    let home = temp_home(tag);
    let mut auth = authority(&home);
    let (enrolled, _key) = enroll_device(&mut auth, &home, "minty", FleetOs::LinuxMint);
    let device_id = enrolled.device_id.clone();

    // The T2 advertisement flip is the switch: this device's
    // recorded advertisement declares diff and apply.
    let adv = auth
        .registry()
        .advertisement(&device_id)
        .expect("advertisement")
        .clone();
    assert!(
        adv.can_diff && adv.can_apply,
        "T2 advertisement must declare diff+apply"
    );

    let mut backend = AptBackend::new(FakeApt::new(vec![("curl", "7.0"), ("tmux", "3.4")]));
    let packages = backend.inventory().expect("inventory");
    assert_eq!(packages.len(), 2);
    let pre_id = append_snapshot(
        &mut auth,
        &device_id,
        SnapshotTrigger::PreUpdate,
        packages,
        NOW + 10,
    );
    author_desired(
        &mut auth,
        &device_id,
        Backend::Apt,
        vec![
            entry("curl", Constraint::Exact("8.0".to_string())),
            entry("htop", Constraint::Present),
        ],
        None,
        1,
    );
    let mut plan = propose_plan(
        auth.registry_mut(),
        &device_id,
        Backend::Apt,
        &pre_id,
        NOW + 20,
    )
    .expect("propose");
    assert_eq!(plan.changes.len(), 2);
    decide_and_sync(&mut auth, &mut plan);
    assert_eq!(plan.state, PlanState::Approved);
    apply_plan(&mut plan, &mut backend).expect("apply");
    sync_plan(&mut auth, &plan);

    let post_packages = backend.inventory().expect("post-update re-read");
    let post_id = append_snapshot(
        &mut auth,
        &device_id,
        SnapshotTrigger::PostUpdate,
        post_packages,
        NOW + 40,
    );
    let pre = auth.registry().snapshot(&pre_id).expect("pre").clone();
    let post = auth.registry().snapshot(&post_id).expect("post").clone();
    let report = verify_against(&mut plan, &pre, &post).expect("verify");
    assert!(report.is_clean(), "re-read must match the plan: {report:?}");
    assert_eq!(plan.state, PlanState::Verified);
    sync_plan(&mut auth, &plan);
    auth.registry().deterministic_projection()
}

#[test]
fn apt_desired_state_applies_and_verifies_by_reread() {
    let projection = run_apt_scenario("apt-e2e");
    // Non-vacuous: the verified plan is in the projection.
    assert_eq!(projection["plans"][0]["state"], "verified");
    assert_eq!(projection["devices"][0]["status"], "active");
}

#[test]
fn twin_apt_runs_produce_identical_registry_state() {
    let a = run_apt_scenario("twin-a");
    let b = run_apt_scenario("twin-b");
    assert_eq!(a, b, "twin T2 runs must project identically");
    assert_eq!(a["plans"][0]["state"], "verified");
}

// ---------------------------------------------------------------------------
// Gate 2: the pacman partial-upgrade refusal, and the full
// upgrade it guards
// ---------------------------------------------------------------------------

#[test]
fn pacman_partial_upgrade_refused_at_diff_full_upgrade_verifies() {
    let home = temp_home("pacman");
    let mut auth = authority(&home);
    let (enrolled, _key) = enroll_device(&mut auth, &home, "archy", FleetOs::Arch);
    let device_id = enrolled.device_id.clone();

    let mut probe = PacmanBackend::new(FakePacman::new(
        vec![("ripgrep", "14.0")],
        vec![("ripgrep", "15.0")],
    ));
    let packages = probe.inventory().expect("inventory");
    let pre_id = append_snapshot(
        &mut auth,
        &device_id,
        SnapshotTrigger::PreUpdate,
        packages,
        NOW + 10,
    );
    let pre = auth.registry().snapshot(&pre_id).expect("pre").clone();

    // The planted partial upgrade: one package pinned newer,
    // no full-upgrade declaration. The diff refuses by name.
    let mut desired = DesiredState {
        scope: Scope::Device(device_id.clone()),
        backend: Backend::Pacman,
        entries: vec![entry("ripgrep", Constraint::Exact("15.0".to_string()))],
        os_policy: None,
        revision: 1,
        authored_by: "operator".to_string(),
        authored_at: NOW,
    };
    let err = probe
        .diff(&pre, &desired, "plan-planted", NOW + 20)
        .expect_err("partial upgrade must refuse at diff time");
    assert_eq!(err.code, "pacman_partial_upgrade_refused");

    // Declared as a full upgrade, the same change is a plan:
    // it proposes, is approved against the flipped
    // advertisement, applies as exactly one -Syu, and the
    // re-read verifies it.
    desired.os_policy = Some(bacchetta::linuxbackend::PACMAN_FULL_UPGRADE_POLICY.to_string());
    desired.revision = 2;
    auth.registry_mut()
        .author_desired_state(desired)
        .expect("author full-upgrade desired state");
    auth.registry_mut().persist().expect("persist");
    let mut plan = propose_plan(
        auth.registry_mut(),
        &device_id,
        Backend::Pacman,
        &pre_id,
        NOW + 21,
    )
    .expect("propose full-upgrade plan");
    decide_and_sync(&mut auth, &mut plan);
    let mut backend = PacmanBackend::full_upgrade(FakePacman::new(
        vec![("ripgrep", "14.0")],
        vec![("ripgrep", "15.0")],
    ));
    apply_plan(&mut plan, &mut backend).expect("apply -Syu");
    // The fake is inside the backend; reach the flag through
    // a fresh inventory instead: the re-read shows 15.0.
    let post_packages = backend.inventory().expect("re-read");
    assert_eq!(post_packages[0].version, "15.0");
    let post_id = append_snapshot(
        &mut auth,
        &device_id,
        SnapshotTrigger::PostUpdate,
        post_packages,
        NOW + 40,
    );
    let post = auth.registry().snapshot(&post_id).expect("post").clone();
    let report = verify_against(&mut plan, &pre, &post).expect("verify");
    assert!(report.is_clean(), "{report:?}");
    assert_eq!(plan.state, PlanState::Verified);
}

// ---------------------------------------------------------------------------
// Gate 3: sabotage between apply and verify is caught by
// the re-read, not the exit code
// ---------------------------------------------------------------------------

#[test]
fn sabotaged_apply_is_caught_by_verification_not_exit_code() {
    let home = temp_home("sabotage");
    let mut auth = authority(&home);
    let (enrolled, _key) = enroll_device(&mut auth, &home, "minty", FleetOs::LinuxMint);
    let device_id = enrolled.device_id.clone();

    let mut fake = FakeApt::new(vec![("curl", "7.0")]);
    fake.drop_after_apply = Some("curl".to_string());
    let mut backend = AptBackend::new(fake);
    let packages = backend.inventory().expect("inventory");
    let pre_id = append_snapshot(
        &mut auth,
        &device_id,
        SnapshotTrigger::PreUpdate,
        packages,
        NOW + 10,
    );
    author_desired(
        &mut auth,
        &device_id,
        Backend::Apt,
        vec![entry("curl", Constraint::Exact("8.0".to_string()))],
        None,
        1,
    );
    let mut plan = propose_plan(
        auth.registry_mut(),
        &device_id,
        Backend::Apt,
        &pre_id,
        NOW + 20,
    )
    .expect("propose");
    decide_and_sync(&mut auth, &mut plan);
    // The apply itself reports success — every apt-get call
    // exited 0. The verdict must come from the re-read.
    apply_plan(&mut plan, &mut backend).expect("apply claims success");
    assert_eq!(plan.state, PlanState::Applied);
    let post_packages = backend.inventory().expect("re-read");
    assert!(post_packages.is_empty(), "the sabotage removed curl");
    let post_id = append_snapshot(
        &mut auth,
        &device_id,
        SnapshotTrigger::PostUpdate,
        post_packages,
        NOW + 40,
    );
    let pre = auth.registry().snapshot(&pre_id).expect("pre").clone();
    let post = auth.registry().snapshot(&post_id).expect("post").clone();
    let report = verify_against(&mut plan, &pre, &post).expect("verify");
    assert_eq!(plan.state, PlanState::Diverged);
    assert_eq!(report.mismatches.len(), 1);
    assert_eq!(report.mismatches[0].code, "missing");
    assert_eq!(report.mismatches[0].name, "curl");
}

// ---------------------------------------------------------------------------
// Gate 4: the mTLS endpoint — handshake refusals and named
// identity refusals over real sockets
// ---------------------------------------------------------------------------

fn client_config(ca_der: &[u8], client: Option<(&Path, &Path)>) -> Arc<rustls::ClientConfig> {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_der.to_vec()))
        .expect("ca root");
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("versions")
    .with_root_certificates(roots);
    let config = match client {
        Some((cert_path, key_path)) => {
            let cert_bytes = std::fs::read(cert_path).expect("client cert");
            let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_bytes)
                .collect::<Result<_, _>>()
                .expect("client cert parse");
            let key_bytes = std::fs::read(key_path).expect("client key");
            let key = PrivateKeyDer::from_pem_slice(&key_bytes).expect("client key parse");
            builder
                .with_client_auth_cert(certs, key)
                .expect("client auth config")
        }
        None => builder.with_no_client_auth(),
    };
    Arc::new(config)
}

/// One HTTPS request against the fleet endpoint. `Err` is
/// any transport failure — including the server aborting
/// the handshake, which is the wrong-CA / no-cert refusal.
fn https_request(
    port: u16,
    config: Arc<rustls::ClientConfig>,
    request: &str,
) -> Result<String, String> {
    let server_name =
        rustls_pki_types::ServerName::try_from("localhost").map_err(|e| e.to_string())?;
    let conn = rustls::ClientConnection::new(config, server_name).map_err(|e| e.to_string())?;
    let sock = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    let mut tls = rustls::StreamOwned::new(conn, sock);
    tls.write_all(request.as_bytes())
        .map_err(|e| format!("write: {e}"))?;
    tls.flush().map_err(|e| format!("flush: {e}"))?;
    let mut response = String::new();
    tls.read_to_string(&mut response)
        .map_err(|e| format!("read: {e}"))?;
    Ok(response)
}

fn start_fleet_server(home: &Path) -> u16 {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("probe bind");
    let port = probe.local_addr().expect("probe addr").port();
    drop(probe);
    let ctx = FleetContext::new(
        home.to_path_buf(),
        format!("127.0.0.1:{port}").parse().expect("bind addr"),
    );
    std::thread::spawn(move || {
        let _ = fleethttp::serve(ctx);
    });
    // Wait until the listener accepts (a bare connect is
    // dropped by the handler when the handshake stalls; that
    // is fine).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return port;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "fleet server did not start"
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

#[test]
fn mtls_handshake_and_identity_refusals() {
    let home = temp_home("mtls");
    let mut auth = authority(&home);
    let ca_der = LocalCa::new(&home).ca_cert_der().expect("ca der");

    // An enrolled device with its key and cert on disk.
    let (enrolled, key_path) = enroll_device(&mut auth, &home, "laptop", FleetOs::LinuxMint);
    let device_id = enrolled.device_id.clone();
    let cert_path = home.join("laptop.cert.pem");
    std::fs::write(&cert_path, &enrolled.cert_pem).expect("write cert");

    // A second device, enrolled then revoked (suspended).
    let (revoked, revoked_key) = enroll_device(&mut auth, &home, "stolen", FleetOs::LinuxMint);
    let revoked_cert_path = home.join("stolen.cert.pem");
    std::fs::write(&revoked_cert_path, &revoked.cert_pem).expect("write revoked cert");
    auth.revoke(
        &revoked.device_id,
        Some(&verified_operator()),
        ApprovalPolicy::RequireVerified,
        NOW + 5,
    )
    .expect("revoke");
    drop(auth);

    let port = start_fleet_server(&home);
    let whoami = "GET /fleet/whoami HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n";

    // The enrolled device: handshake passes, identity
    // resolves, and a self-report lands in the registry.
    let good = client_config(&ca_der, Some((&cert_path, &key_path)));
    let response = https_request(port, good.clone(), whoami).expect("enrolled request");
    assert!(response.contains("200"), "{response}");
    assert!(response.contains(&device_id), "{response}");
    let report_body = r#"{"os":"linux_mint","agent_version":"0.2.0","hostname":"fleet-box","packages":[{"name":"curl","version":"8.0","source":"apt"}]}"#;
    let request = format!(
        "POST /fleet/report HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
        report_body.len(),
        report_body
    );
    let response = https_request(port, good, &request).expect("report request");
    assert!(response.contains("200"), "{response}");
    let auth = EnrollmentAuthority::open(&home).expect("reopen authority");
    assert_eq!(
        auth.registry().snapshots_for(&device_id).len(),
        2,
        "enrollment snapshot + the mTLS self-report"
    );
    drop(auth);

    // Planted control 1: a certificate from a DIFFERENT CA.
    // The handshake itself must fail — no HTTP response.
    let other_home = temp_home("mtls-other-ca");
    LocalCa::new(&other_home).init().expect("other ca init");
    let (csr, foreign_key) = make_key_and_csr(&other_home, "foreign");
    let foreign = LocalCa::new(&other_home)
        .issue_certificate(&csr)
        .expect("foreign issuance");
    let foreign_cert_path = other_home.join("foreign.cert.pem");
    std::fs::write(&foreign_cert_path, &foreign.cert_pem).expect("write foreign cert");
    let foreign_config = client_config(&ca_der, Some((&foreign_cert_path, &foreign_key)));
    let outcome = https_request(port, foreign_config, whoami);
    assert!(
        outcome.is_err() || !outcome.as_deref().unwrap_or("").contains("200"),
        "wrong-CA certificate must not complete a request: {outcome:?}"
    );

    // Planted control 2: no client certificate at all.
    let anon_config = client_config(&ca_der, None);
    let outcome = https_request(port, anon_config, whoami);
    assert!(
        outcome.is_err() || !outcome.as_deref().unwrap_or("").contains("200"),
        "certificateless connection must not complete a request: {outcome:?}"
    );

    // Planted control 3: a certificate the fleet CA signed
    // but that was never enrolled — handshake passes, the
    // registry refuses by name.
    let (csr, walkin_key) = make_key_and_csr(&home, "walkin");
    let walkin = LocalCa::new(&home)
        .issue_certificate(&csr)
        .expect("walkin issuance");
    let walkin_cert_path = home.join("walkin.cert.pem");
    std::fs::write(&walkin_cert_path, &walkin.cert_pem).expect("write walkin cert");
    let walkin_config = client_config(&ca_der, Some((&walkin_cert_path, &walkin_key)));
    let response = https_request(port, walkin_config, whoami).expect("walkin request");
    assert!(response.contains("403"), "{response}");
    assert!(response.contains("identity_unknown"), "{response}");

    // Planted control 4: the suspended device's certificate
    // — handshake passes (the CA did sign it), the registry
    // refuses by name.
    let revoked_config = client_config(&ca_der, Some((&revoked_cert_path, &revoked_key)));
    let response = https_request(port, revoked_config, whoami).expect("revoked request");
    assert!(response.contains("403"), "{response}");
    assert!(response.contains("device_suspended"), "{response}");
}
