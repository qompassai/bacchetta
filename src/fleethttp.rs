//! The fleet HTTPS endpoint: the desktop/server agent's
//! channel, and the live binding of the fleet's mTLS
//! discipline (DESIGN.md §1.1, §5.1) that T1 deliberately
//! left as follow-on work. Runs as the `bacchetta
//! fleet-serve` subcommand, a separate process from the MCP
//! stdio server; the two coordinate only through the home
//! directory's files, each loading fresh per connection, so
//! either can restart without the other noticing.
//!
//! TLS posture — there is no plaintext mode on this
//! endpoint, at any bind address:
//!
//! - The server requires a client certificate and verifies
//!   it against the fleet CA (the estate's local CA in
//!   `scep`). A certificate from any other CA, and a
//!   connection with no certificate at all, fail the TLS
//!   handshake itself — the request never exists.
//! - The server presents a certificate signed by the same
//!   CA: the operator-configured pair when set, otherwise
//!   one generated under the home at first start (its key
//!   0600), so an agent can pin the CA and detect a rogue
//!   server (§5.1).
//! - A certificate that passes the handshake is then
//!   authorised by the registry (`enroll::authenticate`):
//!   the fingerprint must resolve to an enrolled, active
//!   device. Unknown, superseded, suspended, and retired
//!   identities are refused **by name** — `identity_unknown`,
//!   `certificate_superseded`, `device_suspended`,
//!   `device_retired` — after the handshake, in the open,
//!   where the refusal can be logged and audited.
//!
//! `handle` is the whole protocol as a function over
//! (home, peer fingerprint, request) so it is unit-tested
//! without sockets; the socket layer is a thin shell around
//! it, in the MDM server's shape.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::{Value, json};

use crate::enroll::{EnrollmentAuthority, SelfReport};
use crate::plist::hex_encode;
use crate::registry::{AuditLog, FleetError, FleetOs, PackageEntry, SnapshotTrigger};
use crate::scep::LocalCa;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;
const MAX_CONNECTIONS: usize = 32;
const SOCKET_TIMEOUT: Duration = Duration::from_secs(15);

/// Everything a connection needs: the server home, where to
/// bind, and the optional operator-configured server
/// certificate pair.
pub struct FleetContext {
    pub home: PathBuf,
    pub bind: SocketAddr,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
}

impl FleetContext {
    pub fn new(home: PathBuf, bind: SocketAddr) -> FleetContext {
        FleetContext {
            home,
            bind,
            tls_cert: None,
            tls_key: None,
        }
    }
}

/// One HTTP response, before the socket layer frames it.
pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

fn json_error(status: u16, code: &str, message: &str) -> Response {
    Response {
        status,
        content_type: "application/json",
        body: json!({"error": {"code": code, "message": message}})
            .to_string()
            .into_bytes(),
    }
}

fn json_ok(value: Value) -> Response {
    Response {
        status: 200,
        content_type: "application/json",
        body: value.to_string().into_bytes(),
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The protocol core. The peer fingerprint is the SHA-256
/// of the client certificate the handshake verified — the
/// registry identity key (DESIGN.md §1.1). Authentication is
/// the first act of every request, health checks included:
/// this endpoint serves enrolled devices, nobody else.
pub fn handle(
    home: &Path,
    peer_fingerprint: &str,
    method: &str,
    path: &str,
    body: &[u8],
    now: u64,
) -> Response {
    let mut authority = match EnrollmentAuthority::open(home) {
        Ok(a) => a,
        Err(e) => return json_error(500, e.code, &e.message),
    };
    let device_id = match authority.authenticate(peer_fingerprint, now) {
        Ok(id) => id,
        Err(e) => {
            // Refusals are audit events (§5.4): a suspended
            // device knocking is exactly what the log is for.
            let _ = AuditLog::new(home).append(
                "fleet_auth_refused",
                "fleet-endpoint",
                None,
                &format!("{}: {}", e.code, e.message),
                now,
            );
            return json_error(403, e.code, &e.message);
        }
    };
    match (method, path) {
        ("GET", "/fleet/whoami") => json_ok(json!({
            "device_id": device_id,
            "status": "authenticated",
        })),
        ("POST", "/fleet/report") => {
            let report = match parse_self_report(body) {
                Ok(r) => r,
                Err(e) => return json_error(400, e.code, &e.message),
            };
            match authority.record_self_report(
                peer_fingerprint,
                &report,
                SnapshotTrigger::Scheduled,
                now,
            ) {
                Ok(id) => json_ok(json!({"device_id": id, "recorded": true})),
                Err(e) => json_error(403, e.code, &e.message),
            }
        }
        _ => json_error(404, "not_found", &format!("no route for {method} {path}")),
    }
}

/// Parse a self-report body. The report is evidence
/// (DESIGN.md §1.1): its claims are recorded attributed to
/// the authenticated certificate, and a malformed report is
/// a refusal, never a partial record.
fn parse_self_report(body: &[u8]) -> Result<SelfReport, FleetError> {
    let value: Value = serde_json::from_slice(body)
        .map_err(|e| FleetError::new("invalid_report", format!("report body is not JSON: {e}")))?;
    let str_field = |name: &str| value.get(name).and_then(Value::as_str).map(str::to_string);
    let os_raw = str_field("os")
        .ok_or_else(|| FleetError::new("invalid_report", "report lacks the os field"))?;
    let os = FleetOs::parse(&os_raw)
        .ok_or_else(|| FleetError::new("invalid_report", format!("unknown fleet os {os_raw:?}")))?;
    let agent_version = str_field("agent_version")
        .ok_or_else(|| FleetError::new("invalid_report", "report lacks the agent_version field"))?;
    let mut packages = Vec::new();
    if let Some(entries) = value.get("packages") {
        let entries = entries
            .as_array()
            .ok_or_else(|| FleetError::new("invalid_report", "packages is not an array"))?;
        for entry in entries {
            let field = |name: &str| entry.get(name).and_then(|v| v.as_str());
            let (Some(name), Some(version), Some(source)) =
                (field("name"), field("version"), field("source"))
            else {
                return Err(FleetError::new(
                    "invalid_report",
                    "every package entry needs name, version, and source",
                ));
            };
            packages.push(PackageEntry {
                name: name.to_string(),
                version: version.to_string(),
                source: source.to_string(),
                architecture: field("architecture").map(str::to_string),
            });
        }
    }
    let serial_numbers = value
        .get("serial_numbers")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    Ok(SelfReport {
        os,
        agent_version,
        hardware_uuid: str_field("hardware_uuid"),
        serial_numbers,
        hostname: str_field("hostname"),
        os_name: str_field("os_name"),
        os_version: str_field("os_version"),
        os_build: str_field("os_build"),
        arch: str_field("arch"),
        tailnet_node_id: str_field("tailnet_node_id"),
        wireguard_pubkey: str_field("wireguard_pubkey"),
        tailnet_ip: str_field("tailnet_ip"),
        packages,
        os_patch_level: str_field("os_patch_level"),
    })
}

// ---------------------------------------------------------------------------
// TLS: the fleet CA is the trust root in both directions
// ---------------------------------------------------------------------------

/// The server certificate pair: the operator-configured
/// paths when both are set, otherwise material generated
/// under the home — a key and CSR made here, signed by the
/// fleet CA through the same issuance path a device uses.
fn server_material(ctx: &FleetContext) -> Result<(PathBuf, PathBuf), FleetError> {
    if let (Some(cert), Some(key)) = (&ctx.tls_cert, &ctx.tls_key) {
        return Ok((cert.clone(), key.clone()));
    }
    let dir = ctx.home.join("fleet-tls");
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    if cert_path.exists() && key_path.exists() {
        return Ok((cert_path, key_path));
    }
    std::fs::create_dir_all(&dir).map_err(|e| {
        FleetError::new(
            "fleet_tls_unwritable",
            format!("cannot create {}: {e}", dir.display()),
        )
    })?;
    let csr_path = dir.join("server.csr");
    crate::scep::run_openssl(
        &[
            "req".to_string(),
            "-newkey".to_string(),
            "rsa:2048".to_string(),
            "-keyout".to_string(),
            key_path.display().to_string(),
            "-out".to_string(),
            csr_path.display().to_string(),
            "-nodes".to_string(),
            "-subj".to_string(),
            "/CN=bacchetta-fleet-server".to_string(),
        ],
        None,
    )
    .map_err(|e| FleetError::new(e.code, format!("fleet server key/CSR: {}", e.message)))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    }
    let csr = std::fs::read(&csr_path).map_err(|e| {
        FleetError::new(
            "fleet_tls_unwritable",
            format!("cannot read server CSR: {e}"),
        )
    })?;
    let issued = LocalCa::new(&ctx.home)
        .issue_certificate_with_extensions(&csr, "subjectAltName=DNS:localhost,IP:127.0.0.1")
        .map_err(|e| FleetError::new(e.code, format!("fleet server issuance: {}", e.message)))?;
    std::fs::write(&cert_path, &issued.cert_pem).map_err(|e| {
        FleetError::new(
            "fleet_tls_unwritable",
            format!("cannot write {}: {e}", cert_path.display()),
        )
    })?;
    let _ = std::fs::remove_file(&csr_path);
    Ok((cert_path, key_path))
}

/// Build the server's rustls config: client certificates
/// are required and verified against the fleet CA. This
/// verifier is the handshake-level refusal — a certificate
/// the CA did not sign (or none) ends the connection inside
/// TLS, before any request exists.
fn load_fleet_tls_config(
    home: &Path,
    cert_path: &Path,
    key_path: &Path,
) -> Result<rustls::ServerConfig, FleetError> {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};

    let ca_der = LocalCa::new(home)
        .ca_cert_der()
        .map_err(|e| FleetError::new(e.code, format!("fleet CA unavailable: {}", e.message)))?;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_der))
        .map_err(|e| FleetError::new("fleet_tls_invalid", format!("fleet CA cert: {e}")))?;
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .map_err(|e| FleetError::new("fleet_tls_invalid", format!("client verifier: {e}")))?;

    let cert_bytes = std::fs::read(cert_path).map_err(|e| {
        FleetError::new(
            "fleet_tls_unreadable",
            format!("cannot read {}: {e}", cert_path.display()),
        )
    })?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_bytes)
        .collect::<Result<_, _>>()
        .map_err(|e| {
            FleetError::new(
                "fleet_tls_invalid",
                format!("cannot parse certificates in {}: {e}", cert_path.display()),
            )
        })?;
    if certs.is_empty() {
        return Err(FleetError::new(
            "fleet_tls_invalid",
            format!("no certificates in {}", cert_path.display()),
        ));
    }
    let key_bytes = std::fs::read(key_path).map_err(|e| {
        FleetError::new(
            "fleet_tls_unreadable",
            format!("cannot read {}: {e}", key_path.display()),
        )
    })?;
    let key = PrivateKeyDer::from_pem_slice(&key_bytes).map_err(|e| {
        FleetError::new(
            "fleet_tls_invalid",
            format!("cannot parse the key in {}: {e}", key_path.display()),
        )
    })?;
    rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| FleetError::new("fleet_tls_invalid", format!("TLS versions: {e}")))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|e| FleetError::new("fleet_tls_invalid", format!("TLS config: {e}")))
}

// ---------------------------------------------------------------------------
// Socket layer
// ---------------------------------------------------------------------------

/// Serve until the process is stopped. The caller (the
/// `fleet-serve` subcommand) owns the lifetime.
pub fn serve(ctx: FleetContext) -> Result<(), FleetError> {
    let (cert_path, key_path) = server_material(&ctx)?;
    let config = Arc::new(load_fleet_tls_config(&ctx.home, &cert_path, &key_path)?);
    let listener = TcpListener::bind(ctx.bind)
        .map_err(|e| FleetError::new("bind_failed", format!("cannot bind {}: {e}", ctx.bind)))?;
    eprintln!(
        "bacchetta fleet-serve: listening on {} (mTLS, fleet CA); routes GET /fleet/whoami, POST /fleet/report",
        ctx.bind
    );
    let home = Arc::new(ctx.home.clone());
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(s) => s,
            Err(_) => continue,
        };
        if active.load(Ordering::Relaxed) >= MAX_CONNECTIONS {
            drop(stream);
            continue;
        }
        active.fetch_add(1, Ordering::Relaxed);
        let home = Arc::clone(&home);
        let active = Arc::clone(&active);
        let config = Arc::clone(&config);
        std::thread::spawn(move || {
            let _ = handle_stream(stream, &home, &config);
            active.fetch_sub(1, Ordering::Relaxed);
        });
    }
    Ok(())
}

fn handle_stream(
    stream: TcpStream,
    home: &Path,
    config: &Arc<rustls::ServerConfig>,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(SOCKET_TIMEOUT)).ok();
    stream.set_write_timeout(Some(SOCKET_TIMEOUT)).ok();
    let conn = rustls::ServerConnection::new(Arc::clone(config)).map_err(std::io::Error::other)?;
    let mut tls_stream = rustls::StreamOwned::new(conn, stream);
    // The first read drives the handshake. A client the CA
    // did not sign — or one presenting no certificate —
    // fails here: the connection ends inside TLS and no
    // request is ever read. That is the refusal, and it is
    // total by construction.
    let request = match read_request(&mut tls_stream)? {
        Some(r) => r,
        None => return Ok(()),
    };
    let (method, path, _query, body) = request;
    let fingerprint = {
        match tls_stream.conn.peer_certificates() {
            Some(certs) if !certs.is_empty() => {
                hex_encode(&crate::approval::sha256(certs[0].as_ref()))
            }
            // Unreachable with a requiring verifier; refuse
            // in the open rather than guess an identity.
            _ => {
                let response = json_error(
                    403,
                    "identity_unknown",
                    "the handshake presented no client certificate",
                );
                write_response(&mut tls_stream, &response)?;
                tls_stream.conn.send_close_notify();
                return tls_stream.flush();
            }
        }
    };
    let response = handle(home, &fingerprint, &method, &path, &body, now_unix());
    write_response(&mut tls_stream, &response)?;
    // Close politely: a dropped rustls stream sends no
    // close_notify, and a strict client reads that as a
    // truncated response even when every byte arrived.
    tls_stream.conn.send_close_notify();
    tls_stream.flush()
}

fn write_response<S: Write>(stream: &mut S, response: &Response) -> std::io::Result<()> {
    let reason = match response.status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Response",
    };
    let head = format!(
        "HTTP/1.1 {} {}\r\ncontent-type: {}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        response.status,
        reason,
        response.content_type,
        response.body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(&response.body)?;
    stream.flush()
}

/// One parsed request: (method, path, query, body).
type Request = (String, String, String, Vec<u8>);

/// Read one HTTP request: request line, headers, and
/// exactly `content-length` body bytes, all bounded. `None`
/// is a clean empty connection. (The MDM server's reader,
/// in this module's own copy — the two socket layers are
/// deliberately independent, as the servers are separate
/// processes with separate postures.)
fn read_request<S: Read>(stream: &mut S) -> std::io::Result<Option<Request>> {
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Ok(None);
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head_text.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            }
            if name.trim().eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                return Ok(None);
            }
        }
    }
    if content_length > MAX_BODY_BYTES {
        return Ok(None);
    }
    let mut body = buf.split_off(header_end);
    while body.len() < content_length {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target, String::new()),
    };
    Ok(Some((method, path, query, body)))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unenrolled_fingerprint_is_refused_by_name_without_sockets() {
        // The registry-side refusal, exercised at the
        // protocol core: a fingerprint no enrolled identity
        // holds is `identity_unknown`, whatever the route.
        let dir =
            std::env::temp_dir().join(format!("bacchetta-fleethttp-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let response = handle(&dir, "deadbeef", "GET", "/fleet/whoami", &[], 100);
        assert_eq!(response.status, 403);
        let body = String::from_utf8_lossy(&response.body);
        assert!(body.contains("identity_unknown"), "{body}");
        // The refusal is in the audit log.
        let events = AuditLog::new(&dir).read_all().expect("audit");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["event"], "fleet_auth_refused");
        std::fs::remove_dir_all(&dir).ok();
    }
}
