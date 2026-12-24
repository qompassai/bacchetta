//! The console transport (docs/console-transport-2026-12-23.md):
//! single-shot JSON-RPC 2.0 over HTTPS, served by
//! `bacchetta console-serve`. Two methods — `tools/list` and
//! `tools/call` — dispatched into the same catalog and the
//! same `BacchettaServer::call_tool` the stdio front door
//! uses: one dispatch path, one gate, one acceptance shape.
//! TLS is rustls with a host-held self-signed certificate
//! (generated on first serve under `<home>/console/`, key
//! 0600); faces pin the certificate by fingerprint.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::catalog;
use crate::server::BacchettaServer;

/// The default bind; a LAN bind is an explicit operator act
/// through `BACCHETTA_CONSOLE_BIND`.
pub const DEFAULT_BIND: &str = "127.0.0.1:8917";

const MAX_HEAD_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;

/// A console failure, in the tree's typed-error shape.
#[derive(Debug)]
pub struct ConsoleError {
    pub code: &'static str,
    pub message: String,
}

impl ConsoleError {
    pub fn new(code: &'static str, message: impl Into<String>) -> ConsoleError {
        ConsoleError {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ConsoleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ConsoleError {}

type ConsoleResult<T> = Result<T, ConsoleError>;

/// The console certificate material: paths plus the SHA-256
/// fingerprint the face pins.
pub struct ConsoleCert {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub fingerprint: String,
}

/// Ensure the console certificate exists, generating it on
/// first serve (openssl CLI, the tree's X.509 precedent).
/// The directory is 0700 and the key 0600 from creation.
pub async fn ensure_cert(home: &Path) -> ConsoleResult<ConsoleCert> {
    let dir = home.join("console");
    std::fs::create_dir_all(&dir)
        .map_err(|e| ConsoleError::new("console_home_error", e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    if !cert_path.exists() || !key_path.exists() {
        run_openssl(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            &key_path.to_string_lossy(),
            "-out",
            &cert_path.to_string_lossy(),
            "-days",
            "3650",
            "-nodes",
            "-subj",
            "/CN=bacchetta-console",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ])
        .await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| ConsoleError::new("console_cert_error", e.to_string()))?;
        }
    }
    let pem = std::fs::read_to_string(&cert_path)
        .map_err(|e| ConsoleError::new("console_cert_error", e.to_string()))?;
    let der = pem_der(&pem)?;
    let fingerprint = crate::plist::hex_encode(&crate::approval::sha256(&der));
    let meta = json!({"fingerprint": fingerprint, "subject": "CN=bacchetta-console"});
    let _ = std::fs::write(
        dir.join("cert.json"),
        serde_json::to_string_pretty(&meta).unwrap_or_default(),
    );
    Ok(ConsoleCert {
        cert_path,
        key_path,
        fingerprint,
    })
}

/// Extract the DER body from a PEM certificate.
fn pem_der(pem: &str) -> ConsoleResult<Vec<u8>> {
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    crate::plist::base64_decode(body.trim())
        .map_err(|_| ConsoleError::new("console_cert_error", "certificate PEM does not decode"))
}

/// One bounded openssl invocation for certificate generation.
async fn run_openssl(args: &[&str]) -> ConsoleResult<()> {
    let mut command = tokio::process::Command::new("openssl");
    command
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let mut child = command
        .spawn()
        .map_err(|e| ConsoleError::new("console_cert_error", format!("openssl: {e}")))?;
    match tokio::time::timeout(Duration::from_secs(30), child.wait()).await {
        Ok(Ok(status)) if status.success() => Ok(()),
        Ok(Ok(status)) => Err(ConsoleError::new(
            "console_cert_error",
            format!("openssl exited with {status}"),
        )),
        Ok(Err(e)) => Err(ConsoleError::new("console_cert_error", e.to_string())),
        Err(_) => {
            let _ = child.kill().await;
            Err(ConsoleError::new("console_cert_error", "openssl timed out"))
        }
    }
}

/// Build the rustls server configuration from the console
/// certificate.
fn server_config(cert: &ConsoleCert) -> ConsoleResult<Arc<ServerConfig>> {
    let cert_pem = std::fs::read(&cert.cert_path)
        .map_err(|e| ConsoleError::new("console_cert_error", e.to_string()))?;
    let key_pem = std::fs::read(&cert.key_path)
        .map_err(|e| ConsoleError::new("console_cert_error", e.to_string()))?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<_, _>>()
        .map_err(|e| ConsoleError::new("console_cert_error", format!("certificate parse: {e}")))?;
    let key = PrivateKeyDer::from_pem_slice(&key_pem)
        .map_err(|e| ConsoleError::new("console_cert_error", format!("key parse: {e}")))?;
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| ConsoleError::new("console_cert_error", format!("TLS config: {e}")))?;
    Ok(Arc::new(config))
}

/// Serve the console until the listener fails. The caller
/// owns the process lifetime (the subcommand blocks here).
pub async fn serve(server: BacchettaServer, home: &Path, bind: &str) -> ConsoleResult<ConsoleCert> {
    let cert = ensure_cert(home).await?;
    let config = server_config(&cert)?;
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|e| ConsoleError::new("console_bind_error", format!("bind {bind}: {e}")))?;
    let shared = Arc::new(tokio::sync::Mutex::new(server));
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let server = shared.clone();
            let config = config.clone();
            tokio::spawn(async move {
                let _ = handle_connection(server, stream, config).await;
            });
        }
    });
    Ok(cert)
}

/// One TLS conversation: handshake, one HTTP request, one
/// response, close.
struct TlsConn {
    conn: rustls::ServerConnection,
    sock: TcpStream,
    plain: Vec<u8>,
    pos: usize,
    /// Ciphertext read but not yet consumed by rustls
    /// (see the client pump's note: the tail must be kept).
    cipher: Vec<u8>,
}

impl TlsConn {
    async fn flush_tls(&mut self) -> std::io::Result<()> {
        while self.conn.wants_write() {
            let mut out = Vec::new();
            self.conn.write_tls(&mut out)?;
            if out.is_empty() {
                break;
            }
            self.sock.write_all(&out).await?;
        }
        self.sock.flush().await
    }

    async fn pump_read(&mut self) -> std::io::Result<()> {
        let mut buf = [0u8; 16 * 1024];
        let n = self.sock.read(&mut buf).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "peer closed inside the TLS conversation",
            ));
        }
        self.cipher.extend_from_slice(&buf[..n]);
        while !self.cipher.is_empty() {
            let mut cursor = std::io::Cursor::new(&self.cipher[..]);
            let read = self.conn.read_tls(&mut cursor)?;
            if read == 0 {
                break;
            }
            self.cipher.drain(..read);
            self.conn
                .process_new_packets()
                .map_err(std::io::Error::other)?;
        }
        Ok(())
    }

    fn drain_reader(&mut self) {
        use std::io::Read;
        let mut chunk = [0u8; 16 * 1024];
        loop {
            match self.conn.reader().read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => self.plain.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
        }
    }

    async fn read_some(&mut self) -> std::io::Result<Vec<u8>> {
        loop {
            if self.pos < self.plain.len() {
                let out = self.plain[self.pos..].to_vec();
                self.plain.clear();
                self.pos = 0;
                return Ok(out);
            }
            self.pump_read().await?;
            self.drain_reader();
        }
    }

    async fn write_plain(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        use std::io::Write;
        self.conn.writer().write_all(bytes)?;
        self.flush_tls().await
    }

    /// Drive the handshake: flush pending writes first each
    /// round, then read while the peer has flights to send.
    /// The final flush matters in TLS 1.3: the server's
    /// post-handshake tickets are queued when the client's
    /// Finished is processed, and the peer's state machine
    /// waits for them — a loop that only flushes before
    /// reading deadlocks there.
    async fn handshake(&mut self) -> std::io::Result<()> {
        loop {
            if self.conn.wants_write() {
                self.flush_tls().await?;
            }
            if !self.conn.is_handshaking() {
                break;
            }
            if self.conn.wants_read() {
                self.pump_read().await?;
            } else if !self.conn.wants_write() {
                break;
            }
        }
        self.flush_tls().await
    }
}

async fn handle_connection(
    server: Arc<tokio::sync::Mutex<BacchettaServer>>,
    stream: TcpStream,
    config: Arc<ServerConfig>,
) -> std::io::Result<()> {
    let conn = rustls::ServerConnection::new(config).map_err(std::io::Error::other)?;
    let mut tls = TlsConn {
        conn,
        sock: stream,
        plain: Vec::new(),
        pos: 0,
        cipher: Vec::new(),
    };
    tls.handshake().await?;
    // Read the request head, then the body by content-length.
    let mut buf: Vec<u8> = Vec::new();
    let head_end = loop {
        if let Some(at) = find_subslice(&buf, b"\r\n\r\n") {
            break at + 4;
        }
        if buf.len() > MAX_HEAD_BYTES {
            return Ok(());
        }
        let chunk = tls.read_some().await?;
        buf.extend_from_slice(&chunk);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut parts = head.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let path = parts.next().unwrap_or_default().to_string();
    let content_length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.trim().eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    if content_length > MAX_BODY_BYTES {
        return Ok(());
    }
    let mut body = buf[head_end..].to_vec();
    while body.len() < content_length {
        let chunk = tls.read_some().await?;
        body.extend_from_slice(&chunk);
    }
    body.truncate(content_length);
    let (status, payload) = route(&server, &method, &path, &body).await;
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        _ => "Not Found",
    };
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        payload.len()
    );
    let mut out = response.into_bytes();
    out.extend_from_slice(&payload);
    let _ = tls.write_plain(&out).await;
    tls.conn.send_close_notify();
    let _ = tls.flush_tls().await;
    Ok(())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Route one request. Returns (HTTP status, JSON body).
async fn route(
    server: &Arc<tokio::sync::Mutex<BacchettaServer>>,
    method: &str,
    path: &str,
    body: &[u8],
) -> (u16, Vec<u8>) {
    if method == "GET" && path == "/health" {
        return (200, br#"{"status":"ok"}"#.to_vec());
    }
    if method != "POST" || path != "/rpc" {
        return (
            404,
            br#"{"error":"not found: POST /rpc or GET /health"}"#.to_vec(),
        );
    }
    let request: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            return (
                400,
                json!({"jsonrpc": "2.0", "id": null,
                       "error": {"code": -32700, "message": format!("parse error: {e}")}})
                .to_string()
                .into_bytes(),
            );
        }
    };
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let result = match request.get("method").and_then(Value::as_str) {
        Some("tools/list") => {
            let tools = serde_json::to_value(catalog::tool_definitions()).unwrap_or(Value::Null);
            Ok(json!({"tools": tools}))
        }
        Some("tools/call") => {
            let params = request.get("params").cloned().unwrap_or(Value::Null);
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let server = server.lock().await;
            let result = server.call_tool(name, &arguments).await;
            Ok(serde_json::to_value(&result).unwrap_or(Value::Null))
        }
        _ => Err(json!({"code": -32601, "message": "method not found"})),
    };
    let envelope = match result {
        Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
        Err(error) => json!({"jsonrpc": "2.0", "id": id, "error": error}),
    };
    (200, envelope.to_string().into_bytes())
}
