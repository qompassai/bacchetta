//! The console client core: the iPhone/iPad face's logic,
//! shared with the host consoles (DESIGN.md §5;
//! docs/console-transport-2026-12-23.md in the server tree).
//!
//! The face is an approval **request** surface. It composes
//! tool calls against the host's console transport; when the
//! gate denies for want of a verified approval, the face
//! presents the approval request — action, device, and the
//! plan hash computed with the same function the server
//! uses — and the operator mints the token on the host
//! through `bacchetta approve`. The face holds no key
//! material and mints nothing.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde_json::{Value, json};

/// One JSON-RPC round trip, boxed (the tree's no-futures
/// pattern).
pub type RpcFuture<'a> = Pin<Box<dyn Future<Output = Result<Value, String>> + Send + 'a>>;

/// The console transport seam: production is HTTPS with a
/// pinned certificate; tests drive fixture transports.
pub trait ConsoleTransport: Send + Sync {
    fn rpc<'a>(&'a self, method: &'a str, params: Value) -> RpcFuture<'a>;
}

/// The SHA-256 fingerprint of a certificate's DER body, in
/// the hex form the host prints at serve time and the face
/// displays at pairing.
pub fn fingerprint_of(cert_der: &[u8]) -> String {
    bacchetta::plist::hex_encode(&bacchetta::approval::sha256(cert_der))
}

/// What the face presents when the gate asks for a verified
/// approval: the pending action, its device, and the plan
/// hash the server's acceptance will carry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApprovalRequest {
    pub tool: String,
    pub action: String,
    pub device_id: String,
    pub plan: String,
    pub plan_hash: String,
}

impl ApprovalRequest {
    /// The presentation lines a shell renders, in order.
    pub fn lines(&self) -> Vec<String> {
        vec![
            "APPROVAL REQUEST".to_string(),
            format!("action: {}", self.action),
            format!("device: {}", self.device_id),
            format!("plan:   {}", self.plan),
            format!("hash:   {}", self.plan_hash),
            "mint the token on the host: bacchetta approve".to_string(),
        ]
    }
}

/// The outcome of one face submission.
#[derive(Clone, Debug)]
pub enum FlowOutcome {
    /// The call completed; the body is the tool result JSON.
    Completed(Value),
    /// The gate wants a verified approval; present this.
    ApprovalNeeded(ApprovalRequest),
    /// The call was refused for any other reason; the body
    /// is the tool result JSON carrying the typed error.
    Refused(Value),
}

/// A console client over one transport.
pub struct ConsoleClient<T: ConsoleTransport> {
    transport: T,
}

impl<T: ConsoleTransport> ConsoleClient<T> {
    pub fn new(transport: T) -> ConsoleClient<T> {
        ConsoleClient { transport }
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// The catalog definitions, as the server serves them.
    pub async fn list_tools(&self) -> Result<Value, String> {
        let result = self.transport.rpc("tools/list", json!({})).await?;
        Ok(result.get("tools").cloned().unwrap_or(Value::Null))
    }

    /// One raw tool call; the parsed result body.
    pub async fn call(&self, name: &str, arguments: &Value) -> Result<(bool, Value), String> {
        let result = self
            .transport
            .rpc("tools/call", json!({"name": name, "arguments": arguments}))
            .await?;
        let is_error = result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let text = result
            .pointer("/content/0/text")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let body: Value = serde_json::from_str(text).unwrap_or(Value::Null);
        Ok((is_error, body))
    }

    /// Submit a call through the approval flow: a gate
    /// denial for want of verified approval becomes an
    /// ApprovalRequest; anything else is the outcome.
    pub async fn submit(&self, name: &str, arguments: &Value) -> Result<FlowOutcome, String> {
        let (is_error, body) = self.call(name, arguments).await?;
        if !is_error {
            return Ok(FlowOutcome::Completed(body));
        }
        // Denials arrive as {"error": {"code", "message"}}
        // (the server's typed-error shape).
        let code = match body.get("error") {
            Some(Value::String(s)) => s.clone(),
            Some(obj) => obj
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            None => String::new(),
        };
        if (code == "approval_not_verified" || code == "operator_approval_required")
            && let Some(request) = approval_request_for(name, arguments)
        {
            return Ok(FlowOutcome::ApprovalNeeded(request));
        }
        Ok(FlowOutcome::Refused(body))
    }

    /// Resubmit a call carrying the operator's token, minted
    /// on the host. The token is inserted as the call's
    /// `operator_approval` — the face never holds the key
    /// that minted it.
    pub async fn submit_with_token(
        &self,
        name: &str,
        arguments: &Value,
        approved_by: &str,
        token: &str,
    ) -> Result<FlowOutcome, String> {
        let mut args = arguments.clone();
        if let Some(obj) = args.as_object_mut() {
            obj.insert(
                "operator_approval".to_string(),
                json!({"approved_by": approved_by, "token": token}),
            );
        }
        let (is_error, body) = self.call(name, &args).await?;
        if is_error {
            Ok(FlowOutcome::Refused(body))
        } else {
            Ok(FlowOutcome::Completed(body))
        }
    }
}

/// Build the approval request for a denied call: the plan
/// comes from the same `usb::plan_for` the server uses, so
/// the hash the face presents is the hash the acceptance
/// will carry. Non-USB mutations have no plan function and
/// return None (their faces compose requests from the gate
/// check tool instead).
fn approval_request_for(name: &str, arguments: &Value) -> Option<ApprovalRequest> {
    let spec = bacchetta::catalog::spec_named(name)?;
    let bacchetta::catalog::Kind::Mutation(action) = spec.kind else {
        return None;
    };
    let device_id = arguments.get("device_id")?.as_str()?;
    let (plan, plan_hash) = bacchetta::usb::plan_for(action.as_str(), device_id, arguments);
    Some(ApprovalRequest {
        tool: name.to_string(),
        action: action.as_str().to_string(),
        device_id: device_id.to_string(),
        plan,
        plan_hash,
    })
}

/// The production transport: HTTPS POST /rpc with the
/// console certificate pinned by DER body.
pub struct HttpsConsoleTransport {
    addr: String,
    server_name: String,
    config: Arc<rustls::ClientConfig>,
}

impl HttpsConsoleTransport {
    /// Pin the certificate whose DER body is given (read
    /// from the host's console directory at pairing time).
    pub fn new(addr: &str, pinned_cert_der: &[u8]) -> Result<HttpsConsoleTransport, String> {
        let verifier = Arc::new(PinVerifier {
            pinned: pinned_cert_der.to_vec(),
        });
        let config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        Ok(HttpsConsoleTransport {
            addr: addr.to_string(),
            server_name: "localhost".to_string(),
            config: Arc::new(config),
        })
    }

    /// POST one JSON-RPC envelope and return its `result`.
    async fn round_trip(&self, envelope: &Value) -> Result<Value, String> {
        use bacchetta::usb::transport::{ByteStream, TokioStream};
        let stream = tokio::net::TcpStream::connect(&self.addr)
            .await
            .map_err(|e| format!("console connect {}: {e}", self.addr))?;
        let boxed: Box<dyn ByteStream> = Box::new(TokioStream::new(stream));
        let connector = rustls::ClientConnection::new(
            self.config.clone(),
            rustls::pki_types::ServerName::try_from(self.server_name.clone())
                .map_err(|e| format!("server name: {e}"))?,
        )
        .map_err(|e| format!("TLS: {e}"))?;
        let mut tls = PinnedTls {
            conn: connector,
            stream: boxed,
            plain: Vec::new(),
            pos: 0,
            cipher: Vec::new(),
        };
        tls.handshake().await?;
        let body = envelope.to_string();
        let request = format!(
            "POST /rpc HTTP/1.1\r\nhost: {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
            self.addr,
            body.len(),
            body
        );
        tls.write_plain(request.as_bytes()).await?;
        let mut raw = Vec::new();
        loop {
            let chunk = tls.read_some().await?;
            if chunk.is_empty() {
                break;
            }
            raw.extend_from_slice(&chunk);
        }
        let text = String::from_utf8_lossy(&raw);
        let Some(at) = text.find("\r\n\r\n") else {
            let head: String = text.chars().take(80).collect();
            return Err(format!(
                "console response has no header terminator ({} bytes, starts {head:?})",
                raw.len()
            ));
        };
        let parsed: Value = serde_json::from_str(&text[at + 4..])
            .map_err(|e| format!("console response parse: {e}"))?;
        if let Some(error) = parsed.get("error") {
            return Err(format!("console rpc error: {error}"));
        }
        Ok(parsed.get("result").cloned().unwrap_or(Value::Null))
    }
}

impl ConsoleTransport for HttpsConsoleTransport {
    fn rpc<'a>(&'a self, method: &'a str, params: Value) -> RpcFuture<'a> {
        Box::pin(async move {
            let envelope = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
            self.round_trip(&envelope).await
        })
    }
}

/// A certificate verifier that accepts exactly the pinned
/// certificate body — the console's pairing posture.
#[derive(Debug)]
struct PinVerifier {
    pinned: Vec<u8>,
}

impl rustls::client::danger::ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if end_entity.as_ref() == self.pinned.as_slice() {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "console certificate does not match the pinned certificate".to_string(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::ED25519,
        ]
    }
}

/// A minimal rustls client pump over the tree's ByteStream
/// seam (the console-side analogue of the device TLS pump).
struct PinnedTls {
    conn: rustls::ClientConnection,
    stream: Box<dyn bacchetta::usb::transport::ByteStream>,
    plain: Vec<u8>,
    pos: usize,
    /// Ciphertext read from the socket but not yet consumed
    /// by rustls. `read_tls` consumes only what its deframer
    /// has room for; dropping the remainder (the naive
    /// cursor pattern) desynchronises any payload larger
    /// than one record, so the tail is retained here.
    cipher: Vec<u8>,
}

impl PinnedTls {
    async fn flush_tls(&mut self) -> Result<(), String> {
        while self.conn.wants_write() {
            let mut out = Vec::new();
            self.conn
                .write_tls(&mut out)
                .map_err(|e| format!("write_tls: {e}"))?;
            if out.is_empty() {
                break;
            }
            self.stream
                .write_all(&out)
                .await
                .map_err(|e| e.to_string())?;
        }
        self.stream.flush().await.map_err(|e| e.to_string())
    }

    async fn pump_read(&mut self) -> Result<usize, String> {
        let mut buf = [0u8; 16 * 1024];
        let n = self
            .stream
            .read_some(&mut buf)
            .await
            .map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("the host closed the stream inside the TLS conversation".to_string());
        }
        self.cipher.extend_from_slice(&buf[..n]);
        let mut consumed = 0;
        while !self.cipher.is_empty() {
            let mut cursor = std::io::Cursor::new(&self.cipher[..]);
            let read = self
                .conn
                .read_tls(&mut cursor)
                .map_err(|e| format!("read_tls: {e}"))?;
            if read == 0 {
                break;
            }
            self.cipher.drain(..read);
            consumed += read;
            self.conn
                .process_new_packets()
                .map_err(|e| format!("TLS: {e}"))?;
        }
        Ok(consumed)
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

    /// Drive the handshake: flush pending writes first each
    /// round, then read while the peer has flights to send.
    /// The final flush matters in TLS 1.3: the server queues
    /// post-handshake tickets when it processes the client's
    /// Finished, and this side's state machine waits for
    /// them — a loop that only flushes before reading
    /// deadlocks there.
    async fn handshake(&mut self) -> Result<(), String> {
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

    async fn read_some(&mut self) -> Result<Vec<u8>, String> {
        loop {
            if self.pos < self.plain.len() {
                let out = self.plain[self.pos..].to_vec();
                self.plain.clear();
                self.pos = 0;
                return Ok(out);
            }
            match self.pump_read().await {
                Ok(_) => self.drain_reader(),
                // The one expected end: the host closed after
                // its close_notify. Any other pump failure is
                // a real error and propagates.
                Err(e) if e.contains("closed the stream") => return Ok(Vec::new()),
                Err(e) => return Err(e),
            }
        }
    }

    async fn write_plain(&mut self, bytes: &[u8]) -> Result<(), String> {
        use std::io::Write;
        self.conn
            .writer()
            .write_all(bytes)
            .map_err(|e| format!("TLS writer: {e}"))?;
        self.flush_tls().await
    }
}
