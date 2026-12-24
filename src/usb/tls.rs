//! The lockdown session TLS upgrade (DESIGN.md §1).
//!
//! When `StartSession` answers `EnableSessionSSL`, the plain
//! stream upgrades to TLS before any further lockdown traffic.
//! The trust model is the pair record itself — there is no CA
//! hierarchy to consult and no hostname to check:
//!
//! - the device must present exactly the device certificate
//!   the pair record pins (byte equality; anything else is a
//!   refusal, not a warning), and
//! - the host authenticates with the pair record's host
//!   certificate and key.
//!
//! rustls carries the handshake. The custom verifier exists
//! for exactly the pin check: its chain verdict is "the
//! presented end-entity is the pinned certificate", and the
//! handshake-signature checks delegate to the provider's
//! WebPKI signature verification. The dangerous-builder
//! surface is used to install that verifier — not to weaken
//! verification, but to replace a hostname check that cannot
//! apply with a pin check that is strictly stronger for a
//! paired device.
//!
//! The pump is manual (rustls over the async [`ByteStream`]
//! seam, in the `mdmhttp` spirit of driving rustls connections
//! directly): decrypted plaintext is buffered, ciphertext is
//! flushed whenever rustls asks, and every wait is bounded by
//! the transport timeout at the framing layer above.

use std::io::{Read, Write};
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError, SignatureScheme,
};
use rustls_pki_types::pem::PemObject;

use super::lockdown::LockdownClient;
use super::pairrecord::PairRecord;
use super::transport::{ByteStream, UsbError, UsbResult};

/// The certificate verifier that pins the pair record's device
/// certificate.
#[derive(Debug)]
struct PinnedDeviceVerifier {
    pinned: CertificateDer<'static>,
}

impl ServerCertVerifier for PinnedDeviceVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if end_entity.as_ref() == self.pinned.as_ref() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn cert_der(pem: &[u8], what: &str) -> UsbResult<CertificateDer<'static>> {
    CertificateDer::from_pem_slice(pem).map_err(|e| {
        UsbError::new(
            "tls_material_invalid",
            format!("the pair record's {what} is not a PEM certificate: {e}"),
        )
    })
}

fn build_client_config(record: &PairRecord) -> UsbResult<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let device_cert = cert_der(&record.device_certificate_pem, "device certificate")?;
    let host_cert = cert_der(&record.host_certificate_pem, "host certificate")?;
    let host_key = PrivateKeyDer::from_pem_slice(&record.host_private_key_pem).map_err(|e| {
        UsbError::new(
            "tls_material_invalid",
            format!("the pair record's host key is not a PEM private key: {e}"),
        )
    })?;
    let verifier = PinnedDeviceVerifier {
        pinned: device_cert,
    };
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| UsbError::new("tls_material_invalid", format!("protocol versions: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_auth_cert(vec![host_cert], host_key)
        .map_err(|e| {
            UsbError::new(
                "tls_material_invalid",
                format!("host client-auth material unusable: {e}"),
            )
        })?;
    Ok(config)
}

/// A lockdown byte stream upgraded to TLS.
pub struct TlsByteStream {
    conn: ClientConnection,
    stream: Box<dyn ByteStream>,
    /// Decrypted plaintext read from rustls but not yet handed
    /// to the caller.
    plain: Vec<u8>,
    plain_pos: usize,
    /// Ciphertext read from the stream but not yet consumed
    /// by rustls. `read_tls` consumes only what its deframer
    /// has room for; dropping the remainder (the naive
    /// cursor pattern) desynchronises any payload larger
    /// than one record, so the tail is retained here.
    /// (Found by the Rung 5 console work, whose 33 KiB
    /// catalogue response is the lane's first multi-record
    /// TLS payload; cured here at the root, 2026-12-23.)
    cipher: Vec<u8>,
}

impl TlsByteStream {
    /// Run the handshake to completion, bounded by the caller's
    /// framing timeouts on each underlying operation. Flush
    /// first each round and once more at the end: in TLS 1.3
    /// the peer queues post-handshake messages when it
    /// processes the final flight, and a loop that only
    /// flushes before reading can deadlock waiting for them
    /// (the Rung 5 console finding, 2026-12-23).
    async fn handshake(mut self) -> UsbResult<TlsByteStream> {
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
        self.flush_tls().await?;
        Ok(self)
    }

    async fn flush_tls(&mut self) -> UsbResult<()> {
        while self.conn.wants_write() {
            let mut out = Vec::new();
            self.conn
                .write_tls(&mut out)
                .map_err(|e| UsbError::new("tls_io", format!("write_tls: {e}")))?;
            if out.is_empty() {
                break;
            }
            self.stream.write_all(&out).await.map_err(UsbError::from)?;
        }
        self.stream.flush().await.map_err(UsbError::from)
    }

    /// Feed the connection whatever ciphertext is available and
    /// process it. Returns how many ciphertext bytes were
    /// consumed by rustls.
    async fn pump_read(&mut self) -> UsbResult<usize> {
        let mut buf = [0u8; 16 * 1024];
        let n = self
            .stream
            .read_some(&mut buf)
            .await
            .map_err(UsbError::from)?;
        if n == 0 {
            return Err(UsbError::new(
                "tls_io",
                "the peer closed the stream inside the TLS conversation",
            ));
        }
        self.cipher.extend_from_slice(&buf[..n]);
        let mut consumed = 0;
        while !self.cipher.is_empty() {
            let mut cursor = std::io::Cursor::new(&self.cipher[..]);
            let read = self
                .conn
                .read_tls(&mut cursor)
                .map_err(|e| UsbError::new("tls_io", format!("read_tls: {e}")))?;
            if read == 0 {
                break;
            }
            self.cipher.drain(..read);
            consumed += read;
            self.conn
                .process_new_packets()
                .map_err(|e| UsbError::new("tls_protocol_error", format!("TLS: {e}")))?;
        }
        Ok(consumed)
    }

    /// Pull decrypted plaintext into the local buffer.
    fn drain_reader(&mut self) {
        let mut chunk = [0u8; 16 * 1024];
        loop {
            match self.conn.reader().read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => self.plain.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
        }
    }
}

impl ByteStream for TlsByteStream {
    fn read_exact<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> super::transport::BoxFuture<'a, std::io::Result<()>> {
        Box::pin(async move {
            let mut filled = 0;
            while filled < buf.len() {
                if self.plain_pos < self.plain.len() {
                    let take = (self.plain.len() - self.plain_pos).min(buf.len() - filled);
                    buf[filled..filled + take]
                        .copy_from_slice(&self.plain[self.plain_pos..self.plain_pos + take]);
                    self.plain_pos += take;
                    filled += take;
                    if self.plain_pos == self.plain.len() {
                        self.plain.clear();
                        self.plain_pos = 0;
                    }
                    continue;
                }
                self.pump_read().await.map_err(std::io::Error::other)?;
                self.drain_reader();
                // A pump that yields no plaintext (a handshake
                // flight, a renegotiation) loops; the framing
                // layer's timeout bounds the whole read.
            }
            Ok(())
        })
    }

    fn read_some<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> super::transport::BoxFuture<'a, std::io::Result<usize>> {
        Box::pin(async move {
            if self.plain_pos < self.plain.len() {
                let take = (self.plain.len() - self.plain_pos).min(buf.len());
                buf[..take].copy_from_slice(&self.plain[self.plain_pos..self.plain_pos + take]);
                self.plain_pos += take;
                if self.plain_pos == self.plain.len() {
                    self.plain.clear();
                    self.plain_pos = 0;
                }
                return Ok(take);
            }
            self.pump_read().await.map_err(std::io::Error::other)?;
            self.drain_reader();
            let take = self.plain.len().min(buf.len());
            buf[..take].copy_from_slice(&self.plain[..take]);
            self.plain.drain(..take);
            Ok(take)
        })
    }

    fn write_all<'a>(
        &'a mut self,
        buf: &'a [u8],
    ) -> super::transport::BoxFuture<'a, std::io::Result<()>> {
        Box::pin(async move {
            self.conn
                .writer()
                .write_all(buf)
                .map_err(std::io::Error::other)?;
            self.flush_tls().await.map_err(std::io::Error::other)
        })
    }

    fn flush<'a>(&'a mut self) -> super::transport::BoxFuture<'a, std::io::Result<()>> {
        Box::pin(async move {
            self.conn.writer().flush().map_err(std::io::Error::other)?;
            self.flush_tls().await.map_err(std::io::Error::other)
        })
    }
}

/// Upgrade a plain lockdown stream to the session's TLS stream.
pub async fn upgrade(
    stream: Box<dyn ByteStream>,
    record: &PairRecord,
) -> UsbResult<Box<dyn ByteStream>> {
    let config = build_client_config(record)?;
    // The name is a formality under the pin verifier — the pin,
    // not the name, decides — but rustls requires a parseable
    // one.
    let server_name = ServerName::try_from("lockdown.device")
        .map_err(|_| UsbError::new("tls_material_invalid", "server name"))?
        .to_owned();
    let conn = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| UsbError::new("tls_protocol_error", format!("TLS connect: {e}")))?;
    let tls = TlsByteStream {
        conn,
        stream,
        plain: Vec::new(),
        plain_pos: 0,
        cipher: Vec::new(),
    };
    let tls = tls.handshake().await?;
    Ok(Box::new(tls) as Box<dyn ByteStream>)
}

impl LockdownClient {
    /// Replace this client's plain stream with the session TLS
    /// stream (the `StartSession` upgrade).
    pub async fn upgrade_session_tls(self, record: &PairRecord) -> UsbResult<LockdownClient> {
        let stream = upgrade(self.into_stream(), record).await?;
        Ok(LockdownClient::new(stream))
    }
}
