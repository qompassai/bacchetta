//! Transport seams for the USB backend.
//!
//! Two seams, both deliberately small:
//!
//! - [`ByteStream`] — one ordered byte stream with bounded reads
//!   and writes. Production streams are the usbmuxd endpoint (a
//!   Unix socket on Unix, TCP on Windows) and the per-device
//!   pipes `Connect` turns it into; test
//!   streams are in-memory duplex pipes whose far end is the
//!   simulated peer. The protocol modules speak only to this
//!   trait, so the wire code the fixtures exercise is the wire
//!   code production runs.
//! - [`MuxFactory`] — opens a fresh stream to usbmuxd. A factory
//!   (not a shared connection) because a successful usbmux
//!   `Connect` consumes its stream: the mux conversation ends
//!   and the same stream becomes the device pipe.
//!
//! Every read and write carries the stage bounds: a per-operation
//! timeout and a hard message-size cap, enforced in the framing
//! modules, so a wedged or hostile peer cannot hold a call open
//! or make it allocate without limit.

use std::future::Future;
use std::io;
#[cfg(unix)]
use std::path::PathBuf;
use std::pin::Pin;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Bound on one framed message, either protocol. Plist control
/// messages are kilobytes; the largest legitimate payloads
/// (certificates, escrow bags) are far under this.
pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

/// Bound on one transport operation's wall clock.
pub const TRANSPORT_TIMEOUT: Duration = Duration::from_secs(20);

/// A future the transport traits return. Boxed so the traits stay
/// object-shaped without a futures dependency.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug)]
pub struct UsbError {
    pub code: &'static str,
    pub message: String,
}

impl UsbError {
    pub fn new(code: &'static str, message: impl Into<String>) -> UsbError {
        UsbError {
            code,
            message: message.into(),
        }
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({"error": {"code": self.code, "message": self.message}})
    }
}

pub type UsbResult<T> = Result<T, UsbError>;

impl std::fmt::Display for UsbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for UsbError {}

impl From<io::Error> for UsbError {
    fn from(e: io::Error) -> UsbError {
        UsbError::new("transport_io", format!("transport I/O failed: {e}"))
    }
}

impl From<crate::plist::PlistError> for UsbError {
    fn from(e: crate::plist::PlistError) -> UsbError {
        UsbError::new(e.code, e.message)
    }
}

/// One ordered byte stream. Implementations: the usbmuxd socket
/// stream and in-memory duplex streams in tests.
pub trait ByteStream: Send {
    fn read_exact<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<()>>;
    /// Read up to `buf.len()` bytes; returns how many arrived.
    /// The TLS pump drives this — record boundaries are its own.
    fn read_some<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>>;
    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>>;
    fn flush<'a>(&'a mut self) -> BoxFuture<'a, io::Result<()>>;
}

/// A byte stream over any tokio async read/write pair (the
/// usbmuxd `UnixStream`, a `TcpStream`, or a test duplex).
pub struct TokioStream<S> {
    inner: S,
}

impl<S> TokioStream<S> {
    pub fn new(inner: S) -> TokioStream<S> {
        TokioStream { inner }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S> ByteStream for TokioStream<S>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    fn read_exact<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            self.inner.read_exact(buf).await?;
            Ok(())
        })
    }

    fn read_some<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move { self.inner.read(buf).await })
    }

    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            self.inner.write_all(buf).await?;
            Ok(())
        })
    }

    fn flush<'a>(&'a mut self) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move { self.inner.flush().await })
    }
}

/// Opens a fresh stream to usbmuxd.
pub trait MuxFactory: Send + Sync {
    fn open_mux(&self) -> BoxFuture<'_, UsbResult<Box<dyn ByteStream>>>;
}

/// The production factory: the system usbmuxd.
///
/// The mux endpoint is platform-shaped. On Unix, usbmuxd serves
/// a Unix socket at the standard path `/var/run/usbmuxd`. On
/// Windows there are no Unix sockets: the Apple Mobile Device
/// Service serves the same usbmux protocol over TCP at
/// `127.0.0.1:27015`, the standard usbmux port. The override
/// variable `BACCHETTA_USBMUXD_SOCKET` names the endpoint on
/// both platforms — a socket path on Unix, a `host:port`
/// address on Windows — for nonstandard hosts and test
/// harnesses.
pub struct SystemMuxFactory {
    #[cfg(unix)]
    socket_path: PathBuf,
    #[cfg(not(unix))]
    address: std::net::SocketAddr,
}

/// The standard usbmux TCP port, and the loopback endpoint
/// Windows' Apple Mobile Device Service listens on.
#[cfg(not(unix))]
const DEFAULT_MUX_ADDRESS: &str = "127.0.0.1:27015";

impl SystemMuxFactory {
    #[cfg(unix)]
    pub fn from_env() -> SystemMuxFactory {
        let socket_path = std::env::var_os("BACCHETTA_USBMUXD_SOCKET")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/var/run/usbmuxd"));
        SystemMuxFactory { socket_path }
    }

    #[cfg(not(unix))]
    pub fn from_env() -> SystemMuxFactory {
        let address = std::env::var("BACCHETTA_USBMUXD_SOCKET")
            .ok()
            .filter(|v| !v.is_empty())
            .and_then(|v| v.parse::<std::net::SocketAddr>().ok())
            .unwrap_or_else(|| {
                DEFAULT_MUX_ADDRESS
                    .parse()
                    .expect("the constant mux address parses")
            });
        SystemMuxFactory { address }
    }

    #[cfg(unix)]
    pub fn with_path(socket_path: PathBuf) -> SystemMuxFactory {
        SystemMuxFactory { socket_path }
    }

    #[cfg(not(unix))]
    pub fn with_address(address: std::net::SocketAddr) -> SystemMuxFactory {
        SystemMuxFactory { address }
    }

    /// The endpoint in the shape the error messages name it.
    fn describe(&self) -> String {
        #[cfg(unix)]
        {
            format!("socket {}", self.socket_path.display())
        }
        #[cfg(not(unix))]
        {
            format!("tcp {}", self.address)
        }
    }

    /// One connect attempt in the platform's native shape; the
    /// caller bounds it with the transport timeout.
    async fn connect(&self) -> io::Result<Box<dyn ByteStream>> {
        #[cfg(unix)]
        {
            let stream = tokio::net::UnixStream::connect(&self.socket_path).await?;
            Ok(Box::new(TokioStream::new(stream)) as Box<dyn ByteStream>)
        }
        #[cfg(not(unix))]
        {
            let stream = tokio::net::TcpStream::connect(self.address).await?;
            Ok(Box::new(TokioStream::new(stream)) as Box<dyn ByteStream>)
        }
    }
}

impl MuxFactory for SystemMuxFactory {
    fn open_mux(&self) -> BoxFuture<'_, UsbResult<Box<dyn ByteStream>>> {
        Box::pin(async move {
            let stream = tokio::time::timeout(TRANSPORT_TIMEOUT, self.connect())
                .await
                .map_err(|_| {
                    UsbError::new(
                        "transport_unavailable",
                        format!(
                            "usbmuxd {} did not answer within {}s",
                            self.describe(),
                            TRANSPORT_TIMEOUT.as_secs()
                        ),
                    )
                })?
                .map_err(|e| {
                    UsbError::new(
                        "transport_unavailable",
                        format!("cannot connect to usbmuxd at {}: {e}", self.describe()),
                    )
                })?;
            Ok(stream)
        })
    }
}

/// Read exactly `buf.len()` bytes or fail with a timeout error.
pub async fn read_bounded(stream: &mut dyn ByteStream, buf: &mut [u8]) -> UsbResult<()> {
    match tokio::time::timeout(TRANSPORT_TIMEOUT, stream.read_exact(buf)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(UsbError::from(e)),
        Err(_) => Err(UsbError::new(
            "transport_timeout",
            format!(
                "peer did not deliver {} bytes within {}s",
                buf.len(),
                TRANSPORT_TIMEOUT.as_secs()
            ),
        )),
    }
}

/// Write all of `buf` and flush, or fail with a timeout error.
pub async fn write_bounded(stream: &mut dyn ByteStream, buf: &[u8]) -> UsbResult<()> {
    match tokio::time::timeout(TRANSPORT_TIMEOUT, async {
        stream.write_all(buf).await?;
        stream.flush().await
    })
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(UsbError::from(e)),
        Err(_) => Err(UsbError::new(
            "transport_timeout",
            format!(
                "peer did not accept {} bytes within {}s",
                buf.len(),
                TRANSPORT_TIMEOUT.as_secs()
            ),
        )),
    }
}
