//! The era guard: this server speaks exactly one protocol era
//! (2026-07-28), and the rmcp SDK's own negotiation would accept
//! older clients silently in places — so, as elsewhere in the
//! fleet, a small line-framing guard sits between real stdio and
//! the SDK's transport and enforces the contract itself:
//!
//! - one JSON value per line, frames capped at 4 MiB;
//! - an unparseable line is a `-32700` parse error;
//! - a legacy `initialize` is refused with the typed `-32022`
//!   error naming the one supported version — never served, never
//!   negotiated down;
//! - an unknown method is a `-32601`;
//! - notifications (frames with no `id`) are dropped UNEXECUTED;
//! - only `server/discover`, `tools/list`, and `tools/call`
//!   are forwarded to the SDK over an in-process duplex;
//!   responses are pumped back to real stdout. (`ping` is not
//!   forwarded: the modern era serves no ping — the SDK answers
//!   it `-32601` itself — so the guard owns that refusal like
//!   every other unserved method's.)
//!
//! Simplification vs the fleet's fullest guards (e.g. neemu's):
//! refusal writes and pumped responses share one stdout mutex
//! rather than a ticket-ordering layer. A refusal is written only
//! for a frame the SDK never sees, so no SDK response for the
//! same frame can race it; ordering across unrelated concurrent
//! calls is not part of this server's contract (its tools are
//! read-only and idempotent). The shortfall is named here so a
//! future reader does not mistake it for the full pattern.

use std::sync::Arc;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, Stdout, WriteHalf, split};
use tokio::sync::Mutex;

const MAX_LINE_BYTES: u64 = 4 * 1024 * 1024;
pub const ERA: &str = "2026-07-28";
const FORWARDED: [&str; 3] = ["server/discover", "tools/list", "tools/call"];

#[derive(Clone)]
pub struct SharedStdout {
    inner: Arc<Mutex<Stdout>>,
}

impl SharedStdout {
    pub fn new(stdout: Stdout) -> SharedStdout {
        SharedStdout {
            inner: Arc::new(Mutex::new(stdout)),
        }
    }

    pub async fn write_line(&self, line: &str) {
        let mut stdout = self.inner.lock().await;
        let _ = stdout.write_all(line.as_bytes()).await;
        let _ = stdout.write_all(b"\n").await;
        let _ = stdout.flush().await;
    }
}

pub type GuardWrite = WriteHalf<DuplexStream>;
pub type PumpRead = ReadHalf<DuplexStream>;

/// Split a duplex into the guard's write half and the pump's read
/// half, as `main` wires them.
pub fn split_duplex(stream: DuplexStream) -> (GuardWrite, PumpRead) {
    let (read, write) = split(stream);
    (write, read)
}

async fn write_error(stdout: &SharedStdout, id: Value, code: i32, message: String, data: Option<Value>) {
    let mut error = json!({"code": code, "message": message});
    if let Some(data) = data {
        error["data"] = data;
    }
    let frame = json!({"jsonrpc": "2.0", "id": id, "error": error});
    stdout.write_line(&frame.to_string()).await;
}

/// Pump SDK responses from the duplex to real stdout until the
/// duplex closes.
pub async fn pump_responses(read: PumpRead, stdout: SharedStdout) {
    let mut reader = BufReader::new(read);
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if !trimmed.is_empty() {
                    stdout.write_line(trimmed).await;
                }
            }
        }
    }
}

/// Read real stdin line by line, enforce the era contract, and
/// forward admissible request lines to the SDK. Returns at EOF
/// or when the duplex closes.
pub async fn run(stdin: tokio::io::Stdin, mut write: GuardWrite, stdout: SharedStdout) {
    let mut reader = BufReader::new(stdin);
    let mut line = String::new();
    loop {
        line.clear();
        // Bounded read: at most the cap plus one byte, so an
        // over-long line is detected, not buffered whole.
        let read = (&mut reader)
            .take(MAX_LINE_BYTES + 1)
            .read_line(&mut line)
            .await;
        match read {
            Ok(0) => return,
            Err(_) => return,
            Ok(_) => {}
        }
        if (line.len() as u64) > MAX_LINE_BYTES {
            write_error(
                &stdout,
                Value::Null,
                -32700,
                "parse error: message exceeds size limit".to_string(),
                None,
            )
            .await;
            // Drain the remainder of the over-long line.
            if !line.ends_with('\n') {
                let mut chunk = String::new();
                loop {
                    chunk.clear();
                    match (&mut reader)
                        .take(MAX_LINE_BYTES + 1)
                        .read_line(&mut chunk)
                        .await
                    {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {
                            if chunk.ends_with('\n') {
                                break;
                            }
                        }
                    }
                }
            }
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let frame: Value = match serde_json::from_str(trimmed) {
            Ok(value) => value,
            Err(e) => {
                write_error(
                    &stdout,
                    Value::Null,
                    -32700,
                    format!("parse error: {e}"),
                    None,
                )
                .await;
                continue;
            }
        };
        let Some(object) = frame.as_object() else {
            write_error(
                &stdout,
                Value::Null,
                -32600,
                "invalid request: frame is not a JSON object".to_string(),
                None,
            )
            .await;
            continue;
        };
        // A frame with no id is a notification: dropped
        // unexecuted, per the fleet contract.
        let Some(id) = object.get("id").cloned() else {
            continue;
        };
        let method = object
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if method == "initialize" {
            let requested = object
                .get("params")
                .and_then(|p| p.get("protocolVersion"))
                .cloned()
                .unwrap_or(Value::Null);
            write_error(
                &stdout,
                id,
                -32022,
                "Unsupported protocol version".to_string(),
                Some(json!({"requested": requested, "supported": [ERA]})),
            )
            .await;
            continue;
        }
        if FORWARDED.contains(&method.as_str()) {
            let mut bytes = trimmed.as_bytes().to_vec();
            bytes.push(b'\n');
            if write.write_all(&bytes).await.is_err() || write.flush().await.is_err() {
                return;
            }
            continue;
        }
        write_error(
            &stdout,
            id,
            -32601,
            format!("method not found: {method}"),
            None,
        )
        .await;
    }
}
