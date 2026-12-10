//! The MCP Apps protocol proof (SEP-1865) for the device
//! inventory board.
//!
//! A scripted client drives the real binary over stdio through
//! two sessions against a fixture inventory:
//! - Session A declares `io.modelcontextprotocol/ui` in its
//!   client capabilities: discover must advertise the extension
//!   back, the board must be listable and readable as a `ui://`
//!   resource with the Apps MIME type, and
//!   `bacchetta_device_list` must carry the
//!   `_meta.ui.resourceUri` link on its definition.
//! - Session B withholds the extension: `bacchetta_device_list`
//!   must still return the complete inventory as ordinary text,
//!   byte-identical to session A's — the App is an enhancement,
//!   never the only path.
//!
//! Plus adversarial reads: an unknown `ui://` URI is a typed
//! refusal, and a `resources/read` without a URI is refused at
//! the era guard. (The markup-payload case is covered by the
//! unit test in `src/app.rs`.)

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use rmcp::ServerHandler;
use serde_json::{Value, json};

use bacchetta::app;
use bacchetta::server::BacchettaServer;
use bacchetta::store::Store;

const TIMEOUT: Duration = Duration::from_secs(60);

// ---------- fixture inventory ----------

fn fixture_root(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("bacchetta-apps-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
}

/// One inventoried Android device, `alpha-phone`, in a fresh
/// BACCHETTA_HOME so the inventory under test is exactly this
/// fixture.
fn build_inventory(tag: &str) -> PathBuf {
    let root = fixture_root(tag);
    let home = root.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let inventory = json!({
        "devices": [{
            "id": "alpha-phone",
            "label": "Alpha Phone",
            "platform": "android",
            "transport": "serial-1",
            "enrollment": "not_applicable",
        }],
    });
    std::fs::write(
        home.join("inventory.json"),
        serde_json::to_string(&inventory).unwrap(),
    )
    .unwrap();
    root
}

// ---------- scripted client ----------

struct Session {
    stdin: std::process::ChildStdin,
    lines: mpsc::Receiver<String>,
    next_id: i64,
    _child: Child,
}

fn spawn_server(root: &Path) -> Session {
    let mut child = Command::new(env!("CARGO_BIN_EXE_bacchetta"))
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", root)
        .env("BACCHETTA_HOME", root.join("home"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn bacchetta");
    let stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if tx.send(line.clone()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    Session {
        stdin,
        lines: rx,
        next_id: 0,
        _child: child,
    }
}

fn meta(client_capabilities: Value) -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": client_capabilities,
    })
}

impl Session {
    fn rpc(&mut self, method: &str, params: Value) -> Value {
        self.next_id += 1;
        let id = self.next_id;
        let frame = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let mut line = serde_json::to_string(&frame).unwrap();
        line.push('\n');
        self.stdin.write_all(line.as_bytes()).unwrap();
        self.stdin.flush().unwrap();
        loop {
            let line = self
                .lines
                .recv_timeout(TIMEOUT)
                .unwrap_or_else(|_| panic!("no response to {method} within {TIMEOUT:?}"));
            let frame: Value = serde_json::from_str(&line).expect("response is JSON");
            if frame.get("id").and_then(Value::as_i64) == Some(id) {
                return frame;
            }
        }
    }

    fn discover(&mut self, client_capabilities: Value) -> Value {
        let frame = self.rpc(
            "server/discover",
            json!({"_meta": meta(client_capabilities)}),
        );
        assert!(frame.get("result").is_some(), "discover failed: {frame}");
        frame["result"].clone()
    }

    fn call_device_list(&mut self, client_capabilities: &Value) -> Value {
        let frame = self.rpc(
            "tools/call",
            json!({
                "name": "bacchetta_device_list",
                "arguments": {},
                "_meta": meta(client_capabilities.clone()),
            }),
        );
        let result = frame
            .get("result")
            .unwrap_or_else(|| panic!("call failed: {frame}"));
        let text = result["content"][0]["text"].as_str().expect("text content");
        serde_json::from_str(text).expect("device list text is JSON")
    }

    fn call_device_list_text(&mut self, client_capabilities: &Value) -> String {
        let frame = self.rpc(
            "tools/call",
            json!({
                "name": "bacchetta_device_list",
                "arguments": {},
                "_meta": meta(client_capabilities.clone()),
            }),
        );
        let result = frame
            .get("result")
            .unwrap_or_else(|| panic!("call failed: {frame}"));
        result["content"][0]["text"]
            .as_str()
            .expect("text content")
            .to_string()
    }
}

// ---------- unit-level checks ----------

#[test]
fn capabilities_advertise_the_apps_extension() {
    let dir = fixture_root("info");
    let store = Store::load(dir.join("inventory.json")).expect("fresh store");
    let info = BacchettaServer::new(store).get_info();
    assert!(info.capabilities.tools.is_some(), "tools capability kept");
    assert!(
        info.capabilities.resources.is_some(),
        "resources capability present"
    );
    let extensions = info.capabilities.extensions.expect("extensions advertised");
    let settings = extensions
        .get(app::UI_EXTENSION_ID)
        .expect("ui extension advertised");
    assert_eq!(settings["mimeTypes"], json!([app::APP_MIME_TYPE]));
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------- the two-session proof ----------

#[test]
fn apps_session_negotiates_fetches_and_falls_back() {
    let root = build_inventory("proof");
    let ui_caps = json!({
        "extensions": {
            app::UI_EXTENSION_ID: app::extension_settings(),
        },
    });

    // Session A — the client declares the Apps extension.
    let mut a = spawn_server(&root);
    let discovered = a.discover(ui_caps.clone());
    let advertised = &discovered["capabilities"]["extensions"][app::UI_EXTENSION_ID];
    assert_eq!(
        advertised["mimeTypes"],
        json!([app::APP_MIME_TYPE]),
        "discover advertises the Apps extension: {discovered}"
    );
    assert!(
        discovered["capabilities"]["tools"].is_object(),
        "tools capability present"
    );
    assert!(
        discovered["capabilities"]["resources"].is_object(),
        "resources capability present"
    );

    let frame = a.rpc("resources/list", json!({"_meta": meta(ui_caps.clone())}));
    let resources = frame["result"]["resources"]
        .as_array()
        .expect("resources array");
    assert_eq!(resources.len(), 1, "exactly one Apps surface");
    assert_eq!(resources[0]["uri"], app::BOARD_URI);
    assert_eq!(resources[0]["mimeType"], app::APP_MIME_TYPE);
    assert_eq!(
        resources[0]["_meta"]["ui"]["csp"]["connectDomains"],
        json!([])
    );
    assert_eq!(
        resources[0]["_meta"]["ui"]["csp"]["resourceDomains"],
        json!([])
    );
    assert_eq!(resources[0]["_meta"]["ui"]["permissions"], json!({}));

    let frame = a.rpc(
        "resources/read",
        json!({"uri": app::BOARD_URI, "_meta": meta(ui_caps.clone())}),
    );
    let contents = frame["result"]["contents"]
        .as_array()
        .expect("contents array");
    assert_eq!(contents.len(), 1);
    assert_eq!(contents[0]["mimeType"], app::APP_MIME_TYPE);
    let html = contents[0]["text"].as_str().expect("html text");
    assert!(
        html.contains("\"label\":\"Alpha Phone\""),
        "board is live data"
    );
    assert!(html.contains("id=\"board-data\""), "payload block present");

    let frame = a.rpc("tools/list", json!({"_meta": meta(ui_caps.clone())}));
    let tools = frame["result"]["tools"].as_array().expect("tools array");
    let list_tool = tools
        .iter()
        .find(|t| t["name"] == "bacchetta_device_list")
        .expect("bacchetta_device_list served");
    assert_eq!(
        list_tool["_meta"]["ui"]["resourceUri"],
        app::BOARD_URI,
        "the tool links its App resource"
    );

    let list_a_text = a.call_device_list_text(&ui_caps);
    let list_a = a.call_device_list(&ui_caps);
    assert_eq!(list_a["total"], 1);
    assert_eq!(list_a["devices"][0]["id"], "alpha-phone");
    drop(a);

    // Session B — the client withholds the extension entirely.
    let mut b = spawn_server(&root);
    b.discover(json!({}));
    let list_b_text = b.call_device_list_text(&json!({}));
    assert_eq!(
        list_a_text, list_b_text,
        "the text inventory is byte-identical with and without the extension"
    );
    drop(b);
    let _ = std::fs::remove_dir_all(&root);
}

// ---------- adversarial half ----------

#[test]
fn unknown_resource_read_is_a_typed_refusal() {
    let root = build_inventory("refusal");
    let mut s = spawn_server(&root);
    s.discover(json!({}));
    let frame = s.rpc(
        "resources/read",
        json!({"uri": "ui://bacchetta/nope", "_meta": meta(json!({}))}),
    );
    let error = frame.get("error").expect("error frame");
    assert_eq!(error["code"], -32602, "invalid params: {frame}");
    assert!(
        error["message"]
            .as_str()
            .unwrap_or("")
            .contains("unknown resource"),
        "message names the refusal: {frame}"
    );
    drop(s);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn read_without_uri_is_refused_at_the_guard() {
    let root = build_inventory("guard");
    let mut s = spawn_server(&root);
    s.discover(json!({}));
    let frame = s.rpc("resources/read", json!({"_meta": meta(json!({}))}));
    let error = frame.get("error").expect("error frame");
    assert_eq!(error["code"], -32602, "guard params error: {frame}");
    assert_eq!(error["message"], "resources/read requires a uri");
    drop(s);
    let _ = std::fs::remove_dir_all(&root);
}
