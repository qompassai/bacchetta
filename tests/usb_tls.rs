//! The lockdown session TLS upgrade, exercised end to end:
//! a rustls server peer on a Unix socket presents the
//! certificate the pair record pins, and a lockdown GetValue
//! round-trips over the upgraded stream. The negative control
//! pins a different certificate — the upgrade must refuse.
//!
//! The server identity is a real minted host identity (the
//! tree's openssl route), so the handshake, the pin check,
//! and the pump all run on genuine TLS material.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;

use serde_json::json;

use bacchetta::plist;
use bacchetta::usb::hostidentity::HostIdentity;
use bacchetta::usb::lockdown::LockdownClient;
use bacchetta::usb::pairrecord::PairRecord;
use bacchetta::usb::tls;
use bacchetta::usb::transport::TokioStream;

const BUID: &str = "F1XTURE0-BU1D-4000-8000-000000000001";

fn temp_home(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bacchetta-usb-tls-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("home");
    dir
}

fn record_for(identity: &HostIdentity, pinned_cert_pem: Vec<u8>) -> PairRecord {
    PairRecord {
        host_id: identity.host_id.clone(),
        system_buid: identity.system_buid.clone(),
        host_certificate_pem: identity.host_certificate_pem.clone(),
        host_private_key_pem: identity.host_private_key_pem.clone(),
        device_certificate_pem: pinned_cert_pem,
        root_certificate_pem: identity.root_certificate_pem.clone(),
        root_private_key_pem: identity.root_private_key_pem.clone(),
        escrow_bag: None,
        wifi_mac_address: None,
    }
}

/// Serve one TLS lockdown exchange on a socket: read one
/// GetValue frame, answer it. Runs on a std thread (the
/// blocking rustls StreamOwned idiom, as in mdmhttp).
fn serve_once(socket_path: PathBuf, cert_pem: Vec<u8>, key_pem: Vec<u8>) {
    let listener = std::os::unix::net::UnixListener::bind(&socket_path).expect("bind");
    let Ok((stream, _)) = listener.accept() else {
        return;
    };
    use rustls_pki_types::pem::PemObject;
    let cert = rustls_pki_types::CertificateDer::from_pem_slice(&cert_pem).expect("cert");
    let key = rustls_pki_types::PrivateKeyDer::from_pem_slice(&key_pem).expect("key");
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("server config");
    let conn = rustls::ServerConnection::new(Arc::new(config)).expect("conn");
    let mut tls_stream = rustls::StreamOwned::new(conn, stream);
    let mut prefix = [0u8; 4];
    if tls_stream.read_exact(&mut prefix).is_err() {
        return; // the refusal control lands here
    }
    let len = u32::from_be_bytes(prefix) as usize;
    let mut body = vec![0u8; len];
    tls_stream.read_exact(&mut body).expect("frame body");
    let request = plist::parse(&body).expect("request plist");
    assert_eq!(request["Request"], "GetValue");
    let response = plist::to_string(&json!({
        "Request": "GetValue",
        "Result": "Success",
        "Value": "Fixture iPhone",
    }))
    .expect("response plist");
    tls_stream
        .write_all(&(response.len() as u32).to_be_bytes())
        .expect("write prefix");
    tls_stream
        .write_all(response.as_bytes())
        .expect("write body");
    tls_stream.flush().expect("flush");
}

async fn wait_for_socket(path: &PathBuf) {
    for _ in 0..50 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("server socket never appeared");
}

#[tokio::test]
async fn tls_upgrade_round_trips_a_lockdown_value() {
    let home = temp_home("exchange");
    let identity = HostIdentity::load_or_create(&home, BUID).expect("mint");
    // The "device" presents the identity's host certificate;
    // the pair record pins exactly that certificate.
    let record = record_for(&identity, identity.host_certificate_pem.clone());
    let socket_path = home.join("lockdown-tls.sock");
    let server = std::thread::spawn({
        let socket_path = socket_path.clone();
        let cert = identity.host_certificate_pem.clone();
        let key = identity.host_private_key_pem.clone();
        move || serve_once(socket_path, cert, key)
    });
    wait_for_socket(&socket_path).await;
    let stream = tokio::net::UnixStream::connect(&socket_path)
        .await
        .expect("connect");
    let upgraded = tls::upgrade(Box::new(TokioStream::new(stream)), &record)
        .await
        .expect("upgrade");
    let mut client = LockdownClient::new(upgraded);
    let value = client.get_value("DeviceName").await.expect("get value");
    assert_eq!(value, json!("Fixture iPhone"));
    server.join().expect("server thread");
    let _ = std::fs::remove_dir_all(&home);
}

#[tokio::test]
async fn tls_upgrade_refuses_an_unpinned_certificate() {
    let home = temp_home("refuse");
    let identity = HostIdentity::load_or_create(&home, BUID).expect("mint");
    let other_home = temp_home("refuse-other");
    let other = HostIdentity::load_or_create(&other_home, BUID).expect("mint other");
    // The record pins `other`'s certificate; the server
    // presents `identity`'s. The upgrade must refuse.
    let record = record_for(&identity, other.host_certificate_pem.clone());
    let socket_path = home.join("lockdown-tls.sock");
    let server = std::thread::spawn({
        let socket_path = socket_path.clone();
        let cert = identity.host_certificate_pem.clone();
        let key = identity.host_private_key_pem.clone();
        move || serve_once(socket_path, cert, key)
    });
    wait_for_socket(&socket_path).await;
    let stream = tokio::net::UnixStream::connect(&socket_path)
        .await
        .expect("connect");
    let outcome = tls::upgrade(Box::new(TokioStream::new(stream)), &record).await;
    assert!(outcome.is_err(), "an unpinned certificate must refuse");
    let _ = server.join();
    let _ = std::fs::remove_dir_all(&home);
    let _ = std::fs::remove_dir_all(&other_home);
}
