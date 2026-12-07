// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Private CA trust and certificate pin, through a real TLS handshake: a throwaway root,
//! intermediate and leaf (as Caddy `tls internal`: the server sends leaf + intermediate, the root
//! stays with the agent), a rustls server on 127.0.0.1 and the agent's own HTTP client.

use omnia_agent::tls::{agent_builder, is_certificate_refused, load_ca_file, read_ca_file};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

struct Pki {
    root_pem: String,
    chain: Vec<CertificateDer<'static>>,
    key: PrivatePkcs8KeyDer<'static>,
}

impl Pki {
    /// A root, an intermediate and a leaf for `names` (an IP address becomes an IP SAN).
    fn new(names: &[&str]) -> Pki {
        let ca_params = |cn: &str| {
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.distinguished_name.push(DnType::CommonName, cn);
            params
        };
        let root_key = KeyPair::generate().unwrap();
        let root = ca_params("Test Local Authority Root").self_signed(&root_key).unwrap();
        let intermediate_key = KeyPair::generate().unwrap();
        let intermediate = ca_params("Test Local Authority Intermediate").signed_by(&intermediate_key, &root, &root_key).unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        let leaf = CertificateParams::new(leaf_names).unwrap().signed_by(&leaf_key, &intermediate, &intermediate_key).unwrap();
        Pki {
            root_pem: root.pem(),
            chain: vec![leaf.der().clone(), intermediate.der().clone()],
            key: PrivatePkcs8KeyDer::from(leaf_key.serialize_der()),
        }
    }

    fn leaf_pin(&self) -> String {
        hex::encode(Sha256::digest(self.chain[0].as_ref()))
    }

    fn roots(&self) -> Vec<CertificateDer<'static>> {
        let path = temp_file("roots", self.root_pem.as_bytes());
        let certs = load_ca_file(&path).unwrap();
        let _ = std::fs::remove_file(path);
        certs
    }

    /// Serves one HTTPS request on 127.0.0.1; returns the port.
    fn serve_once(&self) -> u16 {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(self.chain.clone(), PrivateKeyDer::Pkcs8(self.key.clone_key()))
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((tcp, _)) = listener.accept() else { return };
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let mut tls = rustls::StreamOwned::new(rustls::ServerConnection::new(Arc::new(config)).unwrap(), tcp);
            let mut request = [0u8; 4096];
            if tls.read(&mut request).is_ok() {
                let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                tls.conn.send_close_notify();
                let _ = tls.flush();
            }
        });
        port
    }
}

fn temp_file(name: &str, bytes: &[u8]) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("omnia-agent-tls-{}-{n}-{name}", std::process::id()));
    std::fs::write(&path, bytes).unwrap();
    path
}

/// One GET to the test server with the given trust; Ok(body) or the client's error.
fn get(server: &Pki, host: &str, pin: Option<&str>, ca: Option<&[CertificateDer<'static>]>) -> Result<String, String> {
    let port = server.serve_once();
    let agent = agent_builder(Duration::from_secs(5), pin, ca)?.build();
    let response = agent.get(&format!("https://{host}:{port}/")).call().map_err(|e| e.to_string())?;
    response.into_string().map_err(|e| e.to_string())
}

#[test]
fn the_private_ca_is_accepted_for_an_ip_address() {
    let server = Pki::new(&["127.0.0.1"]);
    assert_eq!(get(&server, "127.0.0.1", None, Some(&server.roots())).unwrap(), "ok");
}

#[test]
fn another_ca_is_refused() {
    let server = Pki::new(&["127.0.0.1"]);
    let other = Pki::new(&["127.0.0.1"]);
    let err = get(&server, "127.0.0.1", None, Some(&other.roots())).unwrap_err();
    // same subject names as our root, so webpki finds the issuer and the signature fails
    assert!(err.contains("invalid peer certificate"), "{err}");
}

#[test]
fn a_name_not_in_the_certificate_is_refused() {
    let server = Pki::new(&["omnia.lan"]);
    let err = get(&server, "127.0.0.1", None, Some(&server.roots())).unwrap_err();
    assert!(err.contains("not valid for name"), "{err}");
}

#[test]
fn ca_and_pin_must_both_pass() {
    let server = Pki::new(&["127.0.0.1"]);
    let other = Pki::new(&["127.0.0.1"]);
    let pin = server.leaf_pin();
    let wrong_pin = other.leaf_pin();
    assert_eq!(get(&server, "127.0.0.1", Some(&pin), Some(&server.roots())).unwrap(), "ok");
    assert!(get(&server, "127.0.0.1", Some(&wrong_pin), Some(&server.roots())).is_err(), "right CA, wrong pin");
    assert!(get(&server, "127.0.0.1", Some(&pin), Some(&other.roots())).is_err(), "right pin, wrong CA");
}

#[test]
fn the_pin_alone_works_as_before_and_no_trust_means_public_roots() {
    let server = Pki::new(&["omnia.lan"]);
    // a pin alone ignores chain and name, as before the private CA existed
    assert_eq!(get(&server, "127.0.0.1", Some(&server.leaf_pin()), None).unwrap(), "ok");
    assert!(get(&server, "127.0.0.1", Some(&Pki::new(&["omnia.lan"]).leaf_pin()), None).is_err());
    // neither: the public CA check, which a private CA does not pass
    assert!(get(&server, "127.0.0.1", None, None).is_err());
}

#[test]
fn ca_files_without_a_certificate_give_a_clear_error() {
    let missing = std::env::temp_dir().join("omnia-agent-tls-no-such-file.pem");
    assert!(read_ca_file(&missing).unwrap_err().contains("not readable"));
    let not_pem = temp_file("not-pem", b"just some text, not a certificate\n");
    assert!(read_ca_file(&not_pem).unwrap_err().contains("contains no PEM certificate"));
    let binary = temp_file("binary", &[0x30, 0x82, 0x01, 0x0a, 0xff, 0x00]);
    assert!(read_ca_file(&binary).unwrap_err().contains("contains no PEM certificate"));
    let key_only = temp_file("key", KeyPair::generate().unwrap().serialize_pem().as_bytes());
    assert!(read_ca_file(&key_only).unwrap_err().contains("contains no PEM certificate"));
    let broken = temp_file("broken", b"-----BEGIN CERTIFICATE-----\n!!!not base64!!!\n-----END CERTIFICATE-----\n");
    assert!(read_ca_file(&broken).unwrap_err().contains("not valid PEM"));
    // two roots in one file are both kept
    let two = format!("{}{}", Pki::new(&["a"]).root_pem, Pki::new(&["b"]).root_pem);
    let both = temp_file("two", two.as_bytes());
    assert_eq!(read_ca_file(&both).unwrap().1.len(), 2);
    for path in [not_pem, binary, key_only, broken, both] {
        let _ = std::fs::remove_file(path);
    }
}

/// One GET to the test server with the given trust that must fail: the client's error.
fn refusal(server: &Pki, host: &str, pin: Option<&str>, ca: Option<&[CertificateDer<'static>]>) -> ureq::Error {
    let port = server.serve_once();
    let agent = agent_builder(Duration::from_secs(5), pin, ca).unwrap().build();
    agent.get(&format!("https://{host}:{port}/")).call().unwrap_err()
}

#[test]
fn a_refused_certificate_is_told_apart_from_an_unreachable_server() {
    // an antivirus or proxy re-signing the connection looks like any of these to the agent
    let server = Pki::new(&["127.0.0.1"]);
    let other = Pki::new(&["127.0.0.1"]);
    assert!(is_certificate_refused(&refusal(&server, "127.0.0.1", None, Some(&other.roots()))), "another CA");
    assert!(is_certificate_refused(&refusal(&server, "127.0.0.1", Some(&other.leaf_pin()), None)), "another pin");
    let named = Pki::new(&["omnia.lan"]);
    assert!(is_certificate_refused(&refusal(&named, "127.0.0.1", None, Some(&named.roots()))), "another name");
    // nothing listens on port 9 of loopback
    let closed = agent_builder(Duration::from_secs(5), Some(&server.leaf_pin()), None).unwrap().build().get("https://127.0.0.1:9/").call().unwrap_err();
    assert!(!is_certificate_refused(&closed));
}
