// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Built-in HTTPS on a real socket (session 4n B): TLS and plain HTTP on the same port, a rustls
//! client that trusts only the CA Omnia generated, the `Secure` session cookie on Omnia's own TLS,
//! the Admin card's state and the CA download, and a loopback client left in plain HTTP.

mod common;

use common::TestApp;
use omnia_backend_rust::http_limits::{self, Limits, Reporter, Tls};
use omnia_backend_rust::https;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

struct Server {
    addr: SocketAddr,
    app: TestApp,
    _stop: tokio::sync::oneshot::Sender<()>,
}

/// Omnia with `OMNIA_HTTPS=on` on 127.0.0.1 (the only way to have TLS on loopback).
async fn start(name: &str) -> Server {
    std::env::set_var(https::ENV, "on");
    let app = TestApp::new(name).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = https::start(&app.root, addr).await.expect("TLS on with OMNIA_HTTPS=on");
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let reporter = Reporter::new(app.ctx.audit.clone());
    let tls = Some(Tls { acceptor, port: addr.port() });
    tokio::spawn(http_limits::serve_with_tls(listener, app.router.clone(), Limits::default(), reporter, tls, async move {
        let _ = stopped.await;
    }));
    Server { addr, app, _stop: stop }
}

/// A rustls client that trusts only Omnia's local CA from `data/tls/ca.crt`.
fn client(root: &std::path::Path) -> tokio_rustls::TlsConnector {
    let pem = std::fs::read_to_string(root.join("data/tls/ca.crt")).unwrap();
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, body).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(der)).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(config))
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, request: &str) -> String {
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut seen = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buf)).await.expect("answer in time") {
            Ok(0) | Err(_) => break,
            Ok(n) => seen.extend_from_slice(&buf[..n]),
        }
    }
    String::from_utf8_lossy(&seen).into_owned()
}

async fn over_tls(server: &Server, request: &str) -> String {
    let tcp = TcpStream::connect(server.addr).await.unwrap();
    let name = rustls::pki_types::ServerName::IpAddress(server.addr.ip().into());
    let mut tls = client(&server.app.root).connect(name, tcp).await.expect("the certificate chains to Omnia's CA and names 127.0.0.1");
    exchange(&mut tls, request).await
}

async fn over_plain(server: &Server, request: &str) -> String {
    let mut tcp = TcpStream::connect(server.addr).await.unwrap();
    exchange(&mut tcp, request).await
}

fn get(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
}

/// [`get`] with the session cookie of `token`.
fn get_as(path: &str, token: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: omnia_session={token}\r\nConnection: close\r\n\r\n")
}

fn status_line(reply: &str) -> &str {
    reply.lines().next().unwrap_or_default()
}

fn body_json(reply: &str) -> serde_json::Value {
    let body = reply.split("\r\n\r\n").nth(1).unwrap_or_default();
    serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {reply}"))
}

#[tokio::test]
async fn tls_and_plain_http_share_the_port_and_loopback_stays_plain() {
    let server = start("tls-port").await;
    let secure = over_tls(&server, &get("/api/status")).await;
    assert!(status_line(&secure).contains("200"), "{secure}");
    // the same port in plain HTTP from this machine: served as before, never redirected
    let plain = over_plain(&server, &get("/api/status")).await;
    assert!(status_line(&plain).contains("200"), "{plain}");
    let page = over_plain(&server, &get("/login.html")).await;
    assert!(!status_line(&page).contains("308"), "a loopback client is not redirected: {page}");
    // no HSTS from the binary (a self-signed CA would make the warning impossible to pass)
    assert!(!secure.to_ascii_lowercase().contains("strict-transport-security"));
}

#[tokio::test]
async fn a_login_over_omnias_own_tls_gets_the_secure_host_cookie() {
    let server = start("tls-cookie").await;
    let hash = omnia_backend_rust::passwords::hash_password("Right-Pass-1");
    sqlx::query("INSERT INTO users (username, password, role) VALUES ('anna', ?, 'Worker')").bind(hash).execute(&server.app.pool).await.unwrap();
    let body = r#"{"username":"anna","password":"Right-Pass-1"}"#;
    let login = format!(
        "POST /api/login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let secure = over_tls(&server, &login).await;
    assert!(status_line(&secure).contains("200"), "{secure}");
    let cookie = secure.lines().find(|l| l.to_ascii_lowercase().starts_with("set-cookie: __host-omnia_session=")).unwrap_or_else(|| panic!("{secure}"));
    assert!(cookie.contains("; Secure"), "{cookie}");
    // the same login in plain HTTP (loopback): the plain cookie, never Secure
    let plain = over_plain(&server, &login).await;
    let cookie = plain.lines().find(|l| l.to_ascii_lowercase().starts_with("set-cookie: omnia_session=")).unwrap_or_else(|| panic!("{plain}"));
    assert!(!cookie.contains("Secure") && !plain.contains("__Host-"), "{plain}");
}

#[tokio::test]
async fn the_admin_card_shows_the_ca_and_offers_it_for_download() {
    let server = start("tls-card").await;
    // the loopback is not trusted on its own: an Admin's session
    let admin = common::session_with_user(&server.app.pool, "boss", "Administrator").await;
    let state = body_json(&over_tls(&server, &get_as("/api/system/https", &admin)).await);
    assert_eq!(state["state"], "native");
    assert_eq!(state["decision"], "on_forced");
    assert_eq!(state["request_https"], true);
    assert_eq!(state["certificate"]["source"], "omnia");
    let fingerprint = state["ca"]["sha256"].as_str().unwrap();
    assert_eq!(fingerprint.len(), 32 * 3 - 1, "{fingerprint}");
    assert!(state["certificate"]["names"].as_array().unwrap().iter().any(|n| n == "127.0.0.1"));
    let plain_state = body_json(&over_plain(&server, &get_as("/api/system/https", &admin)).await);
    assert_eq!(plain_state["request_https"], false);
    let ca = over_tls(&server, &get_as("/api/system/https/ca.crt", &admin)).await;
    assert!(status_line(&ca).contains("200") && ca.contains("-----BEGIN CERTIFICATE-----"), "{ca}");
    assert!(ca.to_ascii_lowercase().contains("filename=\"omnia-ca.crt\""));
    // the public hint for the login page notice
    let hint = body_json(&over_plain(&server, &get("/api/system/https/hint")).await);
    assert_eq!(hint["native"], true);
    // the state is process-wide and the other tests of this file start their own servers: a port
    assert!(hint["port"].as_u64().is_some_and(|p| p > 0), "{hint}");
}

#[tokio::test]
async fn a_client_that_never_finishes_the_handshake_is_closed() {
    std::env::set_var(https::ENV, "on");
    let app = TestApp::new("tls-slow").await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = https::start(&app.root, addr).await.unwrap();
    let limits = Limits { header_read_timeout: Duration::from_secs(1), ..Limits::default() };
    let (_stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(http_limits::serve_with_tls(listener, app.router.clone(), limits, Reporter::new(app.ctx.audit.clone()), Some(Tls { acceptor, port: addr.port() }), async move {
        let _ = stopped.await;
    }));
    let mut stream = TcpStream::connect(addr).await.unwrap();
    // the first byte of a TLS record, then nothing
    stream.write_all(&[0x16, 0x03]).await.unwrap();
    let mut buf = [0u8; 64];
    let closed = tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    })
    .await;
    assert!(closed.is_ok(), "the stalled handshake was cut by the header timeout");
}
