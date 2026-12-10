// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! WinRM client against a fake WS-Management server over real TLS (a test-only certificate in
//! `tests/fixtures/winrm/`). Covers the pinned-certificate trust model, the error codes the UI
//! translates and the Defender/Security Center reading of a PC protected by another antivirus.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use base64::Engine;
use omnia_backend_rust::service_checks::Policy;
use omnia_backend_rust::winrm::client::{fingerprint_of, Target};
use omnia_backend_rust::winrm::defender::{self, Command};
use omnia_backend_rust::winrm::read_defender;

const CERT: &[u8] = include_bytes!("../fixtures/winrm/test_only_cert.der");
const KEY: &[u8] = include_bytes!("../fixtures/winrm/test_only_key.pk8.der");
const LOOPBACK: Policy = Policy { allow_loopback: true };

/// What the fake PC answers to one fixed script: (stdout, exit code).
type Answer = fn(Command) -> (String, i64);

#[derive(Clone, Copy)]
enum Mode {
    Answer(Answer),
    Unauthorized,
}

fn server_config() -> Arc<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(CERT.to_vec())],
            rustls::pki_types::PrivateKeyDer::Pkcs8(KEY.to_vec().into()),
        )
        .unwrap();
    Arc::new(config)
}

/// The fixed script carried by a Command request, decoded from `-EncodedCommand`.
fn command_of(body: &str) -> Option<Command> {
    let b64 = body.split("-EncodedCommand ").nth(1)?.split('<').next()?.trim();
    let bytes = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    let units: Vec<u16> = bytes.chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let script = String::from_utf16(&units).ok()?;
    [Command::Status, Command::Detections, Command::Products, Command::QuickScan, Command::FullScan]
        .into_iter()
        .find(|c| c.script() == script)
}

fn soap(inner: &str) -> String {
    format!(r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body>{inner}</s:Body></s:Envelope>"#)
}

fn reply(body: &str, mode: Mode, last: &Mutex<Option<Command>>) -> (u16, String) {
    let answer = match mode {
        Mode::Unauthorized => return (401, String::new()),
        Mode::Answer(a) => a,
    };
    let action = |uri: &str| body.contains(&format!("{uri}<"));
    if action("http://schemas.xmlsoap.org/ws/2004/09/transfer/Create") {
        return (200, soap("<rsp:Shell><rsp:ShellId>SHELL-1</rsp:ShellId></rsp:Shell>"));
    }
    if action("http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command") {
        *last.lock().unwrap() = command_of(body);
        return (200, soap("<rsp:CommandResponse><rsp:CommandId>CMD-1</rsp:CommandId></rsp:CommandResponse>"));
    }
    if action("http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive") {
        let Some(command) = *last.lock().unwrap() else {
            // a script outside the allow-list: the fake PC refuses it
            return (500, soap(r#"<f:WSManFault Code="1"><f:Message>unknown</f:Message></f:WSManFault>"#));
        };
        let (stdout, code) = answer(command);
        let b64 = base64::engine::general_purpose::STANDARD.encode(stdout);
        return (200, soap(&format!(
            r#"<rsp:ReceiveResponse><rsp:Stream Name="stdout" CommandId="CMD-1">{b64}</rsp:Stream><rsp:CommandState CommandId="CMD-1" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>{code}</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse>"#
        )));
    }
    (200, soap(""))
}

/// Reads one HTTP request (headers and Content-Length body); None when the client closed.
fn read_request(stream: &mut impl Read) -> Option<String> {
    let mut data = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&data[..end]).to_ascii_lowercase();
            let length: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().parse().unwrap_or(0)))
                .unwrap_or(0);
            while data.len() < end + 4 + length {
                let n = stream.read(&mut buf).ok().filter(|n| *n > 0)?;
                data.extend_from_slice(&buf[..n]);
            }
            return Some(String::from_utf8_lossy(&data[end + 4..end + 4 + length]).into_owned());
        }
        let n = stream.read(&mut buf).ok().filter(|n| *n > 0)?;
        data.extend_from_slice(&buf[..n]);
    }
}

/// Starts the fake PC on 127.0.0.1 and returns its port.
fn fake_pc(mode: Mode) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = server_config();
    std::thread::spawn(move || {
        for socket in listener.incoming().flatten() {
            let config = config.clone();
            std::thread::spawn(move || {
                let Ok(conn) = rustls::ServerConnection::new(config) else { return };
                let mut tls = rustls::StreamOwned::new(conn, socket);
                let last = Mutex::new(None);
                while let Some(body) = read_request(&mut tls) {
                    let (status, text) = reply(&body, mode, &last);
                    let reason = if status == 200 { "OK" } else { "Error" };
                    let head = format!("HTTP/1.1 {status} {reason}\r\nContent-Type: application/soap+xml;charset=UTF-8\r\nContent-Length: {}\r\n\r\n", text.len());
                    if tls.write_all(head.as_bytes()).and_then(|_| tls.write_all(text.as_bytes())).and_then(|_| tls.flush()).is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

fn target(port: u16, pin: Option<String>) -> Target {
    Target { host: "127.0.0.1".into(), port, username: "omnia-test".into(), password: "test-only".into(), pinned_sha256: pin }
}

fn pin() -> Option<String> {
    Some(fingerprint_of(CERT))
}

/// A workstation protected by Avast: Defender passive, Security Center lists both products.
fn avast_pc(command: Command) -> (String, i64) {
    match command {
        Command::Status => (
            r#"{"antivirus_enabled":false,"service_enabled":true,"realtime_enabled":false,"running_mode":"Passive","signature_age_days":12,"signature_version":"1.400.0.0"}"#.into(),
            0,
        ),
        // Defender registered but off (0x061100 -> disabled), Avast on and up to date (0x041000)
        Command::Products => (r#"{"available":true,"products":[{"name":"Windows Defender","state":393472},{"name":"Avast Antivirus","state":266240}]}"#.into(), 0),
        Command::Detections => ("[]".into(), 0),
        _ => (String::new(), 0),
    }
}

/// A PC where neither Defender nor Security Center can be read.
fn unreadable_pc(_: Command) -> (String, i64) {
    (String::new(), 1)
}

/// A Server without antivirus: Defender off, Security Center "not available on Server".
fn bare_server(command: Command) -> (String, i64) {
    match command {
        Command::Status => (r#"{"antivirus_enabled":false,"service_enabled":false,"realtime_enabled":false,"running_mode":"Not running"}"#.into(), 0),
        Command::Products => (r#"{"available":false,"products":[]}"#.into(), 0),
        Command::Detections => ("[]".into(), 0),
        _ => (String::new(), 0),
    }
}

#[tokio::test]
async fn pinned_certificate_reads_a_pc_protected_by_another_antivirus() {
    let port = fake_pc(Mode::Answer(avast_pc));
    let reading = read_defender(&target(port, pin()), LOOPBACK).await.expect("reading");
    let status = reading.status.as_ref().expect("status");
    assert_eq!(status.running_mode.as_deref(), Some("Passive"));
    assert!(!status.active());
    let eval = defender::evaluate(reading.status.as_ref(), reading.products.as_ref(), 1_800_000_000.0);
    assert_eq!(eval.protection, "other");
    assert_eq!(eval.protected_by.as_deref(), Some("Avast Antivirus"));
    assert!(eval.findings.is_empty(), "no Defender-off alarm when Avast protects the PC: {:?}", eval.findings);
}

#[tokio::test]
async fn a_server_with_no_antivirus_raises_the_alarm() {
    let port = fake_pc(Mode::Answer(bare_server));
    let reading = read_defender(&target(port, pin()), LOOPBACK).await.expect("reading");
    assert_eq!(reading.products.as_ref().map(|p| p.available), Some(false));
    let eval = defender::evaluate(reading.status.as_ref(), reading.products.as_ref(), 1_800_000_000.0);
    assert_eq!(eval.protection, "none");
    assert_eq!(eval.findings, vec!["defender_off"]);
}

#[tokio::test]
async fn nothing_readable_is_an_error_not_a_green_status() {
    let port = fake_pc(Mode::Answer(unreadable_pc));
    let err = read_defender(&target(port, pin()), LOOPBACK).await.unwrap_err();
    assert_eq!(err.code(), "defender_unavailable");
}

#[tokio::test]
async fn an_untrusted_certificate_reports_its_fingerprint() {
    let port = fake_pc(Mode::Answer(avast_pc));
    let err = read_defender(&target(port, None), LOOPBACK).await.unwrap_err();
    assert_eq!(err.code(), "certificate_invalid");
    assert_eq!(err.presented_fingerprint(), Some(fingerprint_of(CERT).as_str()));
}

#[tokio::test]
async fn a_changed_certificate_is_refused() {
    let port = fake_pc(Mode::Answer(avast_pc));
    let err = read_defender(&target(port, Some("ab".repeat(32))), LOOPBACK).await.unwrap_err();
    assert_eq!(err.code(), "certificate_changed");
    assert_eq!(err.presented_fingerprint(), Some(fingerprint_of(CERT).as_str()));
}

#[tokio::test]
async fn wrong_credentials_are_named() {
    let port = fake_pc(Mode::Unauthorized);
    let err = read_defender(&target(port, pin()), LOOPBACK).await.unwrap_err();
    assert_eq!(err.code(), "wrong_credentials");
}

#[tokio::test]
async fn a_closed_port_means_winrm_is_off() {
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let err = read_defender(&target(port, pin()), LOOPBACK).await.unwrap_err();
    assert_eq!(err.code(), "winrm_refused");
}

#[tokio::test]
async fn loopback_is_refused_by_the_production_policy() {
    let port = fake_pc(Mode::Answer(avast_pc));
    let err = read_defender(&target(port, pin()), Policy { allow_loopback: false }).await.unwrap_err();
    assert_eq!(err.code(), "target_not_allowed");
}
