// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The URL audit analyses a downloaded payload in memory only: findings come back (rule ids,
//! SHA-256, size), and no file is written anywhere. The test server listens on this machine's
//! LAN address, because the audit refuses loopback targets (network_audit.rs).

use omnia_backend_rust::malware_engine;
use omnia_backend_rust::network_audit::{remove_leftover_samples, url_audit};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TEST_RULE: &str = "Omnia_Test_Url_Payload";
const BIG: usize = 5 * 1024 * 1024;
const CAP: usize = 4 * 1024 * 1024;

/// The marker the test rule looks for, built at run time so no file of the repo contains it.
fn marker() -> String {
    ["OMNIA", "URL", "AUDIT", "TEST", "MARKER", "7f3a"].join("_")
}

/// This machine's non-loopback IPv4 address (a UDP connect sends nothing), if it has one.
fn lan_address() -> Option<IpAddr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

/// Answers `/evil.bin` (marker), `/clean.bin` (zeros) and `/big.bin` (5 MB) as downloads.
async fn serve(ip: IpAddr) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind((ip, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut request = vec![0u8; 4096];
                let n = stream.read(&mut request).await.unwrap_or(0);
                let line = String::from_utf8_lossy(&request[..n]).lines().next().unwrap_or_default().to_string();
                let body: Vec<u8> = if line.contains("/evil.bin") {
                    format!("MZ padding {} padding", marker()).into_bytes()
                } else if line.contains("/big.bin") {
                    vec![b'A'; BIG]
                } else {
                    vec![0u8; 1024]
                };
                let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&body).await;
            });
        }
    });
    addr
}

fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).unwrap().filter_map(Result::ok) {
            if entry.file_type().unwrap().is_dir() {
                stack.push(entry.path());
            } else {
                found.push(entry.path());
            }
        }
    }
    found.sort();
    found
}

#[tokio::test]
async fn payload_is_scanned_in_memory_and_never_stored() {
    let Some(ip) = lan_address() else {
        eprintln!("skipped: no non-loopback address on this machine");
        return;
    };
    let root = std::env::temp_dir().join(format!("omnia-url-audit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let rules = root.join(malware_engine::RULES_DIR).join("omnia");
    std::fs::create_dir_all(&rules).unwrap();
    std::fs::create_dir_all(root.join("data/scans_sandbox")).unwrap();
    std::fs::write(rules.join("test_url_payload.yara"), format!("rule {TEST_RULE} {{ strings: $m = \"{}\" condition: $m }}", marker())).unwrap();
    // relative paths (the scan sandbox is `data/scans_sandbox`) now land in the test folder
    std::env::set_current_dir(&root).unwrap();
    let before = files_under(&root);
    let engine = malware_engine::for_root(&root, false);
    let base = format!("http://{}", serve(ip).await);

    let evil = url_audit(&format!("{base}/evil.bin"), false, true, engine.clone()).await;
    let threats = evil["threats"].as_array().unwrap();
    let hit = threats.iter().find(|t| t["rule"] == format!("yara:{TEST_RULE}")).unwrap_or_else(|| panic!("no rule hit: {evil}"));
    let body = format!("MZ padding {} padding", marker());
    assert_eq!(hit["file"], format!("{base}/evil.bin -> evil.bin"));
    assert_eq!(hit["sha256"], omnia_backend_rust::malware_signatures::sha256_bytes(body.as_bytes()));
    assert_eq!(hit["size"], body.len());
    assert!(hit.get("sandbox_path").is_none());
    assert!(evil["logs"].as_array().unwrap().iter().any(|l| l.as_str().unwrap().contains("nulla salvato")), "{evil}");

    let clean = url_audit(&format!("{base}/clean.bin"), false, true, engine.clone()).await;
    assert_eq!(clean["status_code"], 200);
    // URL-pattern findings may remain; no payload finding (those carry the size)
    assert!(clean["threats"].as_array().unwrap().iter().all(|t| t.get("size").is_none()), "{clean}");

    let big = url_audit(&format!("{base}/big.bin"), true, true, engine).await;
    let logs: Vec<&str> = big["logs"].as_array().unwrap().iter().map(|l| l.as_str().unwrap()).collect();
    assert!(logs.iter().any(|l| l.contains("4 MB erreicht")), "{logs:?}");
    assert!(logs.iter().any(|l| l.contains(&format!("({CAP} Bytes)"))), "{logs:?}");

    assert_eq!(files_under(&root), before, "the audit wrote files");
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn leftover_samples_folder_is_removed_at_startup() {
    let root = std::env::temp_dir().join(format!("omnia-url-samples-{}", std::process::id()));
    std::fs::create_dir_all(root.join("url_samples")).unwrap();
    std::fs::write(root.join("url_samples/url_1700000000_payload.exe"), b"old").unwrap();
    std::fs::create_dir_all(root.join("upload_scan_x")).unwrap();
    assert_eq!(remove_leftover_samples(&root), 1);
    assert!(!root.join("url_samples").exists());
    assert!(root.join("upload_scan_x").exists(), "only the URL samples go");
    assert_eq!(remove_leftover_samples(&root), 0);
    std::fs::remove_dir_all(&root).unwrap();
}
