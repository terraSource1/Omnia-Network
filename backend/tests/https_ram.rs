// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! RAM of the built-in HTTPS at rest (session 4n B): preparing the certificates and the rustls
//! configuration, then holding them while idle, adds well under 2 MB to the process (Linux RSS).
//! Alone in this file so no other test runs in the process while it measures.

#[cfg(target_os = "linux")]
fn rss_kb() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("VmRSS:")).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn https_at_rest_costs_less_than_two_megabytes() {
    use omnia_backend_rust::https;
    let root = std::env::temp_dir().join(format!("omnia-https-ram-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    // the first certificate creation warms up ring and the allocator; a restart loads them
    std::env::set_var(https::ENV, "on");
    let listen = "0.0.0.0:8000".parse().unwrap();
    drop(https::start(&root, listen).await);
    let before = rss_kb();
    let acceptor = https::start(&root, listen).await.expect("HTTPS on");
    let after = rss_kb();
    assert!(after.saturating_sub(before) < 2048, "HTTPS at rest: {} kB more (before {before} kB, after {after} kB)", after.saturating_sub(before));
    drop(acceptor);
    let _ = std::fs::remove_dir_all(&root);
}
