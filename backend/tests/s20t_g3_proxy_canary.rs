// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 2c, group 3, security test 2026-11-17, B10: behind a trusted reverse proxy the canary
//! trap's address may come from `X-Forwarded-For`, so its quarantine is recorded only and never
//! goes into the host firewall, at the trap or at the next start; an administrator's isolation is
//! put back as before. Own test binary: the trusted proxy and the fake iptables are process-wide.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::TestApp;
use omnia_backend_rust::{firewall, host_firewall};
use tower::ServiceExt;

const PROXY_PEER: &str = "127.0.0.9:4000";
const PROBER: &str = "198.51.100.50";
const ISOLATED_BY_ADMIN: &str = "198.51.100.60";

const QUARANTINE_TABLE: &str = "CREATE TABLE Quarantined_Devices (mac_address TEXT PRIMARY KEY, ip_address TEXT, hostname TEXT, vendor TEXT, \
     reason TEXT, action_type TEXT DEFAULT 'firewall_drop', switch_port TEXT, isolated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, isolated_by TEXT DEFAULT 'admin')";

/// A fake iptables that writes every call to `log`: a check (`-C`) finds no rule, as on a fresh
/// firewall, and every other call succeeds.
fn recording_iptables(log: &std::path::Path) {
    let script = std::env::temp_dir().join(format!("omnia-recording-iptables-{}", std::process::id()));
    std::fs::write(&script, format!("#!/bin/sh\n[ \"$1\" = -w ] && shift\necho \"$@\" >> '{}'\n[ \"$1\" = -C ] && exit 1\nexit 0\n", log.display())).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::env::set_var(host_firewall::IPTABLES_ENV, &script);
    std::env::set_var("OMNIA_TESTING", "1");
}

// drives the Linux iptables backend through a fake script (macOS uses pf, Windows netsh)
#[cfg(target_os = "linux")]
#[tokio::test]
async fn behind_a_trusted_proxy_the_canary_quarantine_stays_out_of_the_host_firewall() {
    let log = std::env::temp_dir().join(format!("omnia-recording-iptables-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&log);
    recording_iptables(&log);
    firewall::set_trusted_proxies("127.0.0.9");
    let app = TestApp::new("s20t-g3-canary-proxy").await;
    sqlx::query(QUARANTINE_TABLE).execute(&app.pool).await.unwrap();
    sqlx::query("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('host_firewall_mode', 'own_chain')").execute(&app.pool).await.unwrap();

    let mut request = Request::get("/.env").body(Body::empty()).unwrap();
    request.headers_mut().insert("x-forwarded-for", PROBER.parse().unwrap());
    assert_eq!(app.from(PROXY_PEER).oneshot(request).await.unwrap().status(), StatusCode::NOT_FOUND);

    let row: (String, String) = sqlx::query_as("SELECT ip_address, enforcement FROM Quarantined_Devices WHERE ip_address = ?")
        .bind(PROBER)
        .fetch_one(&app.pool)
        .await
        .expect("the trap still records the quarantine");
    assert_eq!(row.1, "recorded_only");
    let calls = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(!calls.contains(PROBER), "no firewall rule for an address taken from a header: {calls}");

    // an administrator's isolation of another address, then a restart
    sqlx::query("INSERT INTO Quarantined_Devices (mac_address, ip_address, reason, enforcement) VALUES (?, ?, 'manual isolation', 'firewall')")
        .bind(format!("IP-{ISOLATED_BY_ADMIN}"))
        .bind(ISOLATED_BY_ADMIN)
        .execute(&app.pool)
        .await
        .unwrap();
    host_firewall::reapply_quarantine(&app.pool).await;
    let calls = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(calls.contains(&format!("-I OMNIA-INPUT -s {ISOLATED_BY_ADMIN} -j DROP")), "the administrator's isolation is put back: {calls}");
    assert!(!calls.contains(PROBER), "the canary's quarantine is not put back: {calls}");
}
