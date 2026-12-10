// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! 0.3.0, ADR 0001 sections 3 and 4 (threat model T-003): a canary hit on a fresh install records
//! an app-level block (403) and a proposal, and never runs iptables; `own_chain` writes into
//! `OMNIA-INPUT` only; `GET/PUT /api/security/firewall` and `GET /api/security/stack` are Admin
//! only. iptables and ip6tables are a recording fake (the real firewall is never touched). Own test
//! binary: the fake and the memory of blocks are process-wide.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, session_with_user, TestApp};
use omnia_backend_rust::host_firewall;
use serde_json::json;
use tower::ServiceExt;

const PROBER: &str = "198.51.100.70";
const PROBER_PEER: &str = "198.51.100.70:40000";
const SECOND: &str = "198.51.100.71";
const ADMIN_PEER: &str = "10.99.0.7:51000";

/// A fake iptables and ip6tables that write every call to `log`: checks (`-C`, `-n -L`) find
/// nothing, every other call succeeds. A call without `-w` (wait for the xtables lock) is logged
/// as `NO-W`.
fn recording_firewall(log: &std::path::Path) {
    let script = std::env::temp_dir().join(format!("omnia-modes-iptables-{}", std::process::id()));
    std::fs::write(&script, format!("#!/bin/sh\nif [ \"$1\" = -w ]; then shift; else echo \"NO-W $@\" >> '{0}'; fi\necho \"$0 $@\" >> '{0}'\ncase \"$1\" in -C|-n) exit 1;; esac\nexit 0\n", log.display())).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::env::set_var(host_firewall::IPTABLES_ENV, &script);
    std::env::set_var(host_firewall::chain::IP6TABLES_ENV, &script);
    std::env::set_var("OMNIA_TESTING", "1");
}

async fn call(app: &TestApp, peer: &str, token: Option<&str>, method: &str, uri: &str, body: Option<serde_json::Value>) -> axum::response::Response {
    let mut request = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        request = request.header("cookie", format!("omnia_session={token}"));
    }
    let request = match body {
        Some(body) => request.header("content-type", "application/json").body(Body::from(body.to_string())),
        None => request.body(Body::empty()),
    };
    app.from(peer).oneshot(request.unwrap()).await.unwrap()
}

#[tokio::test]
async fn propose_blocks_in_omnia_only_and_own_chain_writes_only_its_chain() {
    let log = std::env::temp_dir().join(format!("omnia-modes-iptables-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&log);
    recording_firewall(&log);
    let app = TestApp::new("host-firewall-modes").await;
    sqlx::query("DROP TABLE Asset_Hardware").execute(&app.pool).await.unwrap();
    omnia_backend_rust::schema::init_db(&app.pool).await.unwrap();
    let admin = session_with_user(&app.pool, "boss", "Administrator").await;

    // fresh install: no mode stored, read as propose
    let state = json_body(call(&app, ADMIN_PEER, Some(&admin), "GET", "/api/security/firewall", None).await).await;
    assert_eq!((state["mode"].as_str(), state["block_hours"].as_u64()), (Some("propose"), Some(24)));

    assert_eq!(call(&app, PROBER_PEER, None, "GET", "/.env", None).await.status(), StatusCode::NOT_FOUND);
    assert_eq!(call(&app, PROBER_PEER, None, "GET", "/", None).await.status(), StatusCode::FORBIDDEN, "Omnia refuses the prober itself");
    assert!(host_firewall::is_blocked(PROBER));

    let state = json_body(call(&app, ADMIN_PEER, Some(&admin), "GET", "/api/security/firewall", None).await).await;
    let blocks = state["blocks"].as_array().unwrap();
    assert_eq!((blocks.len(), blocks[0]["ip"].as_str(), blocks[0]["source"].as_str()), (1, Some(PROBER), Some("canary")));
    let proposal = &state["proposals"][0];
    assert_eq!(proposal["ip"], PROBER);
    assert!(proposal["command"].as_str().unwrap().contains(PROBER), "{proposal}");
    assert!(proposal["argv"].is_array());
    let calls = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(calls.is_empty(), "propose never runs iptables: {calls}");
    let expires: Option<f64> = sqlx::query_scalar("SELECT expires_at FROM Quarantined_Devices WHERE ip_address = ?").bind(PROBER).fetch_one(&app.pool).await.unwrap();
    assert!(expires.is_some(), "the quarantine expires");

    // the stack answers the shape the first-run wizard reads
    let stack = json_body(call(&app, ADMIN_PEER, Some(&admin), "GET", "/api/security/stack", None).await).await;
    assert!(stack["tools"].is_array());
    for tool in stack["tools"].as_array().unwrap() {
        for key in ["id", "name", "kind", "active", "evidence"] {
            assert!(tool.get(key).is_some(), "{tool}");
        }
    }

    // own chain: only OMNIA-INPUT and its one jump
    let bad = call(&app, ADMIN_PEER, Some(&admin), "PUT", "/api/security/firewall", Some(json!({ "mode": "iptables" }))).await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    let set = call(&app, ADMIN_PEER, Some(&admin), "PUT", "/api/security/firewall", Some(json!({ "mode": "own_chain", "block_hours": 4 }))).await;
    assert_eq!(set.status(), StatusCode::OK);
    assert_eq!(json_body(set).await["mode"], "own_chain");
    assert_eq!(call(&app, "198.51.100.71:40000", None, "GET", "/.git/config", None).await.status(), StatusCode::NOT_FOUND);
    let calls = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(calls.contains(&format!("-I OMNIA-INPUT -s {SECOND} -j DROP")), "{calls}");
    assert!(calls.contains("-I INPUT 1 -j OMNIA-INPUT"), "{calls}");
    assert!(!calls.contains("NO-W"), "every call waits for the xtables lock: {calls}");
    for line in calls.lines() {
        assert!(!line.contains("FORWARD"), "{line}");
        assert!(!line.contains(" INPUT ") || line.ends_with("-j OMNIA-INPUT"), "only the jump touches INPUT: {line}");
    }
    let enforcement = json_body(call(&app, ADMIN_PEER, Some(&admin), "GET", "/api/security/enforcement", None).await).await;
    assert_eq!(enforcement["firewall_available"], true);

    // leaving own chain takes the chain out at once
    let off = call(&app, ADMIN_PEER, Some(&admin), "PUT", "/api/security/firewall", Some(json!({ "mode": "off" }))).await;
    assert_eq!(off.status(), StatusCode::OK);
    let calls = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(calls.contains("-X OMNIA-INPUT") && calls.contains("-D INPUT -j OMNIA-INPUT"), "{calls}");
    let rules: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM host_firewall_rules").fetch_one(&app.pool).await.unwrap();
    assert_eq!(rules, 0);
    let enforcement = json_body(call(&app, ADMIN_PEER, Some(&admin), "GET", "/api/security/enforcement", None).await).await;
    assert_eq!((enforcement["firewall_available"].as_bool(), enforcement["reason"].as_str()), (Some(false), Some("mode_off")));

    // Admin only, reads included
    let worker = session_with_user(&app.pool, "worker", "Worker").await;
    for uri in ["/api/security/firewall", "/api/security/stack"] {
        assert_eq!(call(&app, ADMIN_PEER, Some(&worker), "GET", uri, None).await.status(), StatusCode::FORBIDDEN, "{uri}");
    }
    let refused = call(&app, ADMIN_PEER, Some(&worker), "PUT", "/api/security/firewall", Some(json!({ "mode": "own_chain" }))).await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
}
