// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia Shield protections (session 12, VP3) with a firewall Omnia may change: iptables is a
//! fake that records its arguments (the real firewall is never touched). Apply needs an Admin and
//! a confirm, puts the rules in Omnia's own chain OMNIA-FORWARD (host firewall mode `own_chain`,
//! an ACCEPT becomes a RETURN) in the right order, remove takes exactly them out, the
//! expiry job removes expired protections and the ones whose finding is gone, Worker sessions
//! cannot write, and a proposal names only a finding Omnia knows.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::shield::protections::{self as store, NewProposal};
use omnia_backend_rust::shield::{autopilot, expiry};
use omnia_backend_rust::{automation_log::HandlerOutcome, sessions};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::OnceLock;
use tower::ServiceExt;

/// A fake iptables that appends its arguments to a log; `-C` answers "rule not present".
fn recording_iptables() -> PathBuf {
    static LOG: OnceLock<PathBuf> = OnceLock::new();
    LOG.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("omnia-shield-fake-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("calls.log");
        let script = dir.join("iptables");
        let body = format!("#!/bin/sh\n[ \"$1\" = -w ] && shift\necho \"$*\" >> '{}'\n[ \"$1\" = \"-C\" ] && exit 1\nexit 0\n", log.display());
        std::fs::write(&script, body).unwrap();
        // the fake is a shell script: executable on Unix (its tests are Linux-only at run time)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::env::set_var(omnia_backend_rust::host_firewall::IPTABLES_ENV, &script);
        std::env::set_var("OMNIA_TESTING", "1");
        log
    })
    .clone()
}

/// The recorded calls that name protection `id`.
fn calls(id: i64) -> Vec<String> {
    let text = std::fs::read_to_string(recording_iptables()).unwrap_or_default();
    let tag = format!("--comment omnia-shield-{id} ");
    text.lines().filter(|l| l.contains(&tag)).map(str::to_string).collect()
}

async fn send(app: &TestApp, token: &str, method: &str, uri: &str, body: Option<Value>) -> Response {
    let request = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}"));
    let request = match body {
        Some(body) => request.header("content-type", "application/json").body(Body::from(body.to_string())),
        None => request.body(Body::empty()),
    };
    app.from(LAN_CLIENT).oneshot(request.unwrap()).await.unwrap()
}

/// A fresh app whose protection ids start after `first_id - 1` (the fake's log is shared by the
/// tests of this binary, so each test uses its own ids).
async fn setup(name: &str, first_id: i64) -> (TestApp, String) {
    recording_iptables();
    let app = TestApp::new(name).await;
    store::ensure_table(&app.pool).await.unwrap();
    sqlx::query("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('host_firewall_mode', 'own_chain')").execute(&app.pool).await.unwrap();
    sqlx::query("INSERT INTO sqlite_sequence (name, seq) VALUES ('shield_protections', ?)").bind(first_id - 1).execute(&app.pool).await.unwrap();
    omnia_backend_rust::vuln::store::ensure_tables(&app.pool).await.unwrap();
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    (app, admin)
}

async fn proposal(app: &TestApp, kind: &str, sources: &[&str], cve: &str) -> i64 {
    let ports = vec![("tcp".to_string(), 445)];
    let sources: Vec<String> = sources.iter().map(|s| s.to_string()).collect();
    let now = omnia_backend_rust::util_time::now_secs();
    let new = NewProposal {
        asset_kind: "snmp",
        asset_id: 3,
        cve,
        measure_id: "smb_445",
        measure_kind: kind,
        ip: "10.55.0.5",
        ports: &ports,
        allowed_sources: &sources,
        rule_text: &json!({}),
        created_by: "boss",
        created_at: now,
        expires_at: now + 14.0 * store::DAY_SECS,
    };
    store::insert(&app.pool, &new).await.unwrap()
}

// drives the Linux iptables backend through a fake script (macOS uses pf, Windows netsh)
#[cfg(target_os = "linux")]
#[tokio::test]
async fn apply_needs_a_confirm_and_puts_the_drop_below_the_accepts() {
    let (app, admin) = setup("shield-apply", 100).await;
    let id = proposal(&app, "restrict_port", &["10.55.1.0/24"], "CVE-2017-0144").await;
    assert_eq!(id, 100);
    let uri = format!("/api/shield/protections/{id}/apply");

    let response = send(&app, &admin, "POST", &uri, Some(json!({}))).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(response).await["code"], "confirm_required");
    let response = send(&app, &admin, "POST", &uri, Some(json!({ "confirm": true, "expires_days": 91 }))).await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(calls(id).is_empty(), "nothing touched before a valid confirmed request");

    let response = send(&app, &admin, "POST", &uri, Some(json!({ "confirm": true, "expires_days": 7 }))).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["protection"]["state"], "applied");
    assert_eq!(body["enforcement"], "firewall");
    assert_eq!(body["traffic_filtered"], true);
    assert_eq!(body["protection"]["host_chain"], "FORWARD");
    let days = (body["protection"]["expires_at"].as_f64().unwrap() - omnia_backend_rust::util_time::now_secs()) / store::DAY_SECS;
    assert!((6.9..=7.0).contains(&days), "{days}");
    let inserted: Vec<String> = calls(id).into_iter().filter(|c| c.starts_with("-I ")).collect();
    assert_eq!(
        inserted,
        [
            "-I OMNIA-FORWARD -d 10.55.0.5 -p tcp --dport 445 -m comment --comment omnia-shield-100 -j DROP",
            "-I OMNIA-FORWARD -d 10.55.0.5 -s 10.55.1.0/24 -p tcp --dport 445 -m comment --comment omnia-shield-100 -j RETURN",
        ]
    );

    // applying twice is refused, the list shows it, removing takes exactly these rules out
    let again = send(&app, &admin, "POST", &uri, Some(json!({ "confirm": true }))).await;
    assert_eq!(again.status(), StatusCode::CONFLICT);
    let list = json_body(send(&app, &admin, "GET", "/api/shield/protections", None).await).await;
    assert_eq!(list["count"], 1);
    assert_eq!(list["protections"][0]["enforcement"], "firewall");

    let response = send(&app, &admin, "DELETE", &format!("/api/shield/protections/{id}"), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!((body["protection"]["state"].as_str(), body["protection"]["removed_reason"].as_str()), (Some("removed"), Some("admin")));
    let deleted: Vec<String> = calls(id).into_iter().filter(|c| c.starts_with("-D ")).collect();
    assert_eq!(deleted.len(), 2, "{deleted:?}");
    assert!(deleted.iter().all(|c| c.starts_with("-D OMNIA-FORWARD -d 10.55.0.5 ")));
    let response = send(&app, &admin, "DELETE", &format!("/api/shield/protections/{id}"), None).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let audit = std::fs::read_to_string(app.root.join("logs/security_audit.log")).unwrap();
    assert!(audit.contains("[SHIELD_PROTECTION_APPLIED]") && audit.contains("Shield protection 100 applied"));
    assert!(audit.contains("[SHIELD_PROTECTION_REMOVED]"));
}

#[tokio::test]
async fn copied_rules_are_never_applied_or_called_protected() {
    let (app, admin) = setup("shield-copied", 200).await;
    let id = proposal(&app, "block_port", &[], "CVE-2017-0144").await;
    let response = send(&app, &admin, "POST", &format!("/api/shield/protections/{id}/mark-copied"), Some(json!({}))).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!((body["protection"]["state"].as_str(), body["protection"]["enforcement"].as_str()), (Some("copied"), Some("copy")));
    let response = send(&app, &admin, "POST", &format!("/api/shield/protections/{id}/apply"), Some(json!({ "confirm": true }))).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert!(calls(id).is_empty(), "a copied protection never touches this host's firewall");
    let response = send(&app, &admin, "DELETE", &format!("/api/shield/protections/{id}"), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(calls(id).is_empty());
}

#[tokio::test]
async fn workers_cannot_write_and_proposals_need_a_known_finding() {
    let (app, admin) = setup("shield-access", 300).await;
    let id = proposal(&app, "block_port", &[], "CVE-2017-0144").await;
    let worker = common::session_with_user(&app.pool, "op", "Worker").await;
    for (method, uri) in [("POST", format!("/api/shield/protections/{id}/apply")), ("POST", format!("/api/shield/protections/{id}/mark-copied")), ("DELETE", format!("/api/shield/protections/{id}")), ("POST", "/api/shield/proposals".to_string())] {
        let response = send(&app, &worker, method, &uri, Some(json!({ "confirm": true }))).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {uri}");
    }
    assert_eq!(send(&app, &worker, "GET", "/api/shield/protections", None).await.status(), StatusCode::OK);
    assert!(calls(id).is_empty());

    let good = json!({ "asset_kind": "snmp", "asset_id": 3, "cve": "CVE-2017-0144", "measure_id": "smb_445", "allowed_sources": ["10.55.1.0/24"] });
    let response = send(&app, &admin, "POST", "/api/shield/proposals", Some(good.clone())).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND, "no candidate for it");
    assert_eq!(json_body(response).await["code"], "finding_not_found");
    for (field, value, code) in [
        ("allowed_sources", json!(["0.0.0.0/0"]), "invalid_source"),
        ("allowed_sources", json!(["10.0.0.1; reboot"]), "invalid_source"),
        ("allowed_sources", json!("10.0.0.1"), "invalid_source"),
        ("asset_kind", json!("router"), "invalid_request"),
        ("cve", json!("CVE-1; DROP TABLE"), "invalid_request"),
        ("measure_id", json!("A B"), "invalid_request"),
        ("expires_days", json!(0), "expiry_out_of_range"),
    ] {
        let mut body = good.clone();
        body[field] = value;
        let response = send(&app, &admin, "POST", "/api/shield/proposals", Some(body)).await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY, "{field}");
        assert_eq!(json_body(response).await["code"], code, "{field}");
    }
}

// drives the Linux iptables backend through a fake script (macOS uses pf, Windows netsh)
#[cfg(target_os = "linux")]
#[tokio::test]
async fn expiry_removes_expired_and_patched_protections_only() {
    let (app, admin) = setup("shield-expiry", 400).await;
    let expired = proposal(&app, "block_port", &[], "CVE-2017-0144").await;
    let patched = proposal(&app, "block_port", &[], "CVE-2019-0708").await;
    let kept = proposal(&app, "block_port", &[], "CVE-2020-0796").await;
    for id in [expired, patched, kept] {
        let response = send(&app, &admin, "POST", &format!("/api/shield/protections/{id}/apply"), Some(json!({ "confirm": true }))).await;
        assert_eq!(response.status(), StatusCode::OK);
    }
    for cve in ["CVE-2017-0144", "CVE-2020-0796"] {
        sqlx::query("INSERT INTO vuln_findings (asset_kind, asset_id, cve_id, product, version, severity, source, found_at) VALUES ('snmp', 3, ?, 'p', '1', 'HIGH', 'nvd', 0)")
            .bind(cve)
            .execute(&app.pool)
            .await
            .unwrap();
    }
    sqlx::query("UPDATE shield_protections SET expires_at = 1 WHERE id = ?").bind(expired).execute(&app.pool).await.unwrap();

    let pass = expiry::check_once(&app.ctx, omnia_backend_rust::util_time::now_secs()).await.unwrap();
    assert_eq!((pass.expired, pass.finding_gone, pass.reapplied_failed), (1, 1, 0));
    let state = |id: i64| {
        let pool = app.pool.clone();
        async move { store::get(&pool, id).await.unwrap().map(|p| (p.state, p.removed_reason)).unwrap() }
    };
    assert_eq!(state(expired).await, ("removed".into(), "expired".into()));
    assert_eq!(state(patched).await, ("removed".into(), "finding_gone".into()));
    assert_eq!(state(kept).await, ("applied".into(), String::new()));
    for id in [expired, patched] {
        assert!(calls(id).iter().any(|c| c.starts_with("-D OMNIA-FORWARD -d 10.55.0.5 -p tcp --dport 445")), "{id}");
    }
    // the kept one is checked (-C) and, missing in this fake, put back
    assert!(calls(kept).iter().filter(|c| c.starts_with("-I ")).count() >= 2);
}

#[tokio::test]
async fn a_proposal_for_a_known_finding_gets_rule_packs_from_the_catalogue() {
    let (app, admin) = setup("shield-propose", 600).await;
    let pool = &app.pool;
    omnia_backend_rust::structure::store::ensure_tables(pool).await.unwrap();
    omnia_backend_rust::threat_news::relevance::ensure_tables(pool).await.unwrap();
    omnia_backend_rust::ot_assets::ensure_table(pool).await.unwrap();
    for statement in [
        "INSERT INTO snmp_devices (id, name, ip, version, created_at, last_status) VALUES (4, '<b>sw;reboot</b>', '10.55.0.9', 'v2c', '', 'ok')",
        "INSERT INTO vuln_assets (asset_kind, asset_id, name, checked_at) VALUES ('snmp', 4, 'sw', 1)",
        "INSERT INTO vuln_findings (asset_kind, asset_id, cve_id, product, version, severity, cvss, kev, fixed, source, aliases, found_at) VALUES \
         ('snmp', 4, 'CVE-2017-0144', 'microsoft windows_7', '6.1', 'HIGH', 8.8, 1, '', 'nvd', '', 1)",
    ] {
        sqlx::query(statement).execute(pool).await.unwrap_or_else(|e| panic!("{statement}: {e}"));
    }
    let request = |measure: &str, sources: Value| json!({ "asset_kind": "snmp", "asset_id": 4, "cve": "cve-2017-0144", "measure_id": measure, "allowed_sources": sources });

    let response = send(&app, &admin, "POST", "/api/shield/proposals", Some(request("smb_restrict", json!([])))).await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(json_body(response).await["code"], "sources_required", "a restriction without sources would block everyone");
    let response = send(&app, &admin, "POST", "/api/shield/proposals", Some(request("telnet_block", json!([])))).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND, "not a measure of this finding");

    let response = send(&app, &admin, "POST", "/api/shield/proposals", Some(request("smb_restrict", json!(["10.55.1.9/24", "10.55.1.0/24"])))).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    let p = &body["protection"];
    assert_eq!((p["id"].as_i64(), p["state"].as_str(), p["enforcement"].as_str()), (Some(600), Some("proposed"), Some("none")));
    assert_eq!(p["allowed_sources"], json!(["10.55.1.0/24"]));
    assert_eq!(p["measure_kind"], "restrict_port");
    let forward = p["rule_packs"]["iptables_forward"].as_str().unwrap();
    assert!(forward.contains("iptables -I FORWARD -d 10.55.0.9 -s 10.55.1.0/24 -p tcp --dport 445"), "{forward}");
    let all = p["rule_packs"].to_string();
    assert!(!all.contains("sw") && !all.contains("reboot") && !all.contains("windows_7"), "no device or product text in rules");
    assert_eq!(body["apply"]["available"], true);
    assert_eq!(body["apply"]["chain"], "FORWARD");
    assert!(calls(600).is_empty(), "a proposal changes nothing");

    let again = send(&app, &admin, "POST", "/api/shield/proposals", Some(request("smb_restrict", json!(["10.55.1.0/24"])))).await;
    assert_eq!(again.status(), StatusCode::CONFLICT);
    let audit = std::fs::read_to_string(app.root.join("logs/security_audit.log")).unwrap();
    assert!(audit.contains("[SHIELD_PROPOSAL_CREATED]") && audit.contains("Shield protection 600 proposed"));
}

#[tokio::test]
async fn autopilot_proposes_nothing_when_off_and_undo_needs_its_own_row() {
    let (app, _admin) = setup("shield-autopilot", 500).await;
    assert_eq!(autopilot::consider(&app.ctx).await.unwrap(), 0);
    let id = proposal(&app, "block_port", &[], "CVE-2017-0144").await;
    // a row an Admin created is not Autopilot's to undo
    let outcome = autopilot::undo_block_port(&app.ctx, &json!({ "protection_id": id })).await;
    assert!(matches!(outcome, HandlerOutcome::Failed(ref why) if why == "changed since"));
    let outcome = autopilot::block_port(&app.ctx, &json!({ "asset_kind": "snmp", "asset_id": 3, "cve": "CVE-2017-0144", "measure_id": "smb_445" })).await;
    assert!(matches!(outcome, HandlerOutcome::Failed(_)), "the finding must be looked up again");
}
