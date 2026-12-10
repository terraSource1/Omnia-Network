// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 19k part B: integrity of Omnia's own files (baseline, change → HIGH threat once,
//! accept, the signed update's own acceptance) and the hash-chained security audit (who did
//! what from where, paging, verify finding an edited row), all Admin only.

use crate::common;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use common::{json_body, post_json, session_with_user, TestApp, LAN_CLIENT};
use omnia_backend_rust::integrity::{self, Outcome};
use serde_json::{json, Value};
use tower::ServiceExt;

async fn call(app: &TestApp, token: &str, method: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

async fn threats(app: &TestApp) -> Vec<(String, String)> {
    sqlx::query_as("SELECT severity, details FROM Network_Threats WHERE threat_type = ?").bind(integrity::THREAT_TYPE).fetch_all(&app.pool).await.unwrap()
}

async fn events(app: &TestApp) -> Vec<(String, String, String)> {
    sqlx::query_as("SELECT event, actor, ip FROM security_audit_chain ORDER BY id").fetch_all(&app.pool).await.unwrap_or_default()
}

fn frontend(app: &TestApp) -> std::path::PathBuf {
    let web = app.root.join("frontend");
    std::fs::create_dir_all(web.join("js")).unwrap();
    std::fs::write(web.join("index.html"), "<html></html>").unwrap();
    std::fs::write(web.join("js/app.js"), "console.log(1)").unwrap();
    web
}

#[tokio::test]
async fn a_changed_frontend_file_raises_one_high_threat_until_it_is_accepted() {
    let app = TestApp::new("s19k-integrity").await;
    let web = frontend(&app);
    let admin = session_with_user(&app.pool, "boss", "Administrator").await;

    // the first check (PUT with the switch on) creates the baseline silently
    let (status, body) = call(&app, &admin, Method::PUT, "/api/security/self-defense/integrity", Some(json!({"enabled": true, "interval_minutes": 30}))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!((body["enabled"].clone(), body["interval_minutes"].clone(), body["status"].clone()), (json!(true), json!(30), json!("ok")));
    assert!(body["baseline_at"].is_string() && body["checked_at"].is_string(), "{body}");
    assert!(threats(&app).await.is_empty());

    std::fs::write(web.join("js/app.js"), "fetch('https://evil.example')").unwrap();
    std::fs::write(web.join("js/extra.js"), "x").unwrap();
    let outcome = integrity::check(&app.ctx).await.unwrap();
    assert_eq!(outcome, Outcome::Changed { paths: vec!["frontend/js/app.js".into(), "frontend/js/extra.js".into()], reported: true });
    let (_, body) = call(&app, &admin, Method::GET, "/api/security/self-defense/integrity", None).await;
    assert_eq!(body["status"], "changed");
    assert_eq!(body["changed"], json!(["frontend/js/app.js", "frontend/js/extra.js"]));
    assert_eq!(body["changed_total"], 2);
    let found = threats(&app).await;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, "HIGH");
    assert!(found[0].1.contains("frontend/js/app.js") && found[0].1.contains("frontend/js/extra.js"), "{}", found[0].1);

    // the same changes are not reported again; a further change is
    assert!(matches!(integrity::check(&app.ctx).await.unwrap(), Outcome::Changed { reported: false, .. }));
    assert_eq!(threats(&app).await.len(), 1);
    std::fs::remove_file(web.join("index.html")).unwrap();
    assert!(matches!(integrity::check(&app.ctx).await.unwrap(), Outcome::Changed { reported: true, .. }));
    assert_eq!(threats(&app).await.len(), 2);

    let (status, body) = call(&app, &admin, Method::POST, "/api/security/self-defense/integrity/accept", None).await;
    assert_eq!((status, body), (StatusCode::OK, json!({"status": "accepted"})));
    let (_, body) = call(&app, &admin, Method::GET, "/api/security/self-defense/integrity", None).await;
    assert_eq!((body["status"].clone(), body["changed"].clone()), (json!("ok"), json!([])));
    assert_eq!(integrity::check(&app.ctx).await.unwrap(), Outcome::Unchanged);

    let recorded = events(&app).await;
    let names: Vec<&str> = recorded.iter().map(|(e, _, _)| e.as_str()).collect();
    assert_eq!(names, ["settings_changed:integrity", "integrity_changed", "integrity_changed", "integrity_accepted"]);
    assert_eq!((recorded[0].1.as_str(), recorded[0].2.as_str()), ("boss", "10.99.0.7"));
    assert_eq!(recorded[1].1, "system");
    assert_eq!(recorded[3].1, "boss");
}

#[tokio::test]
async fn the_signed_update_accepts_its_own_files_and_a_switched_off_check_does_not_run() {
    let app = TestApp::new("s19k-integrity-update").await;
    let web = frontend(&app);
    assert_eq!(integrity::check(&app.ctx).await.unwrap(), Outcome::BaselineCreated);

    // marked for another version (the old process before its restart): not taken
    integrity::accept_after_update(&app.pool, "0.0.0-other").await;
    std::fs::write(web.join("js/app.js"), "v2").unwrap();
    assert!(matches!(integrity::check(&app.ctx).await.unwrap(), Outcome::Changed { .. }));
    // marked for the running version: its files become the baseline without a threat
    let before = threats(&app).await.len();
    std::fs::write(web.join("js/app.js"), "v3").unwrap();
    integrity::accept_after_update(&app.pool, omnia_backend_rust::updates::manifest::VERSION).await;
    assert_eq!(integrity::check(&app.ctx).await.unwrap(), Outcome::AcceptedAfterUpdate);
    assert_eq!(integrity::check(&app.ctx).await.unwrap(), Outcome::Unchanged);
    assert_eq!(threats(&app).await.len(), before);

    let admin = session_with_user(&app.pool, "boss", "Administrator").await;
    std::fs::write(web.join("js/app.js"), "v4").unwrap();
    let (status, body) = call(&app, &admin, Method::PUT, "/api/security/self-defense/integrity", Some(json!({"enabled": false}))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!((body["enabled"].clone(), body["status"].clone()), (json!(false), json!("ok")), "switched off: no check on save");
    let (_, body) = call(&app, &admin, Method::GET, "/api/security/self-defense/integrity", None).await;
    assert_eq!(body["enabled"], false);
}

#[tokio::test]
async fn invalid_settings_are_refused_with_a_code() {
    let app = TestApp::new("s19k-integrity-invalid").await;
    let admin = session_with_user(&app.pool, "boss", "Administrator").await;
    for body in [json!({"interval_minutes": 4}), json!({"interval_minutes": 1441}), json!({"enabled": "yes"}), json!([])] {
        let (status, answer) = call(&app, &admin, Method::PUT, "/api/security/self-defense/integrity", Some(body.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(answer, json!({"detail": "invalid_request", "code": "invalid_request", "error": "invalid_request"}));
    }
    for uri in ["/api/security/audit?page=0", "/api/security/audit?per_page=201", "/api/security/audit?page=x"] {
        assert_eq!(call(&app, &admin, Method::GET, uri, None).await.0, StatusCode::BAD_REQUEST, "{uri}");
    }
    // nothing saved
    assert_eq!(integrity::load_settings(&app.pool).await, integrity::IntegritySettings::default());
}

#[tokio::test]
async fn every_route_is_admin_only() {
    let app = TestApp::new("s19k-levels").await;
    for role in ["Viewer", "Worker", "Manager"] {
        let token = session_with_user(&app.pool, &format!("u-{role}"), role).await;
        for (method, uri) in [
            (Method::GET, "/api/security/self-defense/integrity"),
            (Method::PUT, "/api/security/self-defense/integrity"),
            (Method::POST, "/api/security/self-defense/integrity/accept"),
            (Method::GET, "/api/security/audit"),
            (Method::GET, "/api/security/audit/verify"),
        ] {
            let body = (method != Method::GET).then(|| json!({}));
            assert_eq!(call(&app, &token, method.clone(), uri, body).await.0, StatusCode::FORBIDDEN, "{role} {method} {uri}");
        }
    }
    let admin = session_with_user(&app.pool, "boss", "IT Manager").await;
    assert_eq!(call(&app, &admin, Method::GET, "/api/security/audit/verify", None).await, (StatusCode::OK, json!({"ok": true, "checked": 0, "broken_at": null})));
}

#[tokio::test]
async fn logins_and_user_changes_are_chained_and_an_edited_row_is_found() {
    let app = TestApp::new("s19k-audit").await;
    let admin = session_with_user(&app.pool, "boss", "Administrator").await;

    let failed = app.from(LAN_CLIENT).oneshot(post_json("/api/login", "audit-test", r#"{"username": "mallory", "password": "guess"}"#)).await.unwrap();
    assert_eq!(failed.status(), StatusCode::UNAUTHORIZED);
    let user = json!({"username": "carla", "password": "Strong-Pass-2026!x", "role": "Worker", "scope": "Local", "assigned_location": "Site", "allowed_areas": []});
    assert_eq!(call(&app, &admin, Method::POST, "/api/users", Some(user.clone())).await.0, StatusCode::OK);
    let mut changed = user.clone();
    changed["role"] = json!("Manager");
    assert_eq!(call(&app, &admin, Method::PUT, "/api/users/carla", Some(changed)).await.0, StatusCode::OK);
    assert_eq!(call(&app, &admin, Method::DELETE, "/api/users/carla", None).await.0, StatusCode::OK);
    assert_eq!(call(&app, &admin, Method::PUT, "/api/settings/session-timeout", Some(json!({"idle_minutes": 30}))).await.0, StatusCode::OK);

    let (status, page) = call(&app, &admin, Method::GET, "/api/security/audit?per_page=2", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["total"], 6);
    let shown: Vec<&str> = page["items"].as_array().unwrap().iter().map(|i| i["event"].as_str().unwrap()).collect();
    assert_eq!(shown, ["settings_changed:session_timeout", "user_deleted"]);
    let (_, all) = call(&app, &admin, Method::GET, "/api/security/audit?per_page=200", None).await;
    let shown: Vec<&str> = all["items"].as_array().unwrap().iter().map(|i| i["event"].as_str().unwrap()).collect();
    assert_eq!(shown, ["settings_changed:session_timeout", "user_deleted", "password_changed", "user_changed", "user_created", "login_failed"]);

    let (_, failed_only) = call(&app, &admin, Method::GET, "/api/security/audit?event=login_failed", None).await;
    assert_eq!(failed_only["total"], 1);
    let row = &failed_only["items"][0];
    assert_eq!((row["actor"].clone(), row["ip"].clone()), (json!("mallory"), json!("10.99.0.7")));
    let (_, created) = call(&app, &admin, Method::GET, "/api/security/audit?event=user_created", None).await;
    assert_eq!(created["items"][0]["actor"], "boss");
    assert!(created["items"][0]["details"].as_str().unwrap().contains("carla"));
    let text_log = std::fs::read_to_string(app.root.join("logs/security_audit.log")).unwrap();
    assert!(text_log.contains("[USER_CREATED]") && text_log.contains("[LOGIN_FAILED]"), "{text_log}");
    assert_eq!(text_log.matches("[LOGIN_FAILED]").count(), 1, "the login keeps one text line");

    let (_, verified) = call(&app, &admin, Method::GET, "/api/security/audit/verify", None).await;
    assert_eq!(verified, json!({"ok": true, "checked": 6, "broken_at": null}));
    let edited = created["items"][0]["id"].as_i64().unwrap();
    sqlx::query("UPDATE security_audit_chain SET actor = 'someone else' WHERE id = ?").bind(edited).execute(&app.pool).await.unwrap();
    let (_, verified) = call(&app, &admin, Method::GET, "/api/security/audit/verify", None).await;
    assert_eq!((verified["ok"].clone(), verified["broken_at"].clone()), (json!(false), json!(edited)));
}
