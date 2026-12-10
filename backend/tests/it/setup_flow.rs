// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! First-run setup on an empty database, then recovery with the rescue key it returns.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, post_json, TestApp, LAN_CLIENT};
use tower::ServiceExt;

const BROWSER: &str = "Mozilla/5.0";

/// The wizard's two-step verification step (session 4j): its sealed enrolment and the code an
/// authenticator app shows now, as the setup needs them.
async fn two_factor(app: &TestApp, username: &str, setup_code: &str) -> (String, String) {
    let ask = format!(r#"{{"username":"{username}","setup_code":"{setup_code}"}}"#);
    let data = json_body(app.from(LAN_CLIENT).oneshot(post_json("/api/setup/two-factor", BROWSER, &ask)).await.unwrap()).await;
    let secret = omnia_backend_rust::totp::from_base32(data["secret"].as_str().unwrap()).unwrap();
    let code = omnia_backend_rust::totp::hotp(&secret, omnia_backend_rust::totp::step_at(omnia_backend_rust::totp::now_secs()), 6);
    (data["enrolment"].as_str().unwrap().to_string(), code)
}

#[tokio::test]
async fn setup_seals_once_and_the_rescue_key_recovers_the_admin() {
    let app = TestApp::new("setup").await;
    let status = |app: &TestApp| app.from(LAN_CLIENT).oneshot(Request::get("/api/setup/status").body(Body::empty()).unwrap());

    let mut before = json_body(status(&app).await.unwrap()).await;
    // whether this server runs in a container: the login page shows the Docker reset command only then
    assert!(before.as_object_mut().unwrap().remove("in_docker").unwrap().is_boolean());
    // from another computer the wizard asks the installation code (session 4j)
    assert_eq!(before, serde_json::json!({"initialized": false, "can_setup": true, "setup_code_required": true}));

    // from another computer, setup needs the code the server wrote for its operator
    let init = r#"{"language":"de","install_kind":"company","first_name":"Anna","last_name":"Rossi","organization_name":"Acme Logistica","username":"admin","password":"First-Pass-1"}"#;
    let res = app.from(LAN_CLIENT).oneshot(post_json("/api/setup/initialize", BROWSER, init)).await.unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert_eq!(json_body(res).await["code"], "setup_code_invalid");
    let code_file = app.root.join("data/setup_code.txt");
    let code = std::fs::read_to_string(&code_file).unwrap().trim().to_lowercase();
    let wrong = init.replace('}', r#","setup_code":"0000000000000000"}"#);
    assert_eq!(app.from(LAN_CLIENT).oneshot(post_json("/api/setup/initialize", BROWSER, &wrong)).await.unwrap().status(), StatusCode::FORBIDDEN);
    let (enrolment, totp_code) = two_factor(&app, "admin", &code).await;
    let init = &init.replace('}', &format!(r#","setup_code":"{code}","totp_enrolment":"{enrolment}","totp_code":"{totp_code}"}}"#));
    let res = app.from(LAN_CLIENT).oneshot(post_json("/api/setup/initialize", BROWSER, init)).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let sealed = json_body(res).await;
    assert_eq!(sealed["sealed"], true);
    assert_eq!(sealed["profile"]["assigned_location"], "", "the profile of the session it opens invents no site");
    let rescue_key = sealed["rescue_key"].as_str().unwrap().to_string();

    assert!(!code_file.exists(), "the code is useless once sealed");
    let setting = |key: &'static str| sqlx::query_scalar::<_, String>("SELECT value FROM system_settings WHERE key = ?").bind(key).fetch_optional(&app.pool);
    assert_eq!(setting("install_kind").await.unwrap().as_deref(), Some("company"));
    assert_eq!(setting("admin_email").await.unwrap(), None, "no e-mail address is asked or stored");
    let names: (String, String) = sqlx::query_as("SELECT first_name, last_name FROM users WHERE username = 'admin'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(names, ("Anna".to_string(), "Rossi".to_string()));
    let place: (String, String) = sqlx::query_as("SELECT assigned_location, assigned_department FROM users WHERE username = 'admin'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(place, (String::new(), String::new()), "no example site or department for the first administrator");
    let language: String = sqlx::query_scalar("SELECT language FROM users WHERE username = 'admin'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(language, "de", "the language chosen at the first step is the administrator's");
    assert_eq!(setting("digest_language").await.unwrap().as_deref(), Some("de"), "and the digests'");

    let after = json_body(status(&app).await.unwrap()).await;
    assert_eq!(after["initialized"], true);
    // read before any login: never the organisation's name (threat model 2026-12-10, T-015)
    assert!(after.get("organization_name").is_none(), "{after}");

    let again = app.from(LAN_CLIENT).oneshot(post_json("/api/setup/initialize", BROWSER, init)).await.unwrap();
    assert_eq!(again.status(), StatusCode::FORBIDDEN);
    assert_eq!(json_body(again).await["code"], "setup_sealed", "a sealed setup and a wrong setup code are told apart");

    let login = |password: &str| post_json("/api/login", BROWSER, &format!(r#"{{"username":"admin","password":"{password}"}}"#));
    let res = app.from(LAN_CLIENT).oneshot(login("First-Pass-1")).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(json_body(res).await["two_factor_required"], true, "set up in the wizard: the login asks the code");

    let reset = format!(r#"{{"username":"admin","rescue_key":"{rescue_key}","new_password":"Second-Pass-2"}}"#);
    let res = app.from(LAN_CLIENT).oneshot(post_json("/api/setup/rescue-reset", BROWSER, &reset)).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let done = json_body(res).await;
    assert_eq!(done["code"], "rescue_reset_done");
    let rotated = done["new_rescue_key"].as_str().unwrap().to_string();
    assert_ne!(rotated, rescue_key);

    // The used key is single-use; the new password works, the old one does not
    let reuse = app.from(LAN_CLIENT).oneshot(post_json("/api/setup/rescue-reset", BROWSER, &reset)).await.unwrap();
    assert_eq!(reuse.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(json_body(reuse).await["code"], "rescue_key_invalid");
    assert_eq!(app.from(LAN_CLIENT).oneshot(login("Second-Pass-2")).await.unwrap().status(), StatusCode::OK);
    assert_eq!(app.from(LAN_CLIENT).oneshot(login("First-Pass-1")).await.unwrap().status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn private_use_is_named_after_the_person_and_identity_refusals_have_fixed_codes() {
    let app = TestApp::new("setup-private").await;
    // the status call writes the code file
    app.from(LAN_CLIENT).oneshot(Request::get("/api/setup/status").body(Body::empty()).unwrap()).await.unwrap();
    let code = |app: &TestApp| std::fs::read_to_string(app.root.join("data/setup_code.txt")).unwrap().trim().to_string();
    let send = |body: serde_json::Value| app.from(LAN_CLIENT).oneshot(post_json("/api/setup/initialize", BROWSER, &body.to_string()));
    let base = serde_json::json!({"language": "fr", "install_kind": "private", "first_name": "Jürgen", "last_name": "Müller", "username": "jurgen.muller", "password": "Tram-Verde-Lago-42", "setup_code": code(&app)});
    let with = |field: &str, value: &str| {
        let mut body = base.clone();
        body[field] = serde_json::json!(value);
        body
    };
    for (body, expected) in [
        (with("language", "xx"), "language_invalid"),
        (with("language", "<b>it</b>"), "language_invalid"),
        (with("install_kind", "shop"), "install_kind_invalid"),
        (with("first_name", ""), "first_name_invalid"),
        (with("last_name", "x\ny"), "last_name_invalid"),
        (serde_json::json!({"language": "fr", "install_kind": "company", "first_name": "A", "last_name": "B", "username": "a.b", "password": "Tram-Verde-Lago-42", "setup_code": code(&app)}), "organization_required"),
        (with("username", "Jurgen"), "username_invalid"),
    ] {
        let res = send(body).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(res).await["code"], expected);
    }
    let (enrolment, totp_code) = two_factor(&app, "jurgen.muller", &code(&app)).await;
    let mut base = base;
    base["totp_enrolment"] = serde_json::json!(enrolment);
    base["totp_code"] = serde_json::json!(totp_code);
    let res = send(base.clone()).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let sealed = json_body(res).await;
    assert_eq!((sealed["organization_name"].as_str(), sealed["install_kind"].as_str()), (Some("Jürgen Müller"), Some("private")));
    let kind: String = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'install_kind'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(kind, "private");
    let (language, digests): (String, String) = sqlx::query_as(
        "SELECT (SELECT language FROM users WHERE username = 'jurgen.muller'), (SELECT value FROM system_settings WHERE key = 'digest_language')",
    )
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!((language.as_str(), digests.as_str()), ("fr", "fr"));
    let status = json_body(app.from(LAN_CLIENT).oneshot(Request::get("/api/setup/status").body(Body::empty()).unwrap()).await.unwrap()).await;
    assert_eq!((status["initialized"].as_bool(), status.get("organization_name").is_none()), (Some(true), true), "the public status never shows a person's name");
}

#[tokio::test]
async fn rescue_attempts_share_the_login_lockout() {
    let app = TestApp::new("shared-lockout").await;
    sqlx::query("INSERT INTO system_settings (key, value) VALUES ('recovery_key_hash', ?)")
        .bind(omnia_backend_rust::passwords::hash_password("OMNIA-RESCUE-AAAA-BBBB-CCCC-DDDD"))
        .execute(&app.pool)
        .await
        .unwrap();
    for _ in 0..3 {
        app.from(LAN_CLIENT).oneshot(post_json("/api/login", BROWSER, r#"{"username":"admin","password":"bad"}"#)).await.unwrap();
    }
    let wrong = r#"{"username":"admin","rescue_key":"OMNIA-RESCUE-0000-0000-0000-0000","new_password":"Whatever-123"}"#;
    for _ in 0..2 {
        app.from(LAN_CLIENT).oneshot(post_json("/api/setup/rescue-reset", BROWSER, wrong)).await.unwrap();
    }
    let blocked = app.from(LAN_CLIENT).oneshot(post_json("/api/setup/rescue-reset", BROWSER, wrong)).await.unwrap();
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    let blocked = json_body(blocked).await;
    assert_eq!(blocked["code"], "rescue_locked");
    assert!(blocked["retry_after_seconds"].as_u64().is_some_and(|s| s > 0));
}
