// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 4j: the first-run setup ends on two-step verification (the QR of POST
//! /api/setup/two-factor, never the password, and a valid 6-digit code before anything is
//! written), opens the administrator's session, and what comes after it by installation kind: the
//! simplified menu of a private installation, its first steps and the switch to a company.

use crate::common;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::response::Response;
use common::{json_body, session_with_user, TestApp, LAN_CLIENT};
use omnia_backend_rust::totp;
use serde_json::{json, Value};
use tower::ServiceExt;

const BROWSER: &str = "Mozilla/5.0";
const CONSOLE: &str = "127.0.0.1:51000";
const PASSWORD: &str = "Tram-Verde-Lago-42";

/// A request as the browser of `peer` sends it; the setup's POSTs from the console carry the
/// installation code (loopback is no exception, ADR 0001 section 8), `call_raw` does not.
async fn call(app: &TestApp, peer: &str, token: Option<&str>, method: Method, uri: &str, mut body: Value) -> Response {
    if peer == CONSOLE && method == Method::POST && uri.starts_with("/api/setup/") && body.is_object() && body.get("setup_code").is_none() {
        if let Ok(code) = std::fs::read_to_string(app.root.join("data/setup_code.txt")) {
            body["setup_code"] = json!(code.trim());
        }
    }
    call_raw(app, peer, token, method, uri, body).await
}

async fn call_raw(app: &TestApp, peer: &str, token: Option<&str>, method: Method, uri: &str, body: Value) -> Response {
    let mut request = Request::builder().method(method).uri(uri).header("content-type", "application/json").header("user-agent", BROWSER);
    if let Some(token) = token {
        request = request.header("cookie", format!("omnia_session={token}"));
    }
    let body = if body.is_null() { Body::empty() } else { Body::from(body.to_string()) };
    app.from(peer).oneshot(request.body(body).unwrap()).await.unwrap()
}

async fn status_and_body(response: Response) -> (StatusCode, Value) {
    let status = response.status();
    (status, json_body(response).await)
}

/// The code an authenticator app shows now for `secret` (base32).
fn code_now(secret: &str) -> String {
    totp::hotp(&totp::from_base32(secret).unwrap(), totp::step_at(totp::now_secs()), totp::DIGITS)
}

fn setup_body(kind: &str, username: &str, enrolment: &str, code: &str) -> Value {
    json!({ "language": "it", "install_kind": kind, "first_name": "Anna", "last_name": "Rossi", "organization_name": "Acme Srl",
            "username": username, "password": PASSWORD, "totp_enrolment": enrolment, "totp_code": code })
}

async fn sealed(app: &TestApp) -> bool {
    let seal: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'system_initialized'").fetch_optional(&app.pool).await.unwrap();
    let admins: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE role = 'Administrator'").fetch_one(&app.pool).await.unwrap();
    seal.is_some() || admins > 0
}

/// The session token the setup's answer set as a cookie.
fn session_cookie(response: &Response) -> Option<String> {
    response.headers().get_all(header::SET_COOKIE).iter().filter_map(|v| v.to_str().ok()).find_map(|cookie| {
        cookie.strip_prefix("omnia_session=").map(|rest| rest.split(';').next().unwrap_or_default().to_string()).filter(|t| !t.is_empty())
    })
}

#[tokio::test]
async fn setup_refuses_to_finish_without_a_valid_code_and_the_qr_never_holds_the_password() {
    let app = TestApp::new("setup-2fa").await;
    // the installation code: from another computer only
    let (_, lan) = status_and_body(call(&app, LAN_CLIENT, None, Method::GET, "/api/setup/status", Value::Null).await).await;
    let (_, here) = status_and_body(call(&app, CONSOLE, None, Method::GET, "/api/setup/status", Value::Null).await).await;
    assert_eq!((lan["setup_code_required"].as_bool(), here["setup_code_required"].as_bool()), (Some(true), Some(true)));
    // loopback is no exception: without the code the setup refuses the machine itself too
    let (status, refused) = status_and_body(call_raw(&app, CONSOLE, None, Method::POST, "/api/setup/two-factor", json!({ "username": "anna.rossi" })).await).await;
    assert_eq!((status, refused["code"].as_str()), (StatusCode::FORBIDDEN, Some("setup_code_invalid")));
    let (status, refused) = status_and_body(call_raw(&app, CONSOLE, None, Method::POST, "/api/setup/initialize", setup_body("company", "anna.rossi", "", "")).await).await;
    assert_eq!((status, refused["code"].as_str()), (StatusCode::FORBIDDEN, Some("setup_code_invalid")));
    assert!(!sealed(&app).await);

    // from another computer the QR wants the installation code too, with the setup's counter
    let ask = json!({ "username": "anna.rossi", "password": PASSWORD });
    let (status, body) = status_and_body(call(&app, LAN_CLIENT, None, Method::POST, "/api/setup/two-factor", ask.clone()).await).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::FORBIDDEN, Some("setup_code_invalid")));
    let code = std::fs::read_to_string(app.root.join("data/setup_code.txt")).unwrap().trim().to_string();
    let mut ask = ask;
    ask["setup_code"] = json!(code);
    let (status, enrolment) = status_and_body(call(&app, LAN_CLIENT, None, Method::POST, "/api/setup/two-factor", ask.clone()).await).await;
    assert_eq!(status, StatusCode::OK, "{enrolment}");
    let (secret, uri, token) = (enrolment["secret"].as_str().unwrap(), enrolment["otpauth_uri"].as_str().unwrap(), enrolment["enrolment"].as_str().unwrap());
    assert!(uri.starts_with("otpauth://totp/") && uri.contains(&format!("secret={secret}")), "{uri}");
    // the QR is exactly the URI (the same drawing as the login's enrolment): secret and username, no password
    assert_eq!(enrolment["qr_svg"].as_str().unwrap(), totp::qr_svg(uri).unwrap());
    for part in [uri, token, enrolment["qr_svg"].as_str().unwrap(), secret] {
        assert!(!part.contains(PASSWORD) && !part.contains("Tram"), "the password never leaves the form: {part}");
    }
    assert!(token.starts_with("sb1:") && !token.contains(secret), "the enrolment is sealed");
    assert!(!sealed(&app).await, "a QR writes nothing");
    let (status, bad_name) = status_and_body(call(&app, CONSOLE, None, Method::POST, "/api/setup/two-factor", json!({ "username": "Anna Rossi" })).await).await;
    assert_eq!((status, bad_name["code"].as_str()), (StatusCode::BAD_REQUEST, Some("username_invalid")));

    // no code, a wrong code, another user's QR, a forged QR: refused, nothing written
    let wrong = format!("{:06}", (code_now(secret).parse::<u32>().unwrap() + 500_000) % 1_000_000);
    let (_, other) = status_and_body(call(&app, CONSOLE, None, Method::POST, "/api/setup/two-factor", json!({ "username": "boss" })).await).await;
    let forged = token.replacen("sb1:", "sb1:A", 1);
    for (body, expected) in [
        (setup_body("company", "anna.rossi", "", ""), "totp_required"),
        (setup_body("company", "anna.rossi", token, ""), "totp_required"),
        (setup_body("company", "anna.rossi", token, &wrong), "totp_code_invalid"),
        (setup_body("company", "anna.rossi", token, "12345"), "totp_code_invalid"),
        (setup_body("company", "anna.rossi", other["enrolment"].as_str().unwrap(), &code_now(other["secret"].as_str().unwrap())), "totp_enrolment_invalid"),
        (setup_body("company", "anna.rossi", &forged, &code_now(secret)), "totp_enrolment_invalid"),
    ] {
        let (status, refused) = status_and_body(call(&app, CONSOLE, None, Method::POST, "/api/setup/initialize", body).await).await;
        assert_eq!((status, refused["code"].as_str()), (StatusCode::BAD_REQUEST, Some(expected)));
        assert!(!sealed(&app).await, "{expected}: nothing written");
    }

    // the right code: 2FA on, ten recovery codes, the administrator's session opened
    let used = code_now(secret);
    let response = call(&app, CONSOLE, None, Method::POST, "/api/setup/initialize", setup_body("company", "anna.rossi", token, &used)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let token_cookie = session_cookie(&response).expect("the setup opens the session");
    let done = json_body(response).await;
    assert_eq!(done["recovery_codes"].as_array().map(Vec::len), Some(totp::RECOVERY_CODES));
    assert_eq!((done["profile"]["username"].as_str(), done["profile"]["role"].as_str()), (Some("anna.rossi"), Some("Administrator")));
    assert!(done["profile"].get("token").is_none() && done["profile"].get("two_factor_setup_required").is_none(), "{done}");
    let enabled: i64 = sqlx::query_scalar("SELECT enabled FROM user_totp WHERE username = 'anna.rossi'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(enabled, 1);
    let (status, own) = status_and_body(call(&app, LAN_CLIENT, Some(&token_cookie), Method::GET, "/api/auth/2fa/status", Value::Null).await).await;
    assert_eq!((status, own["enabled"].as_bool(), own["recovery_codes_left"].as_i64()), (StatusCode::OK, Some(true), Some(10)));

    // the next login asks the code (no separate enrolment), and the setup's code cannot be used again
    let (_, login) = status_and_body(call(&app, LAN_CLIENT, None, Method::POST, "/api/login", json!({ "username": "anna.rossi", "password": PASSWORD })).await).await;
    assert_eq!(login["two_factor_required"], true, "{login}");
    let replay = json!({ "challenge": login["challenge"], "code": used });
    assert_eq!(call(&app, LAN_CLIENT, None, Method::POST, "/api/login/2fa", replay).await.status(), StatusCode::UNAUTHORIZED, "a used step is a replay");
    // sealed: the QR route closes with the setup
    let (status, after) = status_and_body(call(&app, CONSOLE, None, Method::POST, "/api/setup/two-factor", json!({ "username": "eve" })).await).await;
    assert_eq!((status, after["code"].as_str()), (StatusCode::FORBIDDEN, Some("setup_sealed")));
}

#[tokio::test]
async fn a_private_installation_gets_the_simple_menu_until_an_administrator_switches_to_company() {
    let app = TestApp::new("setup-private-menu").await;
    // the status page writes the installation code the setup asks for, from the console too
    call(&app, CONSOLE, None, Method::GET, "/api/setup/status", Value::Null).await;
    let (_, enrolment) = status_and_body(call(&app, CONSOLE, None, Method::POST, "/api/setup/two-factor", json!({ "username": "luca" })).await).await;
    let body = setup_body("private", "luca", enrolment["enrolment"].as_str().unwrap(), &code_now(enrolment["secret"].as_str().unwrap()));
    let response = call(&app, CONSOLE, None, Method::POST, "/api/setup/initialize", body).await;
    assert_eq!(response.status(), StatusCode::OK);
    let admin = session_cookie(&response).unwrap();

    // the menu: Home, Devices, Alerts (and Settings) until the user chooses
    let (status, menu) = status_and_body(call(&app, LAN_CLIENT, Some(&admin), Method::GET, "/api/auth/me/menu", Value::Null).await).await;
    assert_eq!((status, menu["install_kind"].as_str()), (StatusCode::OK, Some("private")));
    assert_eq!(menu["menu"], json!(["monitor-struttura", "scanner-lan", "dispositivi-non-autorizzati"]));
    let hidden: Vec<&str> = menu["hidden"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    for gone in ["incidenti-nis2", "conformita", "macchinari-ot", "infrastruttura-rete"] {
        assert!(hidden.contains(&gone), "{gone}");
    }
    assert!(!hidden.contains(&"scanner-lan") && !hidden.contains(&"monitor-struttura"));
    // "My menu" can bring any area back (here: everything but SNMP and Devices) and keeps it apart
    let (_, saved) = status_and_body(call(&app, LAN_CLIENT, Some(&admin), Method::PUT, "/api/auth/me/menu", json!({ "hidden": ["snmp", "scanner-lan"] })).await).await;
    assert_eq!(saved["hidden"], json!(["scanner-lan", "snmp"]));
    let (_, menu) = status_and_body(call(&app, LAN_CLIENT, Some(&admin), Method::GET, "/api/auth/me/menu", Value::Null).await).await;
    assert_eq!((menu["hidden"].clone(), menu["install_kind"].as_str()), (json!(["scanner-lan", "snmp"]), Some("private")));
    let stored: String = sqlx::query_scalar("SELECT hidden_json FROM user_menu_prefs_private").fetch_one(&app.pool).await.unwrap();
    assert_eq!(stored, r#"["scanner-lan","snmp"]"#);
    let company: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_menu_prefs").fetch_one(&app.pool).await.unwrap();
    assert_eq!(company, 0, "the company menu choice is not touched");
    // hiding is only hiding: a hidden view's data still answers
    assert_eq!(call(&app, LAN_CLIENT, Some(&admin), Method::GET, "/api/nis2/incidents", Value::Null).await.status(), StatusCode::OK);

    // three first steps, none done; the administrator may switch, a worker may not
    let (_, steps) = status_and_body(call(&app, LAN_CLIENT, Some(&admin), Method::GET, "/api/system/first-steps", Value::Null).await).await;
    assert_eq!(steps["install_kind"], "private");
    assert_eq!(steps["steps"], json!([{ "id": "first_scan", "done": false }, { "id": "agents", "done": false }, { "id": "alerts", "done": false }]));
    assert_eq!(steps["can_switch"], true);
    let worker = session_with_user(&app.pool, "giulia", "Worker").await;
    let (_, seen) = status_and_body(call(&app, LAN_CLIENT, Some(&worker), Method::GET, "/api/system/first-steps", Value::Null).await).await;
    assert_eq!(seen["can_switch"], false);
    let switch = json!({ "install_kind": "company", "organization_name": " Rossi Impianti Srl " });
    assert_eq!(call(&app, LAN_CLIENT, Some(&worker), Method::PUT, "/api/system/install-kind", switch.clone()).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(call(&app, LAN_CLIENT, Some(&worker), Method::PUT, "/api/system/first-steps", json!({ "hidden": true })).await.status(), StatusCode::FORBIDDEN);
    for (body, expected) in [
        (json!({ "install_kind": "private" }), "already_private"),
        (json!({ "install_kind": "holiday" }), "install_kind_invalid"),
        (json!({ "install_kind": "company", "organization_name": "  " }), "organization_required"),
        (json!({ "install_kind": "company", "organization_name": "R" }), "organization_invalid"),
    ] {
        let (status, refused) = status_and_body(call(&app, LAN_CLIENT, Some(&admin), Method::PUT, "/api/system/install-kind", body).await).await;
        assert_eq!((status, refused["code"].as_str()), (StatusCode::BAD_REQUEST, Some(expected)));
    }

    // the switch: company, the name of the documents, the full menu (the user's company choice)
    let (status, switched) = status_and_body(call(&app, LAN_CLIENT, Some(&admin), Method::PUT, "/api/system/install-kind", switch.clone()).await).await;
    assert_eq!((status, switched), (StatusCode::OK, json!({ "install_kind": "company", "organization_name": "Rossi Impianti Srl" })));
    let (_, menu) = status_and_body(call(&app, LAN_CLIENT, Some(&admin), Method::GET, "/api/auth/me/menu", Value::Null).await).await;
    assert_eq!(menu, json!({ "hidden": [], "install_kind": "company" }));
    let (_, steps) = status_and_body(call(&app, LAN_CLIENT, Some(&admin), Method::GET, "/api/system/first-steps", Value::Null).await).await;
    let ids: Vec<&str> = steps["steps"].as_array().unwrap().iter().filter_map(|s| s["id"].as_str()).collect();
    assert_eq!(ids, ["sites", "colleagues", "agents", "first_scan", "alerts"]);
    assert_eq!(steps["steps"][1]["done"], true, "a colleague exists (giulia)");
    assert_eq!((steps["can_switch"].as_bool(), steps["menu"].is_null()), (Some(true), true));
    let (status, again) = status_and_body(call(&app, LAN_CLIENT, Some(&admin), Method::PUT, "/api/system/install-kind", switch).await).await;
    assert_eq!((status, again["code"].as_str()), (StatusCode::BAD_REQUEST, Some("already_company")));
    // the checklist can be hidden by an administrator
    assert_eq!(call(&app, LAN_CLIENT, Some(&admin), Method::PUT, "/api/system/first-steps", json!({ "hidden": true })).await.status(), StatusCode::OK);
    let (_, steps) = status_and_body(call(&app, LAN_CLIENT, Some(&admin), Method::GET, "/api/system/first-steps", Value::Null).await).await;
    assert_eq!(steps["hidden"], true);
    let org: String = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'organization_name'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(org, "Rossi Impianti Srl");

    // and back: the switch is reversible (ADR 0001, section 10), without a name
    assert_eq!(call(&app, LAN_CLIENT, Some(&worker), Method::PUT, "/api/system/install-kind", json!({ "install_kind": "private" })).await.status(), StatusCode::FORBIDDEN);
    let (status, back) = status_and_body(call(&app, LAN_CLIENT, Some(&admin), Method::PUT, "/api/system/install-kind", json!({ "install_kind": "private" })).await).await;
    assert_eq!((status, back["install_kind"].as_str()), (StatusCode::OK, Some("private")));
    let (_, steps) = status_and_body(call(&app, LAN_CLIENT, Some(&admin), Method::GET, "/api/system/first-steps", Value::Null).await).await;
    assert_eq!((steps["install_kind"].as_str(), steps["can_switch"].as_bool()), (Some("private"), Some(true)));
    let (_, menu) = status_and_body(call(&app, LAN_CLIENT, Some(&admin), Method::GET, "/api/auth/me/menu", Value::Null).await).await;
    assert_eq!(menu["install_kind"], "private");
    let (status, twice) = status_and_body(call(&app, LAN_CLIENT, Some(&admin), Method::PUT, "/api/system/install-kind", json!({ "install_kind": "private" })).await).await;
    assert_eq!((status, twice["code"].as_str()), (StatusCode::BAD_REQUEST, Some("already_private")));
    // the stored name stays, so a second switch to company can offer it
    let org: String = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'organization_name'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(org, "Rossi Impianti Srl");
    let (status, forth) = status_and_body(call(&app, LAN_CLIENT, Some(&admin), Method::PUT, "/api/system/install-kind", json!({ "install_kind": "company", "organization_name": "Rossi Impianti Srl" })).await).await;
    assert_eq!((status, forth["install_kind"].as_str()), (StatusCode::OK, Some("company")));
}
