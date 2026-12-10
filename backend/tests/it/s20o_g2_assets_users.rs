// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 20b-sec-fix (s20o), group 2: alarms only for devices the caller's scope reaches, with
//! the device's own name and department (B8); a deleted user takes its two-factor secret along
//! (B3); `/api/users` pages never overflow (I3).

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{session_with_user, TestApp, LAN_CLIENT};
use omnia_backend_rust::{sessions, totp, two_factor};
use serde_json::{json, Value};
use tower::ServiceExt;

const HANNOVER_MAC: &str = "AA:AA:AA:AA:AA:01";
const BERLIN_MAC: &str = "BB:BB:BB:BB:BB:02";

async fn exec(app: &TestApp, sql: &str) {
    sqlx::query(sql).execute(&app.pool).await.unwrap_or_else(|e| panic!("{sql}: {e}"));
}

async fn send(app: &TestApp, token: Option<&str>, method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
    let mut request = Request::builder().method(method).uri(uri).header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header("cookie", format!("omnia_session={token}"));
    }
    let body = if body.is_null() { Body::empty() } else { Body::from(body.to_string()) };
    let response = app.from(LAN_CLIENT).oneshot(request.body(body).unwrap()).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

/// Two sites: device 1 placed in Hannover, device 2 in Berlin.
async fn two_sites(name: &str) -> TestApp {
    let app = TestApp::new(name).await;
    omnia_backend_rust::structure::store::ensure_tables(&app.pool).await.unwrap();
    exec(&app, "DROP TABLE Asset_Hardware").await;
    exec(
        &app,
        "CREATE TABLE Asset_Hardware (ID INTEGER PRIMARY KEY, Nome TEXT, Tipo_Dispositivo TEXT, Reparto TEXT, MAC_Address TEXT UNIQUE, \
         IP_Address TEXT, Stato_Manutenzione TEXT, Stato_Connessione TEXT, Ultimo_MAC_AP TEXT, Ultimo_RSSI INTEGER, Stampante_Associata TEXT, \
         Stampante_IP TEXT, Stampante_Porta INTEGER, Note TEXT)",
    )
    .await;
    exec(
        &app,
        &format!(
            "INSERT INTO Asset_Hardware (ID, Nome, Reparto, MAC_Address, IP_Address) VALUES \
             (1, 'scanner-hannover', 'Logistica', '{HANNOVER_MAC}', '10.1.0.1'), (2, 'pc-berlin', 'Amministrazione', '{BERLIN_MAC}', '10.2.0.2')"
        ),
    )
    .await;
    exec(
        &app,
        "CREATE TABLE Allarmi_Rete (ID INTEGER PRIMARY KEY AUTOINCREMENT, MAC_Address TEXT, Asset_Nome TEXT, Reparto TEXT, Tipo_Allarme TEXT, \
         Severita TEXT, Messaggio TEXT, Dettagli TEXT, Timestamp TEXT, Risolto INTEGER DEFAULT 0)",
    )
    .await;
    for (site, n) in [("Hannover", 1), ("Berlin", 2)] {
        for sql in [
            format!("INSERT INTO structure_sites (id, name, legacy_location, created_at, updated_at) VALUES ({n}, 'Sede {n}', '{site}', 0, 0)"),
            format!("INSERT INTO structure_buildings (id, site_id, name, created_at, updated_at) VALUES ({n}, {n}, 'B', 0, 0)"),
            format!("INSERT INTO structure_floors (id, building_id, name, created_at, updated_at) VALUES ({n}, {n}, 'F', 0, 0)"),
            format!("INSERT INTO structure_zones (id, site_id, floor_id, name, created_at, updated_at) VALUES ({n}, {n}, {n}, 'Z', 0, 0)"),
            format!("INSERT INTO structure_device_zones (kind, device_id, zone_id, assigned_at) VALUES ('hardware', {n}, {n}, 0)"),
        ] {
            exec(&app, &sql).await;
        }
    }
    app
}

async fn local_worker(app: &TestApp) -> String {
    exec(app, "INSERT INTO users (username, password, role, scope, assigned_location) VALUES ('hanna', 'x', 'Worker', 'Local', 'Hannover')").await;
    sessions::create(&app.pool, "hanna", "Worker", "10.99.0.7").await.unwrap()
}

fn alarm(mac: &str) -> Value {
    json!({ "MAC_Address": mac, "Asset_Nome": "any-site-pc", "Reparto": "IT", "Tipo_Allarme": "Sicurezza", "Messaggio": "VERIFY fake alarm" })
}

async fn alarms(app: &TestApp) -> Vec<(String, String, String)> {
    sqlx::query_as("SELECT MAC_Address, Asset_Nome, COALESCE(Reparto, '') FROM Allarmi_Rete ORDER BY ID").fetch_all(&app.pool).await.unwrap()
}

#[tokio::test]
async fn a_local_worker_cannot_raise_an_alarm_for_another_site() {
    let app = two_sites("s20o-g2-b8-other").await;
    let worker = local_worker(&app).await;

    let (status, body) = send(&app, Some(&worker), "POST", "/api/it-assets/alarms", alarm(BERLIN_MAC)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    // the same answer as for a MAC address that is registered nowhere
    let (status, unknown) = send(&app, Some(&worker), "POST", "/api/it-assets/alarms", alarm("CC:CC:CC:CC:CC:03")).await;
    assert_eq!((status, &unknown), (StatusCode::NOT_FOUND, &body));
    // no device at all is no device of the scope either
    let mut free = alarm("");
    free.as_object_mut().unwrap().remove("MAC_Address");
    let (status, _) = send(&app, Some(&worker), "POST", "/api/it-assets/alarms", free).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(alarms(&app).await.is_empty(), "no alarm created");
}

#[tokio::test]
async fn an_alarm_names_the_device_as_registered() {
    let app = two_sites("s20o-g2-b8-own").await;
    let worker = local_worker(&app).await;
    let (status, body) = send(&app, Some(&worker), "POST", "/api/it-assets/alarms", alarm(&HANNOVER_MAC.to_lowercase())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(alarms(&app).await, [(HANNOVER_MAC.to_string(), "scanner-hannover".to_string(), "Logistica".to_string())]);

    // a Global user reaches every site; the device's own name and department still win
    let admin = session_with_user(&app.pool, "chief", "Administrator").await;
    let (status, _) = send(&app, Some(&admin), "POST", "/api/it-assets/alarms", alarm(BERLIN_MAC)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(alarms(&app).await[1], (BERLIN_MAC.to_string(), "pc-berlin".to_string(), "Amministrazione".to_string()));
}

#[tokio::test]
async fn registering_a_device_does_not_confirm_a_mac_of_another_site() {
    let app = two_sites("s20o-g2-b8-device").await;
    // registering devices is Management level
    exec(&app, "INSERT INTO users (username, password, role, scope, assigned_location) VALUES ('hans', 'x', 'Manager', 'Local', 'Hannover')").await;
    let manager = sessions::create(&app.pool, "hans", "Manager", "10.99.0.7").await.unwrap();
    let device = |mac: &str| json!({ "Nome": "new-pc", "Tipo_Dispositivo": "PC", "Reparto": "Logistica", "MAC_Address": mac, "IP_Address": "10.1.0.77" });

    let (status, body) = send(&app, Some(&manager), "POST", "/api/it-assets/devices", device(BERLIN_MAC)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let text = body.to_string();
    assert!(!text.contains(BERLIN_MAC) && !text.contains("already registered"), "nothing confirms the device: {text}");
    assert_eq!(body["code"], "device_not_created", "{body}");

    // a MAC of the own site may say so: the user sees that device anyway
    let (status, body) = send(&app, Some(&manager), "POST", "/api/it-assets/devices", device(HANNOVER_MAC)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.to_string().contains("already registered"), "{body}");
}

#[tokio::test]
async fn a_deleted_user_takes_the_second_factor_along() {
    let app = TestApp::new("s20o-g2-b3").await;
    let admin = session_with_user(&app.pool, "chief", "Administrator").await;
    let user = |password: &str, role: &str| {
        json!({ "username": "pt_v2fa", "password": password, "role": role, "scope": "Global", "assigned_location": "", "assigned_department": "", "allowed_areas": [] })
    };
    let (status, body) = send(&app, Some(&admin), "POST", "/api/users", user("Old-Pass-Lago-91", "IT Manager")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let secret = two_factor::start_setup(&app.pool, "pt_v2fa").await.unwrap().unwrap();
    let now = totp::now_secs();
    let code = totp::hotp(&secret, totp::step_at(now), totp::DIGITS);
    assert!(matches!(two_factor::enable(&app.pool, "pt_v2fa", &code, now).await.unwrap(), two_factor::EnableOutcome::Enabled(_)));

    let (status, body) = send(&app, Some(&admin), "DELETE", "/api/users/pt_v2fa", Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for table in ["user_totp", "user_totp_recovery"] {
        let left: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table} WHERE username = 'pt_v2fa'")).fetch_one(&app.pool).await.unwrap();
        assert_eq!(left, 0, "{table}");
    }

    let (status, body) = send(&app, Some(&admin), "POST", "/api/users", user("New-Pass-Monte-37", "Worker")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, login) = send(&app, None, "POST", "/api/login", json!({ "username": "pt_v2fa", "password": "New-Pass-Monte-37" })).await;
    assert_eq!(status, StatusCode::OK, "{login}");
    assert_ne!(login["two_factor_required"], json!(true), "the new account asks no second factor: {login}");
}

#[tokio::test]
async fn a_new_user_never_inherits_a_second_factor_left_behind() {
    // a user deleted before the fix left its secret: creating the name again clears it
    let app = TestApp::new("s20o-g2-b3-orphan").await;
    let admin = session_with_user(&app.pool, "chief", "Administrator").await;
    two_factor::ensure_tables(&app.pool).await.unwrap();
    exec(&app, "INSERT INTO user_totp (username, secret_enc, enabled, created_at, last_step) VALUES ('Ghost', 'sealed', 1, 'x', 0)").await;
    exec(&app, "INSERT INTO user_totp_recovery (username, code_hash) VALUES ('ghost', 'h')").await;
    let body = json!({ "username": "ghost", "password": "New-Pass-Monte-37", "role": "Worker", "scope": "Global", "assigned_location": "",
                       "assigned_department": "", "allowed_areas": [] });
    let (status, answer) = send(&app, Some(&admin), "POST", "/api/users", body).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(!two_factor::is_enabled(&app.pool, "ghost").await.unwrap());
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_totp_recovery").fetch_one(&app.pool).await.unwrap();
    assert_eq!(left, 0);

    // the secret of a live account is never taken by another account named like it in another case
    let secret = two_factor::start_setup(&app.pool, "ghost").await.unwrap().unwrap();
    let now = totp::now_secs();
    let code = totp::hotp(&secret, totp::step_at(now), totp::DIGITS);
    assert!(matches!(two_factor::enable(&app.pool, "ghost", &code, now).await.unwrap(), two_factor::EnableOutcome::Enabled(_)));
    let twin = json!({ "username": "GHOST", "password": "New-Pass-Monte-37", "role": "Worker", "scope": "Global", "assigned_location": "",
                       "assigned_department": "", "allowed_areas": [] });
    let (status, answer) = send(&app, Some(&admin), "POST", "/api/users", twin).await;
    if status == StatusCode::OK {
        assert!(two_factor::is_enabled(&app.pool, "ghost").await.unwrap(), "created twin kept the secret");
        let (status, _) = send(&app, Some(&admin), "DELETE", "/api/users/GHOST", Value::Null).await;
        assert_eq!(status, StatusCode::OK);
    }
    assert!(two_factor::is_enabled(&app.pool, "ghost").await.unwrap(), "{answer}");
}

#[tokio::test]
async fn huge_user_pages_do_not_overflow() {
    let app = TestApp::new("s20o-g2-i3").await;
    let admin = session_with_user(&app.pool, "chief", "Administrator").await;
    let max = i64::MAX;
    for query in [format!("?limit={max}&page=3"), format!("?limit={max}&page={max}"), format!("?limit=1&page={max}")] {
        let (status, body) = send(&app, Some(&admin), "GET", &format!("/api/users{query}"), Value::Null).await;
        assert_eq!(status, StatusCode::OK, "{query}: {body}");
        assert!(body["pages"].as_i64().is_some_and(|p| p >= 1), "{query}: {body}");
    }
    let (_, body) = send(&app, Some(&admin), "GET", &format!("/api/users?limit={max}&page=1"), Value::Null).await;
    assert_eq!(body["total"], json!(1));
    assert_eq!(body["items"].as_array().map(Vec::len), Some(1), "{body}");
    assert_eq!(body["pages"], json!(1));
}
