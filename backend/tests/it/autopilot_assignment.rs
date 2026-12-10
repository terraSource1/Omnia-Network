// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Autopilot `device_assignment`: subnet rules API, sweep (level, dedup), the
//! `assign_department` handler and its undo.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::automation_log::HandlerOutcome;
use omnia_backend_rust::device_assignment;
use omnia_backend_rust::sessions;
use serde_json::{json, Value};
use tower::ServiceExt;

const RULES: &str = "/api/automations/assignment-rules";

async fn send(app: &TestApp, token: &str, method: &str, uri: &str, body: Option<Value>) -> Response {
    let request = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}"));
    let request = match body {
        Some(body) => request.header("content-type", "application/json").body(Body::from(body.to_string())),
        None => request.body(Body::empty()),
    };
    app.from(LAN_CLIENT).oneshot(request.unwrap()).await.unwrap()
}

/// An app with the departments `Ufficio` and `Produzione`, a device in each subnet used below
/// and an administrator and a viewer session.
async fn setup(name: &str) -> (TestApp, String, String) {
    let app = TestApp::new(name).await;
    sqlx::query("CREATE TABLE departments (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE)").execute(&app.pool).await.unwrap();
    for dept in ["Ufficio", " Produzione "] {
        sqlx::query("INSERT INTO departments (name) VALUES (?)").bind(dept).execute(&app.pool).await.unwrap();
    }
    for (id, ip, mac, dept) in [
        (1, "10.1.2.3", "aa:bb:cc:00:00:01", "Da assegnare"),
        (2, "10.1.9.9", "AA:BB:CC:00:00:02", "Ufficio"),
        (3, "192.168.50.1", "AA:BB:CC:00:00:03", ""),
        (4, "not an ip", "AA:BB:CC:00:00:04", ""),
    ] {
        sqlx::query("INSERT INTO Asset_Hardware (ID, Nome, Reparto, Tipo_Dispositivo, IP_Address, MAC_Address) VALUES (?, 'pc', ?, 'PC', ?, ?)")
            .bind(id)
            .bind(dept)
            .bind(ip)
            .bind(mac)
            .execute(&app.pool)
            .await
            .unwrap();
    }
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    let viewer = common::session_with_user(&app.pool, "eye", "Viewer").await;
    (app, admin, viewer)
}

async fn set_level(app: &TestApp, admin: &str, level: &str) {
    let response = send(app, admin, "PUT", "/api/automations/device_assignment", Some(json!({ "level": level }))).await;
    assert_eq!(response.status(), StatusCode::OK);
}

async fn add_rule(app: &TestApp, admin: &str, cidr: &str, department: &str) -> Value {
    let response = send(app, admin, "POST", RULES, Some(json!({ "cidr": cidr, "department": department }))).await;
    assert_eq!(response.status(), StatusCode::CREATED, "{cidr}");
    json_body(response).await
}

async fn entries(app: &TestApp, token: &str) -> Vec<Value> {
    let response = send(app, token, "GET", "/api/automations/log?activity=device_assignment", None).await;
    // level changes are logged under the activity too (`policy_changed`)
    json_body(response).await["entries"].as_array().unwrap().iter().filter(|e| e["action"] == "assign_department").cloned().collect()
}

async fn reparto(app: &TestApp, id: i64) -> String {
    sqlx::query_scalar("SELECT Reparto FROM Asset_Hardware WHERE ID = ?").bind(id).fetch_one(&app.pool).await.unwrap()
}

#[tokio::test]
async fn rules_api_validates_and_only_admins_write() {
    let (app, admin, viewer) = setup("assign-api").await;
    let listed = json_body(send(&app, &viewer, "GET", RULES, None).await).await;
    assert_eq!(listed, json!({ "rules": [] }));

    let rule = add_rule(&app, &admin, "10.1.2.3/16", "Produzione").await;
    assert_eq!((rule["cidr"].as_str(), rule["department"].as_str(), rule["created_by"].as_str()), (Some("10.1.0.0/16"), Some("Produzione"), Some("boss")));

    for (body, status) in [
        (json!({ "cidr": "10.1.200.0/16", "department": "Ufficio" }), StatusCode::BAD_REQUEST),
        (json!({ "cidr": "10.0.0.0/0", "department": "Ufficio" }), StatusCode::BAD_REQUEST),
        (json!({ "cidr": "10.0.0.0/33", "department": "Ufficio" }), StatusCode::BAD_REQUEST),
        (json!({ "cidr": "fe80::/64", "department": "Ufficio" }), StatusCode::BAD_REQUEST),
        (json!({ "cidr": "garbage", "department": "Ufficio" }), StatusCode::BAD_REQUEST),
        (json!({ "cidr": "10.2.0.0/16", "department": "Nowhere" }), StatusCode::BAD_REQUEST),
        (json!({ "cidr": "10.2.0.0/16", "department": "" }), StatusCode::BAD_REQUEST),
        (json!({ "cidr": "10.2.0.0/16" }), StatusCode::UNPROCESSABLE_ENTITY),
    ] {
        let response = send(&app, &admin, "POST", RULES, Some(body.clone())).await;
        assert_eq!(response.status(), status, "{body}");
    }
    let response = send(&app, &viewer, "POST", RULES, Some(json!({ "cidr": "10.3.0.0/16", "department": "Ufficio" }))).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let id = rule["id"].as_i64().unwrap();
    assert_eq!(send(&app, &viewer, "DELETE", &format!("{RULES}/{id}"), None).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(send(&app, &admin, "DELETE", &format!("{RULES}/999"), None).await.status(), StatusCode::NOT_FOUND);
    assert_eq!(send(&app, &admin, "DELETE", &format!("{RULES}/x"), None).await.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(send(&app, &admin, "DELETE", &format!("{RULES}/{id}"), None).await.status(), StatusCode::OK);
    assert_eq!(json_body(send(&app, &viewer, "GET", RULES, None).await).await, json!({ "rules": [] }));
}

#[tokio::test]
async fn most_specific_rule_names_the_department() {
    let (app, admin, _) = setup("assign-specific").await;
    add_rule(&app, &admin, "10.0.0.0/8", "Ufficio").await;
    add_rule(&app, &admin, "10.1.2.0/24", "Produzione").await;
    let department_for = |ip: &str| device_assignment::department_for(&app.ctx, ip.parse().unwrap());
    assert_eq!(department_for("10.1.2.3").await.as_deref(), Some("Produzione"));
    assert_eq!(department_for("10.1.9.9").await.as_deref(), Some("Ufficio"));
    assert_eq!(department_for("192.168.1.1").await, None);
}

#[tokio::test]
async fn sweep_proposes_once_per_device_at_suggest() {
    let (app, admin, viewer) = setup("assign-sweep").await;
    add_rule(&app, &admin, "10.1.0.0/16", "Ufficio").await;
    let found = entries(&app, &viewer).await;
    // device 2 is already in Ufficio, 3 is outside the subnet, 4 has no valid IP
    assert_eq!(found.len(), 1, "{found:?}");
    let entry = &found[0];
    assert_eq!((entry["status"].as_str(), entry["action"].as_str(), entry["target"].as_str()), (Some("proposed"), Some("assign_department"), Some("AA:BB:CC:00:00:01")));
    assert_eq!(entry["reason"], "subnet_rule");
    assert_eq!(entry["details"]["from"], "Da assegnare");
    assert_eq!(entry["details"]["to"], "Ufficio");
    assert_eq!(entry["details"]["cidr"], "10.1.0.0/16");
    assert_eq!(entry["details"]["ip"], "10.1.2.3");

    device_assignment::sweep(&app.ctx).await;
    device_assignment::sweep(&app.ctx).await;
    assert_eq!(entries(&app, &viewer).await.len(), 1);
    assert_eq!(reparto(&app, 1).await, "Da assegnare", "suggest never changes the asset");
}

#[tokio::test]
async fn sweep_does_nothing_when_off() {
    let (app, admin, viewer) = setup("assign-off").await;
    set_level(&app, &admin, "off").await;
    add_rule(&app, &admin, "10.1.0.0/16", "Produzione").await;
    device_assignment::sweep(&app.ctx).await;
    assert!(entries(&app, &viewer).await.is_empty());
}

#[tokio::test]
async fn auto_is_refused_and_confirm_waits_for_a_person() {
    let (app, admin, viewer) = setup("assign-confirm").await;
    let response = send(&app, &admin, "PUT", "/api/automations/device_assignment", Some(json!({ "level": "auto" }))).await;
    assert_ne!(response.status(), StatusCode::OK, "the activity's maximum is confirm");
    set_level(&app, &admin, "confirm").await;
    add_rule(&app, &admin, "10.1.0.0/16", "Produzione").await;

    let found = entries(&app, &viewer).await;
    assert_eq!(found.len(), 2, "devices 1 and 2 move to Produzione");
    assert!(found.iter().all(|e| e["status"] == "awaiting_confirmation" && e["level"] == "confirm"));
    assert_eq!(reparto(&app, 1).await, "Da assegnare");
    assert_eq!(reparto(&app, 2).await, "Ufficio");

    let id = found.iter().find(|e| e["target"] == "AA:BB:CC:00:00:01").unwrap()["id"].as_i64().unwrap();
    let response = send(&app, &admin, "POST", &format!("/api/automations/log/{id}/confirm"), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!((body["status"].as_str(), body["undo_available"].as_bool()), (Some("done"), Some(true)));
    assert_eq!(reparto(&app, 1).await, "Produzione");

    // the device now matches: no new proposal for it
    device_assignment::sweep(&app.ctx).await;
    assert_eq!(entries(&app, &viewer).await.len(), 2);

    let response = send(&app, &admin, "POST", &format!("/api/automations/log/{id}/undo"), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["status"], "undone");
    assert_eq!(reparto(&app, 1).await, "Da assegnare");
}

#[tokio::test]
async fn undo_refuses_after_a_later_change() {
    let (app, admin, viewer) = setup("assign-undo-changed").await;
    set_level(&app, &admin, "confirm").await;
    add_rule(&app, &admin, "10.1.2.0/24", "Produzione").await;
    let id = entries(&app, &viewer).await[0]["id"].as_i64().unwrap();
    assert_eq!(send(&app, &admin, "POST", &format!("/api/automations/log/{id}/confirm"), None).await.status(), StatusCode::OK);
    sqlx::query("UPDATE Asset_Hardware SET Reparto = 'Magazzino' WHERE ID = 1").execute(&app.pool).await.unwrap();

    let response = send(&app, &admin, "POST", &format!("/api/automations/log/{id}/undo"), None).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(reparto(&app, 1).await, "Magazzino");
    assert_eq!(entries(&app, &viewer).await[0]["status"], "done");
}

#[tokio::test]
async fn confirm_fails_when_the_rule_was_deleted_meanwhile() {
    let (app, admin, viewer) = setup("assign-rule-gone").await;
    set_level(&app, &admin, "confirm").await;
    let rule = add_rule(&app, &admin, "10.1.2.0/24", "Produzione").await;
    let id = entries(&app, &viewer).await[0]["id"].as_i64().unwrap();
    let rule_id = rule["id"].as_i64().unwrap();
    assert_eq!(send(&app, &admin, "DELETE", &format!("{RULES}/{rule_id}"), None).await.status(), StatusCode::OK);

    let response = send(&app, &admin, "POST", &format!("/api/automations/log/{id}/confirm"), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["status"], "failed");
    assert_eq!(reparto(&app, 1).await, "Da assegnare");
}

#[tokio::test]
async fn confirm_fails_when_a_more_specific_rule_or_another_ip_took_over() {
    let (app, admin, viewer) = setup("assign-superseded").await;
    set_level(&app, &admin, "confirm").await;
    add_rule(&app, &admin, "10.1.0.0/16", "Produzione").await;
    let first = entries(&app, &viewer).await.iter().find(|e| e["target"] == "AA:BB:CC:00:00:01").unwrap()["id"].as_i64().unwrap();
    let second = entries(&app, &viewer).await.iter().find(|e| e["target"] == "AA:BB:CC:00:00:02").unwrap()["id"].as_i64().unwrap();
    add_rule(&app, &admin, "10.1.2.0/24", "Ufficio").await;
    sqlx::query("UPDATE Asset_Hardware SET IP_Address = '172.16.0.9' WHERE ID = 2").execute(&app.pool).await.unwrap();

    for id in [first, second] {
        let response = send(&app, &admin, "POST", &format!("/api/automations/log/{id}/confirm"), None).await;
        assert_eq!(json_body(response).await["status"], "failed");
    }
    assert_eq!((reparto(&app, 1).await, reparto(&app, 2).await), ("Da assegnare".to_string(), "Ufficio".to_string()));
}

#[tokio::test]
async fn handler_uses_only_values_it_read_itself() {
    let (app, admin, _) = setup("assign-hostile").await;
    let rule = add_rule(&app, &admin, "10.1.2.0/24", "Produzione").await;
    let rule_id = rule["id"].as_i64().unwrap();
    // `to` and `from` in the payload are ignored: the department comes from the stored rule
    let hostile = json!({ "asset_id": 1, "mac": "AA:BB:CC:00:00:01", "rule_id": rule_id, "to": "'; DROP TABLE Asset_Hardware; --", "from": "x" });
    let outcome = device_assignment::assign_department(&app.ctx, &hostile).await;
    assert_eq!(outcome, HandlerOutcome::DoneWithUndo(json!({ "asset_id": 1, "from": "Da assegnare", "to": "Produzione" })));
    assert_eq!(reparto(&app, 1).await, "Produzione");

    for payload in [
        json!({ "asset_id": 2, "mac": "AA:BB:CC:00:00:01", "rule_id": rule_id }),
        json!({ "asset_id": 1, "mac": "not a mac", "rule_id": rule_id }),
        json!({ "asset_id": "1", "mac": "AA:BB:CC:00:00:01", "rule_id": rule_id }),
        json!({ "asset_id": 99, "mac": "AA:BB:CC:00:00:01", "rule_id": rule_id }),
        json!({}),
    ] {
        assert!(matches!(device_assignment::assign_department(&app.ctx, &payload).await, HandlerOutcome::Failed(_)), "{payload}");
    }

    // a hostile current department is stored for display without control characters
    sqlx::query("UPDATE Asset_Hardware SET Reparto = ? WHERE ID = 3").bind("<img src=x onerror=alert(1)>\u{1b}[2J").execute(&app.pool).await.unwrap();
    sqlx::query("UPDATE Asset_Hardware SET IP_Address = '10.1.2.77' WHERE ID = 3").execute(&app.pool).await.unwrap();
    device_assignment::sweep(&app.ctx).await;
    let found = entries(&app, &admin).await;
    let entry = found.iter().find(|e| e["target"] == "AA:BB:CC:00:00:03").unwrap();
    assert_eq!(entry["details"]["from"], "<img src=x onerror=alert(1)>[2J");
    assert_eq!(entry["action"], "assign_department");
}
