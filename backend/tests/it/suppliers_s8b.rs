// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 8b, part D: the supplier register is Admin only (reads included), every change is
//! audited without names or contacts, the risk override needs a reason, and the CSV export
//! neutralises formula cells.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::sessions;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn user(app: &TestApp, name: &str, role: &str) -> String {
    sqlx::query("INSERT INTO users (username, password, role, allowed_areas) VALUES (?, 'x', ?, ?)")
        .bind(name)
        .bind(role)
        .bind(r#"["settings"]"#)
        .execute(&app.pool)
        .await
        .unwrap();
    format!("omnia_session={}", sessions::create(&app.pool, name, role, "10.99.0.7").await.unwrap())
}

async fn send(app: &TestApp, auth: &str, method: &str, uri: &str, body: Option<Value>) -> Response {
    let mut request = Request::builder().method(method).uri(uri).header("cookie", auth);
    let body = match body {
        Some(json) => {
            request = request.header("content-type", "application/json");
            Body::from(json.to_string())
        }
        None => Body::empty(),
    };
    app.from(LAN_CLIENT).oneshot(request.body(body).unwrap()).await.unwrap()
}

#[tokio::test]
async fn only_admins_reach_the_register() {
    let app = TestApp::new("suppliers-access").await;
    let manager = user(&app, "manager", "Manager").await;
    let viewer = user(&app, "viewer", "Viewer").await;
    for auth in [&manager, &viewer] {
        for (method, uri) in [("GET", "/api/suppliers"), ("GET", "/api/suppliers/1"), ("GET", "/api/suppliers/export.csv"), ("DELETE", "/api/suppliers/1")] {
            assert_eq!(send(&app, auth, method, uri, None).await.status(), StatusCode::FORBIDDEN, "{method} {uri}");
        }
        let r = send(&app, auth, "POST", "/api/suppliers", Some(json!({ "name": "X" }))).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
    }
    let r = app.from(LAN_CLIENT).oneshot(Request::get("/api/suppliers").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn admin_manages_suppliers_with_audit_and_override() {
    let app = TestApp::new("suppliers-crud").await;
    let admin = user(&app, "boss", "Administrator").await;

    let r = send(&app, &admin, "GET", "/api/suppliers", None).await;
    assert_eq!(r.status(), StatusCode::OK);
    let list = json_body(r).await;
    assert_eq!(list["suppliers"], json!([]));
    assert_eq!(list["rules"]["thresholds"]["critical"], 10);

    let today = chrono::Local::now().date_naive();
    let last = (today - chrono::Duration::days(30)).format("%Y-%m-%d").to_string();
    let next = (today + chrono::Duration::days(300)).format("%Y-%m-%d").to_string();
    let supplier = json!({
        "name": "=cmd|' /C calc'!A0", "service": "Managed IT", "contact": "mario.rossi@example.org",
        "access_type": "both", "access_level": "admin", "data_access": "personal",
        "clauses": { "security": true, "incident_notification": true }, "last_assessment": last, "next_review": next
    });
    let r = send(&app, &admin, "POST", "/api/suppliers", Some(supplier.clone())).await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let created = json_body(r).await;
    let id = created["id"].as_i64().unwrap();
    assert_eq!(created["risk"]["score"], 10);
    assert_eq!(created["level"], "critical");
    assert_eq!(created["updated_by"], "boss");

    let bad = send(&app, &admin, "POST", "/api/suppliers", Some(json!({ "name": "X", "access_level": "god" }))).await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(bad).await["code"], "bad_choice");

    // the override needs a reason; the computed level stays beside it
    let r = send(&app, &admin, "PUT", &format!("/api/suppliers/{id}/override"), Some(json!({ "level": "medium" }))).await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let r = send(&app, &admin, "PUT", &format!("/api/suppliers/{id}/override"), Some(json!({ "level": "medium", "reason": "Access limited to one jump host" }))).await;
    assert_eq!(r.status(), StatusCode::OK);
    let over = json_body(r).await;
    assert_eq!((over["level"].as_str(), over["risk"]["level"].as_str()), (Some("medium"), Some("critical")));
    assert_eq!(over["override"]["reason"], "Access limited to one jump host");

    let mut changed = supplier.clone();
    changed["clauses"] = json!({ "security": true, "incident_notification": true, "audit_right": true, "data_location": true, "subcontractors": true });
    let r = send(&app, &admin, "PUT", &format!("/api/suppliers/{id}"), Some(changed)).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(json_body(r).await["risk"]["score"], 7);
    assert_eq!(send(&app, &admin, "PUT", "/api/suppliers/999", Some(supplier)).await.status(), StatusCode::NOT_FOUND);

    // CSV: formula cells start with a quote
    let r = send(&app, &admin, "GET", "/api/suppliers/export.csv", None).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert!(r.headers()["content-type"].to_str().unwrap().starts_with("text/csv"));
    let bytes = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(text.contains("\"'=cmd|' /C calc'!A0\"") || text.contains(",'=cmd|' /C calc'!A0,"), "{text}");
    assert!(!text.contains(",=cmd"));

    assert_eq!(send(&app, &admin, "DELETE", &format!("/api/suppliers/{id}"), None).await.status(), StatusCode::OK);
    assert_eq!(send(&app, &admin, "GET", &format!("/api/suppliers/{id}"), None).await.status(), StatusCode::NOT_FOUND);

    // audited by id, never with the name or the contact
    let audit = std::fs::read_to_string(app.root.join("logs/security_audit.log")).unwrap();
    for event in ["SUPPLIER_CREATED", "SUPPLIER_RISK_OVERRIDE", "SUPPLIER_UPDATED", "SUPPLIER_EXPORT", "SUPPLIER_DELETED"] {
        assert!(audit.contains(event), "{event}");
    }
    assert!(!audit.contains("mario.rossi") && !audit.contains("cmd|"));
}
