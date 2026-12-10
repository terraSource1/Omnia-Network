// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `/api/snmp/*`: Admin-only writes, the network area for reads, secrets sealed and never
//! returned, validated settings.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::sessions;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn user(app: &TestApp, name: &str, role: &str, allowed_areas: Option<&str>) -> String {
    sqlx::query("INSERT INTO users (username, password, role, allowed_areas) VALUES (?, 'x', ?, ?)")
        .bind(name)
        .bind(role)
        .bind(allowed_areas)
        .execute(&app.pool)
        .await
        .unwrap();
    sessions::create(&app.pool, name, role, "10.99.0.7").await.unwrap()
}

async fn send(app: &TestApp, token: &str, method: &str, uri: &str, body: Option<Value>) -> Response {
    let mut request = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}"));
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
async fn devices_keep_their_secrets_sealed_and_writes_are_admin_only() {
    let app = TestApp::new("snmp-api-devices").await;
    let admin = user(&app, "admin", "Administrator", None).await;
    let viewer = user(&app, "viewer", "Viewer", None).await;
    let other_area = user(&app, "maint", "Viewer", Some(r#"["manutenzione"]"#)).await;

    let device = json!({ "name": "Core <switch>", "ip": "192.0.2.10", "version": "v2c", "community": "s3cret-community" });
    let refused = send(&app, &viewer, "POST", "/api/snmp/devices", Some(device.clone())).await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);

    let created = send(&app, &admin, "POST", "/api/snmp/devices", Some(device.clone())).await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let body = json_body(created).await;
    let text = body.to_string();
    assert!(!text.contains("s3cret") && !text.contains("sb1:"), "{text}");
    assert_eq!(body["community"], json!({ "set": true }));
    assert_eq!(body["port"], 161);
    let stored: String = sqlx::query_scalar("SELECT community_enc FROM snmp_devices").fetch_one(&app.pool).await.unwrap();
    assert!(stored.starts_with("sb1:") && !stored.contains("s3cret"));
    assert_eq!(omnia_backend_rust::secret_box::open(&stored).unwrap(), "s3cret-community");

    // the same address and port twice is refused
    let again = json_body(send(&app, &admin, "POST", "/api/snmp/devices", Some(device)).await).await;
    assert_eq!(again["code"], "duplicate");

    // reads: open to the network area at Read level, refused outside it
    let list = send(&app, &viewer, "GET", "/api/snmp/devices", None).await;
    assert_eq!(list.status(), StatusCode::OK);
    assert!(!json_body(list).await.to_string().contains("s3cret"));
    assert_eq!(send(&app, &other_area, "GET", "/api/snmp/devices", None).await.status(), StatusCode::FORBIDDEN);

    // an update without the community keeps the stored one
    let id = body["id"].as_i64().unwrap();
    let changed = send(&app, &admin, "PUT", &format!("/api/snmp/devices/{id}"), Some(json!({ "name": "Core", "ip": "192.0.2.10", "version": "v2c" }))).await;
    assert_eq!(changed.status(), StatusCode::OK);
    let kept: String = sqlx::query_scalar("SELECT community_enc FROM snmp_devices").fetch_one(&app.pool).await.unwrap();
    assert_eq!(omnia_backend_rust::secret_box::open(&kept).unwrap(), "s3cret-community");

    // v3 needs authPriv passwords of 8+ characters
    let short = json!({ "name": "ups", "ip": "192.0.2.11", "version": "v3", "v3_user": "omnia", "v3_auth_proto": "sha", "v3_auth_password": "short", "v3_priv_password": "longenough" });
    assert_eq!(json_body(send(&app, &admin, "POST", "/api/snmp/devices", Some(short)).await).await["code"], "bad_auth_password");
    for (field, value, code) in [("ip", "not-an-ip", "bad_ip"), ("ip", "224.0.0.1", "bad_ip"), ("version", "v1", "bad_version")] {
        let mut bad = json!({ "name": "x", "ip": "192.0.2.12", "version": "v2c", "community": "public" });
        bad[field] = json!(value);
        assert_eq!(json_body(send(&app, &admin, "POST", "/api/snmp/devices", Some(bad)).await).await["code"], code, "{field}={value}");
    }

    assert_eq!(send(&app, &viewer, "DELETE", &format!("/api/snmp/devices/{id}"), None).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(send(&app, &admin, "DELETE", &format!("/api/snmp/devices/{id}"), None).await.status(), StatusCode::OK);
    assert_eq!(send(&app, &admin, "DELETE", &format!("/api/snmp/devices/{id}"), None).await.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn settings_are_validated_off_by_default_and_hide_the_trap_community() {
    let app = TestApp::new("snmp-api-settings").await;
    let admin = user(&app, "admin", "Administrator", None).await;
    let viewer = user(&app, "viewer", "Viewer", None).await;

    let defaults = json_body(send(&app, &admin, "GET", "/api/snmp/settings", None).await).await;
    assert_eq!((defaults["poll_enabled"].clone(), defaults["trap_enabled"].clone(), defaults["trap_port"].clone()), (json!(false), json!(false), json!(10162)));
    assert_eq!(defaults["trap_allow"], json!([]));

    assert_eq!(send(&app, &viewer, "PUT", "/api/snmp/settings", Some(json!({ "poll_enabled": true }))).await.status(), StatusCode::FORBIDDEN);
    for (body, code) in [
        (json!({ "trap_allow": ["switch.lan"] }), "bad_allow_list"),
        (json!({ "trap_allow": [42] }), "bad_allow_list"),
        (json!({ "poll_interval": 5 }), "bad_interval"),
        (json!({ "poll_enabled": "yes" }), "bad_bool"),
    ] {
        assert_eq!(json_body(send(&app, &admin, "PUT", "/api/snmp/settings", Some(body.clone())).await).await["code"], code, "{body}");
    }
    let saved = send(&app, &admin, "PUT", "/api/snmp/settings", Some(json!({ "poll_enabled": true, "poll_interval": 120, "trap_allow": ["10.0.0.5", "192.168.1.7/24", " "], "trap_community": "trap-secret" }))).await;
    assert_eq!(saved.status(), StatusCode::OK);
    let saved = json_body(saved).await;
    assert_eq!(saved["trap_allow"], json!(["10.0.0.5", "192.168.1.0/24"]));
    assert_eq!(saved["trap_community"], json!({ "set": true }));
    assert_eq!(saved["poll_interval"], 120);
    assert!(!saved.to_string().contains("trap-secret"));
    let stored: String = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'snmp_trap_community'").fetch_one(&app.pool).await.unwrap();
    assert!(stored.starts_with("sb1:"));
}
