// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Endpoint agents' inventory, status and posture (endpoint_inventory.rs, session 13b): agent-token
//! ingest with caps, retention, connection state in the registry, Read-level details narrowed by
//! scope, and one deduped alert per critical posture check.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::endpoint_agents::{self, TOKEN_HEADER};
use omnia_backend_rust::endpoint_inventory::{self, MAX_SAMPLES};
use omnia_backend_rust::sessions;
use omnia_backend_rust::util_time::now_secs;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn app(name: &str) -> TestApp {
    let app = TestApp::new(name).await;
    endpoint_agents::ensure_tables(&app.pool).await.unwrap();
    // the per-agent rate limiter is process-wide: each test's agents get their own ids
    static NEXT: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(1);
    let first = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) * 1000;
    sqlx::query("INSERT INTO sqlite_sequence (name, seq) VALUES ('endpoint_agents', ?)").bind(first).execute(&app.pool).await.unwrap();
    app
}

async fn call_as(app: &TestApp, token: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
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

async fn call(app: &TestApp, role: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let token = common::session_with_user(&app.pool, &format!("user-{role}"), role).await;
    call_as(app, &token, method, uri, body).await
}

async fn agent_raw(app: &TestApp, uri: &str, token: &str, body: String) -> (StatusCode, Value) {
    let request = Request::builder().method("POST").uri(uri).header("content-type", "application/json").header(TOKEN_HEADER, token);
    let response = app.from("10.99.0.50:50000").oneshot(request.body(Body::from(body)).unwrap()).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn agent(app: &TestApp, uri: &str, token: &str, body: Value) -> (StatusCode, Value) {
    agent_raw(app, uri, token, body.to_string()).await
}

/// Agents on, one enrolled: (id, token).
async fn enrolled(app: &TestApp, hostname: &str, os: &str) -> (i64, String) {
    let (status, _) = call(app, "Administrator", "PUT", "/api/endpoint/settings", Some(json!({ "enabled": true }))).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = call(app, "Administrator", "POST", "/api/endpoint/agents/enrolment-codes", Some(json!({ "os": os }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let code = body["code"].as_str().unwrap().to_string();
    let request = Request::builder().method("POST").uri("/api/endpoint/enrol").header("content-type", "application/json");
    let enrol = json!({ "code": code, "hostname": hostname, "os": os, "version": "0.1.0" });
    let response = app.from("10.99.0.50:50000").oneshot(request.body(Body::from(enrol.to_string())).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    (body["agent_id"].as_i64().unwrap(), body["token"].as_str().unwrap().to_string())
}

fn inventory(family: &str) -> Value {
    json!({
        "os": { "family": family, "name": "Windows 11 Pro", "version": "10.0.22631", "arch": "x86_64", "kernel": "10.0.22631" },
        "hardware": { "manufacturer": "Dell Inc.", "model": "Latitude 5440", "serial": "ABC123", "cpu_model": "i5-1345U", "cpu_cores": 12,
                      "ram_mb": 16384, "disks": [{ "mount": "C:\\", "fs": "NTFS", "total_gb": 476.9 }], "macs": ["AA:BB:CC:DD:EE:FF"] },
        "agent": { "version": "0.2.0", "target": "x86_64-pc-windows-msvc" },
        "collected_at": now_secs(),
    })
}

fn sample(at: f64) -> Value {
    json!({ "cpu_percent": 12.5, "ram_used_mb": 6100, "ram_total_mb": 16384, "disks": [{ "mount": "C:\\", "used_gb": 200.1, "total_gb": 476.9 }],
            "uptime_secs": 86400, "services": [{ "name": "WinDefend", "state": "running" }], "collected_at": at })
}

fn posture(firewall: &str) -> Value {
    json!({ "checks": [
        { "id": "av_enabled", "state": "ok", "value": true },
        { "id": "firewall_enabled", "state": firewall, "value": firewall == "ok" },
        { "id": "disk_encryption", "state": "critical", "value": "off" },
        { "id": "made_up", "state": "critical", "value": 1 },
    ], "collected_at": now_secs() })
}

#[tokio::test]
async fn reports_arrive_and_show_in_the_registry_and_details() {
    let app = app("inv-flow").await;
    let (id, token) = enrolled(&app, "PC-<b>01</b>", "windows").await;
    let (status, body) = agent(&app, "/api/endpoint/inventory", &token, inventory("windows")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = agent(&app, "/api/endpoint/status", &token, sample(now_secs() - 60.0)).await;
    assert_eq!((status, body["stored"].as_bool()), (StatusCode::OK, Some(true)), "{body}");
    let (status, body) = agent(&app, "/api/endpoint/posture", &token, posture("warning")).await;
    assert_eq!((status, body["received"].as_u64()), (StatusCode::OK, Some(3)), "{body}");

    let (status, body) = call(&app, "Administrator", "GET", "/api/endpoint/agents", None).await;
    assert_eq!(status, StatusCode::OK);
    let row = &body["agents"][0];
    assert_eq!(row["connection"], json!("online"));
    assert_eq!(row["os_family"], json!("windows"));
    assert_eq!(row["agent_version"], json!("0.2.0"), "the inventory's agent version");
    assert_eq!(row["posture_worst"], json!("warning"), "disk encryption is only a warning");
    assert!(row.get("last_seen").is_some() && row.get("health").is_some(), "the old fields stay");

    // the details are Read level
    let (status, body) = call(&app, "Viewer", "GET", &format!("/api/endpoint/agents/{id}/inventory"), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["inventory"]["hardware"]["macs"], json!(["aa:bb:cc:dd:ee:ff"]));
    assert_eq!(body["inventory"]["os"]["family"], json!("windows"));
    let (status, body) = call(&app, "Viewer", "GET", &format!("/api/endpoint/agents/{id}/status?hours=24"), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["count"], json!(1));
    assert_eq!(body["samples"][0]["cpu_percent"], json!(12.5));
    assert_eq!(body["samples"][0]["services"], json!([{ "name": "WinDefend", "state": "running" }]));
    let (status, body) = call(&app, "Viewer", "GET", &format!("/api/endpoint/agents/{id}/posture"), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ids: Vec<_> = body["checks"].as_array().unwrap().iter().map(|c| c["id"].as_str().unwrap().to_string()).collect();
    assert_eq!(ids, ["av_enabled", "firewall_enabled", "disk_encryption"], "fixed ids in fixed order");
    assert_eq!(body["worst"], json!("warning"));
    let (status, _) = call(&app, "Viewer", "GET", "/api/endpoint/agents/999/posture", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(&app, "Viewer", "GET", &format!("/api/endpoint/agents/{id}/status?hours=abc"), None).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    // the registry stays Admin only, and an agent token opens no read route
    let (status, _) = call(&app, "Viewer", "GET", "/api/endpoint/agents", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let request = Request::builder().uri(format!("/api/endpoint/agents/{id}/inventory")).header(TOKEN_HEADER, &token).body(Body::empty()).unwrap();
    assert_eq!(app.from("10.99.0.50:50000").oneshot(request).await.unwrap().status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn macos_agents_enrol_and_the_connection_follows_last_contact() {
    let app = app("inv-connection").await;
    let (id, token) = enrolled(&app, "mac-mini", "macos").await;
    let (status, _) = agent(&app, "/api/endpoint/inventory", &token, inventory("macos")).await;
    assert_eq!(status, StatusCode::OK);
    for (age, expected) in [(20.0 * 60.0, "stale"), (2.0 * 86_400.0, "offline")] {
        sqlx::query("UPDATE endpoint_agents SET last_seen = ? WHERE id = ?").bind(now_secs() - age).bind(id).execute(&app.pool).await.unwrap();
        let (_, body) = call(&app, "Administrator", "GET", "/api/endpoint/agents", None).await;
        assert_eq!(body["agents"][0]["connection"], json!(expected));
        assert_eq!(body["agents"][0]["os_family"], json!("macos"));
        assert_eq!(body["agents"][0]["posture_worst"], Value::Null);
    }
}

#[tokio::test]
async fn hostile_or_oversized_reports_are_refused() {
    let app = app("inv-limits").await;
    let (_, token) = enrolled(&app, "PC-2", "linux").await;
    let (status, _) = agent(&app, "/api/endpoint/inventory", &token, inventory("plan9")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let mut many = inventory("linux");
    many["hardware"]["disks"] = json!(vec![json!({ "mount": "/", "fs": "ext4", "total_gb": 1 }); 65]);
    let (status, _) = agent(&app, "/api/endpoint/inventory", &token, many).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _) = agent_raw(&app, "/api/endpoint/status", &token, "not json".into()).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let mut services = sample(now_secs());
    services["services"] = json!(vec![json!({ "name": "s", "state": "running" }); 51]);
    let (status, _) = agent(&app, "/api/endpoint/status", &token, services).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let checks = json!({ "checks": vec![json!({ "id": "av_enabled", "state": "ok" }); 21] });
    let (status, _) = agent(&app, "/api/endpoint/posture", &token, checks).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let big = format!("{{\"pad\":\"{}\"}}", "x".repeat(endpoint_inventory::BODY_LIMIT + 10));
    let (status, _) = agent_raw(&app, "/api/endpoint/posture", &token, big).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    // long strings are cut, control characters dropped
    let mut long = inventory("linux");
    long["os"]["name"] = json!(format!("{}\u{1b}[31m", "N".repeat(1000)));
    let (status, _) = agent(&app, "/api/endpoint/inventory", &token, long).await;
    assert_eq!(status, StatusCode::OK);
    let stored: String = sqlx::query_scalar("SELECT json_extract(data_json, '$.os.name') FROM endpoint_inventory").fetch_one(&app.pool).await.unwrap();
    assert_eq!(stored.chars().count(), endpoint_inventory::STR_MAX);
    // a wrong token is refused before anything is read
    let (status, _) = agent(&app, "/api/endpoint/status", "oat_wrong", sample(now_secs())).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn status_samples_are_deduped_and_pruned() {
    let app = app("inv-retention").await;
    let (id, token) = enrolled(&app, "PC-3", "windows").await;
    let now = now_secs();
    let (_, body) = agent(&app, "/api/endpoint/status", &token, sample(now - 120.0)).await;
    assert_eq!(body["stored"], json!(true));
    let (_, body) = agent(&app, "/api/endpoint/status", &token, sample(now - 120.0)).await;
    assert_eq!(body["stored"], json!(false), "a resent sample is stored once");
    let (status_code, body) = agent(&app, "/api/endpoint/status", &token, sample(now - 8.0 * 86_400.0)).await;
    assert_eq!((status_code, body["stored"].clone()), (StatusCode::OK, json!(false)), "older than the retention: accepted, not kept");
    // old rows and too many rows go on the next insert
    let mut tx = app.pool.begin().await.unwrap();
    sqlx::query("INSERT INTO endpoint_status_samples (agent_id, ts, disks_json, services_json) VALUES (?, ?, '[]', '[]')")
        .bind(id)
        .bind(now - 9.0 * 86_400.0)
        .execute(&mut *tx)
        .await
        .unwrap();
    for i in 0..(MAX_SAMPLES + 50) {
        sqlx::query("INSERT INTO endpoint_status_samples (agent_id, ts, disks_json, services_json) VALUES (?, ?, '[]', '[]')")
            .bind(id)
            .bind(now - 3600.0 - i as f64)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    let (_, body) = agent(&app, "/api/endpoint/status", &token, sample(now - 10.0)).await;
    assert_eq!(body["stored"], json!(true));
    let (count, oldest): (i64, f64) = sqlx::query_as("SELECT COUNT(*), MIN(ts) FROM endpoint_status_samples WHERE agent_id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert_eq!(count, MAX_SAMPLES);
    assert!(oldest > now - 7.0 * 86_400.0);
}

#[tokio::test]
async fn a_critical_check_raises_one_alert_until_it_recovers() {
    let app = app("inv-alert").await;
    let (_, token) = enrolled(&app, "PC-4", "windows").await;
    let threats = || async {
        sqlx::query_as::<_, (String, String)>("SELECT severity, status FROM Network_Threats WHERE threat_type = ?")
            .bind(endpoint_inventory::THREAT_TYPE)
            .fetch_all(&app.pool)
            .await
            .unwrap()
    };
    let alerted = || async {
        sqlx::query_scalar::<_, Option<f64>>("SELECT alerted_at FROM endpoint_posture WHERE check_id = 'firewall_enabled'").fetch_one(&app.pool).await.unwrap()
    };
    agent(&app, "/api/endpoint/posture", &token, posture("ok")).await;
    assert!(threats().await.is_empty(), "disk encryption alone never alerts");
    agent(&app, "/api/endpoint/posture", &token, posture("critical")).await;
    agent(&app, "/api/endpoint/posture", &token, posture("critical")).await;
    assert_eq!(threats().await, vec![("HIGH".to_string(), "active".to_string())], "one alert, HIGH: no quarantine proposal");
    let first = alerted().await.expect("marked as alerted");
    agent(&app, "/api/endpoint/posture", &token, posture("ok")).await;
    assert_eq!(alerted().await, None, "recovered: armed again");
    agent(&app, "/api/endpoint/posture", &token, posture("critical")).await;
    assert!(alerted().await.is_some_and(|t| t >= first));
    assert_eq!(threats().await.len(), 1, "the active alert of the PC is updated, not repeated");
    let quarantine: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE name = 'quarantine_proposals'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(quarantine, 0, "no action is started");
}

#[tokio::test]
async fn a_firewall_off_alerts_only_on_windows_and_missing_ids_are_kept() {
    let app = app("inv-alert-os").await;
    let (_, token) = enrolled(&app, "raspberry", "linux").await;
    agent(&app, "/api/endpoint/inventory", &token, inventory("linux")).await;
    agent(&app, "/api/endpoint/posture", &token, json!({ "checks": [{ "id": "updates_pending", "state": "warning", "value": 4 }] })).await;
    agent(&app, "/api/endpoint/posture", &token, posture("critical")).await;
    let count = |t: &'static str| {
        let pool = app.pool.clone();
        async move { sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM Network_Threats WHERE threat_type = ?").bind(t).fetch_one(&pool).await.unwrap() }
    };
    assert_eq!(count(endpoint_inventory::THREAT_TYPE).await, 0, "a firewall off on Linux is shown, not alerted");
    let (state, kept): (String, String) = sqlx::query_as(
        "SELECT (SELECT state FROM endpoint_posture WHERE check_id = 'firewall_enabled'), (SELECT state FROM endpoint_posture WHERE check_id = 'updates_pending')",
    )
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!((state.as_str(), kept.as_str()), ("critical", "warning"), "stored; an id left out of a report keeps its row");
    let off = json!({ "checks": [{ "id": "av_enabled", "state": "critical", "value": false }] });
    agent(&app, "/api/endpoint/posture", &token, off).await;
    assert_eq!(count(endpoint_inventory::THREAT_TYPE).await, 1, "antivirus off alerts on every OS");
}

#[tokio::test]
async fn revoking_keeps_the_history_and_deleting_removes_it() {
    let app = app("inv-delete").await;
    let (id, token) = enrolled(&app, "PC-5", "linux").await;
    agent(&app, "/api/endpoint/inventory", &token, inventory("linux")).await;
    agent(&app, "/api/endpoint/status", &token, sample(now_secs())).await;
    agent(&app, "/api/endpoint/posture", &token, posture("ok")).await;
    let (status_code, _) = call(&app, "Administrator", "POST", &format!("/api/endpoint/agents/{id}/revoke"), None).await;
    assert_eq!(status_code, StatusCode::OK);
    let (status_code, body) = agent(&app, "/api/endpoint/status", &token, sample(now_secs())).await;
    assert_eq!((status_code, body["detail"].as_str()), (StatusCode::FORBIDDEN, Some("agent_revoked")));
    let (status_code, body) = call(&app, "Viewer", "GET", &format!("/api/endpoint/agents/{id}/inventory"), None).await;
    assert_eq!(status_code, StatusCode::OK);
    assert!(body["inventory"].is_object(), "a revoked agent's history stays readable");
    let (status_code, _) = call(&app, "Administrator", "DELETE", &format!("/api/endpoint/agents/{id}"), None).await;
    assert_eq!(status_code, StatusCode::OK);
    for table in ["endpoint_inventory", "endpoint_status_samples", "endpoint_posture"] {
        let n: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table}")).fetch_one(&app.pool).await.unwrap();
        assert_eq!(n, 0, "{table}");
    }
    let (status_code, _) = call(&app, "Viewer", "GET", &format!("/api/endpoint/agents/{id}/inventory"), None).await;
    assert_eq!(status_code, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_local_user_sees_only_the_agents_of_its_site() {
    let app = app("inv-scope").await;
    let (id, token) = enrolled(&app, "PC-6", "windows").await;
    agent(&app, "/api/endpoint/inventory", &token, inventory("windows")).await;
    omnia_backend_rust::structure::store::ensure_tables(&app.pool).await.unwrap();
    for sql in [
        "INSERT INTO Asset_Hardware (ID, Nome, IP_Address, MAC_Address) VALUES (1, 'pc-x', '10.1.0.1', 'AA:AA:AA:AA:AA:01')",
        "INSERT INTO structure_sites (id, name, legacy_location, created_at, updated_at) VALUES (1, 'Sede X', 'Hannover', 0, 0)",
        "INSERT INTO structure_buildings (id, site_id, name, created_at, updated_at) VALUES (1, 1, 'B', 0, 0)",
        "INSERT INTO structure_floors (id, building_id, name, created_at, updated_at) VALUES (1, 1, 'F', 0, 0)",
        "INSERT INTO structure_zones (id, site_id, floor_id, name, created_at, updated_at) VALUES (1, 1, 1, 'Z', 0, 0)",
        "INSERT INTO structure_device_zones (kind, device_id, zone_id, assigned_at) VALUES ('hardware', 1, 1, 0)",
        "INSERT INTO users (username, password, role, scope, assigned_location, assigned_department) VALUES ('local-x', 'x', 'Viewer', 'Local', 'Hannover', '')",
    ] {
        sqlx::query(sql).execute(&app.pool).await.unwrap_or_else(|e| panic!("{sql}: {e}"));
    }
    let local = sessions::create(&app.pool, "local-x", "Viewer", "10.99.0.7").await.unwrap();
    let uri = format!("/api/endpoint/agents/{id}/inventory");
    let (status_code, _) = call_as(&app, &local, "GET", &uri, None).await;
    assert_eq!(status_code, StatusCode::NOT_FOUND, "the PC was last seen from an address outside the site");
    sqlx::query("UPDATE endpoint_agents SET last_ip = '10.1.0.1' WHERE id = ?").bind(id).execute(&app.pool).await.unwrap();
    for kind in ["inventory", "status", "posture"] {
        let (status_code, body) = call_as(&app, &local, "GET", &format!("/api/endpoint/agents/{id}/{kind}"), None).await;
        assert_eq!(status_code, StatusCode::OK, "{kind}: {body}");
    }
}

#[tokio::test]
async fn the_windows_13c_posture_values_are_kept() {
    let app = app("inv-posture-13c").await;
    let (id, token) = enrolled(&app, "PC-DESK01", "windows").await;
    let checks = json!({ "checks": [
        { "id": "av_present", "state": "warning", "value": "multiple: Avast Antivirus, Norton Security Ultra" },
        { "id": "av_realtime", "state": "ok", "value": "Avast Antivirus" },
        { "id": "disk_encryption", "state": "warning", "value": "device_encryption_off" },
        { "id": "screen_lock", "state": "warning", "value": false },
    ], "collected_at": now_secs() });
    let (status, body) = agent(&app, "/api/endpoint/posture", &token, checks).await;
    assert_eq!((status, body["received"].as_u64()), (StatusCode::OK, Some(4)), "{body}");
    let (status, body) = call(&app, "Viewer", "GET", &format!("/api/endpoint/agents/{id}/posture"), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let value = |check: &str| body["checks"].as_array().unwrap().iter().find(|c| c["id"] == json!(check)).map(|c| (c["state"].clone(), c["value"].clone())).unwrap();
    assert_eq!(value("av_present"), (json!("warning"), json!("multiple: Avast Antivirus, Norton Security Ultra")));
    assert_eq!(value("disk_encryption"), (json!("warning"), json!("device_encryption_off")));
    assert_eq!(value("screen_lock"), (json!("warning"), json!(false)));

    let later = json!({ "checks": [
        { "id": "disk_encryption", "state": "ok", "value": "device_encryption_on" },
        { "id": "screen_lock", "state": "ok", "value": 600 },
    ], "collected_at": now_secs() });
    agent(&app, "/api/endpoint/posture", &token, later).await;
    let (_, body) = call(&app, "Viewer", "GET", &format!("/api/endpoint/agents/{id}/posture"), None).await;
    let value = |check: &str| body["checks"].as_array().unwrap().iter().find(|c| c["id"] == json!(check)).map(|c| (c["state"].clone(), c["value"].clone())).unwrap();
    assert_eq!(value("disk_encryption"), (json!("ok"), json!("device_encryption_on")));
    assert_eq!(value("screen_lock"), (json!("ok"), json!(600)));

    let home = json!({ "checks": [{ "id": "disk_encryption", "state": "unknown", "value": "home_edition" }], "collected_at": now_secs() });
    agent(&app, "/api/endpoint/posture", &token, home).await;
    let (_, body) = call(&app, "Viewer", "GET", &format!("/api/endpoint/agents/{id}/posture"), None).await;
    let value = |check: &str| body["checks"].as_array().unwrap().iter().find(|c| c["id"] == json!(check)).map(|c| (c["state"].clone(), c["value"].clone())).unwrap();
    assert_eq!(value("disk_encryption"), (json!("unknown"), json!("home_edition")));
}
