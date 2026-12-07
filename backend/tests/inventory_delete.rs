// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 20x C: deleting a device of the hardware inventory (`it_assets_delete.rs`). Its logs,
//! alarms and maintenance (checks, due items, plans of that one device, old register rows) go with
//! it; another device with the same name keeps its own rows; a biomedical product and an IoT record
//! linked to it stay and lose only the link; a missing device is a 404 (it used to answer
//! "success"); deleting needs the Management level, as before.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{TestApp, LAN_CLIENT};
use serde_json::Value;
use tower::ServiceExt;

const A: &str = "AA:BB:CC:00:00:01";
const B: &str = "AA:BB:CC:00:00:02";

async fn app(name: &str) -> TestApp {
    std::env::set_var("OMNIA_TESTING", "1");
    let app = TestApp::new(name).await;
    sqlx::query("DROP TABLE Asset_Hardware").execute(&app.pool).await.unwrap();
    omnia_backend_rust::schema::init_db(&app.pool).await.unwrap();
    omnia_backend_rust::maintenance::checks::ensure_schema(&app.pool).await.unwrap();
    omnia_backend_rust::maintenance::plans::store::ensure_tables(&app.pool).await.unwrap();
    omnia_backend_rust::biomed::db::ensure_schema(&app.pool).await.unwrap();
    omnia_backend_rust::iot::db::ensure_schema(&app.pool).await.unwrap();
    app
}

async fn delete(app: &TestApp, token: &str, target: &str) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("DELETE")
        .uri(format!("/api/it-assets/devices/{target}"))
        .header("cookie", format!("omnia_session={token}"))
        .body(Body::empty())
        .unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn exec(app: &TestApp, sql: &str) {
    sqlx::query(sql).execute(&app.pool).await.unwrap_or_else(|e| panic!("{sql}: {e}"));
}

async fn count(app: &TestApp, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(&app.pool).await.unwrap_or_else(|e| panic!("{sql}: {e}"))
}

/// Two devices, each with logs, alarms and maintenance; A also linked from biomed and IoT.
async fn seed(app: &TestApp) -> i64 {
    for (mac, name, ip) in [(A, "Printer A", "10.0.0.1"), (B, "Printer B", "10.0.0.2")] {
        exec(app, &format!("INSERT INTO Asset_Hardware (Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address) VALUES ('{name}', 'Stampante', 'IT', '{mac}', '{ip}')")).await;
        exec(app, &format!("INSERT INTO Log_Disconnessioni_Muletti (MAC_Address, Nome_Mezzo) VALUES ('{mac}', '{name}')")).await;
        exec(app, &format!("INSERT INTO Log_Rete_Terminali (MAC_Address, Stato) VALUES ('{mac}', 'Offline')")).await;
        exec(app, &format!("INSERT INTO Allarmi_Rete (MAC_Address, Asset_Nome, Tipo_Allarme, Messaggio) VALUES ('{mac}', '{name}', 'Offline', 'x')")).await;
        exec(app, &format!("INSERT INTO Allarmi_Rete (MAC_Address, Asset_Nome, Tipo_Allarme, Messaggio) VALUES (NULL, '{name}', 'Offline', 'no mac')")).await;
        exec(app, &format!("INSERT INTO maintenance_checks (asset_key, state, checked_on, updated_at) VALUES ('it:{mac}', 'ok', '2026-11-01', '2026-11-01')")).await;
        exec(app, &format!("INSERT INTO maintenance_plans (scope_kind, scope_value, kind, interval_days, created_at, updated_at) VALUES ('asset', 'it:{mac}', 'cleaning', 90, 'x', 'x')")).await;
        exec(app, &format!("INSERT INTO maintenance_due (plan_id, asset_key, plan_kind, due_date, created_at) VALUES (1, 'it:{mac}', 'cleaning', '2026-12-01', 'x')")).await;
        exec(app, &format!("INSERT INTO Valutazioni_Operative_Hardware (MAC_Address, Nome_Asset, Tipo_Asset, Operatore) VALUES ('{mac}', '{name}', 'Stampante', 'op')")).await;
    }
    // a category plan covers every printer: it is not the deleted device's own plan
    exec(app, "INSERT INTO maintenance_plans (scope_kind, scope_value, kind, interval_days, created_at, updated_at) VALUES ('category', 'printer', 'inspection', 30, 'x', 'x')").await;
    let id = count(app, &format!("SELECT ID FROM Asset_Hardware WHERE MAC_Address = '{A}'")).await;
    exec(app, &format!("INSERT INTO biomed_assets (name, hardware_id, created_at, updated_at) VALUES ('Pump', {id}, 'x', 'x')")).await;
    exec(app, &format!("INSERT INTO iot_devices (mac, first_seen, asset_id) VALUES ('{A}', 'x', {id})")).await;
    id
}

#[tokio::test]
async fn deleting_a_device_removes_its_rows_and_keeps_the_others() {
    let app = app("inventory-delete-links").await;
    seed(&app).await;
    let manager = common::session_with_user(&app.pool, "mara", "Manager").await;

    let (status, body) = delete(&app, &manager, A).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "success");

    assert_eq!(count(&app, &format!("SELECT COUNT(*) FROM Asset_Hardware WHERE MAC_Address = '{A}'")).await, 0);
    for table in ["Log_Disconnessioni_Muletti", "Log_Rete_Terminali", "Valutazioni_Operative_Hardware"] {
        assert_eq!(count(&app, &format!("SELECT COUNT(*) FROM {table} WHERE MAC_Address = '{A}'")).await, 0, "{table} of A");
        assert_eq!(count(&app, &format!("SELECT COUNT(*) FROM {table} WHERE MAC_Address = '{B}'")).await, 1, "{table} of B stays");
    }
    assert_eq!(count(&app, "SELECT COUNT(*) FROM Allarmi_Rete WHERE Asset_Nome = 'Printer A'").await, 0, "alarms of A, with and without MAC");
    assert_eq!(count(&app, "SELECT COUNT(*) FROM Allarmi_Rete WHERE Asset_Nome = 'Printer B'").await, 2, "alarms of B stay");
    for table in ["maintenance_checks", "maintenance_due"] {
        assert_eq!(count(&app, &format!("SELECT COUNT(*) FROM {table} WHERE asset_key = 'it:{A}'")).await, 0, "{table} of A");
        assert_eq!(count(&app, &format!("SELECT COUNT(*) FROM {table} WHERE asset_key = 'it:{B}'")).await, 1, "{table} of B stays");
    }
    assert_eq!(count(&app, &format!("SELECT COUNT(*) FROM maintenance_plans WHERE scope_value = 'it:{A}'")).await, 0, "A's own plan");
    assert_eq!(count(&app, "SELECT COUNT(*) FROM maintenance_plans").await, 2, "B's plan and the category plan stay");
    assert_eq!(count(&app, "SELECT COUNT(*) FROM biomed_assets WHERE name = 'Pump' AND hardware_id IS NULL").await, 1, "the product stays, unlinked");
    assert_eq!(count(&app, &format!("SELECT COUNT(*) FROM iot_devices WHERE mac = '{A}' AND asset_id IS NULL")).await, 1, "the IoT record stays, unlinked");
    let audit = std::fs::read_to_string(app.root.join("logs/security_audit.log")).unwrap_or_default();
    let line = audit.lines().rev().find(|l| l.contains("[ASSET_DELETED]")).unwrap_or_default();
    assert!(line.contains("Printer A") && line.contains("4 maintenance rows") && line.contains("2 links cleared"), "{audit}");

    // the same device again, and one that never existed: 404, not "success"
    let (status, body) = delete(&app, &manager, A).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::NOT_FOUND, Some("Asset not found.")));
    let (status, _) = delete(&app, &manager, "99999").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_device_with_the_same_name_keeps_its_alarms_without_mac() {
    let app = app("inventory-delete-same-name").await;
    seed(&app).await;
    exec(&app, &format!("UPDATE Asset_Hardware SET Nome = 'Printer A' WHERE MAC_Address = '{B}'")).await;
    let manager = common::session_with_user(&app.pool, "mara", "Manager").await;
    let (status, _) = delete(&app, &manager, A).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(count(&app, "SELECT COUNT(*) FROM Allarmi_Rete WHERE MAC_Address IS NULL AND Asset_Nome = 'Printer A'").await, 1, "the name is still a device's");
    assert_eq!(count(&app, &format!("SELECT COUNT(*) FROM Allarmi_Rete WHERE MAC_Address = '{A}'")).await, 0);
}

#[tokio::test]
async fn deleting_needs_management_and_by_id_works() {
    let app = app("inventory-delete-levels").await;
    let id = seed(&app).await;
    let worker = common::session_with_user(&app.pool, "mario", "Worker").await;
    let (status, _) = delete(&app, &worker, A).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "an Operational user cannot delete");
    assert_eq!(count(&app, "SELECT COUNT(*) FROM Asset_Hardware").await, 2, "nothing deleted");

    let manager = common::session_with_user(&app.pool, "mara", "Manager").await;
    let (status, _) = delete(&app, &manager, &id.to_string()).await;
    assert_eq!(status, StatusCode::OK, "the row id is accepted as before");
    assert_eq!(count(&app, &format!("SELECT COUNT(*) FROM maintenance_checks WHERE asset_key = 'it:{A}'")).await, 0, "the key comes from the stored MAC");
}
