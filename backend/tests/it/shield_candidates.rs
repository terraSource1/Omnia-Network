// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia Shield, VP1/VP2 (session 12, agent A): the catalogue route and the "da proteggere"
//! list with exposure from Omnia's own data (LAN scan, SNMP poll, OT sightings), priority
//! KEV > reachable > CVSS, narrowed to the caller's scope.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{TestApp, LAN_CLIENT};
use omnia_backend_rust::sessions;
use serde_json::Value;
use tower::ServiceExt;

/// Two sites: X holds PC 1 (10.1.0.1) and the switch 10.1.0.2, Y holds PC 2 (10.2.0.2).
async fn fixture(app: &TestApp) {
    let pool = &app.pool;
    omnia_backend_rust::structure::store::ensure_tables(pool).await.unwrap();
    omnia_backend_rust::threat_news::relevance::ensure_tables(pool).await.unwrap();
    omnia_backend_rust::ot_assets::ensure_table(pool).await.unwrap();
    let scan = serde_json::json!([
        { "ip_address": "10.1.0.1", "open_services": { "raw_printer_port_9100": false, "web_management_port_80": true } },
        { "ip_address": "10.2.0.2", "open_services": { "raw_printer_port_9100": true, "web_management_port_80": false } }
    ])
    .to_string();
    let statements = [
        "INSERT INTO Asset_Hardware (ID, Nome, Reparto, Tipo_Dispositivo, IP_Address, MAC_Address) VALUES \
         (1, 'pc-x', 'IT', 'PC', '10.1.0.1', 'AA:AA:AA:AA:AA:01'), (2, 'pc-y', 'IT', 'PC', '10.2.0.2', 'BB:BB:BB:BB:BB:02'), \
         (3, 'sw-x', 'IT', 'Switch', '10.1.0.2', 'AA:AA:AA:AA:AA:02')",
        "INSERT INTO endpoint_agents (id, hostname, os, token_hash, enrolled_at, last_ip) VALUES (1, 'pc-x', 'windows', 'h1', 0, '10.1.0.1'), \
         (2, 'pc-y', 'windows', 'h2', 0, '10.2.0.2')",
        "INSERT INTO snmp_devices (id, name, ip, version, created_at, last_status) VALUES (1, 'sw-x', '10.1.0.2', 'v2c', '', 'ok')",
        "INSERT INTO vuln_assets (asset_kind, asset_id, name, checked_at) VALUES ('agent', 1, 'pc-x', 1), ('agent', 2, 'pc-y', 1), ('snmp', 1, 'sw-x', 1)",
        // pc-x: a web-UI KEV (port 80 open) and a plain CVE; pc-y: EternalBlue (445 never checked) and an
        // advisory whose CVE the threat centre found; sw-x: a Cisco CVE reachable over SNMP
        "INSERT INTO vuln_findings (asset_kind, asset_id, cve_id, product, version, severity, cvss, kev, fixed, source, aliases, found_at) VALUES \
         ('agent', 1, 'CVE-2024-23897', 'jenkins jenkins', '2.0', 'CRITICAL', 9.8, 1, '', 'nvd', '', 1), \
         ('agent', 1, 'CVE-2024-0001', 'acme tool', '1.0', 'MEDIUM', 5.0, 0, '', 'nvd', '', 1), \
         ('agent', 2, 'CVE-2017-0144', 'microsoft windows_7', '6.1', 'HIGH', 8.8, 1, '', 'nvd', '', 1), \
         ('agent', 2, 'ALSA-2024:1', 'AlmaLinux:9 openssl', '3.0', 'HIGH', 7.5, 0, '3.1', 'osv', 'CVE-2024-0002', 1), \
         ('snmp', 1, 'CVE-2099-1234', 'cisco ios', '15.1', 'HIGH', 7.0, 0, '', 'nvd', '', 1)",
        // a news item citing the CVE behind the advisory: the threat centre matches it to pc-y
        "INSERT INTO threat_news_items (id, source, external_id, country, title, link, published, cves, products, exploited, imported_at) \
         VALUES (9, 'cisa_advisories', 'ext-9', 'US', 'item', 'https://www.cisa.gov/x', '2026-11-05T10:00:00Z', 'CVE-2024-0002', '', 0, '2026-11-05T10:00:00Z')",
        "INSERT INTO threat_news_cves (item_id, cve) VALUES (9, 'CVE-2024-0002')",
    ];
    for statement in statements {
        sqlx::query(statement).execute(pool).await.unwrap_or_else(|e| panic!("{statement}: {e}"));
    }
    let history = "CREATE TABLE IF NOT EXISTS lan_scan_history (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, subnet TEXT NOT NULL, devices_json TEXT NOT NULL)";
    sqlx::query(history).execute(pool).await.unwrap();
    sqlx::query("INSERT INTO lan_scan_history (subnet, devices_json) VALUES ('10.0.0.0/8', ?)").bind(scan).execute(pool).await.unwrap();
    for (site, n, device) in [("Hannover", 1, 1), ("Milano", 2, 2)] {
        let s = |sql: String| async move { sqlx::query(&sql).execute(pool).await.unwrap() };
        s(format!("INSERT INTO structure_sites (id, name, legacy_location, created_at, updated_at) VALUES ({n}, 'Sede {n}', '{site}', 0, 0)")).await;
        s(format!("INSERT INTO structure_buildings (id, site_id, name, created_at, updated_at) VALUES ({n}, {n}, 'B', 0, 0)")).await;
        s(format!("INSERT INTO structure_floors (id, building_id, name, created_at, updated_at) VALUES ({n}, {n}, 'F', 0, 0)")).await;
        s(format!("INSERT INTO structure_zones (id, site_id, floor_id, name, created_at, updated_at) VALUES ({n}, {n}, {n}, 'Z', 0, 0)")).await;
        s(format!("INSERT INTO structure_device_zones (kind, device_id, zone_id, assigned_at) VALUES ('hardware', {device}, {n}, 0)")).await;
    }
    sqlx::query("INSERT INTO structure_device_zones (kind, device_id, zone_id, assigned_at) VALUES ('hardware', 3, 1, 0)").execute(pool).await.unwrap();
}

async fn user(app: &TestApp, name: &str, role: &str, scope: Option<&str>, location: &str) -> String {
    sqlx::query("INSERT INTO users (username, password, role, scope, assigned_location, assigned_department) VALUES (?, 'x', ?, ?, ?, 'Tutti')")
        .bind(name)
        .bind(role)
        .bind(scope)
        .bind(location)
        .execute(&app.pool)
        .await
        .unwrap();
    sessions::create(&app.pool, name, role, "10.99.0.7").await.unwrap()
}

async fn get(app: &TestApp, token: &str, uri: &str) -> (StatusCode, Value, String) {
    let request = Request::builder().uri(uri).header("cookie", format!("omnia_session={token}")).body(Body::empty()).unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 8 << 20).await.unwrap();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    (status, serde_json::from_str(&text).unwrap_or(Value::Null), text)
}

fn rows(body: &Value) -> Vec<(String, String, Value)> {
    body["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (c["name"].as_str().unwrap().to_string(), c["cve"].as_str().unwrap().to_string(), c["reachable"].clone()))
        .collect()
}

#[tokio::test]
async fn candidates_are_ordered_by_kev_then_reachability_then_cvss() {
    let app = TestApp::new("s12-shield-admin").await;
    fixture(&app).await;
    let admin = user(&app, "admin", "Administrator", None, "").await;
    let (status, body, text) = get(&app, &admin, "/api/shield/candidates").await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let null = Value::Null;
    assert_eq!(
        rows(&body),
        [
            ("pc-x".into(), "CVE-2024-23897".into(), Value::Bool(true)),
            ("pc-y".into(), "CVE-2017-0144".into(), null.clone()),
            ("sw-x".into(), "CVE-2099-1234".into(), Value::Bool(true)),
            ("pc-y".into(), "CVE-2024-0002".into(), null.clone()),
            ("pc-x".into(), "CVE-2024-0001".into(), null),
        ],
        "{text}"
    );
    let first = &body["candidates"][0];
    assert_eq!((first["kev"].as_bool(), first["ip"].as_str(), first["asset_kind"].as_str()), (Some(true), Some("10.1.0.1"), Some("agent")));
    assert_eq!(first["measures"][0]["id"], "mgmt_web_restrict");
    assert_eq!(first["measures"][0]["kind"], "restrict_port");
    assert_eq!(first["measures"][0]["ports"][0], serde_json::json!(["tcp", 80]));
    // the advisory's CVSS travels to the CVE behind it
    assert_eq!(body["candidates"][3]["cvss"], 7.5);
    assert_eq!(body["candidates"][4]["measures"][0]["id"], "generic_monitor");
    assert_eq!(body["total"], 5);
    let (_, page, _) = get(&app, &admin, "/api/shield/candidates?limit=2&offset=1").await;
    assert_eq!(rows(&page).len(), 2);
    assert_eq!(page["candidates"][0]["cve"], "CVE-2017-0144");
    let (status, _, _) = get(&app, &admin, "/api/shield/candidates?limit=0").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn a_local_user_sees_only_the_findings_of_their_site() {
    let app = TestApp::new("s12-shield-local").await;
    fixture(&app).await;
    let local = user(&app, "worker", "Worker", Some("Local"), "Hannover").await;
    let (status, body, text) = get(&app, &local, "/api/shield/candidates").await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let names: Vec<String> = rows(&body).into_iter().map(|(n, ..)| n).collect();
    assert_eq!(names, ["pc-x", "sw-x", "pc-x"], "{text}");
    let nowhere = user(&app, "lost", "Worker", Some("Local"), "").await;
    let (status, body, _) = get(&app, &nowhere, "/api/shield/candidates").await;
    assert_eq!((status, body["total"].as_i64()), (StatusCode::OK, Some(0)), "no site, nothing (fail closed)");
}

#[tokio::test]
async fn the_catalogue_is_served_to_every_reader() {
    let app = TestApp::new("s12-shield-catalogue").await;
    let local = user(&app, "worker", "Worker", Some("Local"), "Hannover").await;
    let (status, body, text) = get(&app, &local, "/api/shield/catalogue").await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let measures = body["measures"].as_array().unwrap();
    assert!(measures.iter().any(|m| m["id"] == "telnet_block" && m["kind"] == "block_port" && m["text_key"] == "shield.catalogue.telnet_block"));
    let entries = body["entries"].as_array().unwrap();
    assert!(entries.iter().any(|e| e["match"] == serde_json::json!({ "by": "cve", "cve": "CVE-2017-0144" })));
    assert!(entries.iter().any(|e| e["match"] == serde_json::json!({ "by": "service", "id": "modbus", "proto": "tcp", "port": 502 })));
    assert!(entries.iter().any(|e| e["match"] == serde_json::json!({ "by": "product", "vendor": "fortinet", "product": "fortios" })));
    assert_eq!(body["text_parts"], serde_json::json!(["title", "why", "side_effects"]));
}
