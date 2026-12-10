// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Threat center, part B (session 11): news items touching the inventory through the
//! vulnerability matcher's results, the matched devices per item and Omnia's own detections,
//! each narrowed to the caller's scope (a Local user never sees another site's devices).

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{TestApp, LAN_CLIENT};
use omnia_backend_rust::sessions;
use serde_json::Value;
use tower::ServiceExt;

const SITE_X: &str = "Hannover";
const SITE_Y: &str = "Milano";

/// Two sites with one inventory device each (X: 10.1.0.1, Y: 10.2.0.2); an enrolled PC on each
/// address with vulnerability findings; four news items; detections from both PCs and from an
/// outside scanner.
async fn fixture(app: &TestApp) {
    let pool = &app.pool;
    omnia_backend_rust::structure::store::ensure_tables(pool).await.unwrap();
    omnia_backend_rust::threat_news::relevance::ensure_tables(pool).await.unwrap();
    let statements = [
        "INSERT INTO Asset_Hardware (ID, Nome, Reparto, Tipo_Dispositivo, IP_Address, MAC_Address) VALUES \
         (1, 'pc-x', 'Logistica', 'PC', '10.1.0.1', 'AA:AA:AA:AA:AA:01'), (2, 'pc-y', 'Logistica', 'PC', '10.2.0.2', 'BB:BB:BB:BB:BB:02')",
        "INSERT INTO endpoint_agents (id, hostname, os, token_hash, enrolled_at, last_ip) VALUES (1, 'pc-x', 'windows', 'h1', 0, '10.1.0.1'), \
         (2, 'pc-y', 'linux', 'h2', 0, '10.2.0.2'), (3, 'pc-nowhere', 'windows', 'h3', 0, '10.9.9.9')",
        "INSERT INTO vuln_assets (asset_kind, asset_id, name, checked_at) VALUES ('agent', 1, 'pc-x', 1), ('agent', 2, 'pc-y', 1), ('agent', 3, 'pc-nowhere', 1)",
        "INSERT INTO vuln_findings (asset_kind, asset_id, cve_id, product, version, severity, kev, fixed, source, aliases, found_at) VALUES \
         ('agent', 1, 'CVE-2024-0001', 'acme tool', '1.0', 'CRITICAL', 1, '1.1', 'nvd', '', 1), \
         ('agent', 2, 'CVE-2024-0001', 'acme tool', '1.0', 'CRITICAL', 1, '1.1', 'nvd', '', 1), \
         ('agent', 2, 'ALSA-2024:1', 'AlmaLinux:9 openssl', '3.0', 'HIGH', 0, '3.1', 'osv', 'CVE-2024-0002', 1), \
         ('agent', 3, 'CVE-2024-0001', 'acme tool', '1.0', 'CRITICAL', 1, '1.1', 'nvd', '', 1)",
        "INSERT INTO endpoint_software_hosts (agent_id, hostname, os_family, os_id, os_version, items, received_at) VALUES (1, 'pc-x', 'windows', '', '', 1, 1)",
        "INSERT INTO endpoint_software (agent_id, name, version, publisher, kind) VALUES (1, 'Mozilla Firefox (x64 en-US)', '118.0.1', 'Mozilla', 'app')",
        "ALTER TABLE Network_Threats ADD COLUMN details_msg TEXT",
        r#"INSERT INTO Network_Threats (threat_type, source_ip, source_mac, details, details_msg) VALUES
         ('FLOW_THREAT_FEED', '10.1.0.1', 'AA:AA:AA:AA:AA:01', 'x', '{"code":"flows.threat_feed_hit","params":{"remote":"198.51.100.1","feed":"Feodo","threat":"C2"}}'),
         ('FLOW_THREAT_FEED', '10.2.0.2', 'BB:BB:BB:BB:BB:02', 'y', '{"code":"flows.threat_feed_hit","params":{"remote":"198.51.100.2","feed":"Feodo","threat":"C2"}}'),
         ('AGGRESSIVE_PORT_SCAN', '203.0.113.9', '', 'z', '{"code":"port_scan.unknown_device","params":{"ports":"3389, 5900"}}'),
         ('ENDPOINT_MALWARE', '10.1.0.1', '', 'm', NULL)"#,
    ];
    for statement in statements {
        sqlx::query(statement).execute(pool).await.unwrap_or_else(|e| panic!("{statement}: {e}"));
    }
    let items = [
        (1, "item-both", "CVE-2024-0001", "", false),
        (2, "item-alias-y", "CVE-2024-0002", "", true),
        (3, "item-firefox-x", "", "acme:other\ncpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*", false),
        (4, "item-none", "CVE-2020-9999", "acme:nothing", false),
    ];
    for (id, title, cves, products, exploited) in items {
        insert_item(pool, id, title, cves, products, exploited).await;
    }
    for (site, n) in [(SITE_X, 1), (SITE_Y, 2)] {
        let s = |sql: String| async move { sqlx::query(&sql).execute(pool).await.unwrap() };
        s(format!("INSERT INTO structure_sites (id, name, legacy_location, created_at, updated_at) VALUES ({n}, 'Sede {n}', '{site}', 0, 0)")).await;
        s(format!("INSERT INTO structure_buildings (id, site_id, name, created_at, updated_at) VALUES ({n}, {n}, 'B', 0, 0)")).await;
        s(format!("INSERT INTO structure_floors (id, building_id, name, created_at, updated_at) VALUES ({n}, {n}, 'F', 0, 0)")).await;
        s(format!("INSERT INTO structure_zones (id, site_id, floor_id, name, created_at, updated_at) VALUES ({n}, {n}, {n}, 'Z', 0, 0)")).await;
        s(format!("INSERT INTO structure_device_zones (kind, device_id, zone_id, assigned_at) VALUES ('hardware', {n}, {n}, 0)")).await;
    }
}

/// One stored news item (agent A's tables: the item and its CVE index). `exploited` is what
/// A's import sets when a cited CVE is in KEV.
async fn insert_item(pool: &sqlx::SqlitePool, id: i64, title: &str, cves: &str, products: &str, exploited: bool) {
    sqlx::query(
        "INSERT INTO threat_news_items (id, source, external_id, country, title, link, published, cves, products, exploited, imported_at) \
         VALUES (?, 'cisa_advisories', ?, 'US', ?, 'https://www.cisa.gov/x', '2026-11-05T10:00:00Z', ?, ?, ?, '2026-11-05T10:00:00Z')",
    )
    .bind(id)
    .bind(format!("ext-{id}"))
    .bind(title)
    .bind(cves)
    .bind(products)
    .bind(exploited)
    .execute(pool)
    .await
    .unwrap();
    for cve in cves.split(',').filter(|c| !c.is_empty()) {
        sqlx::query("INSERT INTO threat_news_cves (item_id, cve) VALUES (?, ?)").bind(id).bind(cve).execute(pool).await.unwrap();
    }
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

fn titles(body: &Value) -> Vec<String> {
    body["items"].as_array().unwrap().iter().map(|i| i["title"].as_str().unwrap_or("").to_string()).collect()
}

#[tokio::test]
async fn items_touching_the_inventory_are_found_through_the_matcher_results() {
    let app = TestApp::new("s11-relevant-admin").await;
    fixture(&app).await;
    let admin = user(&app, "admin", "Administrator", None, "").await;
    let (status, body, text) = get(&app, &admin, "/api/threat-news/relevant").await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(titles(&body), ["item-firefox-x", "item-alias-y", "item-both"], "{text}");
    assert_eq!(body["total"], 3);
    let item = |title: &str| body["items"].as_array().unwrap().iter().find(|i| i["title"] == title).unwrap().clone();
    assert_eq!(item("item-both")["devices"], 3);
    assert_eq!(item("item-both")["exploited"], true, "a matched finding is in KEV");
    assert_eq!(item("item-alias-y")["exploited"], true, "the stored flag (a cited CVE in KEV) is kept");
    assert_eq!(item("item-firefox-x")["match"]["product"], true);
    assert_eq!(item("item-firefox-x")["exploited"], false);

    let (_, devices, text) = get(&app, &admin, "/api/threat-news/2/devices").await;
    let list = devices["devices"].as_array().unwrap();
    assert_eq!(list.len(), 1, "{text}");
    assert_eq!((list[0]["name"].as_str(), list[0]["finding"].as_str(), list[0]["matched"].as_str()), (Some("pc-y"), Some("ALSA-2024:1"), Some("CVE-2024-0002")));
    assert_eq!(list[0]["fixed"], "3.1");
    let (_, devices, _) = get(&app, &admin, "/api/threat-news/3/devices").await;
    assert_eq!(devices["devices"][0]["via"], "product");

    // a new item and a changed matcher result are picked up on the next read
    insert_item(&app.pool, 5, "item-new", "CVE-2024-0001", "", false).await;
    let (_, body, _) = get(&app, &admin, "/api/threat-news/relevant?limit=1").await;
    assert_eq!((titles(&body), body["total"].clone()), (vec!["item-new".to_string()], Value::from(4)));
    let (status, _, _) = get(&app, &admin, "/api/threat-news/999/devices").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = get(&app, &admin, "/api/threat-news/relevant?limit=0").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn a_local_user_never_sees_another_sites_devices() {
    let app = TestApp::new("s11-relevant-scope").await;
    fixture(&app).await;
    let local = user(&app, "local-x", "Worker", Some("Local"), SITE_X).await;
    let global = user(&app, "global", "Worker", Some("Global"), SITE_X).await;
    let nowhere = user(&app, "nowhere", "Worker", Some("Local"), "").await;

    let (status, body, text) = get(&app, &local, "/api/threat-news/relevant").await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(titles(&body), ["item-firefox-x", "item-both"], "the item only on site Y's PC is not listed: {text}");
    assert_eq!(body["items"][1]["devices"], 1, "{text}");
    let (status, devices, text) = get(&app, &local, "/api/threat-news/1/devices").await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains("pc-x") && !text.contains("pc-y") && !text.contains("10.2.0.2") && !text.contains("pc-nowhere"), "{text}");
    assert_eq!(devices["devices"].as_array().unwrap().len(), 1);
    let (_, _, text) = get(&app, &local, "/api/threat-news/2/devices").await;
    assert!(!text.contains("pc-y"), "{text}");

    let (_, body, text) = get(&app, &global, "/api/threat-news/1/devices").await;
    assert_eq!(body["devices"].as_array().unwrap().len(), 3, "{text}");

    let (_, body, text) = get(&app, &nowhere, "/api/threat-news/relevant").await;
    assert_eq!(body["total"], 0, "a Local user without a site sees no device: {text}");
}

#[tokio::test]
async fn attacks_count_omnias_own_detections_within_the_scope() {
    let app = TestApp::new("s11-attacks").await;
    fixture(&app).await;
    let admin = user(&app, "admin", "Administrator", None, "").await;
    let local = user(&app, "local-x", "Worker", Some("Local"), SITE_X).await;

    let (status, body, text) = get(&app, &admin, "/api/threat-news/attacks").await;
    assert_eq!(status, StatusCode::OK, "{text}");
    for window in ["last_24h", "last_7d"] {
        assert_eq!(body[window]["detections"], 4, "{text}");
        assert_eq!(body[window]["malware_hits"], 1, "{text}");
    }
    assert!(text.contains("198.51.100.1") && text.contains("198.51.100.2"), "{text}");
    let ports: Vec<i64> = body["last_24h"]["top_ports"].as_array().unwrap().iter().map(|p| p["port"].as_i64().unwrap()).collect();
    assert_eq!(ports, [3389, 5900]);

    let (status, body, text) = get(&app, &local, "/api/threat-news/attacks").await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(body["last_7d"]["detections"], 2, "{text}");
    assert!(text.contains("198.51.100.1") && !text.contains("198.51.100.2") && !text.contains("203.0.113.9"), "{text}");
    assert_eq!(body["last_7d"]["top_ports"].as_array().unwrap().len(), 0);

    // detections older than a week are not counted
    sqlx::query("UPDATE Network_Threats SET updated_at = datetime('now', '-8 days') WHERE threat_type = 'ENDPOINT_MALWARE'").execute(&app.pool).await.unwrap();
    sqlx::query("UPDATE Network_Threats SET updated_at = datetime('now', '-3 days') WHERE threat_type = 'AGGRESSIVE_PORT_SCAN'").execute(&app.pool).await.unwrap();
    let (_, body, text) = get(&app, &admin, "/api/threat-news/attacks").await;
    assert_eq!((body["last_24h"]["detections"].as_i64(), body["last_7d"]["detections"].as_i64()), (Some(2), Some(3)), "{text}");
    assert_eq!(body["last_7d"]["malware_hits"], 0);
}
