// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 19e part C: vulnerabilities of OT assets (PLCs, HMIs, drives) matched against a small
//! local test list, one Threat centre threat per (asset, CVE), re-match after an Admin edit,
//! removal with the asset; CISA ICS advisories (local CSAF fixtures, never the network) linked
//! to the findings; logistics and office devices among the recognised IoT devices.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::vuln::{cisa, matcher, store, Caps};
use omnia_backend_rust::{iot, ot_assets, ot_vulns};
use serde_json::{json, Value};
use std::io::Write;
use std::time::Duration;
use tower::ServiceExt;

const ICSA: &str = include_str!("../fixtures/cisa_csaf/icsa-99-004-01.json");
const ICSMA: &str = include_str!("../fixtures/cisa_csaf/icsma-99-011-01.json");

async fn app(name: &str) -> TestApp {
    let app = TestApp::new(name).await;
    ot_assets::ensure_table(&app.pool).await.unwrap();
    store::ensure_tables(&app.pool).await.unwrap();
    test_list(&app).await;
    app
}

/// A local test list in the NVD shape: a PLC firmware below 2.9.4 (KEV), the same PLC at any
/// version (HIGH), a label printer firmware below 75.20.02 (MEDIUM).
async fn test_list(app: &TestApp) {
    for (id, severity, cvss) in [("CVE-2099-5001", "CRITICAL", 9.8), ("CVE-2099-5003", "HIGH", 7.5), ("CVE-2099-7001", "MEDIUM", 5.3)] {
        sqlx::query("INSERT INTO vuln_cves (id, severity, cvss, summary, source) VALUES (?, ?, ?, 'test', 'nvd')")
            .bind(id)
            .bind(severity)
            .bind(cvss)
            .execute(&app.pool)
            .await
            .unwrap();
    }
    let rows = [
        ("CVE-2099-5001", "o", "siemens", "simatic_s7-1500_firmware", "2.9.4"),
        ("CVE-2099-5003", "o", "siemens", "simatic_s7-1500_firmware", ""),
        ("CVE-2099-7001", "o", "zebra", "zt410_firmware", "75.20.02"),
    ];
    for (cve, part, vendor, product, end_excl) in rows {
        sqlx::query("INSERT INTO vuln_affected (cve_id, source, part, vendor, product, end_excl) VALUES (?, 'nvd', ?, ?, ?, ?)")
            .bind(cve)
            .bind(part)
            .bind(vendor)
            .bind(product)
            .bind(end_excl)
            .execute(&app.pool)
            .await
            .unwrap();
    }
    sqlx::query("INSERT INTO vuln_kev (cve_id) VALUES ('CVE-2099-5001')").execute(&app.pool).await.unwrap();
    sqlx::query("INSERT INTO vuln_sources (id, updated_at, entries) VALUES ('nvd_2099', 1, 3)").execute(&app.pool).await.unwrap();
}

async fn asset(app: &TestApp, ip: &str, name: &str, brand: &str, model: &str, firmware: &str) -> i64 {
    sqlx::query(
        "INSERT INTO ot_assets (ip, name, brand, model, firmware, role, source, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, 'device', 'flow', '', '')",
    )
    .bind(ip)
    .bind(name)
    .bind(brand)
    .bind(model)
    .bind(firmware)
    .execute(&app.pool)
    .await
    .unwrap()
    .last_insert_rowid()
}

async fn threats(app: &TestApp) -> Vec<(String, String, String, String, Option<String>)> {
    sqlx::query_as("SELECT threat_type, severity, source_ip, hostname, details_msg FROM Network_Threats ORDER BY id").fetch_all(&app.pool).await.unwrap()
}

async fn notified(app: &TestApp, id: i64) -> Vec<String> {
    sqlx::query_scalar("SELECT cve_id FROM ot_vuln_notified WHERE asset_id = ? ORDER BY cve_id").bind(id).fetch_all(&app.pool).await.unwrap()
}

async fn findings(app: &TestApp, id: i64) -> Vec<(String, String)> {
    sqlx::query_as("SELECT cve_id, version FROM vuln_findings WHERE asset_kind = 'ot' AND asset_id = ? ORDER BY cve_id").bind(id).fetch_all(&app.pool).await.unwrap()
}

async fn send(app: &TestApp, role: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let token = common::session_with_user(&app.pool, &format!("user-{role}"), role).await;
    let request = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}"));
    let request = match body {
        Some(body) => request.header("content-type", "application/json").body(Body::from(body.to_string())),
        None => request.body(Body::empty()),
    };
    let response = app.from(LAN_CLIENT).oneshot(request.unwrap()).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

/// The CSAF fixtures packed the way CISA's repository archive holds them, plus files to skip.
fn advisory_zip(dir: &std::path::Path) -> std::path::PathBuf {
    let path = dir.join("csaf.zip");
    let mut zip = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
    let options = zip::write::SimpleFileOptions::default();
    for (name, body) in [
        ("CSAF-develop/csaf_files/OT/white/2099/icsa-99-004-01.json", ICSA),
        ("CSAF-develop/csaf_files/OT/white/2099/icsma-99-011-01.json", ICSMA),
        ("CSAF-develop/csaf_files/OT/white/2099/icsa-99-004-01.json.sha512", "not json"),
        ("CSAF-develop/csaf_files/IT/white/2099/aa99-004a.json", ICSA),
        ("CSAF-develop/README.md", "readme"),
    ] {
        zip.start_file(name, options).unwrap();
        zip.write_all(body.as_bytes()).unwrap();
    }
    zip.finish().unwrap();
    path
}

#[tokio::test]
async fn a_vulnerable_plc_gives_findings_and_one_threat_each() {
    let app = app("ot-vuln-once").await;
    let plc = asset(&app, "10.50.0.10", "Press line 3", "Siemens", "SIMATIC S7-1500", "V2.8.3").await;

    assert_eq!(ot_vulns::check_asset_now(&app.ctx, plc).await.unwrap(), 2);
    let found = threats(&app).await;
    assert_eq!(found.len(), 2, "{found:?}");
    let (kind, severity, ip, host, msg) = &found[0];
    assert_eq!((kind.as_str(), severity.as_str(), ip.as_str(), host.as_str()), (ot_vulns::THREAT_TYPE, "CRITICAL", "", "Press line 3"), "KEV first, no address");
    let msg: Value = serde_json::from_str(msg.as_deref().unwrap()).unwrap();
    assert_eq!(msg["code"], "ot.notice.vulnerability");
    assert_eq!((msg["params"]["cve"].as_str(), msg["params"]["ip"].as_str()), (Some("CVE-2099-5001"), Some("10.50.0.10")));
    assert_eq!(found[1].1, "HIGH");
    assert_eq!(notified(&app, plc).await, ["CVE-2099-5001", "CVE-2099-5003"]);
    // no automatic action: nothing quarantined, no defence action on the threats
    let actions: Vec<String> = sqlx::query_scalar("SELECT COALESCE(defense_action, 'none') FROM Network_Threats").fetch_all(&app.pool).await.unwrap();
    assert!(actions.iter().all(|a| a == "none" || a.is_empty()), "{actions:?}");

    // a second run (a list update) finds the same: no new threat
    assert_eq!(ot_vulns::check_all(&app.ctx).await.unwrap(), 1);
    assert_eq!(threats(&app).await.len(), 2);

    // the asset route: KEV first, confirmed (firmware known), fixed version; no advisory yet
    let (status, body) = send(&app, "Viewer", "GET", &format!("/api/ot/assets/{plc}/vulns"), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!((body["identified"].as_bool(), body["lists_downloaded"].as_bool()), (Some(true), Some(true)));
    assert_eq!(body["missing"], json!([]));
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!((items[0]["cve_id"].as_str(), items[0]["kev"].as_bool(), items[0]["probable"].as_bool()), (Some("CVE-2099-5001"), Some(true), Some(false)));
    assert_eq!((items[0]["fixed"].as_str(), items[0]["version"].as_str()), (Some("2.9.4"), Some("2.8.3")));
    assert_eq!(items[0]["advisories"], json!([]));

    // the CISA ICS advisories, from local fixtures: the finding names its advisory
    let (stored, cut) = cisa::import_zip(&app.pool, advisory_zip(&app.root), 2010, false).await.unwrap();
    assert_eq!((stored, cut), (2, false), "the signature, the IT advisory and the readme are skipped");
    let (_, body) = send(&app, "Viewer", "GET", &format!("/api/ot/assets/{plc}/vulns"), None).await;
    let advisories = body["items"][0]["advisories"].as_array().unwrap();
    assert_eq!(advisories.len(), 1, "{body}");
    assert_eq!((advisories[0]["id"].as_str(), advisories[0]["published"].as_str()), (Some("ICSA-99-004-01"), Some("2099-01-04")));
    assert_eq!(advisories[0]["products"][0], json!({ "vendor": "Example Automation", "product": "PLC-500", "versions": "<V2.9.4, 3.0.0" }));
    assert_eq!(body["items"][1]["advisories"], json!([]), "no advisory names CVE-2099-5003");
    // the vulnerability view opens the OT asset like any asset, with the same advisories
    let (status, detail) = send(&app, "Administrator", "GET", &format!("/api/vuln/assets/ot/{plc}"), None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["findings"][0]["advisories"][0]["id"], "ICSA-99-004-01");
    // a second import replaces, never adds
    cisa::import_zip(&app.pool, advisory_zip(&app.root), 2010, false).await.unwrap();
    let links: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM vuln_cisa_advisory_cves").fetch_one(&app.pool).await.unwrap();
    assert_eq!(links, 3);
    // an archive without a single advisory keeps what was stored
    let empty = app.root.join("empty.zip");
    zip::ZipWriter::new(std::fs::File::create(&empty).unwrap()).finish().unwrap();
    assert!(cisa::import_zip(&app.pool, empty, 2010, false).await.is_err());
    let kept: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM vuln_cisa_advisories").fetch_one(&app.pool).await.unwrap();
    assert_eq!(kept, 2);

    // unknown asset, bad id
    assert_eq!(send(&app, "Viewer", "GET", "/api/ot/assets/99999/vulns", None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, "Viewer", "GET", "/api/ot/assets/abc/vulns", None).await.0.as_u16() / 100, 4);
}

#[tokio::test]
async fn without_firmware_the_finding_is_probable() {
    let app = app("ot-vuln-probable").await;
    let plc = asset(&app, "10.50.0.11", "", "Siemens AG", "SIMATIC S7-1500", "").await;
    ot_vulns::check_asset_now(&app.ctx, plc).await.unwrap();
    let (status, body) = send(&app, "Viewer", "GET", &format!("/api/ot/assets/{plc}/vulns"), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["missing"], json!(["version"]));
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "every version may be affected: {body}");
    assert!(items.iter().all(|i| i["probable"] == true && i["version"] == ""), "{body}");
    // the notice names the asset by brand and model when it has no name
    assert_eq!(threats(&app).await[0].3, "Siemens AG SIMATIC S7-1500");
}

#[tokio::test]
async fn an_admin_edit_matches_again_and_a_delete_forgets() {
    let app = app("ot-vuln-edit").await;
    let plc = asset(&app, "10.50.0.12", "Filler", "Siemens", "SIMATIC S7-1500", "V2.8.3").await;
    ot_vulns::check_asset_now(&app.ctx, plc).await.unwrap();
    assert_eq!(findings(&app, plc).await.len(), 2);

    // the Admin enters the updated firmware: only the every-version entry is left
    let (status, _) = send(&app, "Administrator", "PUT", &format!("/api/ot/assets/{plc}"), Some(json!({ "firmware": "V2.9.4" }))).await;
    assert_eq!(status, StatusCode::OK);
    let mut left = Vec::new();
    for _ in 0..100 {
        left = findings(&app, plc).await;
        if left.len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(left, [("CVE-2099-5003".to_string(), "2.9.4".to_string())]);
    assert_eq!(threats(&app).await.len(), 2, "no new notice for a CVE already notified");

    // deleted: findings, counts and notices go
    assert_eq!(send(&app, "Administrator", "DELETE", &format!("/api/ot/assets/{plc}"), None).await.0, StatusCode::OK);
    assert!(findings(&app, plc).await.is_empty());
    assert!(notified(&app, plc).await.is_empty());
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM vuln_assets WHERE asset_kind = 'ot'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(rows, 0);

    // an asset deleted behind the API's back is cleaned by the next full check
    let other = asset(&app, "10.50.0.13", "", "Siemens", "SIMATIC S7-1500", "").await;
    ot_vulns::check_asset_now(&app.ctx, other).await.unwrap();
    sqlx::query("DELETE FROM ot_assets WHERE id = ?").bind(other).execute(&app.pool).await.unwrap();
    assert_eq!(ot_vulns::check_all(&app.ctx).await.unwrap(), 0);
    assert!(findings(&app, other).await.is_empty() && notified(&app, other).await.is_empty());
}

#[tokio::test]
async fn known_vendors_without_list_entries_are_identified_and_blank_assets_store_nothing() {
    let app = app("ot-vuln-by-name").await;
    // Beckhoff has no entry in the test list: recognised by name, no finding, never "not identified"
    let ipc = asset(&app, "10.50.0.20", "", "Beckhoff Automation", "CX9020", "3.1.4024").await;
    assert_eq!(ot_vulns::check_asset_now(&app.ctx, ipc).await.unwrap(), 0);
    let (_, body) = send(&app, "Viewer", "GET", &format!("/api/ot/assets/{ipc}/vulns"), None).await;
    assert_eq!((body["identified"].as_bool(), body["items"].as_array().map(Vec::len)), (Some(true), Some(0)), "{body}");
    assert_eq!(body["not_identified"], json!([]));

    // a vendor Omnia does not know and the lists do not hold stays "not identified"
    let other = asset(&app, "10.50.0.21", "", "Acme Controls", "Box 1", "1.0").await;
    ot_vulns::check_asset_now(&app.ctx, other).await.unwrap();
    let (_, body) = send(&app, "Viewer", "GET", &format!("/api/ot/assets/{other}/vulns"), None).await;
    assert_eq!(body["identified"], false, "{body}");
    assert_eq!(body["not_identified"].as_array().unwrap().len(), 1);

    // an address seen talking Modbus, nothing known about it: nothing stored, the fields named
    let blank = asset(&app, "10.50.0.22", "", "", "", "").await;
    ot_vulns::check_asset_now(&app.ctx, blank).await.unwrap();
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM vuln_assets WHERE asset_kind = 'ot' AND asset_id = ?").bind(blank).fetch_one(&app.pool).await.unwrap();
    assert_eq!(rows, 0);
    let (_, body) = send(&app, "Viewer", "GET", &format!("/api/ot/assets/{blank}/vulns"), None).await;
    assert_eq!(body["missing"], json!(["vendor", "model", "version"]));
}

#[tokio::test]
async fn logistics_and_office_devices_are_checked_among_the_iot_devices() {
    let app = app("ot-vuln-iot").await;
    iot::db::ensure_schema(&app.pool).await.unwrap();
    for (mac, ip, category, vendor, model, firmware) in [
        ("AA:BB:CC:00:10:01", "10.60.0.1", "printer", "Zebra Technologies", "ZT410", "V75.20.01Z"),
        ("AA:BB:CC:00:10:02", "10.60.0.2", "industrial", "Jungheinrich", "WMS terminal 7", "2.4.1"),
        ("AA:BB:CC:00:10:03", "10.60.0.3", "voip_phone", "Yealink", "T54W", "96.86.0.70"),
        ("AA:BB:CC:00:10:04", "10.60.0.4", "unknown", "Acme Gadgets", "Box 1", "1.0"),
    ] {
        sqlx::query("INSERT INTO iot_devices (mac, ip, category, vendor, model, firmware, is_iot, first_seen) VALUES (?, ?, ?, ?, ?, ?, 1, '')")
            .bind(mac)
            .bind(ip)
            .bind(category)
            .bind(vendor)
            .bind(model)
            .bind(firmware)
            .execute(&app.pool)
            .await
            .unwrap();
    }
    assert_eq!(matcher::check_iot_devices(&app.pool, &Caps::new(false)).await.unwrap(), 4);
    let rows: Vec<(String, i64, i64, i64)> = sqlx::query_as("SELECT name, identified, not_identified, findings FROM vuln_assets WHERE asset_kind = 'iot' ORDER BY asset_id")
        .fetch_all(&app.pool)
        .await
        .unwrap();
    let state: Vec<(i64, i64, i64)> = rows.iter().map(|(_, i, n, f)| (*i, *n, *f)).collect();
    // Zebra: a finding; Jungheinrich and Yealink: known by name, no finding; Acme: not identified
    assert_eq!(state, [(1, 0, 1), (1, 0, 0), (1, 0, 0), (0, 1, 0)], "{rows:?}");
    let cve: String = sqlx::query_scalar("SELECT cve_id FROM vuln_findings WHERE asset_kind = 'iot'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(cve, "CVE-2099-7001");
}
