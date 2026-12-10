// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 19b part C: vulnerabilities of biomedical products (manual and networked) matched
//! against a small local test list, one Threat centre threat per (product, CVE, part), the
//! product route, the advice job and the threat news scope for products without an address.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{TestApp, LAN_CLIENT};
use omnia_backend_rust::alert_channels::ChannelMessage;
use omnia_backend_rust::biomed::{db, vulns};
use omnia_backend_rust::iot::advice_job::{self, AdviceDeliver, AdviceSettings};
use omnia_backend_rust::scope::{Reach, Scope};
use omnia_backend_rust::threat_news::relevance;
use omnia_backend_rust::vuln::store;
use serde_json::Value;
use std::sync::Mutex;
use tower::ServiceExt;

async fn app(name: &str) -> TestApp {
    let app = TestApp::new(name).await;
    db::ensure_schema(&app.pool).await.unwrap();
    store::ensure_tables(&app.pool).await.unwrap();
    test_list(&app).await;
    app
}

/// A local test list: an infusion pump firmware below 2.0 (KEV), the same pump at any version
/// (HIGH), a serial-to-network converter firmware below 7.0, all from NVD-shaped rows.
async fn test_list(app: &TestApp) {
    for (id, severity, cvss) in [("CVE-2099-1001", "CRITICAL", 9.8), ("CVE-2099-1002", "HIGH", 7.5), ("CVE-2099-2001", "MEDIUM", 6.1)] {
        sqlx::query("INSERT INTO vuln_cves (id, severity, cvss, summary, source) VALUES (?, ?, ?, 'test', 'nvd')")
            .bind(id)
            .bind(severity)
            .bind(cvss)
            .execute(&app.pool)
            .await
            .unwrap();
    }
    let rows = [
        ("CVE-2099-1001", "o", "bbraun", "infusomat_space_firmware", "2.0"),
        ("CVE-2099-1002", "o", "bbraun", "infusomat_space_firmware", ""),
        ("CVE-2099-2001", "o", "lantronix", "xport_firmware", "7.0"),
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
    sqlx::query("INSERT INTO vuln_kev (cve_id) VALUES ('CVE-2099-1001')").execute(&app.pool).await.unwrap();
    sqlx::query("INSERT INTO vuln_sources (id, updated_at, entries) VALUES ('nvd_2099', 1, 3)").execute(&app.pool).await.unwrap();
}

#[allow(clippy::too_many_arguments)]
async fn product(app: &TestApp, name: &str, hardware_id: Option<i64>, vendor: &str, model: &str, firmware: &str, comm: (&str, &str, &str)) -> i64 {
    sqlx::query(
        "INSERT INTO biomed_assets (name, hardware_id, vendor, model, firmware, comm_vendor, comm_model, comm_firmware, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, '', '')",
    )
    .bind(name)
    .bind(hardware_id)
    .bind(vendor)
    .bind(model)
    .bind(firmware)
    .bind(comm.0)
    .bind(comm.1)
    .bind(comm.2)
    .execute(&app.pool)
    .await
    .unwrap()
    .last_insert_rowid()
}

async fn threats(app: &TestApp) -> Vec<(String, String, String, String, Option<String>)> {
    sqlx::query_as("SELECT threat_type, severity, source_ip, hostname, details_msg FROM Network_Threats ORDER BY id").fetch_all(&app.pool).await.unwrap()
}

async fn notified(app: &TestApp, id: i64) -> Vec<(String, String)> {
    sqlx::query_as("SELECT cve_id, part FROM biomed_vuln_notified WHERE biomed_id = ? ORDER BY cve_id, part").bind(id).fetch_all(&app.pool).await.unwrap()
}

async fn call(app: &TestApp, role: &str, uri: &str) -> (StatusCode, Value) {
    let token = common::session_with_user(&app.pool, &format!("user-{role}"), role).await;
    let request = Request::builder().method("GET").uri(uri).header("cookie", format!("omnia_session={token}")).body(Body::empty()).unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn a_known_vulnerable_firmware_gives_findings_and_one_threat_each() {
    let app = app("biomed-vuln-once").await;
    let pump = product(&app, "Pump ICU-3", None, "B. Braun", "Infusomat Space", "1.5.2", ("", "", "")).await;

    assert_eq!(vulns::check_product_now(&app.ctx, pump).await.unwrap(), 2);
    let found = threats(&app).await;
    assert_eq!(found.len(), 2, "{found:?}");
    let (kind, severity, ip, host, msg) = &found[0];
    assert_eq!((kind.as_str(), severity.as_str(), ip.as_str(), host.as_str()), ("MEDICAL_DEVICE_VULNERABILITY", "CRITICAL", "", "Pump ICU-3"), "KEV first, highest");
    let msg: Value = serde_json::from_str(msg.as_deref().unwrap()).unwrap();
    assert_eq!(msg["code"], "biomed.notice.vulnerability");
    assert_eq!(msg["params"]["cve"], "CVE-2099-1001");
    assert_eq!(msg["params"]["product"], "Pump ICU-3");
    assert_eq!(msg["params"]["part"]["code"], "biomed.part.device");
    assert_eq!(found[1].1, "HIGH", "severity from the CVSS score");
    assert_eq!(notified(&app, pump).await, [("CVE-2099-1001".into(), "device".into()), ("CVE-2099-1002".into(), "device".into())]);

    // a second run (a list update) finds the same: no new threat
    assert_eq!(vulns::check_all_products(&app.ctx).await.unwrap(), 1);
    assert_eq!(threats(&app).await.len(), 2);

    // the card route: KEV first, confirmed (version known), the fixed version
    let (status, body) = call(&app, "Viewer", &format!("/api/biomed/assets/{pump}/vulns")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["identified"], true);
    assert_eq!(body["missing"], serde_json::json!([]));
    assert_eq!(body["lists_downloaded"], true);
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!((items[0]["cve_id"].as_str(), items[0]["kev"].as_bool(), items[0]["part"].as_str()), (Some("CVE-2099-1001"), Some(true), Some("device")));
    assert_eq!((items[0]["probable"].as_bool(), items[0]["fixed"].as_str(), items[0]["version"].as_str()), (Some(false), Some("2.0"), Some("1.5.2")));
    assert_eq!(items[1]["cve_id"], "CVE-2099-1002");

    // the vulnerability view lists and opens the product like any asset
    let (status, detail) = call(&app, "Administrator", &format!("/api/vuln/assets/biomed/{pump}")).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["findings"].as_array().unwrap().len(), 2);

    // a fixed firmware: the findings go, the notices stay recorded (no new threat if it comes back)
    sqlx::query("UPDATE biomed_assets SET firmware = '2.1' WHERE id = ?").bind(pump).execute(&app.pool).await.unwrap();
    assert_eq!(vulns::check_product_now(&app.ctx, pump).await.unwrap(), 0);
    let (_, body) = call(&app, "Viewer", &format!("/api/biomed/assets/{pump}/vulns")).await;
    assert_eq!(body["items"].as_array().unwrap().len(), 1, "only the every-version entry is left");
}

#[tokio::test]
async fn without_a_version_the_finding_is_probable() {
    let app = app("biomed-vuln-probable").await;
    let pump = product(&app, "Pump ward 2", None, "B. Braun", "Infusomat Space", "", ("", "", "")).await;
    vulns::check_product_now(&app.ctx, pump).await.unwrap();
    let (status, body) = call(&app, "Viewer", &format!("/api/biomed/assets/{pump}/vulns")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["missing"], serde_json::json!(["version"]));
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "every version may be affected: {body}");
    assert!(items.iter().all(|i| i["probable"] == true && i["version"] == ""), "{body}");

    // nothing to look up: not identified, the missing fields named
    let blank = product(&app, "Unknown box", None, "", "", "", ("", "", "")).await;
    vulns::check_product_now(&app.ctx, blank).await.unwrap();
    let (_, body) = call(&app, "Viewer", &format!("/api/biomed/assets/{blank}/vulns")).await;
    assert_eq!(body["identified"], false);
    assert_eq!(body["missing"], serde_json::json!(["vendor", "model", "version"]));
    assert!(body["items"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn a_known_manufacturer_without_list_entries_is_identified_with_no_findings() {
    let app = app("biomed-vuln-by-name").await;
    // Esaote has no entry in the test list: recognised by name, no finding, never "not identified"
    let echo = product(&app, "Ultrasound OPD-2", None, "Esaote", "MyLab X8", "3.1.0", ("", "", "")).await;
    assert_eq!(vulns::check_product_now(&app.ctx, echo).await.unwrap(), 0);
    let (_, body) = call(&app, "Viewer", &format!("/api/biomed/assets/{echo}/vulns")).await;
    assert_eq!(body["identified"], true, "{body}");
    assert!(body["items"].as_array().unwrap().is_empty());
    let (identified, not_identified): (i64, i64) =
        sqlx::query_as("SELECT identified, not_identified FROM vuln_assets WHERE asset_kind = 'biomed' AND asset_id = ?").bind(echo).fetch_one(&app.pool).await.unwrap();
    assert_eq!((identified, not_identified), (1, 0));
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM vuln_unidentified WHERE asset_kind = 'biomed' AND asset_id = ?").bind(echo).fetch_one(&app.pool).await.unwrap();
    assert_eq!(rows, 0);

    // a vendor Omnia does not know and the lists do not hold stays "not identified"
    let other = product(&app, "Box", None, "Acme Gadgets", "Box 1", "1.0", ("", "", "")).await;
    vulns::check_product_now(&app.ctx, other).await.unwrap();
    let (_, body) = call(&app, "Viewer", &format!("/api/biomed/assets/{other}/vulns")).await;
    assert_eq!(body["identified"], false, "{body}");
}

#[tokio::test]
async fn a_communication_module_finding_has_part_comm() {
    let app = app("biomed-vuln-comm").await;
    // a ventilator nobody lists, behind a serial-to-network converter that is listed
    let vent = product(&app, "Ventilator OR-1", None, "Hamilton Medical", "C6", "1.1.4", ("Lantronix", "XPort", "6.10.0.0")).await;
    assert_eq!(vulns::check_product_now(&app.ctx, vent).await.unwrap(), 1);
    assert_eq!(notified(&app, vent).await, [("CVE-2099-2001".into(), "comm".into())]);
    let msg: Value = serde_json::from_str(threats(&app).await[0].4.as_deref().unwrap()).unwrap();
    assert_eq!(msg["params"]["part"]["code"], "biomed.part.comm");
    assert_eq!(threats(&app).await[0].1, "MEDIUM");
    let (_, body) = call(&app, "Viewer", &format!("/api/biomed/assets/{vent}/vulns")).await;
    assert_eq!(body["items"][0]["part"], "comm");
    assert_eq!(body["items"][0]["product"], "lantronix xport_firmware");
    assert_eq!(body["identified"], true);
}

#[tokio::test]
async fn after_a_delete_findings_and_notices_are_gone() {
    let app = app("biomed-vuln-forget").await;
    let pump = product(&app, "Pump ICU-4", None, "B. Braun", "Infusomat Space", "1.0", ("Lantronix", "XPort", "6.1")).await;
    assert_eq!(vulns::check_product_now(&app.ctx, pump).await.unwrap(), 3);
    sqlx::query("DELETE FROM biomed_assets WHERE id = ?").bind(pump).execute(&app.pool).await.unwrap();
    vulns::forget_product(&app.pool, pump).await.unwrap();
    for table in ["vuln_findings", "vuln_unidentified", "vuln_assets"] {
        let left: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table} WHERE asset_kind = 'biomed'")).fetch_one(&app.pool).await.unwrap();
        assert_eq!(left, 0, "{table}");
    }
    assert!(notified(&app, pump).await.is_empty());
    let (status, _) = call(&app, "Viewer", &format!("/api/biomed/assets/{pump}/vulns")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // a check of a product deleted meanwhile writes nothing back
    assert_eq!(vulns::check_product_now(&app.ctx, pump).await.unwrap(), 0);
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM vuln_assets WHERE asset_kind = 'biomed'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(left, 0);
}

#[tokio::test]
async fn a_networked_product_is_checked_too_and_the_route_needs_a_session() {
    let app = app("biomed-vuln-networked").await;
    sqlx::query("INSERT INTO Asset_Hardware (ID, Nome, Reparto, IP_Address, MAC_Address) VALUES (7, 'pump-7', 'ICU', '10.30.0.7', 'AA:BB:CC:00:00:07')")
        .execute(&app.pool)
        .await
        .unwrap();
    let pump = product(&app, "Pump ICU-7", Some(7), "B. Braun", "Infusomat Space", "1.9", ("", "", "")).await;
    // B's card calls this after a save: it runs in the background
    vulns::check_product(&app.ctx, pump);
    let mut raised = 0;
    for _ in 0..200 {
        // the details_msg column appears with the first threat: count rows only while waiting
        raised = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM Network_Threats").fetch_one(&app.pool).await.unwrap() as usize;
        if raised == 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(raised, 2);
    assert!(threats(&app).await.iter().all(|t| t.2.is_empty()), "no address: never a quarantine proposal, never merged");

    let request = Request::builder().uri(format!("/api/biomed/assets/{pump}/vulns")).body(Body::empty()).unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let (status, _) = call(&app, "Viewer", "/api/biomed/assets/abc/vulns").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

/// Channels that record what they were given.
#[derive(Default)]
struct Fake {
    messages: Mutex<Vec<ChannelMessage>>,
}

impl AdviceDeliver for Fake {
    async fn email_ready(&self) -> bool {
        false
    }
    async fn ready_channels(&self) -> Vec<&'static str> {
        vec!["telegram"]
    }
    async fn send_email(&self, _subject: &str, _html: String) -> Result<(), String> {
        Ok(())
    }
    async fn send_channel(&self, _channel: &'static str, message: &ChannelMessage) -> Result<(), String> {
        self.messages.lock().unwrap().push(message.clone());
        Ok(())
    }
}

#[tokio::test]
async fn the_advice_job_sends_biomedical_findings_without_an_address() {
    let app = app("biomed-vuln-advice").await;
    sqlx::query("INSERT INTO system_settings (key, value) VALUES ('digest_language', 'en')").execute(&app.pool).await.unwrap();
    // advice already ran once on this database (the first run only records a baseline)
    omnia_backend_rust::iot::db::ensure_schema(&app.pool).await.unwrap();
    sqlx::query("INSERT INTO vuln_advisories (asset_kind, asset_id, cve_id, level, first_sent_at, last_result) VALUES ('agent', -1, 'CVE-0000-0000', 'probable', '', 'skipped')")
        .execute(&app.pool)
        .await
        .unwrap();
    // with a channel ready at its last run (session 20a-ssh: otherwise the waiting findings go in one backlog summary)
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, '1')").bind(advice_job::CHANNELS_READY_KEY).execute(&app.pool).await.unwrap();
    let pump = product(&app, "Pump ICU-5", None, "B. Braun", "Infusomat Space", "1.0", ("", "", "")).await;
    vulns::check_product_now(&app.ctx, pump).await.unwrap();
    let fake = Fake::default();
    let settings = AdviceSettings::load(&app.pool).await;
    assert_eq!(advice_job::send_pending(&app.ctx, &fake, &settings, 15).await.unwrap(), 2);
    let sent: Vec<(String, i64, String, String)> =
        sqlx::query_as("SELECT asset_kind, asset_id, cve_id, last_result FROM vuln_advisories WHERE asset_id >= 0 ORDER BY cve_id").fetch_all(&app.pool).await.unwrap();
    assert_eq!(sent, [("biomed".into(), pump, "CVE-2099-1001".into(), "sent".into()), ("biomed".into(), pump, "CVE-2099-1002".into(), "sent".into())]);
    assert!(fake.messages.lock().unwrap()[0].title.contains("CVE-2099-1001"), "KEV first");
    assert_eq!(advice_job::send_pending(&app.ctx, &fake, &settings, 15).await.unwrap(), 0, "once");
}

#[tokio::test]
async fn threat_news_shows_products_without_an_address_to_every_scope() {
    let app = app("biomed-vuln-news-scope").await;
    relevance::ensure_tables(&app.pool).await.unwrap();
    omnia_backend_rust::structure::store::ensure_tables(&app.pool).await.unwrap();
    sqlx::query("INSERT INTO Asset_Hardware (ID, Nome, Reparto, IP_Address, MAC_Address) VALUES (8, 'pump-8', 'ICU', '10.30.0.8', 'AA:BB:CC:00:00:08')")
        .execute(&app.pool)
        .await
        .unwrap();
    let manual = product(&app, "Manual pump", None, "B. Braun", "Infusomat Space", "1.0", ("", "", "")).await;
    let networked = product(&app, "Networked pump", Some(8), "B. Braun", "Infusomat Space", "1.0", ("", "", "")).await;
    for (kind, id) in [("biomed", manual), ("biomed", networked), ("agent", 99)] {
        sqlx::query(
            "INSERT INTO threat_news_matches (item_id, asset_kind, asset_id, name, via, matched, finding, product, version, severity, kev, fixed) \
             VALUES (1, ?, ?, 'x', 'cve', 'CVE-2099-1001', 'CVE-2099-1001', 'bbraun infusomat_space_firmware', '1.0', 'CRITICAL', 1, '2.0')",
        )
        .bind(kind)
        .bind(id)
        .execute(&app.pool)
        .await
        .unwrap();
    }
    let everyone = Scope::unrestricted();
    assert_eq!(relevance::devices(&app.pool, &everyone, 1).await.unwrap().len(), 3);
    let local = Scope { username: "local".into(), role: "Viewer".into(), reach: Reach::Site { location: "Elsewhere".into(), department: None } };
    let seen = relevance::devices(&app.pool, &local, 1).await.unwrap();
    let ids: Vec<(String, i64)> = seen.iter().map(|d| (d["kind"].as_str().unwrap().to_string(), d["id"].as_i64().unwrap())).collect();
    assert_eq!(ids, [("biomed".to_string(), manual)], "a product without an address is in every scope; the others keep the address rule");
    let (list, total) = relevance::relevant(&app.pool, &local, 10, 0).await.unwrap();
    assert_eq!((list.len(), total, list[0].devices), (1, 1, 1));
}
