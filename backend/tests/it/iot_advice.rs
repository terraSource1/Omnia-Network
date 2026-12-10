// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 15 part C: PC hardware (CPU, BIOS, board) in the vulnerability matcher, the CISA KEV
//! required action, and the advice per device and CVE (once each, min severity, mode, privacy of
//! the chat channels, control/bidi characters stripped), plus the Admin routes.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::NaiveDate;
use common::{TestApp, LAN_CLIENT};
use omnia_backend_rust::alert_channels::ChannelMessage;
use omnia_backend_rust::endpoint_inventory;
use omnia_backend_rust::iot::advice_job::{self, AdviceDeliver, AdviceSettings};
use omnia_backend_rust::iot::db as iot_db;
use omnia_backend_rust::threat_news_alerts::Mode;
use omnia_backend_rust::vuln::{self, matcher, store, Caps};
use serde_json::{json, Value};
use std::sync::Mutex;
use tower::ServiceExt;

async fn app(name: &str) -> TestApp {
    let app = TestApp::new(name).await;
    store::ensure_tables(&app.pool).await.unwrap();
    sqlx::query("INSERT INTO system_settings (key, value) VALUES ('digest_language', 'en')").execute(&app.pool).await.unwrap();
    app
}

async fn asset(app: &TestApp, kind: &str, id: i64, name: &str) {
    sqlx::query("INSERT OR REPLACE INTO vuln_assets (asset_kind, asset_id, name, checked_at) VALUES (?, ?, ?, 0)").bind(kind).bind(id).bind(name).execute(&app.pool).await.unwrap();
}

#[allow(clippy::too_many_arguments)]
async fn finding(app: &TestApp, kind: &str, id: i64, cve: &str, version: &str, severity: &str, kev: bool, fixed: &str, cvss: f64) {
    sqlx::query(
        "INSERT INTO vuln_findings (asset_kind, asset_id, cve_id, product, version, severity, cvss, kev, fixed, source, found_at) VALUES (?, ?, ?, 'acme widget', ?, ?, ?, ?, ?, 'nvd', 0)",
    )
    .bind(kind)
    .bind(id)
    .bind(cve)
    .bind(version)
    .bind(severity)
    .bind(cvss)
    .bind(kev)
    .bind(fixed)
    .execute(&app.pool)
    .await
    .unwrap();
}

async fn settings(app: &TestApp, body: Value) {
    AdviceSettings::load(&app.pool).await.apply(&body).unwrap().save(&app.pool).await.unwrap();
}

async fn advisories(app: &TestApp) -> Vec<(String, i64, String, String, String)> {
    sqlx::query_as("SELECT asset_kind, asset_id, cve_id, level, last_result FROM vuln_advisories WHERE asset_id >= 0 ORDER BY asset_kind, asset_id, cve_id")
        .fetch_all(&app.pool)
        .await
        .unwrap()
}

/// A database where advice already ran once (the first run lists the known findings instead),
/// with a channel ready at its last run (the first ready run after none sends the backlog summary).
async fn already_running(app: &TestApp) {
    iot_db::ensure_schema(&app.pool).await.unwrap();
    sqlx::query("INSERT INTO vuln_advisories (asset_kind, asset_id, cve_id, level, first_sent_at, last_result) VALUES ('agent', -1, 'CVE-0000-0000', 'probable', '', 'skipped')")
        .execute(&app.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, '1')").bind(advice_job::CHANNELS_READY_KEY).execute(&app.pool).await.unwrap();
}

/// A Debian / Ubuntu package finding matched by its upstream version (possibly already fixed).
async fn maybe_patched(app: &TestApp, kind: &str, id: i64, cve: &str, severity: &str, kev: bool) {
    finding(app, kind, id, cve, "9.2p1", severity, kev, "", 7.0).await;
    sqlx::query("UPDATE vuln_findings SET distro_may_have_patched = 1, product = 'openssh' WHERE asset_kind = ? AND asset_id = ? AND cve_id = ?")
        .bind(kind)
        .bind(id)
        .bind(cve)
        .execute(&app.pool)
        .await
        .unwrap();
}

/// Channels that record what they were given; `fail` lists channels whose delivery fails.
#[derive(Default)]
struct Fake {
    email: bool,
    channels: Vec<&'static str>,
    fail: Vec<&'static str>,
    emails: Mutex<Vec<(String, String)>>,
    messages: Mutex<Vec<(&'static str, ChannelMessage)>>,
}

impl AdviceDeliver for Fake {
    async fn email_ready(&self) -> bool {
        self.email
    }
    async fn ready_channels(&self) -> Vec<&'static str> {
        self.channels.clone()
    }
    async fn send_email(&self, subject: &str, html: String) -> Result<(), String> {
        self.emails.lock().unwrap().push((subject.to_string(), html));
        if self.fail.contains(&"email") {
            Err("smtp down".into())
        } else {
            Ok(())
        }
    }
    async fn send_channel(&self, channel: &'static str, message: &ChannelMessage) -> Result<(), String> {
        self.messages.lock().unwrap().push((channel, message.clone()));
        if self.fail.contains(&channel) {
            Err("HTTP 500".into())
        } else {
            Ok(())
        }
    }
}

async fn call(app: &TestApp, role: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let token = common::session_with_user(&app.pool, &format!("user-{role}"), role).await;
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn kev_import_keeps_the_required_action_and_old_tables_gain_the_columns() {
    let app = TestApp::new("advice-kev").await;
    // a KEV table as session 8 created it
    sqlx::query(
        "CREATE TABLE vuln_kev (cve_id TEXT PRIMARY KEY, vendor TEXT NOT NULL DEFAULT '', product TEXT NOT NULL DEFAULT '', name TEXT NOT NULL DEFAULT '', \
         date_added TEXT NOT NULL DEFAULT '', due_date TEXT NOT NULL DEFAULT '', ransomware TEXT NOT NULL DEFAULT '')",
    )
    .execute(&app.pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO vuln_kev (cve_id) VALUES ('CVE-2020-0001')").execute(&app.pool).await.unwrap();
    store::ensure_tables(&app.pool).await.unwrap();
    store::ensure_tables(&app.pool).await.unwrap();
    let (action, notes): (String, String) = sqlx::query_as("SELECT required_action, notes FROM vuln_kev").fetch_one(&app.pool).await.unwrap();
    assert_eq!((action.as_str(), notes.as_str()), ("", ""), "old rows keep working");

    let catalogue = json!({ "title": "CISA KEV", "count": 2, "vulnerabilities": [
        { "cveID": "CVE-2024-1111", "vendorProject": "Acme", "product": "Camera", "vulnerabilityName": "Acme RCE", "dateAdded": "2024-03-05",
          "dueDate": "2024-03-26", "knownRansomwareCampaignUse": "Known",
          "requiredAction": format!("Apply mitigations per vendor instructions or discontinue use.\n{}", "x".repeat(2000)),
          "notes": "https://vendor.example/advisory ; https://nvd.nist.gov/vuln/detail/CVE-2024-1111" },
        { "cveID": "CVE-2024-2222", "vendorProject": "Acme", "product": "Router" }
    ] });
    let path = app.root.join("kev.json");
    std::fs::write(&path, catalogue.to_string()).unwrap();
    assert_eq!(vuln::feeds::import_kev(&app.pool, path).await.unwrap(), (2, false));
    let rows: Vec<(String, String, String)> = sqlx::query_as("SELECT cve_id, required_action, notes FROM vuln_kev ORDER BY cve_id").fetch_all(&app.pool).await.unwrap();
    assert_eq!(rows.len(), 2, "the catalogue replaces the old list");
    assert!(rows[0].1.starts_with("Apply mitigations per vendor instructions or discontinue use.x"), "control characters dropped");
    assert_eq!(rows[0].1.chars().count(), store::KEV_TEXT_CHARS);
    assert!(rows[0].2.contains("vendor.example"));
    assert_eq!((rows[1].1.as_str(), rows[1].2.as_str()), ("", ""), "both fields are optional");
}

fn nvd_item(id: &str, severity: &str, criteria: &str, end_excl: Option<&str>) -> vuln::nvd::Item {
    let mut matched = json!({ "vulnerable": true, "criteria": criteria });
    if let Some(end) = end_excl {
        matched["versionEndExcluding"] = json!(end);
    }
    serde_json::from_value(json!({ "cve": { "id": id, "published": "2025-01-02T00:00:00.000", "vulnStatus": "Analyzed",
        "metrics": { "cvssMetricV31": [{ "cvssData": { "baseScore": 8.0, "baseSeverity": severity } }] },
        "configurations": [{ "nodes": [{ "operator": "OR", "cpeMatch": [matched] }] }] } }))
    .unwrap()
}

#[tokio::test]
async fn a_pc_cpu_and_bios_are_matched_and_old_agents_still_work() {
    let app = app("advice-hardware").await;
    let caps = Caps::new(false);
    let records = vec![
        vuln::nvd::record(nvd_item("CVE-2025-1000", "HIGH", "cpe:2.3:h:intel:core_i5-1145g7:-:*:*:*:*:*:*:*", None), 0),
        vuln::nvd::record(nvd_item("CVE-2025-1001", "CRITICAL", "cpe:2.3:o:dell:latitude_7420_firmware:*:*:*:*:*:*:*:*", Some("1.22.0")), 0),
        vuln::nvd::record(nvd_item("CVE-2025-1002", "CRITICAL", "cpe:2.3:o:dell:latitude_7420_firmware:*:*:*:*:*:*:*:*", Some("1.10.0")), 0),
    ];
    let mut rows = 0;
    store::import_batch(&app.pool, &records, &caps, &mut rows).await.unwrap();
    assert_eq!(rows, 3, "the hardware model listed with version '-' is kept");

    // the same inventory from an agent before and after session 15
    let old = json!({ "os": { "family": "windows" }, "hardware": { "manufacturer": "Dell Inc.", "model": "Latitude 7420",
                      "cpu_model": "11th Gen Intel(R) Core(TM) i5-1145G7 @ 2.60GHz", "cpu_cores": 4 } });
    let mut new = old.clone();
    for (key, value) in [("bios_vendor", "Dell Inc."), ("bios_version", "1.21.0"), ("bios_date", "05/12/2023"), ("board_vendor", "Dell Inc."), ("board_model", "0VJ1KM")] {
        new["hardware"][key] = json!(value);
    }
    endpoint_inventory::ensure_tables(&app.pool).await.unwrap();
    for (agent, body) in [(1i64, &old), (2, &new)] {
        let inventory = endpoint_inventory::parse_inventory(body, 1.0).unwrap();
        sqlx::query("INSERT INTO endpoint_inventory (agent_id, data_json, updated_at) VALUES (?, ?, 1)").bind(agent).bind(inventory.to_string()).execute(&app.pool).await.unwrap();
        sqlx::query("INSERT INTO endpoint_software_hosts (agent_id, hostname, received_at) VALUES (?, ?, 1)").bind(agent).bind(format!("PC-{agent}")).execute(&app.pool).await.unwrap();
        matcher::check_agent(&app.pool, &caps, agent).await.unwrap();
    }
    let found = |agent: i64| {
        let pool = app.pool.clone();
        async move {
            sqlx::query_as::<_, (String, String, String)>("SELECT cve_id, product, version FROM vuln_findings WHERE asset_kind = 'agent' AND asset_id = ? ORDER BY cve_id")
                .bind(agent)
                .fetch_all(&pool)
                .await
                .unwrap()
        }
    };
    assert_eq!(found(1).await, vec![("CVE-2025-1000".into(), "intel core_i5-1145g7".into(), "-".into())], "an old agent: the CPU only");
    assert_eq!(
        found(2).await,
        vec![("CVE-2025-1000".into(), "intel core_i5-1145g7".into(), "-".into()), ("CVE-2025-1001".into(), "dell latitude_7420_firmware".into(), "1.21.0".into())],
        "the BIOS under the system model; 1.21.0 is past the CVE-2025-1002 fix"
    );

    // CPU: the model only (probable); BIOS: the version is in the range (confirmed)
    let pending = advice_job::pending(&app.pool, "HIGH", 50).await.unwrap();
    let levels: Vec<(i64, &str, &str)> = pending.iter().map(|p| (p.asset_id, p.cve_id.as_str(), p.level().as_str())).collect();
    assert_eq!(levels, vec![(2, "CVE-2025-1001", "confirmed"), (1, "CVE-2025-1000", "probable"), (2, "CVE-2025-1000", "probable")]);

    // the UI lists the hardware apart: findings and "not identified" items are marked
    let (status, detail) = call(&app, "Administrator", "GET", "/api/vuln/assets/agent/2", None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let marks: Vec<(String, bool)> = detail["findings"].as_array().unwrap().iter().map(|f| (f["cve_id"].as_str().unwrap().into(), f["hardware"].as_bool().unwrap())).collect();
    assert_eq!(marks, vec![("CVE-2025-1001".into(), true), ("CVE-2025-1000".into(), true)]);
    sqlx::query("UPDATE endpoint_inventory SET data_json = ? WHERE agent_id = 2")
        .bind(endpoint_inventory::parse_inventory(&json!({ "os": { "family": "macos" }, "hardware": { "cpu_model": "Apple M2" } }), 1.0).unwrap().to_string())
        .execute(&app.pool)
        .await
        .unwrap();
    matcher::check_agent(&app.pool, &caps, 2).await.unwrap();
    let (_, detail) = call(&app, "Administrator", "GET", "/api/vuln/assets/agent/2", None).await;
    assert_eq!(detail["not_identified"], json!([{ "item": "[CPU] Apple M2", "version": "", "reason": "unknown_product", "hardware": true }]));
}

#[tokio::test]
async fn advice_goes_once_per_finding_exploited_first_down_to_the_minimum_severity() {
    let app = app("advice-once").await;
    already_running(&app).await;
    asset(&app, "agent", 1, "PC-1").await;
    asset(&app, "snmp", 2, "core-switch").await;
    finding(&app, "agent", 1, "CVE-2024-0001", "1.0", "LOW", true, "", 3.0).await;
    finding(&app, "agent", 1, "CVE-2024-0002", "1.0", "MEDIUM", false, "", 5.0).await;
    finding(&app, "agent", 1, "CVE-2024-0003", "1.0", "HIGH", false, "1.1", 7.5).await;
    finding(&app, "snmp", 2, "CVE-2024-0004", "15.2", "CRITICAL", false, "", 9.8).await;
    let fake = Fake { email: true, channels: vec!["telegram"], ..Default::default() };
    let defaults = AdviceSettings::load(&app.pool).await;
    assert_eq!((defaults.mode, defaults.min_severity), (Mode::Immediate, "HIGH"));

    assert_eq!(advice_job::send_pending(&app.ctx, &fake, &defaults, 15).await.unwrap(), 3);
    let order: Vec<String> = fake.messages.lock().unwrap().iter().map(|(_, m)| m.title.clone()).collect();
    assert_eq!(order, ["Omnia advice: CVE-2024-0001 (computer)", "Omnia advice: CVE-2024-0004 (router / access point)", "Omnia advice: CVE-2024-0003 (computer)"], "KEV first, even when LOW");
    assert_eq!(fake.emails.lock().unwrap().len(), 3);
    assert_eq!(advice_job::send_pending(&app.ctx, &fake, &defaults, 15).await.unwrap(), 0, "each finding once");
    let rows = advisories(&app).await;
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().all(|r| r.3 == "confirmed" && r.4 == "sent"), "{rows:?}");
    assert!(!rows.iter().any(|r| r.2 == "CVE-2024-0002"), "MEDIUM is under the default minimum");

    // the per-run cap leaves the rest for the next run
    settings(&app, json!({ "iot_advice_min_severity": "MEDIUM" })).await;
    finding(&app, "agent", 1, "CVE-2024-0005", "1.0", "MEDIUM", false, "", 5.0).await;
    let medium = AdviceSettings::load(&app.pool).await;
    assert_eq!(advice_job::send_pending(&app.ctx, &fake, &medium, 1).await.unwrap(), 1);
    assert_eq!(advice_job::send_pending(&app.ctx, &fake, &medium, 15).await.unwrap(), 1);
    assert_eq!(advisories(&app).await.len(), 5);

    // nothing ready to receive: nothing is claimed
    finding(&app, "agent", 1, "CVE-2024-0006", "1.0", "CRITICAL", false, "", 9.0).await;
    assert_eq!(advice_job::send_pending(&app.ctx, &Fake::default(), &medium, 15).await.unwrap(), 0);
    assert_eq!(advisories(&app).await.len(), 5);
}

#[tokio::test]
async fn the_mode_decides_when_advice_goes_out() {
    let app = app("advice-mode").await;
    already_running(&app).await;
    asset(&app, "agent", 1, "PC-1").await;
    finding(&app, "agent", 1, "CVE-2024-0001", "1.0", "CRITICAL", false, "", 9.0).await;
    let fake = Fake { email: true, ..Default::default() };
    let at = |h: u32| NaiveDate::from_ymd_opt(2026, 11, 9).unwrap().and_hms_opt(h, 0, 0).unwrap();

    settings(&app, json!({ "iot_advice_mode": "off" })).await;
    assert_eq!(advice_job::tick(&app.ctx, &fake, at(9)).await.unwrap(), 0);
    assert_eq!(advice_job::run(&app.ctx).await.unwrap(), 0);

    settings(&app, json!({ "iot_advice_mode": "daily" })).await;
    assert_eq!(advice_job::run(&app.ctx).await.unwrap(), 0, "the matcher hook leaves the daily send to the job");
    assert_eq!(advice_job::tick(&app.ctx, &fake, at(advice_job::DAILY_HOUR - 1)).await.unwrap(), 0, "before the hour");
    assert_eq!(advice_job::tick(&app.ctx, &fake, at(advice_job::DAILY_HOUR + 1)).await.unwrap(), 1);
    finding(&app, "agent", 1, "CVE-2024-0002", "1.0", "CRITICAL", false, "", 9.0).await;
    assert_eq!(advice_job::tick(&app.ctx, &fake, at(advice_job::DAILY_HOUR + 2)).await.unwrap(), 0, "once a day");

    settings(&app, json!({ "iot_advice_mode": "immediate" })).await;
    // the live channels are not configured here: nothing sent, nothing claimed
    assert_eq!(advice_job::run(&app.ctx).await.unwrap(), 0);
    assert_eq!(advisories(&app).await.len(), 1);
    // a channel ready again: what waited meanwhile goes in one summary, not one message each
    assert_eq!(advice_job::tick(&app.ctx, &fake, at(23)).await.unwrap(), 0);
    assert_eq!(advisories(&app).await.len(), 2);
    assert_eq!(fake.emails.lock().unwrap().last().unwrap().0, "Omnia: advice per device is on");
    finding(&app, "agent", 1, "CVE-2024-0003", "1.0", "CRITICAL", false, "", 9.0).await;
    assert_eq!(advice_job::tick(&app.ctx, &fake, at(23)).await.unwrap(), 1);
}

#[tokio::test]
async fn chat_channels_name_no_device_unless_full_details_and_text_is_cleaned() {
    let app = app("advice-privacy").await;
    already_running(&app).await;
    sqlx::query("INSERT INTO iot_devices (mac, ip, category, vendor, model, is_iot, first_seen) VALUES ('aa:bb:cc:dd:ee:01', '192.168.1.50', 'camera', 'Acme', 'Cam', 1, '')")
        .execute(&app.pool)
        .await
        .unwrap();
    let id: i64 = sqlx::query_scalar("SELECT rowid FROM iot_devices").fetch_one(&app.pool).await.unwrap();
    for port in ["port.23", "port.7547", "port.443"] {
        iot_db::record_observation(&app.pool, "aa:bb:cc:dd:ee:01", "192.168.1.50", "ports", port, "open").await.unwrap();
    }
    asset(&app, "iot", id, "Lobby\u{202E}cam\nNEW LINE").await;
    finding(&app, "iot", id, "CVE-2024-1111", "5.4.0", "HIGH", true, "5.5.0", 8.8).await;
    sqlx::query("INSERT INTO vuln_kev (cve_id, required_action) VALUES ('CVE-2024-1111', 'Apply mitigations per vendor instructions.\u{2066}')").execute(&app.pool).await.unwrap();
    settings(&app, json!({ "full_details": { "telegram": true } })).await;
    let fake = Fake { email: true, channels: vec!["telegram", "webhook"], fail: vec!["webhook"], ..Default::default() };
    let s = AdviceSettings::load(&app.pool).await;
    assert_eq!(advice_job::send_pending(&app.ctx, &fake, &s, 15).await.unwrap(), 1);

    let messages = fake.messages.lock().unwrap().clone();
    let text = |channel: &str| messages.iter().find(|(c, _)| *c == channel).map(|(_, m)| format!("{}\n{}\n{}", m.severity, m.title, m.details)).unwrap();
    let webhook = text("webhook");
    for secret in ["Lobby", "192.168.1.50", "aa:bb:cc:dd:ee:01"] {
        assert!(!webhook.contains(secret), "{secret} in {webhook}");
    }
    for expected in [
        "CRITICAL",
        "Category: camera",
        "CVE: CVE-2024-1111",
        "Exploited (CISA KEV): yes",
        "- CISA required action: Apply mitigations per vendor instructions.",
        "- Update to 5.5.0 or later.",
        "- Turn off or block the exposed services (ports 23, 7547)",
        "- If the device still uses the factory password, change it (Omnia never tries passwords).",
        "- Move the device to a separate network",
        &format!("Open in Omnia: /#vuln/iot/{id}"),
    ] {
        assert!(webhook.contains(expected), "{expected:?} missing in {webhook}");
    }
    let telegram = text("telegram");
    assert!(telegram.contains("Device: Lobby cam NEW LINE (192.168.1.50, aa:bb:cc:dd:ee:01)"), "{telegram}");
    let (subject, html) = fake.emails.lock().unwrap()[0].clone();
    assert!(!subject.contains("Lobby"), "the subject never carries device text");
    assert!(html.contains("Lobby cam NEW LINE"));
    for all in [webhook.as_str(), telegram.as_str(), html.as_str()] {
        assert!(!all.chars().any(|c| matches!(c, '\u{202E}' | '\u{2066}')), "bidi characters stripped");
    }
    assert!(!telegram.contains("cam\nNEW"), "a device name cannot add lines");

    // the webhook failed: recorded, logged, never retried
    assert_eq!(advisories(&app).await, vec![("iot".into(), id, "CVE-2024-1111".into(), "confirmed".into(), "failed".into())]);
    assert_eq!(advice_job::send_pending(&app.ctx, &fake, &s, 15).await.unwrap(), 0);
    assert_eq!(fake.messages.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn the_routes_are_admin_only_and_keep_their_shape() {
    let app = app("advice-routes").await;
    let (status, _) = call(&app, "Worker", "GET", "/api/iot/advice", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(&app, "Worker", "PUT", "/api/iot/advice/settings", Some(json!({ "iot_advice_mode": "off" }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, body) = call(&app, "Administrator", "GET", "/api/iot/advice", None).await;
    assert_eq!((status, body.clone()), (StatusCode::OK, json!({ "sent": [], "pending": [] })), "nothing yet, no IoT table created by reading");
    already_running(&app).await;
    asset(&app, "agent", 3, "PC\u{202E}-3").await;
    finding(&app, "agent", 3, "CVE-2024-0003", "-", "HIGH", false, "", 7.0).await;
    finding(&app, "agent", 3, "CVE-2024-0009", "1.0", "CRITICAL", true, "", 9.0).await;
    let fake = Fake { email: true, ..Default::default() };
    let only_kev = AdviceSettings::load(&app.pool).await;
    assert_eq!(advice_job::send_pending(&app.ctx, &fake, &only_kev, 1).await.unwrap(), 1);
    let (_, body) = call(&app, "Administrator", "GET", "/api/iot/advice", None).await;
    let sent = &body["sent"][0];
    assert_eq!((sent["asset_kind"].as_str(), sent["asset_id"].as_i64(), sent["asset_name"].as_str()), (Some("agent"), Some(3), Some("PC -3")));
    assert_eq!((sent["cve_id"].as_str(), sent["level"].as_str(), sent["last_result"].as_str()), (Some("CVE-2024-0009"), Some("confirmed"), Some("sent")));
    assert!(sent["first_sent_at"].as_str().is_some_and(|t| !t.is_empty()));
    assert_eq!(body["pending"], json!([{ "asset_kind": "agent", "asset_id": 3, "asset_name": "PC -3", "cve_id": "CVE-2024-0003", "severity": "HIGH", "kev": false, "level": "probable" }]));

    let (status, body) = call(&app, "Administrator", "GET", "/api/iot/advice/settings", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({ "iot_advice_mode": "immediate", "iot_advice_min_severity": "HIGH", "full_details": { "telegram": false, "webhook": false }, "channels": ["telegram", "webhook"] }));
    let (status, _) = call(&app, "Administrator", "PUT", "/api/iot/advice/settings", Some(json!({ "iot_advice_min_severity": "LOW" }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = call(&app, "Administrator", "PUT", "/api/iot/advice/settings", Some(json!({ "iot_advice_mode": "daily", "full_details": { "webhook": true } }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!((body["iot_advice_mode"].as_str(), body["full_details"]["webhook"].as_bool()), (Some("daily"), Some(true)));
    let (_, body) = call(&app, "Administrator", "GET", "/api/iot/advice/settings", None).await;
    assert_eq!((body["iot_advice_mode"].as_str(), body["full_details"]["webhook"].as_bool(), body["full_details"]["telegram"].as_bool()), (Some("daily"), Some(true), Some(false)));
}

#[tokio::test]
async fn the_first_run_lists_known_findings_and_sends_one_summary() {
    let app = app("advice-first").await;
    asset(&app, "agent", 1, "PC-secret").await;
    asset(&app, "snmp", 2, "core-switch").await;
    finding(&app, "agent", 1, "CVE-2024-0001", "1.0", "HIGH", true, "1.1", 8.0).await;
    finding(&app, "agent", 1, "CVE-2024-0002", "1.0", "CRITICAL", false, "", 9.0).await;
    finding(&app, "snmp", 2, "CVE-2024-0003", "15.2", "HIGH", false, "", 7.0).await;
    finding(&app, "snmp", 2, "CVE-2024-0004", "15.2", "MEDIUM", false, "", 5.0).await;
    let fake = Fake { email: true, channels: vec!["telegram", "webhook"], ..Default::default() };
    let s = AdviceSettings::load(&app.pool).await;

    assert_eq!(advice_job::send_pending(&app.ctx, &fake, &s, 15).await.unwrap(), 0, "no message per known finding");
    let messages = fake.messages.lock().unwrap().clone();
    assert_eq!(messages.iter().map(|(c, _)| *c).collect::<Vec<_>>(), ["telegram", "webhook"], "one summary per channel");
    let summary = "Omnia now sends advice per device: 3 known vulnerabilities on 2 devices are already listed (1 already exploited). Open Omnia > Vulnerabilities.";
    for (_, m) in &messages {
        assert_eq!((m.title.as_str(), m.details.as_str(), m.severity.as_str()), ("Omnia: advice per device is on", summary, "HIGH"));
    }
    let emails = fake.emails.lock().unwrap().clone();
    assert_eq!(emails.len(), 1);
    assert!(emails[0].1.contains(&summary.replace('>', "&gt;")) && !emails[0].1.contains("PC-secret"), "escaped HTML, counts only");
    let rows = advisories(&app).await;
    assert_eq!(rows.iter().map(|r| r.2.as_str()).collect::<Vec<_>>(), ["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"], "MEDIUM is under the minimum");
    assert!(rows.iter().all(|r| r.4 == "skipped"), "{rows:?}");

    // from now on only new findings get advice, one each
    assert_eq!(advice_job::send_pending(&app.ctx, &fake, &s, 15).await.unwrap(), 0);
    finding(&app, "agent", 1, "CVE-2024-0005", "1.0", "CRITICAL", false, "", 9.5).await;
    assert_eq!(advice_job::send_pending(&app.ctx, &fake, &s, 15).await.unwrap(), 1);
    let messages = fake.messages.lock().unwrap().clone();
    assert_eq!(messages.len(), 4);
    assert!(messages[2..].iter().all(|(_, m)| m.title == "Omnia advice: CVE-2024-0005 (computer)"));
    assert!(advisories(&app).await.iter().any(|r| r.2 == "CVE-2024-0005" && r.4 == "sent"));
}

#[tokio::test]
async fn with_the_advice_off_the_first_run_only_lists_known_findings() {
    let app = app("advice-first-off").await;
    asset(&app, "agent", 1, "PC-1").await;
    finding(&app, "agent", 1, "CVE-2024-0001", "1.0", "CRITICAL", false, "", 9.0).await;
    settings(&app, json!({ "iot_advice_mode": "off" })).await;
    let fake = Fake { email: true, channels: vec!["telegram"], ..Default::default() };
    let at = NaiveDate::from_ymd_opt(2026, 11, 9).unwrap().and_hms_opt(12, 0, 0).unwrap();
    assert_eq!(advice_job::tick(&app.ctx, &fake, at).await.unwrap(), 0);
    assert!(fake.messages.lock().unwrap().is_empty() && fake.emails.lock().unwrap().is_empty(), "nothing is sent while off");
    assert_eq!(advisories(&app).await, vec![("agent".into(), 1, "CVE-2024-0001".into(), "confirmed".into(), "skipped".into())]);

    settings(&app, json!({ "iot_advice_mode": "immediate" })).await;
    finding(&app, "agent", 1, "CVE-2024-0002", "1.0", "HIGH", false, "", 7.0).await;
    assert_eq!(advice_job::tick(&app.ctx, &fake, at).await.unwrap(), 1, "switched on: only the new finding");
    assert_eq!(fake.messages.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_possibly_patched_finding_is_never_an_alarm_and_goes_once_in_the_daily_summary() {
    let app = app("advice-to-check").await;
    already_running(&app).await;
    asset(&app, "ssh", 4, "debian-vm").await;
    maybe_patched(&app, "ssh", 4, "CVE-2024-6387", "HIGH", true).await;
    maybe_patched(&app, "ssh", 4, "CVE-2023-0002", "CRITICAL", false).await;
    maybe_patched(&app, "ssh", 4, "CVE-2023-0003", "LOW", false).await;
    // matched on two products, one of them not flagged: a real finding
    maybe_patched(&app, "ssh", 4, "CVE-2023-0004", "HIGH", false).await;
    finding(&app, "ssh", 4, "CVE-2023-0004", "3.0", "HIGH", false, "", 7.0).await;
    let fake = Fake { email: true, channels: vec!["telegram"], ..Default::default() };
    let s = AdviceSettings::load(&app.pool).await;
    let at = |day: u32, h: u32| NaiveDate::from_ymd_opt(2026, 11, day).unwrap().and_hms_opt(h, 0, 0).unwrap();

    // immediate: only the real finding, KEV or not
    assert_eq!(advice_job::send_pending(&app.ctx, &fake, &s, 15).await.unwrap(), 1);
    assert!(fake.messages.lock().unwrap()[0].1.title.starts_with("Omnia advice: CVE-2023-0004 "));
    assert_eq!(advice_job::tick(&app.ctx, &fake, at(13, advice_job::DAILY_HOUR - 1)).await.unwrap(), 0, "before the hour");
    assert_eq!(fake.messages.lock().unwrap().len(), 1);
    let pending: Vec<String> = advice_job::pending_to_check(&app.pool, "HIGH", 50).await.unwrap().into_iter().map(|p| p.cve_id).collect();
    assert_eq!(pending, ["CVE-2024-6387", "CVE-2023-0002"], "exploited first; LOW is under the minimum");

    // the daily summary: one message per channel, counts and the items, the device hidden on chat
    assert_eq!(advice_job::tick(&app.ctx, &fake, at(13, advice_job::DAILY_HOUR)).await.unwrap(), 0, "no per-device message");
    let messages = fake.messages.lock().unwrap().clone();
    assert_eq!(messages.len(), 2);
    let summary = &messages[1].1;
    assert_eq!((summary.title.as_str(), summary.severity.as_str()), ("Omnia: vulnerabilities to check", "MEDIUM"));
    assert!(summary.details.starts_with("2 possible vulnerabilities on 1 devices may already be fixed"), "{}", summary.details);
    assert!(summary.details.contains("- CVE-2024-6387 · openssh 9.2p1 · HIGH · exploited (CISA KEV)\n- CVE-2023-0002 · openssh 9.2p1 · CRITICAL"), "{}", summary.details);
    assert!(!summary.details.contains("debian-vm"));
    let (subject, html) = fake.emails.lock().unwrap().last().unwrap().clone();
    assert_eq!(subject, "Omnia: vulnerabilities to check");
    assert!(html.contains("Device: debian-vm"));
    let rows = advisories(&app).await;
    let result = |cve: &str| rows.iter().find(|r| r.2 == cve).map(|r| r.4.clone());
    assert_eq!((result("CVE-2024-6387"), result("CVE-2023-0002"), result("CVE-2023-0003")), (Some("to_check_sent".into()), Some("to_check_sent".into()), None));

    // once per finding and once a day
    maybe_patched(&app, "ssh", 4, "CVE-2023-0005", "HIGH", false).await;
    assert_eq!(advice_job::tick(&app.ctx, &fake, at(13, 23)).await.unwrap(), 0);
    assert_eq!(fake.messages.lock().unwrap().len(), 2, "once a day");
    let fail = Fake { email: false, channels: vec!["telegram"], fail: vec!["telegram"], ..Default::default() };
    assert_eq!(advice_job::send_to_check(&app.ctx, &fail, &s, at(14, 9)).await.unwrap(), 1, "only the new one");
    assert!(fail.messages.lock().unwrap()[0].1.details.starts_with("1 possible vulnerabilities"));
    assert!(advisories(&app).await.iter().any(|r| r.2 == "CVE-2023-0005" && r.4 == "to_check_failed"), "failed: recorded, not retried");
    assert_eq!(advice_job::send_to_check(&app.ctx, &fail, &s, at(15, 9)).await.unwrap(), 0);
    assert_eq!(fail.messages.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn the_first_channel_enabled_gets_one_summary_of_the_backlog_then_only_new_findings() {
    // the live install: advice already ran (rows exist), no channel was ever ready
    let app = app("advice-backlog").await;
    iot_db::ensure_schema(&app.pool).await.unwrap();
    asset(&app, "agent", 1, "PC-1").await;
    finding(&app, "agent", 1, "CVE-2024-0001", "1.0", "CRITICAL", false, "", 9.0).await;
    let none = Fake::default();
    let s = AdviceSettings::load(&app.pool).await;
    assert_eq!(advice_job::send_pending(&app.ctx, &none, &s, 15).await.unwrap(), 0, "the first run");
    assert_eq!(advisories(&app).await.len(), 1);

    // findings appear while nothing can receive them: nothing is claimed
    asset(&app, "ssh", 4, "debian-vm").await;
    for i in 0..20 {
        finding(&app, "agent", 1, &format!("CVE-2025-{i:04}"), "1.0", "HIGH", i % 5 == 0, "", 8.0).await;
    }
    for i in 0..81 {
        maybe_patched(&app, "ssh", 4, &format!("CVE-2023-{i:04}"), "HIGH", i < 2).await;
    }
    let at = NaiveDate::from_ymd_opt(2026, 11, 13).unwrap().and_hms_opt(9, 0, 0).unwrap();
    assert_eq!(advice_job::tick(&app.ctx, &none, at).await.unwrap(), 0);
    assert_eq!(advice_job::run(&app.ctx).await.unwrap(), 0);
    assert_eq!(advisories(&app).await.len(), 1, "nothing claimed while no channel is ready");

    // Telegram configured: one summary with counts, every waiting finding recorded
    let telegram = Fake { channels: vec!["telegram"], ..Default::default() };
    let at = NaiveDate::from_ymd_opt(2026, 11, 14).unwrap().and_hms_opt(9, 0, 0).unwrap();
    assert_eq!(advice_job::tick(&app.ctx, &telegram, at).await.unwrap(), 0);
    let messages = telegram.messages.lock().unwrap().clone();
    assert_eq!(messages.len(), 1, "one message in all: {messages:?}");
    assert_eq!(
        messages[0].1.details,
        "Omnia now sends advice per device: 101 known vulnerabilities on 2 devices are already listed (6 already exploited). \
         Of these, 81 may already be fixed by the distribution's updates (to check). Open Omnia > Vulnerabilities."
    );
    let rows = advisories(&app).await;
    assert_eq!(rows.len(), 102);
    assert!(rows.iter().all(|r| r.4 == "skipped"), "{rows:?}");
    let next_day = NaiveDate::from_ymd_opt(2026, 11, 15).unwrap().and_hms_opt(9, 0, 0).unwrap();
    assert_eq!(advice_job::tick(&app.ctx, &telegram, next_day).await.unwrap(), 0);
    assert_eq!(telegram.messages.lock().unwrap().len(), 1, "the backlog is not in the \"to check\" summary again");

    // a later finding: its own message
    finding(&app, "agent", 1, "CVE-2026-0001", "1.0", "CRITICAL", false, "", 9.5).await;
    assert_eq!(advice_job::tick(&app.ctx, &telegram, next_day).await.unwrap(), 1);
    let messages = telegram.messages.lock().unwrap().clone();
    assert_eq!((messages.len(), messages[1].1.title.as_str()), (2, "Omnia advice: CVE-2026-0001 (computer)"));
}
