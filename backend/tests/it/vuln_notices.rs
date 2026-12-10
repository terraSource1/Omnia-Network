// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 20f: a new vulnerability on one of the user's PCs, SNMP devices or SSH servers raises
//! one Threat centre notice (once per device and CVE, at the advice job's minimum severity, KEV
//! always), the first run on a database one summary with counts, the findings a Debian / Ubuntu
//! update may already have fixed one "to check" summary, never one notice each; a removed device
//! leaves no claim behind; `GET /api/vuln/status` says whether the e-mail warnings can go out.

use crate::common;

use axum::body::Body;
use axum::http::Request;
use common::{json_body, session_with_user, TestApp, LAN_CLIENT};
use omnia_backend_rust::iot::advice_job::AdviceSettings;
use omnia_backend_rust::vuln::{notices, store};
use serde_json::{json, Value};
use tower::ServiceExt;

async fn app(name: &str) -> TestApp {
    let app = TestApp::new(name).await;
    store::ensure_tables(&app.pool).await.unwrap();
    app
}

async fn asset(app: &TestApp, kind: &str, id: i64, name: &str) {
    sqlx::query("INSERT OR REPLACE INTO vuln_assets (asset_kind, asset_id, name, checked_at) VALUES (?, ?, ?, 0)").bind(kind).bind(id).bind(name).execute(&app.pool).await.unwrap();
}

async fn finding(app: &TestApp, kind: &str, id: i64, cve: &str, severity: &str, kev: bool, cvss: f64) {
    sqlx::query(
        "INSERT INTO vuln_findings (asset_kind, asset_id, cve_id, product, version, severity, cvss, kev, fixed, source, found_at) \
         VALUES (?, ?, ?, 'acme widget', '1.0', ?, ?, ?, '1.1', 'nvd', 0)",
    )
    .bind(kind)
    .bind(id)
    .bind(cve)
    .bind(severity)
    .bind(cvss)
    .bind(kev)
    .execute(&app.pool)
    .await
    .unwrap();
}

/// A Debian / Ubuntu package finding matched by its upstream version (possibly already fixed).
async fn maybe_patched(app: &TestApp, kind: &str, id: i64, cve: &str, severity: &str, kev: bool) {
    finding(app, kind, id, cve, severity, kev, 8.1).await;
    sqlx::query("UPDATE vuln_findings SET distro_may_have_patched = 1 WHERE asset_kind = ? AND asset_id = ? AND cve_id = ?")
        .bind(kind)
        .bind(id)
        .bind(cve)
        .execute(&app.pool)
        .await
        .unwrap();
}

/// (threat_type, severity, hostname, details_msg) of every threat, oldest first.
async fn threats(app: &TestApp) -> Vec<(String, String, String, Value)> {
    // the details_msg column is added by the first threat recorded
    let column: Option<i64> = sqlx::query_scalar("SELECT 1 FROM pragma_table_info('Network_Threats') WHERE name = 'details_msg'").fetch_optional(&app.pool).await.unwrap();
    if column.is_none() {
        return Vec::new();
    }
    let rows: Vec<(String, String, String, Option<String>)> =
        sqlx::query_as("SELECT threat_type, severity, hostname, details_msg FROM Network_Threats ORDER BY id").fetch_all(&app.pool).await.unwrap();
    rows.into_iter().map(|(t, s, h, m)| (t, s, h, m.map_or(Value::Null, |m| serde_json::from_str(&m).unwrap()))).collect()
}

fn of_type<'a>(list: &'a [(String, String, String, Value)], kind: &str) -> Vec<&'a (String, String, String, Value)> {
    list.iter().filter(|(t, ..)| t == kind).collect()
}

/// The first run on a database: one summary, so the known findings are not each a notice.
async fn past_first_run(app: &TestApp) {
    asset(app, "agent", 99, "BASELINE-PC").await;
    finding(app, "agent", 99, "CVE-2099-0001", "HIGH", false, 7.5).await;
    assert_eq!(notices::raise(&app.ctx).await.unwrap(), 1);
}

#[tokio::test]
async fn first_run_gives_one_summary_with_counts() {
    let app = app("vuln-notices-first").await;
    // nothing found yet: nothing raised, and the next run with findings is still the first
    assert_eq!(notices::raise(&app.ctx).await.unwrap(), 0);
    assert!(threats(&app).await.is_empty());

    asset(&app, "agent", 1, "PC-ONE").await;
    asset(&app, "snmp", 2, "core-switch").await;
    asset(&app, "ssh", 3, "web-01").await;
    finding(&app, "agent", 1, "CVE-2099-0101", "CRITICAL", false, 9.8).await;
    finding(&app, "agent", 1, "CVE-2099-0102", "HIGH", true, 7.0).await;
    finding(&app, "snmp", 2, "CVE-2099-0201", "HIGH", false, 8.0).await;
    finding(&app, "snmp", 2, "CVE-2099-0202", "LOW", false, 2.0).await;
    maybe_patched(&app, "ssh", 3, "CVE-2099-0301", "CRITICAL", false).await;
    // the other kinds have their own notices (OT, biomedical) or none (IoT advice only)
    asset(&app, "ot", 4, "PLC").await;
    finding(&app, "ot", 4, "CVE-2099-0401", "CRITICAL", true, 9.0).await;

    assert_eq!(notices::raise(&app.ctx).await.unwrap(), 1);
    let list = threats(&app).await;
    assert_eq!(list.len(), 1, "{list:?}");
    let (kind, severity, _, msg) = &list[0];
    assert_eq!(kind, notices::SUMMARY_THREAT_TYPE);
    assert_eq!(severity, "HIGH");
    assert_eq!(msg["code"], "vuln.notice.summary");
    assert_eq!(msg["params"], json!({ "findings": 4, "devices": 3, "exploited": 1, "to_check": 1 }));

    // everything counted is claimed: the next run raises nothing
    assert_eq!(notices::raise(&app.ctx).await.unwrap(), 0);
    assert_eq!(threats(&app).await.len(), 1);
}

#[tokio::test]
async fn a_new_finding_raises_exactly_one_notice() {
    let app = app("vuln-notices-new").await;
    past_first_run(&app).await;

    asset(&app, "agent", 5, "PC-FIVE").await;
    asset(&app, "snmp", 6, "edge-router").await;
    asset(&app, "ssh", 7, "db-01").await;
    finding(&app, "agent", 5, "CVE-2099-0501", "CRITICAL", false, 9.1).await;
    finding(&app, "agent", 5, "CVE-2099-0502", "MEDIUM", false, 5.0).await; // below HIGH
    finding(&app, "snmp", 6, "CVE-2099-0601", "LOW", true, 3.0).await; // KEV: always
    finding(&app, "ssh", 7, "CVE-2099-0701", "HIGH", false, 7.2).await;

    assert_eq!(notices::raise(&app.ctx).await.unwrap(), 3);
    let list = threats(&app).await;
    let found = of_type(&list, notices::THREAT_TYPE);
    assert_eq!(found.len(), 3, "{list:?}");
    // exploited first, then by severity
    let order: Vec<(&str, &str, i64)> = found
        .iter()
        .map(|(_, _, _, m)| (m["params"]["cve"].as_str().unwrap(), m["params"]["kind"].as_str().unwrap(), m["params"]["id"].as_i64().unwrap()))
        .collect();
    assert_eq!(order, vec![("CVE-2099-0601", "snmp", 6), ("CVE-2099-0501", "agent", 5), ("CVE-2099-0701", "ssh", 7)]);
    let (_, severity, hostname, msg) = found[0];
    assert_eq!((severity.as_str(), hostname.as_str()), ("CRITICAL", "edge-router"));
    assert_eq!(msg["code"], "vuln.notice.finding_kev");
    assert_eq!(msg["params"]["asset"], "edge-router");
    assert_eq!(msg["params"]["link"], "#vuln/snmp/6");
    assert_eq!(found[1].3["code"], "vuln.notice.finding");
    assert_eq!(found[1].1, "CRITICAL");
    assert_eq!(found[2].1, "HIGH");

    // a second run raises none
    assert_eq!(notices::raise(&app.ctx).await.unwrap(), 0);
    assert_eq!(threats(&app).await.len(), list.len());

    // the advice job's minimum severity applies to the notices too
    AdviceSettings::load(&app.pool).await.apply(&json!({ "iot_advice_min_severity": "MEDIUM" })).unwrap().save(&app.pool).await.unwrap();
    assert_eq!(notices::raise(&app.ctx).await.unwrap(), 1);
    let last = threats(&app).await.pop().unwrap();
    assert_eq!(last.3["params"]["cve"], "CVE-2099-0502");
}

#[tokio::test]
async fn possibly_patched_findings_get_one_to_check_summary() {
    let app = app("vuln-notices-to-check").await;
    past_first_run(&app).await;
    let before = threats(&app).await.len();

    asset(&app, "ssh", 8, "mail-01").await;
    asset(&app, "agent", 9, "PC-NINE").await;
    maybe_patched(&app, "ssh", 8, "CVE-2099-0801", "CRITICAL", true).await; // KEV included
    maybe_patched(&app, "ssh", 8, "CVE-2099-0802", "HIGH", false).await;
    maybe_patched(&app, "agent", 9, "CVE-2099-0901", "HIGH", false).await;

    assert_eq!(notices::raise(&app.ctx).await.unwrap(), 1);
    let list = threats(&app).await;
    assert_eq!(list.len(), before + 1);
    assert!(of_type(&list, notices::THREAT_TYPE).is_empty(), "no immediate notice: {list:?}");
    let (kind, severity, _, msg) = list.last().unwrap();
    assert_eq!((kind.as_str(), severity.as_str()), (notices::SUMMARY_THREAT_TYPE, "MEDIUM"));
    assert_eq!(msg["code"], "vuln.notice.to_check");
    assert_eq!(msg["params"], json!({ "findings": 3, "devices": 2, "exploited": 1 }));

    assert_eq!(notices::raise(&app.ctx).await.unwrap(), 0);
    assert_eq!(threats(&app).await.len(), before + 1);
}

#[tokio::test]
async fn a_removed_device_leaves_no_claim_behind() {
    let app = app("vuln-notices-removed").await;
    past_first_run(&app).await;
    asset(&app, "snmp", 10, "old-switch").await;
    finding(&app, "snmp", 10, "CVE-2099-1001", "CRITICAL", false, 9.0).await;
    assert_eq!(notices::raise(&app.ctx).await.unwrap(), 1);
    let claims = |app: &TestApp| {
        let pool = app.pool.clone();
        async move { sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM vuln_notified WHERE asset_kind = 'snmp' AND asset_id = 10").fetch_one(&pool).await.unwrap() }
    };
    assert_eq!(claims(&app).await, 1);

    // the matcher drops the results of a device removed from monitoring
    sqlx::query("DELETE FROM vuln_findings WHERE asset_kind = 'snmp' AND asset_id = 10").execute(&app.pool).await.unwrap();
    sqlx::query("DELETE FROM vuln_assets WHERE asset_kind = 'snmp' AND asset_id = 10").execute(&app.pool).await.unwrap();
    assert_eq!(notices::raise(&app.ctx).await.unwrap(), 0);
    assert_eq!(claims(&app).await, 0);
    // the first-run summary is not repeated once the database is past it
    let summaries = of_type(&threats(&app).await, notices::SUMMARY_THREAT_TYPE).len();
    asset(&app, "agent", 11, "PC-ELEVEN").await;
    finding(&app, "agent", 11, "CVE-2099-1101", "HIGH", false, 7.0).await;
    assert_eq!(notices::raise(&app.ctx).await.unwrap(), 1);
    let list = threats(&app).await;
    assert_eq!(of_type(&list, notices::SUMMARY_THREAT_TYPE).len(), summaries);
    assert_eq!(list.last().unwrap().0, notices::THREAT_TYPE);
}

#[tokio::test]
async fn device_names_are_one_clean_line() {
    let app = app("vuln-notices-names").await;
    past_first_run(&app).await;
    asset(&app, "agent", 12, "evil\u{202e}PC\n<img src=x>\u{0007}").await;
    finding(&app, "agent", 12, "CVE-2099-1201", "CRITICAL", false, 9.5).await;
    assert_eq!(notices::raise(&app.ctx).await.unwrap(), 1);
    let (_, _, hostname, msg) = threats(&app).await.pop().unwrap();
    let name = msg["params"]["asset"].as_str().unwrap();
    for text in [name, hostname.as_str()] {
        assert!(!text.chars().any(|c| c.is_control() || c == '\u{202e}'), "{text:?}");
    }
    // HTML stays text here: every view escapes it
    assert_eq!(name, "evil PC <img src=x>");
}

#[tokio::test]
async fn status_says_whether_email_warnings_can_go_out() {
    let app = app("vuln-notices-status").await;
    let token = session_with_user(&app.pool, "vuln_admin", "admin").await;
    let status = |app: &TestApp, token: &str| {
        let request = Request::get("/api/vuln/status").header("cookie", format!("omnia_session={token}")).body(Body::empty()).unwrap();
        let router = app.from(LAN_CLIENT);
        async move { json_body(router.oneshot(request).await.unwrap()).await }
    };
    let body = status(&app, &token).await;
    assert_eq!(body["enabled"], false);
    assert_eq!(body["warnings"], json!({ "email_ready": false, "advice_mode": "immediate" }));

    let config = json!({ "enabled": true, "smtp_server": "smtp.mail.test", "recipient_emails": ["it@company.test"] });
    sqlx::query("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('email_alert_config', ?)").bind(config.to_string()).execute(&app.pool).await.unwrap();
    let body = status(&app, &token).await;
    assert_eq!(body["warnings"]["email_ready"], true, "{body}");
}
