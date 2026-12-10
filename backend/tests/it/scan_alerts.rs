// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Malware scan findings become threats: a directory scan through the API records one threat per
//! type in `Network_Threats` (list, realtime alert, e-mail), benign files record nothing, hostile
//! file names are stored cleaned, at most 20 findings are listed, and a finding never merges into
//! another kind of threat of the same host.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::scan_alerts;
use omnia_backend_rust::sessions;
use omnia_backend_rust::threats::NewThreat;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use tower::ServiceExt;

/// Content that matches the WEBSHELL_BACKDOOR content rule (HIGH).
const WEBSHELL: &str = "<?php eval(base64_decode($_POST['x'])); ?>";

async fn app(name: &str) -> (TestApp, String) {
    let app = TestApp::new(name).await;
    sqlx::query("DROP TABLE Asset_Hardware").execute(&app.pool).await.unwrap();
    omnia_backend_rust::schema::init_db(&app.pool).await.unwrap();
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    (app, admin)
}

fn fixture_dir(app: &TestApp, name: &str, files: &[(&str, &str)]) -> PathBuf {
    let dir = app.root.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    for (file, content) in files {
        std::fs::write(dir.join(file), content).unwrap();
    }
    dir
}

async fn scan(app: &TestApp, token: &str, dir: &Path) -> Value {
    let body = json!({ "target_type": "directory", "target_path": dir.to_string_lossy(), "lang": "en" });
    let request = Request::post("/api/security/scan-directory")
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await
}

async fn rows(app: &TestApp) -> Vec<(i64, String, String, String, String, String)> {
    sqlx::query_as("SELECT id, threat_type, severity, status, source_ip, details FROM Network_Threats ORDER BY id").fetch_all(&app.pool).await.unwrap()
}

#[tokio::test]
async fn a_matching_file_becomes_a_threat_row() {
    let (app, admin) = app("scan-alerts-match").await;
    let dir = fixture_dir(&app, "infected", &[("payload.php", WEBSHELL), ("notes.md", "meeting at ten")]);
    let answer = scan(&app, &admin, &dir).await;
    assert_eq!(answer["threats_count"], 1, "{answer}");
    assert_eq!(answer["threat_alerts"]["recorded"], 1);
    assert_eq!(answer["threat_alerts"]["new"], 1);
    assert_eq!(answer["threat_alerts"]["threats"][0]["threat_type"], "MALWARE_FILE_DETECTED");

    let found = rows(&app).await;
    assert_eq!(found.len(), 1);
    let (id, kind, severity, status, ip, details) = &found[0];
    assert_eq!((kind.as_str(), severity.as_str(), status.as_str()), ("MALWARE_FILE_DETECTED", "HIGH", "active"));
    assert_eq!(answer["threat_alerts"]["threats"][0]["id"], *id);
    // this server is the source, although the safe-list never lets it be an attacker
    assert_eq!(*ip, scan_alerts::local_source(&app.ctx).await.ip);
    assert!(details.starts_with("Omnia malware scan: 1 finding(s); rules: WEBSHELL_BACKDOOR | WEBSHELL_BACKDOOR: "), "{details}");
    assert!(details.contains("payload.php (sha256 ") && details.len() > 64);

    // the same scan again updates the same row, no new alert
    let again = scan(&app, &admin, &dir).await;
    assert_eq!((again["threat_alerts"]["recorded"].clone(), again["threat_alerts"]["new"].clone()), (json!(1), json!(0)));
    assert_eq!(rows(&app).await.len(), 1);
}

#[tokio::test]
async fn ransom_notes_and_names_are_ransomware_threats() {
    let (app, admin) = app("scan-alerts-ransom").await;
    let dir = fixture_dir(&app, "ransom", &[("README_conti.txt", "hello"), ("note.txt", "YOUR FILES HAVE BEEN ENCRYPTED. Send 2 bitcoin")]);
    let answer = scan(&app, &admin, &dir).await;
    assert_eq!(answer["threats_count"], 2, "{answer}");
    let found = rows(&app).await;
    assert_eq!(found.len(), 1, "both findings are one ransomware threat");
    assert_eq!((found[0].1.as_str(), found[0].2.as_str()), ("RANSOMWARE_PAYLOAD_DETECTED", "CRITICAL"));
    assert!(found[0].5.contains("2 finding(s); rules: RANSOMWARE_BEHAVIOR_OR_NOTE, RANSOMWARE_SIGNATURE"), "{}", found[0].5);
}

#[tokio::test]
async fn a_benign_folder_records_nothing() {
    let (app, admin) = app("scan-alerts-benign").await;
    let files = [
        ("contingency.xlsx", "q3 numbers"),
        ("archive.zip", "PK"),
        ("silverlight.dll", "MZ"),
        ("plan.txt", "please continue the archive job tomorrow"),
        ("conti_2024.xlsx", "saldo dei conti correnti"),
        ("piano_conti.pdf", "piano dei conti"),
        ("hive_api_docs.md", "Hive API"),
        ("sliver_ring.jpg", "JFIF"),
    ];
    let dir = fixture_dir(&app, "benign", &files);
    let answer = scan(&app, &admin, &dir).await;
    assert_eq!(answer["threats_count"], 0, "{answer}");
    assert_eq!(answer["threat_alerts"], json!({ "recorded": 0, "new": 0, "alert_sent": false, "threats": [] }));
    assert!(rows(&app).await.is_empty());
}

#[tokio::test]
async fn hostile_file_names_are_stored_cleaned() {
    let (app, admin) = app("scan-alerts-hostile").await;
    let hostile = format!("<img src=x onerror=alert(1)>\u{1b}[31m\u{7}\u{202e}{}.php", "a".repeat(300));
    let dir = fixture_dir(&app, "hostile", &[(&hostile[..200], WEBSHELL)]);
    scan(&app, &admin, &dir).await;
    let found = rows(&app).await;
    assert_eq!(found.len(), 1);
    let details = &found[0].5;
    assert!(!details.chars().any(|c| c.is_control() || c == '\u{202e}'), "{details:?}");
    // stored as text (every view escapes it), path cut to 200 characters
    assert!(details.contains("<img src=x onerror=alert(1)>[31m"));
    let path = details.split("WEBSHELL_BACKDOOR: ").nth(1).unwrap().split(" (sha256").next().unwrap();
    assert!(path.chars().count() <= 200, "{}", path.chars().count());
}

#[tokio::test]
async fn at_most_twenty_findings_are_listed() {
    let (app, admin) = app("scan-alerts-cap").await;
    let names: Vec<String> = (0..25).map(|i| format!("shell{i:02}.php")).collect();
    let files: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), WEBSHELL)).collect();
    let dir = fixture_dir(&app, "many", &files);
    let answer = scan(&app, &admin, &dir).await;
    assert_eq!(answer["threats_count"], 25);
    let found = rows(&app).await;
    assert_eq!(found.len(), 1);
    let details = &found[0].5;
    assert!(details.starts_with("Omnia malware scan: 25 finding(s);"));
    assert_eq!(details.matches(" | WEBSHELL_BACKDOOR: ").count(), 20);
    assert!(details.ends_with(" | 5 more not listed"));
}

#[tokio::test]
async fn a_finding_never_merges_into_another_threat_of_the_host() {
    let (app, admin) = app("scan-alerts-merge").await;
    let ip = scan_alerts::local_source(&app.ctx).await.ip;
    // an unrelated active threat of this host (inserted directly: the safe-list would drop it)
    sqlx::query("INSERT INTO Network_Threats (threat_type, source_ip, severity, details, status) VALUES ('AGGRESSIVE_PORT_SCAN', ?, 'HIGH', 'port scan', 'active')")
        .bind(&ip)
        .execute(&app.pool)
        .await
        .unwrap();
    let dir = fixture_dir(&app, "merge", &[("payload.php", WEBSHELL)]);
    scan(&app, &admin, &dir).await;
    let found = rows(&app).await;
    assert_eq!(found.len(), 2);
    assert_eq!((found[0].1.as_str(), found[0].5.as_str()), ("AGGRESSIVE_PORT_SCAN", "port scan"));
    assert_eq!(found[1].1, "MALWARE_FILE_DETECTED");

    // an ordinary threat keeps the safe-list: this server is never recorded as an attacker
    let record = app
        .ctx
        .threats
        .record_threat(NewThreat { threat_type: "BRUTE_FORCE_ATTACK".into(), source_ip: ip, severity: "HIGH".into(), broadcast: Some(false), ..Default::default() })
        .await
        .unwrap();
    assert_eq!(record.status, "whitelisted");
}
