// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 19g part B: malware rules and vulnerability lists imported by hand (a server without
//! internet). Through the routes, as an Admin: the signed rules tar (good, bad signature, older,
//! extra / `../` entries, not compiling, too large, the release tool's own tar) and each official
//! list with a small fixture (good, wrong format, too large, NVD `.meta` checked), the feed status
//! after an import. Every uploaded file is gone afterwards. TEST keys only, nothing downloaded.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use common::{json_body, session_with_user, TestApp, LAN_CLIENT};
use ed25519_dalek::{Signer, SigningKey};
use omnia_backend_rust::updates::rules_bundle::{self, format, tar};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::Path;
use std::sync::OnceLock;
use tower::ServiceExt;

/// One rules install per process at a time (the import answers `busy` otherwise).
static RULES_SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn key() -> SigningKey {
    SigningKey::from_bytes(&[23u8; 32])
}

fn sign(message: &[u8]) -> String {
    STANDARD.encode(key().sign(message).to_bytes())
}

fn setup() {
    static DONE: OnceLock<()> = OnceLock::new();
    DONE.get_or_init(|| {
        std::env::set_var("OMNIA_TESTING", "1");
        rules_bundle::use_test_public_key(&STANDARD.encode(key().verifying_key().to_bytes()));
    });
}

async fn admin(app: &TestApp) -> String {
    session_with_user(&app.pool, "admin", "Administrator").await
}

async fn post(app: &TestApp, token: &str, uri: &str, body: Body, declared: Option<u64>) -> (StatusCode, Value) {
    let mut request = Request::post(uri).header("cookie", format!("omnia_session={token}")).header("content-type", "application/octet-stream");
    if let Some(n) = declared {
        request = request.header("content-length", n.to_string());
    }
    let response = app.from(LAN_CLIENT).oneshot(request.body(body).unwrap()).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn refusal(code: &str) -> Value {
    json!({ "detail": code, "code": code, "error": code })
}

/// The file names left in a folder (sorted).
fn names(dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(dir).map(|l| l.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
    out.sort();
    out
}

// ---- malware rules -------------------------------------------------------------------------------

fn marker(which: &str) -> String {
    ["OMNIA", "IMPORT", "TEST", which].join("-")
}

fn bundle(version: &str, rule_text: &str) -> Vec<u8> {
    format::encode(version, &[("ATTRIBUTION.md".into(), b"# test".to_vec()), ("omnia/import.yar".into(), rule_text.as_bytes().to_vec())]).unwrap()
}

fn good_bundle(version: &str) -> Vec<u8> {
    bundle(version, &format!("rule Omnia_Import_Test {{ strings: $m = \"{}\" condition: $m }}\n", marker(version)))
}

fn rules_tar(version: &str, bytes: &[u8], signature: &str) -> Vec<u8> {
    let name = format!("omnia-rules-{version}.bundle");
    tar::build(&[(&name, bytes), (&format!("{name}.sig"), signature.as_bytes())])
}

fn rules_left(app: &TestApp) -> Vec<String> {
    names(&app.root.join("data/rules"))
}

#[tokio::test]
async fn rules_are_imported_from_the_signed_tar_with_the_checks_of_a_download() {
    setup();
    let _serial = RULES_SERIAL.lock().await;
    let app = TestApp::new("offline-rules").await;
    let token = admin(&app).await;
    let uri = "/api/updates/rules/import";
    let installed_pair = vec!["current.bundle".to_string(), "current.bundle.sig".to_string()];

    // good
    let first = good_bundle("2026.11");
    let (status, body) = post(&app, &token, uri, Body::from(rules_tar("2026.11", &first, &sign(&first))), None).await;
    assert_eq!((status, body), (StatusCode::OK, json!({ "status": "installed", "version": "2026.11" })));
    assert_eq!(std::fs::read(rules_bundle::current_path(&app.root)).unwrap(), first);
    assert_eq!(rules_left(&app), installed_pair, "the upload and the unpacked bundle are gone");
    assert_eq!(rules_bundle::rules_status(&app.ctx).await["version"], "2026.11");
    let engine = omnia_backend_rust::malware_engine::engine(&app.ctx);
    let hits = engine.session(|s| s.scan_bytes(marker("2026.11").as_bytes(), "probe.bin"));
    assert!(hits.iter().any(|f| f["rule"] == "yara:Omnia_Import_Test"), "{hits:?}");

    // signed by another key; one byte changed after signing
    let next = good_bundle("2026.12");
    let foreign = STANDARD.encode(SigningKey::from_bytes(&[5u8; 32]).sign(&next).to_bytes());
    assert_eq!(post(&app, &token, uri, Body::from(rules_tar("2026.12", &next, &foreign)), None).await, (StatusCode::UNPROCESSABLE_ENTITY, refusal("bad_signature")));
    let mut changed = next.clone();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    assert_eq!(post(&app, &token, uri, Body::from(rules_tar("2026.12", &changed, &sign(&next))), None).await, (StatusCode::UNPROCESSABLE_ENTITY, refusal("bad_signature")));

    // older and the same version: never installed
    let older = good_bundle("2026.10");
    assert_eq!(post(&app, &token, uri, Body::from(rules_tar("2026.10", &older, &sign(&older))), None).await, (StatusCode::CONFLICT, refusal("not_newer")));
    assert_eq!(post(&app, &token, uri, Body::from(rules_tar("2026.11", &first, &sign(&first))), None).await, (StatusCode::CONFLICT, refusal("not_newer")));

    // the file name says another version than the signed header
    assert_eq!(post(&app, &token, uri, Body::from(rules_tar("2027.01", &next, &sign(&next))), None).await, (StatusCode::UNPROCESSABLE_ENTITY, refusal("bad_bundle")));

    // not the two expected entries
    let sig = sign(&next);
    let name = "omnia-rules-2026.12.bundle";
    let extra = tar::build(&[(name, &next), (&format!("{name}.sig"), sig.as_bytes()), ("README.txt", b"hello")]);
    let missing = tar::build(&[(name, &next)]);
    let renamed = tar::build(&[("rules.bundle", &next), ("rules.bundle.sig", sig.as_bytes())]);
    let mut traversal = tar::header("../omnia-rules-2026.12.bundle", next.len() as u64, b'0').to_vec();
    traversal.extend_from_slice(&next);
    traversal.resize(traversal.len().div_ceil(512) * 512 + 10_240, 0);
    let mut link = tar::header(name, 0, b'2').to_vec();
    link.resize(10_240, 0);
    for (what, body) in [("extra", extra), ("missing", missing), ("renamed", renamed), ("traversal", traversal), ("link", link), ("not a tar", b"PK\x03\x04 a zip".to_vec())] {
        assert_eq!(post(&app, &token, uri, Body::from(body), None).await, (StatusCode::UNPROCESSABLE_ENTITY, refusal("bad_bundle")), "{what}");
    }

    // signed and well formed, but no rule compiles: refused before the switch
    let broken = bundle("2026.12", "rule { nonsense");
    assert_eq!(post(&app, &token, uri, Body::from(rules_tar("2026.12", &broken, &sign(&broken))), None).await, (StatusCode::UNPROCESSABLE_ENTITY, refusal("bad_bundle")));

    // too large: refused on the declared size, and while streaming
    let cap = rules_bundle::import::MAX_UPLOAD_BYTES;
    assert_eq!(post(&app, &token, uri, Body::from("x"), Some(cap + 1)).await, (StatusCode::PAYLOAD_TOO_LARGE, refusal("too_large")));
    assert_eq!(post(&app, &token, uri, Body::empty(), None).await, (StatusCode::UNPROCESSABLE_ENTITY, refusal("upload_failed")));

    // nothing changed, nothing left behind
    assert_eq!(std::fs::read(rules_bundle::current_path(&app.root)).unwrap(), first);
    assert_eq!(rules_left(&app), installed_pair);

    // the newer one goes in, the old one is kept as previous
    let (status, body) = post(&app, &token, uri, Body::from(rules_tar("2026.12", &next, &sig)), None).await;
    assert_eq!((status, body["version"].as_str()), (StatusCode::OK, Some("2026.12")));
    assert_eq!(rules_left(&app), vec!["current.bundle", "current.bundle.sig", "previous.bundle", "previous.bundle.sig"]);

    // history: the imports with their source; refusals before the signature check are not rows
    let rows: Vec<(String, String, String, String, String)> =
        sqlx::query_as("SELECT from_version, to_version, result, code, detail_json FROM update_history WHERE kind = 'rules' ORDER BY id").fetch_all(&app.pool).await.unwrap();
    let summary: Vec<(String, String, String, String)> = rows.iter().map(|(f, t, r, c, _)| (f.clone(), t.clone(), r.clone(), c.clone())).collect();
    let row = |f: &str, t: &str, r: &str, c: &str| (f.to_string(), t.to_string(), r.to_string(), c.to_string());
    assert_eq!(
        summary,
        vec![
            row("", "2026.11", "ok", ""),
            row("2026.11", "2026.12", "failed", "bad_signature"),
            row("2026.11", "2026.12", "failed", "bad_bundle"),
            row("2026.11", "2026.12", "ok", ""),
        ]
    );
    assert!(rows.iter().all(|(.., detail)| serde_json::from_str::<Value>(detail).unwrap()["source"] == "import"));
}

#[tokio::test]
async fn only_an_admin_may_import() {
    setup();
    let app = TestApp::new("offline-roles").await;
    let viewer = session_with_user(&app.pool, "eye", "Viewer").await;
    let operator = session_with_user(&app.pool, "op", "Operator").await;
    for token in [viewer, operator] {
        for uri in ["/api/updates/rules/import", "/api/vuln/import/kev", "/api/vuln/import/nvd_modified/meta"] {
            let (status, _) = post(&app, &token, uri, Body::from("x"), None).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{uri}");
        }
    }
    assert!(!app.root.join("data/rules").exists() && !app.root.join("data/vuln").exists());
}

#[tokio::test]
async fn the_release_tool_tar_is_imported() {
    setup();
    let python = ["python3", "python"].into_iter().find(|p| std::process::Command::new(p).arg("--version").output().is_ok_and(|o| o.status.success()));
    let Some(python) = python else {
        eprintln!("no Python interpreter: the release tool tar is not checked");
        return;
    };
    let _serial = RULES_SERIAL.lock().await;
    let app = TestApp::new("offline-rules-tool").await;
    let token = admin(&app).await;
    let work = app.root.join("work");
    std::fs::create_dir_all(&work).unwrap();
    let bytes = good_bundle("2027.02");
    let bundle_path = work.join("omnia-rules-2027.02.bundle");
    std::fs::write(&bundle_path, &bytes).unwrap();
    std::fs::write(work.join("omnia-rules-2027.02.bundle.sig"), sign(&bytes)).unwrap();
    let out = work.join("omnia-rules-2027.02.tar");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/release/make_offline_tar.py");
    let run = std::process::Command::new(python)
        .arg("-I")
        .arg(&script)
        .arg("--out")
        .arg(&out)
        .arg(&bundle_path)
        .arg(work.join("omnia-rules-2027.02.bundle.sig"))
        .output()
        .unwrap();
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
    let tar_bytes = std::fs::read(&out).unwrap();
    let (status, body) = post(&app, &token, "/api/updates/rules/import", Body::from(tar_bytes), None).await;
    assert_eq!((status, body), (StatusCode::OK, json!({ "status": "installed", "version": "2027.02" })));
}

// ---- vulnerability lists -------------------------------------------------------------------------

fn gz(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn nvd_json() -> Vec<u8> {
    let item = |id: &str| {
        json!({ "cve": { "id": id, "published": "2024-03-01T00:00:00.000", "vulnStatus": "Analyzed",
            "descriptions": [{ "lang": "en", "value": "Test vulnerability" }],
            "metrics": { "cvssMetricV31": [{ "cvssData": { "baseScore": 9.8, "baseSeverity": "CRITICAL" } }] },
            "configurations": [{ "nodes": [{ "operator": "OR", "cpeMatch": [{ "vulnerable": true, "criteria": "cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*", "versionEndExcluding": "119.0" }] }] }] } })
    };
    json!({ "format": "NVD_CVE", "version": "2.0", "vulnerabilities": [item("CVE-2024-1001"), item("CVE-2024-1002")], "timestamp": "2024-03-02T00:00:00.000" }).to_string().into_bytes()
}

fn kev_json() -> Vec<u8> {
    json!({ "title": "CISA Catalog of Known Exploited Vulnerabilities", "count": 1,
            "vulnerabilities": [{ "cveID": "CVE-2024-1001", "vendorProject": "Mozilla", "product": "Firefox", "vulnerabilityName": "test",
                                  "dateAdded": "2024-03-05", "dueDate": "2024-03-26", "knownRansomwareCampaignUse": "Unknown" }] })
    .to_string()
    .into_bytes()
}

fn osv_zip() -> Vec<u8> {
    let record = json!({ "id": "ALSA-2024:0201", "summary": "httpd update", "published": "2024-03-03T00:00:00Z", "upstream": ["CVE-2024-1003"],
        "affected": [{ "package": { "ecosystem": "AlmaLinux:8", "name": "httpd" },
                       "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": "2.4.37-60.el8" }] }] }] });
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    zip.start_file("ALSA-2024:0201.json", zip::write::SimpleFileOptions::default()).unwrap();
    zip.write_all(record.to_string().as_bytes()).unwrap();
    zip.finish().unwrap().into_inner()
}

fn meta(sha256: &str, size: usize, gz_size: usize) -> String {
    format!("lastModifiedDate:2024-03-02T03:00:01-05:00\r\nsize:{size}\r\nzipSize:1\r\ngzSize:{gz_size}\r\nsha256:{}\r\n", sha256.to_ascii_uppercase())
}

async fn wait_idle() {
    for _ in 0..500 {
        if !omnia_backend_rust::vuln::is_running() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("the matching run did not finish");
}

async fn status(app: &TestApp, token: &str) -> Value {
    let request = Request::get("/api/vuln/status").header("cookie", format!("omnia_session={token}")).body(Body::empty()).unwrap();
    json_body(app.from(LAN_CLIENT).oneshot(request).await.unwrap()).await
}

fn source<'a>(status: &'a Value, id: &str) -> &'a Value {
    status["sources"].as_array().unwrap().iter().find(|s| s["id"] == id).unwrap_or_else(|| panic!("{id} not in {status}"))
}

async fn count(app: &TestApp, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(&app.pool).await.unwrap()
}

#[tokio::test]
async fn official_lists_are_imported_by_hand_with_their_caps() {
    setup();
    let app = TestApp::new("offline-vuln").await;
    let token = admin(&app).await;
    let vuln_dir = app.root.join("data/vuln");

    // the status names every feed with its official address
    let before = status(&app, &token).await;
    let feeds: Vec<(&str, &str)> = before["manual_import"].as_array().unwrap().iter().map(|f| (f["feed"].as_str().unwrap(), f["url"].as_str().unwrap())).collect();
    assert_eq!(
        feeds,
        vec![
            ("kev", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"),
            ("nvd_year", "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.gz"),
            ("nvd_modified", "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz"),
            ("osv_almalinux", "https://storage.googleapis.com/osv-vulnerabilities/AlmaLinux/all.zip"),
            ("osv_rocky", "https://storage.googleapis.com/osv-vulnerabilities/Rocky%20Linux/all.zip"),
            ("osv_alpine", "https://storage.googleapis.com/osv-vulnerabilities/Alpine/all.zip"),
        ]
    );
    assert_eq!(before["manual_import"][1]["meta_url"], "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.meta");
    assert!(before["manual_import"][1]["years"].as_array().unwrap().contains(&json!(2024)));
    assert_eq!(before["manual_import"][0]["max_bytes"], 8 << 20);
    assert_eq!(source(&before, "kev")["manual_import_at"], Value::Null);

    // KEV: good, then wrong formats; a refusal keeps the imported list
    let (code, body) = post(&app, &token, "/api/vuln/import/kev", Body::from(kev_json()), None).await;
    assert_eq!((code, body), (StatusCode::OK, json!({ "status": "imported", "feed": "kev", "source": "kev", "records": 1, "verified": false })));
    wait_idle().await;
    for wrong in [b"<html>Access denied</html>".to_vec(), br#"{"title":"no list here"}"#.to_vec(), br#"{"vulnerabilities":[]}"#.to_vec(), gz(&kev_json())] {
        assert_eq!(post(&app, &token, "/api/vuln/import/kev", Body::from(wrong), None).await, (StatusCode::UNPROCESSABLE_ENTITY, refusal("bad_format")));
    }
    assert_eq!(count(&app, "SELECT COUNT(*) FROM vuln_kev").await, 1);
    // too large: declared, and streamed past the cap (8 MiB)
    let kev_cap = 8u64 << 20;
    assert_eq!(post(&app, &token, "/api/vuln/import/kev", Body::from("x"), Some(kev_cap + 1)).await, (StatusCode::PAYLOAD_TOO_LARGE, refusal("too_large")));
    assert_eq!(post(&app, &token, "/api/vuln/import/kev", Body::from(vec![b' '; kev_cap as usize + 1]), None).await, (StatusCode::PAYLOAD_TOO_LARGE, refusal("too_large")));

    // feed names and years
    assert_eq!(post(&app, &token, "/api/vuln/import/cisa_ics", Body::from("x"), None).await, (StatusCode::NOT_FOUND, refusal("unknown_feed")));
    assert_eq!(post(&app, &token, "/api/vuln/import/nvd_2024", Body::from("x"), None).await, (StatusCode::NOT_FOUND, refusal("unknown_feed")));
    for uri in ["/api/vuln/import/nvd_year?year=20x4", "/api/vuln/import/nvd_year?x=1", "/api/vuln/import/kev?year=2024", "/api/vuln/import/kev?x=1"] {
        assert_eq!(post(&app, &token, uri, Body::from("x"), None).await, (StatusCode::BAD_REQUEST, refusal("bad_year")), "{uri}");
    }

    // NVD year without .meta: the year is read from the file; imported, not verified
    let plain = nvd_json();
    let packed = gz(&plain);
    let (code, body) = post(&app, &token, "/api/vuln/import/nvd_year", Body::from(packed.clone()), None).await;
    assert_eq!((code, body), (StatusCode::OK, json!({ "status": "imported", "feed": "nvd_year", "source": "nvd_2024", "records": 2, "verified": false })));
    wait_idle().await;
    assert_eq!(post(&app, &token, "/api/vuln/import/nvd_year", Body::from(plain.clone()), None).await, (StatusCode::UNPROCESSABLE_ENTITY, refusal("bad_format")), "not gzip");
    assert_eq!(post(&app, &token, "/api/vuln/import/nvd_year", Body::from(gz(br#"{"vulnerabilities":[]}"#)), None).await, (StatusCode::UNPROCESSABLE_ENTITY, refusal("bad_format")), "no CVE");
    // the year named by the page must be the file's; a year outside the profile is refused
    assert_eq!(post(&app, &token, "/api/vuln/import/nvd_year?year=2023", Body::from(packed.clone()), None).await, (StatusCode::UNPROCESSABLE_ENTITY, refusal("wrong_year")));
    let old_year = gz(&String::from_utf8(plain.clone()).unwrap().replace("CVE-2024-", "CVE-1999-").into_bytes());
    assert_eq!(post(&app, &token, "/api/vuln/import/nvd_year", Body::from(old_year), None).await, (StatusCode::UNPROCESSABLE_ENTITY, refusal("bad_year")));

    // with the official .meta (SHA-256 of the unpacked JSON): verified, and used once
    let meta_uri = "/api/vuln/import/nvd_modified/meta";
    let good_meta = meta(&hex::encode(Sha256::digest(&plain)), plain.len(), packed.len());
    assert_eq!(post(&app, &token, meta_uri, Body::from(good_meta.clone()), None).await, (StatusCode::OK, json!({ "status": "stored" })));
    assert!(vuln_dir.join("nvd_modified.meta").is_file());
    let (code, body) = post(&app, &token, "/api/vuln/import/nvd_modified", Body::from(packed.clone()), None).await;
    assert_eq!((code, body["verified"].as_bool(), body["records"].as_u64()), (StatusCode::OK, Some(true), Some(2)));
    wait_idle().await;
    assert!(!vuln_dir.join("nvd_modified.meta").exists(), "a .meta is used once");
    // ...or of the .json.gz itself
    let gz_meta = meta(&hex::encode(Sha256::digest(&packed)), 0, packed.len()).replace("size:0\r\n", "");
    assert_eq!(post(&app, &token, "/api/vuln/import/nvd_year/meta", Body::from(gz_meta), None).await.0, StatusCode::OK);
    let (code, body) = post(&app, &token, "/api/vuln/import/nvd_year?year=2024", Body::from(packed.clone()), None).await;
    assert_eq!((code, body["verified"].as_bool(), body["source"].as_str()), (StatusCode::OK, Some(true), Some("nvd_2024")));
    wait_idle().await;
    // a .meta that does not match refuses the file
    let other_meta = meta(&hex::encode(Sha256::digest(b"another file")), plain.len(), packed.len());
    assert_eq!(post(&app, &token, meta_uri, Body::from(other_meta), None).await.0, StatusCode::OK);
    assert_eq!(post(&app, &token, "/api/vuln/import/nvd_modified", Body::from(packed.clone()), None).await, (StatusCode::UNPROCESSABLE_ENTITY, refusal("bad_checksum")));
    // .meta refusals: other feeds, not a .meta, over 4 KiB
    assert_eq!(post(&app, &token, "/api/vuln/import/kev/meta", Body::from(good_meta.clone()), None).await, (StatusCode::NOT_FOUND, refusal("unknown_feed")));
    assert_eq!(post(&app, &token, meta_uri, Body::from("<html>not found</html>"), None).await, (StatusCode::UNPROCESSABLE_ENTITY, refusal("bad_meta")));
    assert_eq!(post(&app, &token, meta_uri, Body::from(format!("{good_meta}{}", " ".repeat(5000))), None).await, (StatusCode::PAYLOAD_TOO_LARGE, refusal("too_large")));

    // OSV: good, wrong format
    let (code, body) = post(&app, &token, "/api/vuln/import/osv_almalinux", Body::from(osv_zip()), None).await;
    assert_eq!((code, body["records"].as_u64()), (StatusCode::OK, Some(1)));
    wait_idle().await;
    assert_eq!(post(&app, &token, "/api/vuln/import/osv_rocky", Body::from(packed.clone()), None).await, (StatusCode::UNPROCESSABLE_ENTITY, refusal("bad_format")));

    // one import or download at a time
    let running = omnia_backend_rust::vuln::try_start().unwrap();
    assert_eq!(post(&app, &token, "/api/vuln/import/kev", Body::from(kev_json()), None).await, (StatusCode::CONFLICT, refusal("busy")));
    drop(running);

    // the status says what was imported by hand, and when
    let after = status(&app, &token).await;
    for id in ["kev", "nvd_2024", "nvd_modified", "osv_almalinux"] {
        let row = source(&after, id);
        assert!(row["manual_import_at"].as_f64().is_some_and(|at| at > 0.0), "{row}");
        assert_eq!(row["updated_at"], row["manual_import_at"], "{row}");
        assert_eq!(row["error"], Value::Null, "{row}");
    }
    assert_eq!(source(&after, "nvd_2023")["manual_import_at"], Value::Null);
    assert_eq!(source(&after, "nvd_2024")["entries"], 2);
    assert_eq!(count(&app, "SELECT COUNT(*) FROM vuln_cves WHERE id IN ('CVE-2024-1001', 'CVE-2024-1002', 'ALSA-2024:0201')").await, 3);
    // a later download replaces the mark
    omnia_backend_rust::vuln::store::record_attempt(&app.pool, "kev", &Ok((1, false))).await.unwrap();
    assert_eq!(source(&status(&app, &token).await, "kev")["manual_import_at"], Value::Null);

    // no upload file is ever left behind
    assert!(names(&vuln_dir).iter().all(|n| !n.ends_with(".upload")), "{:?}", names(&vuln_dir));
}
