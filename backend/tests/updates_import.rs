// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 19g part A: a new version imported by hand (`POST /api/updates/import`). Offline bundles
//! signed with a TEST key go through the route: a good one is staged and then installed by the
//! unchanged Install step; a bad signature, a changed package, an older version, another platform,
//! an extra entry, a `../` entry, an oversized body, a busy channel and a full disk are refused with
//! their fixed codes. The uploaded file is always removed.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use common::{TestApp, LAN_CLIENT};
use ed25519_dalek::{Signer, SigningKey};
use omnia_backend_rust::updates::apply;
use omnia_backend_rust::updates::check;
use omnia_backend_rust::updates::import::{self, bundle::write_tar};
use omnia_backend_rust::updates::manifest::{BINARY_NAME, PLATFORM, VERSION};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::Path;
use std::sync::OnceLock;
use tower::ServiceExt;

const NEW: &str = "99.0.0";
/// Tests share the process-wide update activity and test hooks: one at a time.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn key() -> SigningKey {
    SigningKey::from_bytes(&[11u8; 32])
}

fn sign(bytes: &[u8]) -> String {
    B64.encode(key().sign(bytes).to_bytes())
}

fn setup() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        std::env::set_var("OMNIA_TESTING", "1");
        std::env::set_var("OMNIA_SELF_UPDATE", "on");
        check::use_test_public_key(&B64.encode(key().verifying_key().to_bytes()));
    });
}

fn package(extra: &[(&str, &[u8])]) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    let mut entries: Vec<(&str, &[u8])> = vec![(BINARY_NAME, b"imported-binary"), ("frontend/index.html", b"<html>imported</html>")];
    entries.extend_from_slice(extra);
    for (name, data) in entries {
        zip.start_file(name, options).unwrap();
        zip.write_all(data).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

fn manifest(version: &str, platform: &str, zip: &[u8]) -> Vec<u8> {
    let notes = json!({"it": "Correzioni", "de": "Korrekturen", "en": "Fixes", "fr": "Corrections", "es": "Correcciones"});
    json!({"schema": 1, "version": version, "channel": "stable", "published_at": "2026-11-11T09:00:00Z", "security": false, "notes": notes,
           "assets": [{"platform": platform, "file": format!("omnia-{version}-{platform}.zip"), "sha256": hex::encode(Sha256::digest(zip)), "size": zip.len()}]})
    .to_string()
    .into_bytes()
}

/// An offline bundle: manifest for `version`/`platform` signed over `zip`, carrying `served` as the package.
fn bundle_with(version: &str, platform: &str, zip: &[u8], served: &[u8], extra: &[(&str, &[u8])]) -> Vec<u8> {
    let manifest = manifest(version, platform, zip);
    let signature = sign(&manifest);
    let package_name = format!("omnia-{version}-{platform}.zip");
    let mut entries: Vec<(&str, &[u8])> = vec![("omnia-manifest.json", &manifest), ("omnia-manifest.json.sig", signature.as_bytes()), (&package_name, served)];
    entries.extend_from_slice(extra);
    write_tar(&entries)
}

fn good_bundle() -> Vec<u8> {
    let zip = package(&[]);
    bundle_with(NEW, PLATFORM, &zip, &zip, &[])
}

async fn app(name: &str) -> TestApp {
    setup();
    apply::set_free_space_for_tests(None);
    apply::treat_as_packaged_for_tests(false);
    import::set_max_import_for_tests(None);
    TestApp::new(&format!("updates-import-{name}")).await
}

async fn send(app: &TestApp, role: &str, method: &str, uri: &str, body: Body, length: Option<u64>) -> (StatusCode, Value) {
    let token = common::session_with_user(&app.pool, &format!("user-{role}"), role).await;
    let mut request = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}")).header("content-type", "application/octet-stream");
    if let Some(length) = length {
        request = request.header("content-length", length.to_string());
    }
    let response = app.from(LAN_CLIENT).oneshot(request.body(body).unwrap()).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 4 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn upload(app: &TestApp, bytes: Vec<u8>) -> (StatusCode, Value) {
    send(app, "Administrator", "POST", "/api/updates/import", Body::from(bytes), None).await
}

async fn admin_json(app: &TestApp, method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
    send(app, "Administrator", method, uri, Body::from(body.to_string()), None).await
}

fn files_in(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir).map(|it| it.filter_map(|e| e.ok()?.file_name().into_string().ok()).collect()).unwrap_or_default()
}

/// The refusal shape and code, and nothing left behind.
fn assert_refused(app: &TestApp, answer: &(StatusCode, Value), status: StatusCode, code: &str) {
    assert_eq!(answer.0, status, "{code}: {}", answer.1);
    assert_eq!(answer.1, json!({"detail": code, "code": code, "error": code}));
    assert!(files_in(&app.root.join("data/updates/downloads")).is_empty(), "{code}: upload removed");
    assert!(!app.root.join(format!("data/updates/staging/{NEW}")).exists(), "{code}: nothing staged");
}

async fn last_history(app: &TestApp) -> Value {
    let (_, body) = admin_json(app, "GET", "/api/updates/history?kind=app&limit=1", Value::Null).await;
    body["items"][0].clone()
}

#[tokio::test]
async fn a_good_bundle_is_staged_then_installed_by_the_usual_step() {
    let _serial = SERIAL.lock().await;
    let app = app("good").await;
    let root = app.root.clone();
    std::fs::write(root.join(BINARY_NAME), b"old-binary").unwrap();

    let (status, body) = upload(&app, good_bundle()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!({"status": "ready", "version": NEW}));
    assert!(files_in(&root.join("data/updates/downloads")).is_empty(), "upload and package copy removed");
    assert!(apply::is_ready(&root, NEW));
    assert_eq!(std::fs::read(root.join(format!("data/updates/staging/{NEW}/frontend/index.html"))).unwrap(), b"<html>imported</html>");

    let (_, status_body) = admin_json(&app, "GET", "/api/updates/status", Value::Null).await;
    assert_eq!(status_body["state"], "ready");
    assert_eq!(status_body["latest"]["version"], NEW);
    let item = last_history(&app).await;
    assert_eq!((item["result"].as_str(), item["source"].as_str(), item["to_version"].as_str()), (Some("verified"), Some("import"), Some(NEW)));
    assert_eq!(item["from_version"], VERSION);

    // the existing Install step, unchanged
    apply::treat_as_packaged_for_tests(true);
    let (status, body) = admin_json(&app, "POST", "/api/updates/install", json!({"version": NEW})).await;
    apply::treat_as_packaged_for_tests(false);
    assert_eq!((status, body), (StatusCode::ACCEPTED, json!({"restarting": true})));
    for _ in 0..200 {
        if apply::activity() == apply::Activity::Idle {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(apply::take_restart_request());
    assert_eq!(std::fs::read(root.join(BINARY_NAME)).unwrap(), b"imported-binary");
    assert_eq!(std::fs::read(root.join(format!("data/updates/previous/{VERSION}/{BINARY_NAME}"))).unwrap(), b"old-binary");
}

#[tokio::test]
async fn bad_bundles_are_refused_with_fixed_codes() {
    let _serial = SERIAL.lock().await;
    let app = app("bad").await;
    let zip = package(&[]);

    // signed with another key
    let manifest_bytes = manifest(NEW, PLATFORM, &zip);
    let foreign = B64.encode(SigningKey::from_bytes(&[3u8; 32]).sign(&manifest_bytes).to_bytes());
    let package_name = format!("omnia-{NEW}-{PLATFORM}.zip");
    let tar = write_tar(&[("omnia-manifest.json", &manifest_bytes), ("omnia-manifest.json.sig", foreign.as_bytes()), (&package_name, &zip)]);
    assert_refused(&app, &upload(&app, tar).await, StatusCode::BAD_REQUEST, "bad_signature");
    let item = last_history(&app).await;
    assert_eq!((item["result"].as_str(), item["code"].as_str(), item["source"].as_str()), (Some("failed"), Some("bad_signature"), Some("import")));
    assert_eq!(item["to_version"], "", "nothing of an unverified manifest is recorded");

    // a signed manifest that is not valid JSON is still refused for its signature first
    let tar = write_tar(&[("omnia-manifest.json", b"{ broken"), ("omnia-manifest.json.sig", foreign.as_bytes()), (&package_name, &zip)]);
    assert_refused(&app, &upload(&app, tar).await, StatusCode::BAD_REQUEST, "bad_signature");

    // the package changed after signing (same size, other bytes; then another size)
    let mut changed = zip.clone();
    let last = changed.len() - 30;
    changed[last] ^= 0xff;
    assert_refused(&app, &upload(&app, bundle_with(NEW, PLATFORM, &zip, &changed, &[])).await, StatusCode::BAD_REQUEST, "bad_checksum");
    let longer = package(&[("frontend/extra.js", b"x")]);
    assert_refused(&app, &upload(&app, bundle_with(NEW, PLATFORM, &zip, &longer, &[])).await, StatusCode::BAD_REQUEST, "bad_checksum");

    // older than or the same as the running version
    for old in ["0.0.1", VERSION] {
        assert_refused(&app, &upload(&app, bundle_with(old, PLATFORM, &zip, &zip, &[])).await, StatusCode::CONFLICT, "not_newer");
    }
    assert_eq!(last_history(&app).await["code"], "not_newer");

    // a bundle for another platform
    let other = if PLATFORM == "windows-x86_64" { "linux-x86_64" } else { "windows-x86_64" };
    assert_refused(&app, &upload(&app, bundle_with(NEW, other, &zip, &zip, &[])).await, StatusCode::UNPROCESSABLE_ENTITY, "wrong_platform");

    // an extra entry, a ../ entry, not a tar at all, an empty body
    assert_refused(&app, &upload(&app, bundle_with(NEW, PLATFORM, &zip, &zip, &[("notes.txt", b"x")])).await, StatusCode::BAD_REQUEST, "bad_bundle");
    let manifest_bytes = manifest(NEW, PLATFORM, &zip);
    let signature = sign(&manifest_bytes);
    let tar = write_tar(&[("omnia-manifest.json", &manifest_bytes), ("omnia-manifest.json.sig", signature.as_bytes()), (&format!("../{package_name}"), &zip)]);
    assert_refused(&app, &upload(&app, tar).await, StatusCode::BAD_REQUEST, "bad_bundle");
    assert_refused(&app, &upload(&app, zip.clone()).await, StatusCode::BAD_REQUEST, "bad_bundle");
    assert_refused(&app, &upload(&app, Vec::new()).await, StatusCode::BAD_REQUEST, "bad_bundle");

    // a signed package with an entry outside the payload
    let slip = package(&[("../../escaped.txt", b"x")]);
    assert_refused(&app, &upload(&app, bundle_with(NEW, PLATFORM, &slip, &slip, &[])).await, StatusCode::BAD_REQUEST, "bad_bundle");
    assert!(!app.root.join("escaped.txt").exists() && !app.root.join("data/escaped.txt").exists());

    let (_, status_body) = admin_json(&app, "GET", "/api/updates/status", Value::Null).await;
    assert_eq!((status_body["state"].as_str(), status_body["latest"].is_null()), (Some("idle"), true));
}

#[tokio::test]
async fn size_disk_and_activity_are_checked_before_reading() {
    let _serial = SERIAL.lock().await;
    let app = app("limits").await;
    let good = good_bundle();

    // a body larger than the cap, streamed without a declared length, is cut and removed
    import::set_max_import_for_tests(Some(good.len() as u64 - 1));
    assert_refused(&app, &upload(&app, good.clone()).await, StatusCode::PAYLOAD_TOO_LARGE, "too_large");
    import::set_max_import_for_tests(None);
    // a declared length over the cap is refused before a byte is read
    let answer = send(&app, "Administrator", "POST", "/api/updates/import", Body::from(good.clone()), Some(import::MAX_IMPORT_BYTES + 1)).await;
    assert_refused(&app, &answer, StatusCode::PAYLOAD_TOO_LARGE, "too_large");

    apply::set_free_space_for_tests(Some(10));
    assert_refused(&app, &upload(&app, good.clone()).await, StatusCode::INSUFFICIENT_STORAGE, "disk_full");
    apply::set_free_space_for_tests(None);

    let busy = apply::try_begin(apply::Activity::Checking).unwrap();
    let rows_before = admin_json(&app, "GET", "/api/updates/history?kind=app", Value::Null).await.1["items"].as_array().unwrap().len();
    assert_refused(&app, &upload(&app, good.clone()).await, StatusCode::CONFLICT, "busy");
    drop(busy);
    let rows_after = admin_json(&app, "GET", "/api/updates/history?kind=app", Value::Null).await.1["items"].as_array().unwrap().len();
    assert_eq!(rows_before, rows_after, "a busy refusal is not a history row");

    // Admin only
    for role in ["Worker", "Viewer"] {
        let (status, _) = send(&app, role, "POST", "/api/updates/import", Body::from(good.clone()), None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{role}");
    }
    assert!(files_in(&app.root.join("data/updates/downloads")).is_empty());

    // and the good bundle still goes through afterwards
    assert_eq!(upload(&app, good).await.0, StatusCode::OK);
}
