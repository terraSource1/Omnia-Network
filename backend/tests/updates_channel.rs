// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 19 part A: the update channel against a loopback mock of GitHub (releases list, signed
//! manifest, package behind a redirect to the download host), signed with a TEST key. Covers the
//! signature checked before the manifest is read, manifest/tag mismatch, channel selection, the
//! package checks (checksum, zip slip, oversize, disk full), the install (state file, files moved,
//! backup made), the health mark, the shell guard's rollback, and the Admin-only routes with their
//! exact shapes. Real GitHub is never called.

mod common;

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, Uri};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use common::{TestApp, LAN_CLIENT};
use ed25519_dalek::{Signer, SigningKey};
use omnia_backend_rust::updates::apply::{self, state};
use omnia_backend_rust::updates::http::TEST_HOST_HEADER;
use omnia_backend_rust::updates::manifest::{BINARY_NAME, PLATFORM, VERSION};
use omnia_backend_rust::updates::{check, db};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use tower::ServiceExt;

const NEW: &str = "99.0.0";
const BETA: &str = "99.1.0-beta.1";
const LIST_PATH: &str = "/repos/terraSource1/Omnia-Network/releases";

/// (real host, path) → (status, body, Location header).
type Answers = HashMap<(String, String), (u16, Vec<u8>, Option<String>)>;
static ANSWERS: Mutex<Option<Answers>> = Mutex::new(None);
/// Tests share the process-wide update activity, test hooks and mock answers: one at a time.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn key() -> SigningKey {
    SigningKey::from_bytes(&[9u8; 32])
}

fn sign(bytes: &[u8]) -> String {
    B64.encode(key().sign(bytes).to_bytes())
}

async fn mock(uri: Uri, headers: HeaderMap) -> axum::response::Response {
    let host = headers.get(TEST_HOST_HEADER).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    let answer = ANSWERS.lock().unwrap().as_ref().and_then(|a| a.get(&(host, uri.path().to_string())).cloned());
    let Some((status, body, location)) = answer else {
        return axum::response::Response::builder().status(404).body(Body::from("{}")).unwrap();
    };
    let mut response = axum::response::Response::builder().status(status);
    if let Some(location) = location {
        response = response.header("location", location);
    }
    response.body(Body::from(body)).unwrap()
}

fn base() -> &'static str {
    static BASE: OnceLock<String> = OnceLock::new();
    BASE.get_or_init(|| {
        std::env::set_var("OMNIA_TESTING", "1");
        std::env::set_var("OMNIA_SELF_UPDATE", "on");
        std::env::remove_var("OMNIA_UPDATE_REPO");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                tx.send(format!("http://{}", listener.local_addr().unwrap())).unwrap();
                axum::serve(listener, axum::Router::new().fallback(mock)).await.unwrap();
            });
        });
        let base = rx.recv().unwrap();
        check::use_loopback_mock(&base);
        check::use_test_public_key(&B64.encode(key().verifying_key().to_bytes()));
        base
    })
}

// ---- release fixtures -------------------------------------------------------------------------

fn package(extra: &[(&str, &[u8])]) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    let mut entries: Vec<(&str, &[u8])> = vec![
        (BINARY_NAME, b"new-binary"),
        ("frontend/index.html", b"<html>new</html>"),
        ("backend/rules/yara/omnia/a.yar", b"rule a { condition: false }"),
        ("backend/tools/omnia_server_agent.py", b"# new agent"),
        ("backend/deploy/config/guardrails", b"new guardrails"),
    ];
    entries.extend_from_slice(extra);
    for (name, data) in entries {
        zip.start_file(name, options).unwrap();
        zip.write_all(data).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

fn notes() -> Value {
    json!({"it": "Correzioni <b>", "de": "Korrekturen", "en": "Fixes", "fr": "Corrections", "es": "Correcciones"})
}

fn manifest_for(version: &str, channel: &str, zip: &[u8], security: bool) -> Vec<u8> {
    let sha = hex::encode(Sha256::digest(zip));
    json!({"schema": 1, "version": version, "channel": channel, "published_at": "2026-11-10T09:00:00Z", "security": security,
           "notes": notes(), "assets": [{"platform": PLATFORM, "file": format!("omnia-{version}-{PLATFORM}.zip"), "sha256": sha, "size": zip.len()}]})
    .to_string()
    .into_bytes()
}

fn download_url(tag: &str, file: &str) -> String {
    format!("https://github.com/terraSource1/Omnia-Network/releases/download/{tag}/{file}")
}

fn release_json(tag: &str, prerelease: bool, files: &[&str]) -> Value {
    let assets: Vec<Value> = files.iter().map(|f| json!({"name": f, "browser_download_url": download_url(tag, f), "size": 1})).collect();
    json!({"tag_name": tag, "prerelease": prerelease, "draft": false, "published_at": "2026-11-10T09:00:00Z", "assets": assets})
}

/// One app release served by the mock: manifest + signature on github.com, the package redirected
/// to the download host. `served_zip` lets a test serve other bytes than the signed ones.
struct Release {
    tag: String,
    prerelease: bool,
    manifest: Vec<u8>,
    signature: String,
    served_zip: Vec<u8>,
}

impl Release {
    fn good(version: &str, channel: &str, prerelease: bool) -> Self {
        let zip = package(&[]);
        let manifest = manifest_for(version, channel, &zip, false);
        let signature = sign(&manifest);
        Self { tag: format!("v{version}"), prerelease, manifest, signature, served_zip: zip }
    }
    fn files(&self) -> Vec<String> {
        let version = self.tag.trim_start_matches('v');
        vec!["omnia-manifest.json".into(), "omnia-manifest.json.sig".into(), format!("omnia-{version}-{PLATFORM}.zip")]
    }
}

fn serve(releases: &[Release]) {
    let mut answers: Answers = HashMap::new();
    let mut list = Vec::new();
    for r in releases {
        let files = r.files();
        let refs: Vec<&str> = files.iter().map(String::as_str).collect();
        list.push(release_json(&r.tag, r.prerelease, &refs));
        let path = |f: &str| format!("/terraSource1/Omnia-Network/releases/download/{}/{f}", r.tag);
        answers.insert(("github.com".into(), path("omnia-manifest.json")), (200, r.manifest.clone(), None));
        answers.insert(("github.com".into(), path("omnia-manifest.json.sig")), (200, r.signature.clone().into_bytes(), None));
        let object = format!("/assets/{}/{}", r.tag, files[2]);
        answers.insert(("github.com".into(), path(&files[2])), (302, Vec::new(), Some(format!("https://objects.githubusercontent.com{object}"))));
        answers.insert(("objects.githubusercontent.com".into(), object), (200, r.served_zip.clone(), None));
    }
    list.push(release_json("rules-2026.12", false, &["omnia-rules-manifest.json"]));
    answers.insert(("api.github.com".into(), LIST_PATH.into()), (200, Value::Array(list).to_string().into_bytes(), None));
    *ANSWERS.lock().unwrap() = Some(answers);
}

// ---- app helpers ------------------------------------------------------------------------------

async fn app(name: &str) -> TestApp {
    base();
    apply::set_free_space_for_tests(None);
    apply::treat_as_packaged_for_tests(false);
    TestApp::new(&format!("updates-{name}")).await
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
    let bytes = axum::body::to_bytes(response.into_body(), 4 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn admin(app: &TestApp, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    call(app, "Administrator", method, uri, body).await
}

fn keys(v: &Value) -> Vec<String> {
    let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
    k.sort();
    k
}

fn sorted(list: &[&str]) -> Vec<String> {
    let mut k: Vec<String> = list.iter().map(|s| s.to_string()).collect();
    k.sort();
    k
}

/// Waits until no update activity runs (background download, restart timer).
async fn wait_idle() {
    for _ in 0..200 {
        if apply::activity() == apply::Activity::Idle {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("update activity did not finish");
}

async fn history(app: &TestApp) -> Vec<Value> {
    admin(app, "GET", "/api/updates/history?kind=app", None).await.1["items"].as_array().unwrap().clone()
}

async fn check_and_status(app: &TestApp) -> Value {
    let (status, body) = admin(app, "POST", "/api/updates/check", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

// ---- check ------------------------------------------------------------------------------------

#[tokio::test]
async fn check_finds_the_verified_release_of_each_channel() {
    let _serial = SERIAL.lock().await;
    let app = app("check").await;
    serve(&[Release::good(NEW, "stable", false), Release::good(BETA, "beta", true)]);

    let (status, before) = admin(&app, "GET", "/api/updates/status", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        keys(&before),
        sorted(&["version", "platform", "channel", "check_enabled", "rules_auto", "last_check_at", "last_check_code", "latest", "state", "can_self_update", "manual_reason", "rules", "housekeeping"])
    );
    assert_eq!(before["version"], VERSION);
    assert_eq!(before["platform"], PLATFORM);
    assert_eq!(before["channel"], "stable");
    assert_eq!(before["check_enabled"], true);
    assert_eq!(before["latest"], Value::Null);
    assert_eq!(before["state"], "idle");
    assert_eq!(before["last_check_at"], Value::Null);
    assert_eq!(keys(&before["rules"]), sorted(&["version", "installed_at", "source", "verified"]));
    assert!(!db::schema_present(&app.pool).await.unwrap(), "a status read creates nothing");

    let after = check_and_status(&app).await;
    assert_eq!(after["last_check_code"], "ok");
    assert!(after["last_check_at"].is_string());
    let latest = &after["latest"];
    assert_eq!(keys(latest), sorted(&["version", "channel", "published_at", "security", "notes", "size"]));
    assert_eq!(latest["version"], NEW);
    assert_eq!(latest["channel"], "stable");
    assert_eq!(latest["security"], false);
    assert_eq!(keys(&latest["notes"]), sorted(&["it", "de", "en", "fr", "es"]));
    assert_eq!(latest["notes"]["it"], "Correzioni <b>", "plain text as signed; the UI escapes it");
    assert_eq!(latest["size"], package(&[]).len());

    // the beta channel sees the pre-release; switching forgets the stable one first
    let (status, changed) = admin(&app, "PUT", "/api/updates/settings", Some(json!({"channel": "beta", "check_enabled": true, "rules_auto": false}))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(changed["channel"], "beta");
    assert_eq!(changed["rules_auto"], false);
    assert_eq!(changed["latest"], Value::Null);
    let beta = check_and_status(&app).await;
    assert_eq!(beta["latest"]["version"], BETA);
    assert_eq!(beta["latest"]["channel"], "beta");
}

#[tokio::test]
async fn signature_is_checked_before_the_manifest_is_read() {
    let _serial = SERIAL.lock().await;
    let app = app("signature").await;
    // a manifest that would not even parse, with a foreign signature: refused for the signature
    let mut broken = Release::good(NEW, "stable", false);
    broken.manifest = b"{ not json".to_vec();
    broken.signature = B64.encode(SigningKey::from_bytes(&[3u8; 32]).sign(&broken.manifest).to_bytes());
    serve(&[broken]);
    let body = check_and_status(&app).await;
    assert_eq!(body["last_check_code"], "bad_signature");
    assert_eq!(body["latest"], Value::Null);

    // a good signature over other bytes
    let mut tampered = Release::good(NEW, "stable", false);
    tampered.signature = sign(b"something else");
    serve(&[tampered]);
    assert_eq!(check_and_status(&app).await["last_check_code"], "bad_signature");

    // signed, but the manifest says another version than the tag
    let mut mismatch = Release::good(NEW, "stable", false);
    mismatch.manifest = manifest_for("99.0.1", "stable", &package(&[]), false);
    mismatch.signature = sign(&mismatch.manifest);
    serve(&[mismatch]);
    assert_eq!(check_and_status(&app).await["last_check_code"], "bad_manifest");

    // signed beta manifest published as a full release: the stable channel refuses it
    serve(&[Release::good(NEW, "beta", false)]);
    let body = check_and_status(&app).await;
    assert_eq!(body["last_check_code"], "bad_manifest");
    assert_eq!(body["latest"], Value::Null);

    // nothing newer: ok and no latest
    serve(&[]);
    let body = check_and_status(&app).await;
    assert_eq!(body["last_check_code"], "ok");
    assert_eq!(body["latest"], Value::Null);
}

#[tokio::test]
async fn a_security_release_is_notified_once() {
    let _serial = SERIAL.lock().await;
    let app = app("security").await;
    let mut security = Release::good(NEW, "stable", false);
    security.manifest = manifest_for(NEW, "stable", &security.served_zip, true);
    security.signature = sign(&security.manifest);
    serve(&[security]);
    assert_eq!(check_and_status(&app).await["latest"]["security"], true);
    check_and_status(&app).await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM Network_Threats WHERE threat_type = 'OMNIA_SECURITY_UPDATE'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(count, 1);
}

// ---- download ---------------------------------------------------------------------------------

async fn download(app: &TestApp, version: &str) -> (StatusCode, Value) {
    let answer = admin(app, "POST", "/api/updates/download", Some(json!({ "version": version }))).await;
    wait_idle().await;
    answer
}

#[tokio::test]
async fn bad_packages_are_refused_and_removed() {
    let _serial = SERIAL.lock().await;
    let app = app("badpkg").await;
    let staging = app.root.join("data/updates/staging");

    // not the known newer version
    assert_eq!(admin(&app, "POST", "/api/updates/download", Some(json!({"version": NEW}))).await.0, StatusCode::CONFLICT);

    // served bytes differ from the signed checksum
    let mut wrong = Release::good(NEW, "stable", false);
    wrong.served_zip = package(&[("frontend/extra.js", b"x")]);
    wrong.served_zip.truncate(package(&[]).len());
    serve(&[wrong]);
    check_and_status(&app).await;
    let (status, body) = download(&app, NEW).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(body, json!({"started": true}));
    assert_eq!(history(&app).await[0]["code"], "bad_checksum");
    assert!(!app.root.join(format!("data/updates/downloads/omnia-{NEW}-{PLATFORM}.zip")).exists());

    // more bytes than the signed size
    let mut big = Release::good(NEW, "stable", false);
    big.served_zip.extend_from_slice(&[0u8; 100]);
    serve(&[big]);
    download(&app, NEW).await;
    assert_eq!(history(&app).await[0]["code"], "too_large");

    // zip slip, signed (a compromised build must still not write outside the payload)
    let slip = package(&[("../../escaped.txt", b"x")]);
    let manifest = manifest_for(NEW, "stable", &slip, false);
    serve(&[Release { tag: format!("v{NEW}"), prerelease: false, signature: sign(&manifest), manifest, served_zip: slip }]);
    check_and_status(&app).await;
    download(&app, NEW).await;
    assert_eq!(history(&app).await[0]["code"], "bad_answer");
    assert!(!app.root.join("escaped.txt").exists() && !app.root.join("data/escaped.txt").exists());
    assert!(!staging.join(NEW).exists() && !staging.join(format!("{NEW}.part")).exists());

    // a package with a file outside the payload
    let outside = package(&[(".env", b"SECRET=1")]);
    let manifest = manifest_for(NEW, "stable", &outside, false);
    serve(&[Release { tag: format!("v{NEW}"), prerelease: false, signature: sign(&manifest), manifest, served_zip: outside }]);
    check_and_status(&app).await;
    download(&app, NEW).await;
    assert_eq!(history(&app).await[0]["code"], "bad_answer");

    // not enough disk: refused before anything is downloaded
    serve(&[Release::good(NEW, "stable", false)]);
    check_and_status(&app).await;
    apply::set_free_space_for_tests(Some(10));
    let (status, body) = admin(&app, "POST", "/api/updates/download", Some(json!({"version": NEW}))).await;
    apply::set_free_space_for_tests(None);
    assert_eq!(status, StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(body["detail"], "disk_full");
    assert_eq!(body["msg"]["code"], "updates.error.disk_full");

    let (_, status_body) = admin(&app, "GET", "/api/updates/status", None).await;
    assert_eq!(status_body["state"], "idle");
    let item = &history(&app).await[0];
    assert_eq!(keys(item), sorted(&["id", "kind", "from_version", "to_version", "started_at", "finished_at", "result", "code", "source"]));
    assert_eq!(item["result"], "failed");
    assert_eq!(item["from_version"], VERSION);
    assert_eq!(item["to_version"], NEW);
    assert_eq!(item["source"], Value::Null, "an online download");
}

// ---- install, health ----------------------------------------------------------------------------

fn write(path: &Path, data: &[u8]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, data).unwrap();
}

fn old_payload(root: &Path) {
    write(&root.join(BINARY_NAME), b"old-binary");
    write(&root.join("frontend/index.html"), b"<html>old</html>");
    write(&root.join("backend/rules/yara/omnia/old.yar"), b"rule old { condition: false }");
    write(&root.join("backend/tools/omnia_server_agent.py"), b"# old agent");
    write(&root.join("backend/deploy/config/guardrails"), b"old guardrails");
}

#[tokio::test]
async fn install_backs_up_swaps_and_asks_for_the_restart() {
    let _serial = SERIAL.lock().await;
    let app = app("install").await;
    let root = app.root.clone();
    old_payload(&root);
    serve(&[Release::good(NEW, "stable", false)]);
    check_and_status(&app).await;

    // nothing staged yet
    let (status, body) = admin(&app, "POST", "/api/updates/install", Some(json!({"version": NEW}))).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::CONFLICT, Some("not_ready")));

    let (status, _) = download(&app, NEW).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let (_, status_body) = admin(&app, "GET", "/api/updates/status", None).await;
    assert_eq!(status_body["state"], "ready");
    assert!(root.join(format!("data/updates/downloads/omnia-{NEW}-{PLATFORM}.zip")).is_file());

    // this test binary is not the project's binary: a manual update
    let (status, body) = admin(&app, "POST", "/api/updates/install", Some(json!({"version": NEW}))).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["detail"], "manual_update_needed");
    assert_eq!(body["reason"], "system_package");
    assert_eq!(status_body["can_self_update"], false);
    assert_eq!(status_body["manual_reason"], "system_package");

    apply::treat_as_packaged_for_tests(true);
    let (_, status_body) = admin(&app, "GET", "/api/updates/status", None).await;
    assert_eq!(status_body["can_self_update"], true);
    assert_eq!(status_body["manual_reason"], Value::Null);
    let (status, body) = admin(&app, "POST", "/api/updates/install", Some(json!({"version": NEW}))).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body, json!({"restarting": true}));
    assert!(!apply::take_restart_request(), "the exit comes after the answer");
    assert_eq!(admin(&app, "GET", "/api/updates/status", None).await.1["state"], "installing");
    wait_idle().await;
    assert!(apply::take_restart_request());
    apply::treat_as_packaged_for_tests(false);

    // new files in place, old ones kept for the rollback
    assert_eq!(std::fs::read(root.join(BINARY_NAME)).unwrap(), b"new-binary");
    assert_eq!(std::fs::read(root.join("frontend/index.html")).unwrap(), b"<html>new</html>");
    assert!(!root.join("backend/rules/yara/omnia/old.yar").exists());
    let previous = root.join(format!("data/updates/previous/{VERSION}"));
    assert_eq!(std::fs::read(previous.join(BINARY_NAME)).unwrap(), b"old-binary");
    assert_eq!(std::fs::read(previous.join("backend/deploy/config/guardrails")).unwrap(), b"old guardrails");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(root.join(BINARY_NAME)).unwrap().permissions().mode() & 0o111, 0o111);
    }

    // the state file the guard reads
    let st = state::read(&root).unwrap();
    assert_eq!(st.state, "installed");
    assert_eq!((st.from.as_str(), st.to.as_str(), st.attempts), (VERSION, NEW, 0));
    assert_eq!(st.previous, format!("data/updates/previous/{VERSION}"));
    assert_eq!(st.db, "data/test.db");
    assert!(st.backup.starts_with(&format!("data/backups/pre_update_{VERSION}_to_{NEW}_")) && st.backup.ends_with(".db"), "{}", st.backup);
    assert!(root.join(&st.backup).is_file());
    let text = std::fs::read_to_string(root.join("data/updates/state")).unwrap();
    assert!(text.lines().all(|l| l.contains('=')), "{text}");
    assert_eq!(admin(&app, "GET", "/api/updates/status", None).await.1["state"], "installed");

    // this binary is not the new version: no health mark
    assert!(!apply::mark_healthy(&app.ctx).await);
}

#[tokio::test]
async fn health_mark_and_rollback_record() {
    let _serial = SERIAL.lock().await;
    let app = app("health").await;
    let root = app.root.clone();
    let installed = state::InstallState {
        state: "installed".into(),
        from: "0.0.9".into(),
        to: VERSION.into(),
        previous: "data/updates/previous/0.0.9".into(),
        started_at: "2026-11-10T09:00:00Z".into(),
        ..Default::default()
    };
    state::write(&root, &installed).unwrap();
    assert!(apply::mark_healthy(&app.ctx).await);
    assert_eq!(state::read(&root).unwrap().state, "healthy");
    let items = history(&app).await;
    assert_eq!((items[0]["result"].as_str(), items[0]["from_version"].as_str()), (Some("ok"), Some("0.0.9")));
    assert!(!apply::mark_healthy(&app.ctx).await, "once");

    // the guard left a rollback: recorded once, shown until dismissed
    let rolled = state::InstallState { state: "rolled_back".into(), from: VERSION.into(), to: NEW.into(), ..installed };
    state::write(&root, &rolled).unwrap();
    apply::on_startup(&app.ctx).await;
    apply::on_startup(&app.ctx).await;
    let items = history(&app).await;
    assert_eq!(items.iter().filter(|i| i["result"] == "rolled_back").count(), 1);
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM Network_Threats WHERE threat_type = 'OMNIA_UPDATE_ROLLED_BACK'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(count, 1);
    assert!(state::read(&root).unwrap().recorded);
    assert_eq!(admin(&app, "GET", "/api/updates/status", None).await.1["state"], "rolled_back");
    let (status, body) = admin(&app, "POST", "/api/updates/dismiss", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["state"], "idle");
    assert!(state::read(&root).is_none());
    assert_eq!(history(&app).await.len(), 2, "history kept");
}

// ---- the shell guard --------------------------------------------------------------------------

fn guard_script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("deploy/omnia-update-guard.sh")
}

fn run_guard(root: &Path) {
    let out = std::process::Command::new("sh").arg(guard_script()).env("OMNIA_PROJECT_ROOT", root).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

fn guard_root(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("omnia-guard-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
}

#[cfg(unix)]
#[test]
fn guard_counts_starts_then_rolls_back() {
    let root = guard_root("rollback");
    // live = the new version, previous/1.1.0 = the old one, the pre-update backup
    write(&root.join("omnia_backend_rust"), b"new-binary");
    write(&root.join("frontend/index.html"), b"new");
    write(&root.join("frontend/only-new.js"), b"new");
    write(&root.join("backend/rules/yara/a.yar"), b"new");
    let prev = root.join("data/updates/previous/1.1.0");
    write(&prev.join("omnia_backend_rust"), b"old-binary");
    write(&prev.join("frontend/index.html"), b"old");
    write(&prev.join("backend/rules/yara/a.yar"), b"old");
    write(&root.join("data/omnia_database.db"), b"LIVE");
    write(&root.join("data/omnia_database.db-wal"), b"WAL");
    write(&root.join("data/omnia_database.db-shm"), b"SHM");
    write(&root.join("data/backups/pre_update_1.1.0_to_1.2.0_20261110_090000.db"), b"BACKUP");
    let st = state::InstallState {
        state: "installed".into(),
        from: "1.1.0".into(),
        to: "1.2.0".into(),
        attempts: 0,
        backup: "data/backups/pre_update_1.1.0_to_1.2.0_20261110_090000.db".into(),
        previous: "data/updates/previous/1.1.0".into(),
        db: "data/omnia_database.db".into(),
        started_at: "2026-11-10T09:00:00Z".into(),
        recorded: false,
    };
    state::write(&root, &st).unwrap();

    for attempt in 1..=3 {
        run_guard(&root);
        let now = state::read(&root).unwrap();
        assert_eq!((now.state.as_str(), now.attempts), ("installed", attempt));
        assert_eq!(std::fs::read(root.join("omnia_backend_rust")).unwrap(), b"new-binary");
    }
    run_guard(&root);
    let now = state::read(&root).unwrap();
    assert_eq!((now.state.as_str(), now.attempts), ("rolled_back", 4));
    assert_eq!((now.from.as_str(), now.to.as_str(), now.started_at.as_str()), ("1.1.0", "1.2.0", "2026-11-10T09:00:00Z"));
    assert_eq!(std::fs::read(root.join("omnia_backend_rust")).unwrap(), b"old-binary");
    assert_eq!(std::fs::read(root.join("frontend/index.html")).unwrap(), b"old");
    assert!(!root.join("frontend/only-new.js").exists(), "the whole folder is the old one");
    assert_eq!(std::fs::read(root.join("backend/rules/yara/a.yar")).unwrap(), b"old");
    assert_eq!(std::fs::read(root.join("data/updates/failed/1.2.0/omnia_backend_rust")).unwrap(), b"new-binary");
    assert_eq!(std::fs::read(root.join("data/omnia_database.db")).unwrap(), b"BACKUP");
    assert!(!root.join("data/omnia_database.db-wal").exists() && !root.join("data/omnia_database.db-shm").exists());
    // payload paths missing from previous/ are left alone
    assert!(!root.join("backend/tools/omnia_server_agent.py").exists());

    // a later start does nothing more
    run_guard(&root);
    assert_eq!(state::read(&root).unwrap().attempts, 4);
    let _ = std::fs::remove_dir_all(&root);
}

/// A hand-written state file the guard trusts: owner-only, in an owner-only folder.
#[cfg(unix)]
fn trusted_state(root: &Path, text: &str) {
    use std::os::unix::fs::PermissionsExt;
    let file = root.join("data/updates/state");
    write(&file, text.as_bytes());
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(file.parent().unwrap(), std::fs::Permissions::from_mode(0o700)).unwrap();
}

#[cfg(unix)]
#[test]
fn guard_refuses_a_state_file_others_could_have_written() {
    use std::os::unix::fs::PermissionsExt;
    let root = guard_root("untrusted");
    let text = "state=installed\nfrom=1.0.0\nto=1.1.0\nattempts=3\n";
    write(&root.join("omnia_backend_rust"), b"new-binary");
    write(&root.join("data/updates/previous/1.0.0/omnia_backend_rust"), b"old-binary");
    let state_file = root.join("data/updates/state");
    let run = || std::process::Command::new("sh").arg(guard_script()).env("OMNIA_PROJECT_ROOT", &root).output().unwrap();
    let set = |path: &Path, mode: u32| std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();

    // group-writable file, then a world-writable folder: refused with a log line, nothing restored
    for (file_mode, dir_mode) in [(0o660, 0o700), (0o600, 0o707)] {
        trusted_state(&root, text);
        set(&state_file, file_mode);
        set(state_file.parent().unwrap(), dir_mode);
        let out = run();
        assert!(out.status.success(), "a refusing guard still lets Omnia start");
        let log = String::from_utf8_lossy(&out.stderr);
        assert!(log.contains("refusing") && log.contains("writable by group or others"), "{log}");
        assert_eq!(std::fs::read_to_string(&state_file).unwrap(), text, "state left as it was");
        assert_eq!(std::fs::read(root.join("omnia_backend_rust")).unwrap(), b"new-binary");
    }

    // the same state, owner-only, is used
    trusted_state(&root, text);
    let out = run();
    assert!(String::from_utf8_lossy(&out.stderr).contains("restoring 1.0.0"), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(std::fs::read(root.join("omnia_backend_rust")).unwrap(), b"old-binary");
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn guard_does_nothing_without_an_install_and_refuses_odd_paths() {
    let root = guard_root("idle");
    run_guard(&root); // no state file at all
    assert!(!root.join("data").exists());
    trusted_state(&root, "state=healthy\nfrom=1.0.0\nto=1.1.0\nattempts=0\n");
    run_guard(&root);
    assert_eq!(std::fs::read_to_string(root.join("data/updates/state")).unwrap(), "state=healthy\nfrom=1.0.0\nto=1.1.0\nattempts=0\n");

    // a state file pointing outside the project: the database is not touched, nothing escapes
    write(&root.join("data/omnia_database.db"), b"LIVE");
    write(&root.join("outside/pre_update_x.db"), b"EVIL");
    trusted_state(&root, "state=installed\nfrom=1.0.0\nto=1.1.0\nattempts=3\nbackup=data/../outside/pre_update_x.db\ndb=data/omnia_database.db\n");
    run_guard(&root);
    assert_eq!(state::read(&root).unwrap().state, "rolled_back");
    assert_eq!(std::fs::read(root.join("data/omnia_database.db")).unwrap(), b"LIVE");
    let _ = std::fs::remove_dir_all(&root);
}

// ---- routes -----------------------------------------------------------------------------------

#[tokio::test]
async fn routes_are_admin_only_and_validate_their_input() {
    let _serial = SERIAL.lock().await;
    let app = app("routes").await;
    for (method, uri, body) in [
        ("GET", "/api/updates/status", None),
        ("PUT", "/api/updates/settings", Some(json!({"channel": "beta", "check_enabled": true, "rules_auto": true}))),
        ("POST", "/api/updates/check", None),
        ("POST", "/api/updates/download", Some(json!({"version": NEW}))),
        ("POST", "/api/updates/install", Some(json!({"version": NEW}))),
        ("POST", "/api/updates/dismiss", None),
        ("GET", "/api/updates/history", None),
    ] {
        let (status, _) = call(&app, "Worker", method, uri, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}");
    }
    assert!(!db::schema_present(&app.pool).await.unwrap());

    for bad in [
        json!({"channel": "nightly", "check_enabled": true, "rules_auto": true}),
        json!({"channel": "beta", "check_enabled": "yes", "rules_auto": true}),
        json!({"channel": "beta", "check_enabled": true}),
        json!({"channel": "beta", "check_enabled": true, "rules_auto": true, "auto_install": true}),
    ] {
        let (status, body) = admin(&app, "PUT", "/api/updates/settings", Some(bad.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
        assert_eq!(keys(&body), sorted(&["detail", "msg"]));
        assert_eq!(body["detail"], "invalid_input");
    }
    for bad in [json!({"version": "1.2"}), json!({"version": NEW, "force": true}), json!({})] {
        assert_eq!(admin(&app, "POST", "/api/updates/install", Some(bad.clone())).await.0, StatusCode::BAD_REQUEST, "{bad}");
        assert_eq!(admin(&app, "POST", "/api/updates/download", Some(bad)).await.0, StatusCode::BAD_REQUEST);
    }
    // never a downgrade or the running version
    let (status, body) = admin(&app, "POST", "/api/updates/install", Some(json!({"version": VERSION}))).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::CONFLICT, Some("no_update")));
    for bad in ["/api/updates/history?kind=other", "/api/updates/history?limit=0", "/api/updates/history?limit=abc", "/api/updates/history?limit=201"] {
        assert_eq!(admin(&app, "GET", bad, None).await.0, StatusCode::BAD_REQUEST, "{bad}");
    }
    let (status, body) = admin(&app, "GET", "/api/updates/history?kind=rules&limit=5", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"items": []}));

    // one activity at a time
    let busy = apply::try_begin(apply::Activity::Checking).unwrap();
    let (status, body) = admin(&app, "POST", "/api/updates/check", None).await;
    drop(busy);
    assert_eq!((status, body["detail"].as_str()), (StatusCode::CONFLICT, Some("busy")));
    assert_eq!(body["msg"]["code"], "updates.error.busy");

    // dismiss without a rollback changes nothing
    let (status, body) = admin(&app, "POST", "/api/updates/dismiss", None).await;
    assert_eq!((status, body["state"].as_str()), (StatusCode::OK, Some("idle")));
}

#[tokio::test]
async fn the_test_key_is_ignored_outside_the_test_env() {
    let _serial = SERIAL.lock().await;
    base();
    let manifest = manifest_for(NEW, "stable", b"zip", false);
    let signature = sign(&manifest);
    assert!(check::verify_release_signature(&manifest, &signature));
    std::env::remove_var("OMNIA_TESTING");
    let outside = check::verify_release_signature(&manifest, &signature);
    std::env::set_var("OMNIA_TESTING", "1");
    assert!(!outside, "only the Omnia release key outside the test env");
}
