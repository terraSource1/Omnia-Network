// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 19g part C: customisation packs through the routes. Signatures use a TEST key only
//! (`signing::use_test_public_key`); the release key is never read. Every upload file is removed,
//! whatever the outcome.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use common::{json_body, session_with_user, TestApp, LAN_CLIENT};
use ed25519_dalek::{Signer, SigningKey};
use omnia_backend_rust::packs::{envelope, format, transport};
use omnia_backend_rust::updates::signing;
use serde_json::Value;
use std::path::Path;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

/// One pack change at a time per process, and the registries are process wide.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const AT: &str = "2026-11-11T10:00:00Z";

fn key() -> SigningKey {
    std::env::set_var("OMNIA_TESTING", "1");
    let key = SigningKey::from_bytes(&[77u8; 32]);
    signing::use_test_public_key(&STANDARD.encode(key.verifying_key().to_bytes()));
    key
}

fn pack_signature(pack: &[u8]) -> String {
    STANDARD.encode(key().sign(&signing::pack_signed_message(pack)).to_bytes())
}

fn import_file(pack: &[u8], signature: &str) -> Vec<u8> {
    transport::bundle(&[(transport::PACK_ENTRY, pack), (transport::SIGNATURE_ENTRY, signature.as_bytes())]).unwrap()
}

fn signed(pack: &[u8]) -> Vec<u8> {
    import_file(pack, &pack_signature(pack))
}

fn png() -> Vec<u8> {
    let mut out = Vec::new();
    image::DynamicImage::new_rgba8(40, 20).write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png).unwrap();
    out
}

fn snmp_template() -> Vec<u8> {
    br#"{"id":"acme-ups","category":"ups","priority":40,"match":{"sys_descr_keywords":["acme power"]},"metrics":[{"key":"ups.battery.charge_percent","oid":"1.3.6.1.2.1.33.1.2.4.0","kind":"gauge"}]}"#.to_vec()
}

fn recognition() -> Vec<u8> {
    br#"{"rules":[{"id":"acme_plc","keys":[["upnp","model_name"]],"pattern":"(?i)acme plc","category":"industrial","vendor":"ACME","weight":30}]}"#.to_vec()
}

fn hospital_template() -> Vec<u8> {
    let mut t: Value = serde_json::from_str(include_str!("../rules/hospital_template.json")).unwrap();
    t["areas"][0]["departments"][0]["names"]["en"] = Value::from("ACME Emergency Unit");
    serde_json::to_vec(&t).unwrap()
}

fn full_entries(company: &str) -> Vec<(String, Vec<u8>)> {
    vec![
        ("branding/logo.png".into(), png()),
        ("branding/theme.json".into(), br##"{"accent":"#aa3300"}"##.to_vec()),
        ("recognition/acme.json".into(), recognition()),
        ("sector_templates/hospital.json".into(), hospital_template()),
        ("settings.json".into(), format!(r#"{{"company_name":"{company}","morning_summary_hour":6}}"#).into_bytes()),
        ("snmp_templates/acme-ups.json".into(), snmp_template()),
    ]
}

fn pack(id: &str, version: &str, entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    format::encode(id, version, AT, "ACME <b>Spa</b>", entries).unwrap()
}

struct Ctx {
    app: TestApp,
    token: String,
}

async fn setup(name: &str) -> Ctx {
    key();
    let app = TestApp::new(name).await;
    let token = session_with_user(&app.pool, "admin", "Administrator").await;
    Ctx { app, token }
}

async fn send(c: &Ctx, method: &str, uri: &str, body: Vec<u8>) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("omnia_session={}", c.token))
        .header("content-type", "application/octet-stream")
        .body(Body::from(body))
        .unwrap();
    let response = c.app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

async fn import(c: &Ctx, file: Vec<u8>) -> (StatusCode, Value) {
    send(c, "POST", "/api/updates/packs/import", file).await
}

fn no_uploads_left(root: &Path) {
    let dir = root.join("data/packs/.uploads");
    let left: Vec<_> = std::fs::read_dir(&dir).map(|d| d.flatten().map(|e| e.file_name()).collect()).unwrap_or_default();
    assert!(left.is_empty(), "upload files left: {left:?}");
}

async fn setting(c: &Ctx, key: &str) -> Option<String> {
    sqlx::query_as::<_, (String,)>("SELECT value FROM system_settings WHERE key = ?").bind(key).fetch_optional(&c.app.pool).await.unwrap().map(|(v,)| v)
}

fn refused(answer: &(StatusCode, Value), code: &str) {
    assert_eq!(answer.1["code"], code, "{answer:?}");
    assert_eq!(answer.1["detail"], code);
    assert_eq!(answer.1["error"], code);
}

#[tokio::test]
async fn plain_pack_installs_upgrades_and_is_removed() {
    let _serial = SERIAL.lock().await;
    let c = setup("packs-plain").await;
    let root = c.app.root.clone();
    sqlx::query("INSERT INTO system_settings (key, value) VALUES ('company_name', 'Old Name')").execute(&c.app.pool).await.unwrap();

    let answer = import(&c, signed(&pack("acme", "1.0.0", &full_entries("ACME Spa")))).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    assert_eq!((answer.1["status"].as_str(), answer.1["pack_id"].as_str(), answer.1["version"].as_str()), (Some("installed"), Some("acme"), Some("1.0.0")));
    assert_eq!(answer.1["encrypted"], false);
    assert_eq!(answer.1["contents"].as_array().unwrap().len(), 6);
    no_uploads_left(&root);
    // what it brought: branding in data/branding, settings, templates and rules in use
    assert!(root.join("data/branding/custom_logo.png").is_file());
    assert!(root.join("data/packs/acme/1.0.0/snmp_templates/acme-ups.json").is_file());
    assert_eq!(setting(&c, "company_name").await.as_deref(), Some("ACME Spa"));
    assert_eq!(setting(&c, "morning_summary_hour").await.as_deref(), Some("6"));
    let (_, branding) = send(&c, "GET", "/api/system/branding", Vec::new()).await;
    assert_eq!(branding["branding"]["has_custom_logo"], true);
    assert_eq!(branding["branding"]["theme"]["accent"], "#aa3300");
    let set = omnia_backend_rust::snmp::templates::current(&root);
    assert!(set.get("acme-ups").is_some());
    let rules = omnia_backend_rust::iot::pack_rules::active().unwrap();
    assert!(rules.iter().any(|r| r.id == "acme/acme_plc"));
    let (_, hospital) = send(&c, "GET", "/api/fleet/vertical-presets/hospital/template?lang=en", Vec::new()).await;
    assert_eq!(hospital["areas"][0]["departments"][0]["name"], "ACME Emergency Unit");
    let (_, listed) = send(&c, "GET", "/api/updates/packs", Vec::new()).await;
    assert_eq!(listed["packs"][0]["pack_id"], "acme");
    assert_eq!(listed["packs"][0]["label"], "ACME <b>Spa</b>", "the label is data; the page escapes it");
    assert!(listed["packs"][0]["installed_at"].is_string());

    // the same or an older version never replaces it
    refused(&import(&c, signed(&pack("acme", "1.0.0", &full_entries("Other")))).await, "not_newer");
    refused(&import(&c, signed(&pack("acme", "0.9.0", &full_entries("Other")))).await, "not_newer");
    no_uploads_left(&root);

    // an upgrade without a logo: the old version's logo goes, the old folder goes
    let v2 = vec![("settings.json".to_string(), br#"{"company_name":"ACME Two"}"#.to_vec())];
    let answer = import(&c, signed(&pack("acme", "1.1.0", &v2))).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    assert!(!root.join("data/packs/acme/1.0.0").exists());
    assert!(!root.join("data/branding/custom_logo.png").exists());
    assert_eq!(setting(&c, "company_name").await.as_deref(), Some("ACME Two"));
    assert_eq!(setting(&c, "morning_summary_hour").await, None);
    assert!(omnia_backend_rust::snmp::templates::current(&root).get("acme-ups").is_none());

    // removal: the settings it set go back, unless changed since
    sqlx::query("UPDATE system_settings SET value = 'Changed By Hand' WHERE key = 'company_name'").execute(&c.app.pool).await.unwrap();
    let answer = send(&c, "DELETE", "/api/updates/packs/acme", Vec::new()).await;
    assert_eq!(answer, (StatusCode::OK, serde_json::json!({ "status": "removed" })));
    assert_eq!(setting(&c, "company_name").await.as_deref(), Some("Changed By Hand"));
    assert!(!root.join("data/packs/acme").exists());
    refused(&send(&c, "DELETE", "/api/updates/packs/acme", Vec::new()).await, "not_found");
    refused(&send(&c, "DELETE", "/api/updates/packs/Not_An_Id", Vec::new()).await, "invalid_input");

    // after a removal an older signed pack cannot come back (replay); the newest one can
    refused(&import(&c, signed(&pack("acme", "1.0.0", &full_entries("Old")))).await, "not_newer");
    no_uploads_left(&root);
    let answer = import(&c, signed(&pack("acme", "1.1.0", &v2))).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
}

#[tokio::test]
async fn removal_restores_the_previous_branding_and_settings() {
    let _serial = SERIAL.lock().await;
    let c = setup("packs-remove").await;
    let root = c.app.root.clone();
    sqlx::query("INSERT INTO system_settings (key, value) VALUES ('company_name', 'Before Pack')").execute(&c.app.pool).await.unwrap();
    std::fs::create_dir_all(root.join("data/branding")).unwrap();
    std::fs::write(root.join("data/branding/theme.json"), br##"{"accent":"#000000"}"##).unwrap();
    let entries = vec![
        ("branding/theme.json".to_string(), br##"{"accent":"#ffffff"}"##.to_vec()),
        ("settings.json".to_string(), br#"{"company_name":"Pack Name"}"#.to_vec()),
    ];
    assert_eq!(import(&c, signed(&pack("brand", "2.0.0", &entries))).await.0, StatusCode::OK);
    assert_eq!(std::fs::read(root.join("data/branding/theme.json")).unwrap(), br##"{"accent":"#ffffff"}"##);
    assert_eq!(send(&c, "DELETE", "/api/updates/packs/brand", Vec::new()).await.0, StatusCode::OK);
    assert_eq!(std::fs::read(root.join("data/branding/theme.json")).unwrap(), br##"{"accent":"#000000"}"##);
    assert_eq!(setting(&c, "company_name").await.as_deref(), Some("Before Pack"));
}

#[tokio::test]
async fn forged_wrong_or_dangerous_packs_are_refused() {
    let _serial = SERIAL.lock().await;
    let c = setup("packs-refused").await;
    let root = c.app.root.clone();
    let good = pack("acme", "1.0.0", &full_entries("ACME"));

    // a manifest-style signature (bare bytes, no pack domain) does not pass as a pack signature
    let bare = STANDARD.encode(key().sign(&good).to_bytes());
    assert!(signing::verify_release_signature(&good, &bare));
    refused(&import(&c, import_file(&good, &bare)).await, "bad_signature");
    // another key
    let foreign = STANDARD.encode(SigningKey::from_bytes(&[1u8; 32]).sign(&signing::pack_signed_message(&good)).to_bytes());
    refused(&import(&c, import_file(&good, &foreign)).await, "bad_signature");
    // a changed byte after signing
    let mut changed = good.clone();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    refused(&import(&c, import_file(&changed, &pack_signature(&good))).await, "bad_signature");
    // not the one-file format
    refused(&import(&c, good.clone()).await, "bad_bundle");
    refused(&import(&c, transport::bundle(&[(transport::PACK_ENTRY, good.as_slice())]).unwrap()).await, "bad_bundle");
    let extra = transport::bundle(&[(transport::PACK_ENTRY, good.as_slice()), (transport::SIGNATURE_ENTRY, pack_signature(&good).as_bytes()), ("run.sh", b"x")]).unwrap();
    refused(&import(&c, extra).await, "bad_bundle");

    // entries a pack may not hold, signed by the right key all the same
    let header = |path: &str| format!(r#"{{"pack_id":"acme","version":"1.0.0","created_at":"{AT}","label":"x","contents":["{path}"]}}"#);
    for path in ["branding/logo.svg", "plugins/evil.so", "frontend/index.html", "../settings.json"] {
        let bad = format::encode_unchecked(&header(path), &[(path.to_string(), b"<svg onload=alert(1)>".to_vec())]);
        let answer = import(&c, signed(&bad)).await;
        refused(&answer, "pack_entry_not_allowed");
        assert_eq!(answer.1["entry"], path);
    }
    // allowed paths with bad content: SVG inside logo.png, script in the theme, a forbidden setting
    for (path, content) in [
        ("branding/logo.png", br#"<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>"#.to_vec()),
        ("branding/theme.json", br##"{"accent":"#123456;}</style><script>alert(1)</script>"}"##.to_vec()),
        ("branding/theme.json", br#"{"accent":"expression(alert(1))"}"#.to_vec()),
        ("settings.json", br#"{"admin_2fa_required":"false"}"#.to_vec()),
        ("recognition/x.json", br#"{"rules":[{"id":"x","keys":[["upnp","model_name"]],"pattern":"(","category":"camera","weight":3}]}"#.to_vec()),
        ("snmp_templates/x.json", br#"{"id":"x","category":"rocket","metrics":[]}"#.to_vec()),
    ] {
        let answer = import(&c, signed(&pack("acme", "1.0.0", &[(path.to_string(), content)]))).await;
        refused(&answer, "pack_entry_invalid");
        assert_eq!(answer.1["entry"], path);
    }
    // too large: refused while streaming
    let big = vec![0u8; (format::MAX_PACK_BYTES + 128 * 1024) as usize];
    let answer = import(&c, big).await;
    assert_eq!(answer.0, StatusCode::PAYLOAD_TOO_LARGE);
    refused(&answer, "too_large");
    // no space
    omnia_backend_rust::packs::install::set_free_space_for_tests(Some(1024));
    refused(&import(&c, signed(&good)).await, "disk_full");
    omnia_backend_rust::packs::install::set_free_space_for_tests(None);

    no_uploads_left(&root);
    assert!(!root.join("data/packs/acme").exists(), "nothing installed");
    assert!(!root.join("data/branding/custom_logo.png").exists());
    let (_, listed) = send(&c, "GET", "/api/updates/packs", Vec::new()).await;
    assert_eq!(listed["packs"], serde_json::json!([]));
}

/// Collects every log line of the test thread.
#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn encrypted_packs_open_only_on_their_installation() {
    let _serial = SERIAL.lock().await;
    let logs = Capture(Arc::new(Mutex::new(Vec::new())));
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt().with_max_level(tracing::Level::TRACE).with_ansi(false).with_writer(move || writer.clone()).finish();
    let _logging = tracing::subscriber::set_default(subscriber);
    let c = setup("packs-encrypted").await;
    let root = c.app.root.clone();

    let (status, key_answer) = send(&c, "GET", "/api/updates/packs/installation-key", Vec::new()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(key_answer.as_object().unwrap().len(), 2, "public key and fingerprint only: {key_answer}");
    let public: [u8; 32] = STANDARD.decode(key_answer["public_key"].as_str().unwrap()).unwrap().try_into().unwrap();
    assert_eq!(key_answer["fingerprint"], envelope::fingerprint(&public));
    // the same key on every call
    assert_eq!(send(&c, "GET", "/api/updates/packs/installation-key", Vec::new()).await.1, key_answer);
    let (sealed,): (String,) = sqlx::query_as("SELECT sealed_private FROM pack_installation_key").fetch_one(&c.app.pool).await.unwrap();
    assert!(sealed.starts_with("sb1:"), "sealed with secret_box");
    let private_b64 = omnia_backend_rust::secret_box::open(&sealed).unwrap();
    let private: [u8; 32] = STANDARD.decode(&private_b64).unwrap().try_into().unwrap();
    assert_eq!(envelope::public_of(&private), public);

    let plain = pack("acme", "1.0.0", &[("settings.json".to_string(), br#"{"company_name":"Secret Customer"}"#.to_vec())]);
    let mut answers = Vec::new();

    // for another installation
    let other = envelope::public_of(&[5u8; 32]);
    let answer = import(&c, signed(&envelope::seal_for(&other, &plain).unwrap())).await;
    refused(&answer, "pack_wrong_installation");
    answers.push(answer.1);
    // changed after signing: refused at the signature, before any decryption
    let sealed_pack = envelope::seal_for(&public, &plain).unwrap();
    let mut changed = sealed_pack.clone();
    let at = changed.len() - 3;
    changed[at] ^= 1;
    let answer = import(&c, import_file(&changed, &pack_signature(&sealed_pack))).await;
    refused(&answer, "bad_signature");
    answers.push(answer.1);
    // made with another key but naming this installation, validly signed: refused at decryption
    let mut wrong_key = envelope::seal_for(&other, &plain).unwrap();
    let for_me = envelope::seal_for(&public, b"x").unwrap();
    wrong_key[9..25].copy_from_slice(&for_me[9..25]);
    let answer = import(&c, signed(&wrong_key)).await;
    refused(&answer, "pack_decrypt_failed");
    answers.push(answer.1);
    // for this installation
    let answer = import(&c, signed(&sealed_pack)).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    assert_eq!(answer.1["encrypted"], true);
    assert_eq!(setting(&c, "company_name").await.as_deref(), Some("Secret Customer"));
    answers.push(answer.1);
    let (_, listed) = send(&c, "GET", "/api/updates/packs", Vec::new()).await;
    assert_eq!(listed["packs"][0]["encrypted"], true);
    answers.push(listed);
    answers.push(key_answer);
    no_uploads_left(&root);

    // the private key is in no answer and no log line
    let hex_private = hex::encode(private);
    let all_answers = serde_json::to_string(&answers).unwrap();
    let log_text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    for haystack in [&all_answers, &log_text] {
        assert!(!haystack.contains(&private_b64) && !haystack.contains(&hex_private));
        assert!(!haystack.contains(&sealed));
    }
}

#[tokio::test]
async fn the_logo_survives_an_update_of_the_frontend() {
    let _serial = SERIAL.lock().await;
    let c = setup("packs-logo-update").await;
    let root = c.app.root.clone();
    std::fs::create_dir_all(root.join("frontend/assets")).unwrap();
    std::fs::write(root.join("frontend/index.html"), "<html></html>").unwrap();
    assert_eq!(import(&c, signed(&pack("logo", "1.0.0", &[("branding/logo.png".to_string(), png())]))).await.0, StatusCode::OK);
    // an update swaps the whole frontend folder (manifest::PAYLOAD_PATHS)
    std::fs::remove_dir_all(root.join("frontend")).unwrap();
    std::fs::create_dir_all(root.join("frontend/assets")).unwrap();
    std::fs::write(root.join("frontend/index.html"), "<html>new</html>").unwrap();
    // a router built now, as after the restart that follows an update
    let router = omnia_backend_rust::app::router(c.app.ctx.clone());
    let request = Request::get("/assets/custom_logo.png").header("host", "127.0.0.1:8000").body(Body::empty()).unwrap();
    let response = router.layer(axum::extract::connect_info::MockConnectInfo("127.0.0.1:50000".parse::<std::net::SocketAddr>().unwrap())).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let served = axum::body::to_bytes(response.into_body(), 1 << 22).await.unwrap();
    assert_eq!(served.as_ref(), std::fs::read(root.join("data/branding/custom_logo.png")).unwrap());
    let (_, branding) = send(&c, "GET", "/api/system/branding", Vec::new()).await;
    assert_eq!(branding["branding"]["has_custom_logo"], true);
}
