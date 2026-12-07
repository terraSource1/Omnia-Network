// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 19 part C: the signed YARA rules bundle. The Python packer (release tool) and the Rust
//! packer give the same bytes and the Rust reader unpacks them; no rule text is readable in the
//! file; the malware engine loads a signed bundle and falls back to the built-in rules when it is
//! missing, unsigned or tampered with; `install_from_release` through a loopback mock of GitHub
//! (signed manifest, checksum, bundle signature, test compile before the switch, history).
//! Signatures use TEST keys only (`rules_bundle::use_test_public_key`); no real GitHub call.

mod common;

use axum::http::{HeaderMap, StatusCode, Uri};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use common::TestApp;
use ed25519_dalek::{Signer, SigningKey};
use omnia_backend_rust::malware_engine::{Engine, RULES_DIR};
use omnia_backend_rust::updates::http::{Client, TEST_HOST_HEADER};
use omnia_backend_rust::updates::releases::Release;
use omnia_backend_rust::updates::rules_bundle::{self, format, signature_path};
use omnia_backend_rust::updates::UpdateError;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// Files the GitHub mock serves, by URL path.
static ASSETS: Mutex<Option<HashMap<String, Vec<u8>>>> = Mutex::new(None);
/// `install_from_release` allows one install per process at a time.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn key() -> SigningKey {
    SigningKey::from_bytes(&[19u8; 32])
}

fn sign(message: &[u8]) -> String {
    STANDARD.encode(key().sign(message).to_bytes())
}

/// Test environment, test key and the loopback mock (once per test binary).
fn base() -> &'static str {
    static BASE: OnceLock<String> = OnceLock::new();
    BASE.get_or_init(|| {
        std::env::set_var("OMNIA_TESTING", "1");
        rules_bundle::use_test_public_key(&STANDARD.encode(key().verifying_key().to_bytes()));
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                tx.send(format!("http://{}", listener.local_addr().unwrap())).unwrap();
                axum::serve(listener, axum::Router::new().fallback(mock)).await.unwrap();
            });
        });
        rx.recv().unwrap()
    })
}

async fn mock(uri: Uri, headers: HeaderMap) -> (StatusCode, Vec<u8>) {
    if headers.get(TEST_HOST_HEADER).and_then(|v| v.to_str().ok()) != Some("github.com") {
        return (StatusCode::MISDIRECTED_REQUEST, Vec::new());
    }
    match ASSETS.lock().unwrap().as_ref().and_then(|a| a.get(uri.path()).cloned()) {
        Some(body) => (StatusCode::OK, body),
        None => (StatusCode::NOT_FOUND, Vec::new()),
    }
}

fn rule(name: &str, marker: &str) -> Vec<u8> {
    format!("rule {name} {{ strings: $m = \"{marker}\" condition: $m }}\n").into_bytes()
}

/// Built at runtime, so no file of the repository matches the test rules.
fn marker(which: &str) -> String {
    ["OMNIA", "BUNDLE", "TEST", which].join("-")
}

fn temp_root(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("omnia-rules-bundle-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
}

fn repo_rules() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("rules/yara")
}

fn yara_hits(engine: &Engine, content: &str) -> Vec<String> {
    engine.session(|s| s.scan_bytes(content.as_bytes(), "probe.bin")).iter().filter_map(|f| f["rule"].as_str()).filter(|r| r.starts_with("yara:")).map(str::to_string).collect()
}

fn install_bundle(root: &Path, bytes: &[u8], signature: Option<&str>) {
    let path = rules_bundle::current_path(root);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, bytes).unwrap();
    match signature {
        Some(sig) => std::fs::write(signature_path(&path), sig).unwrap(),
        None => {
            let _ = std::fs::remove_file(signature_path(&path));
        }
    }
}

#[test]
fn python_and_rust_packers_give_the_same_bytes_for_the_real_rules() {
    let python = ["python3", "python"].into_iter().find(|p| std::process::Command::new(p).arg("--version").output().is_ok_and(|o| o.status.success()));
    let Some(python) = python else {
        eprintln!("no Python interpreter: the packer comparison is skipped");
        return;
    };
    let out = temp_root("pack").join("omnia-rules-2026.12.bundle");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/release/pack_rules.py");
    let run = std::process::Command::new(python)
        .arg("-I")
        .arg(&script)
        .args(["--rules-dir", &repo_rules().to_string_lossy(), "--version", "2026.12", "--out", &out.to_string_lossy()])
        .output()
        .unwrap();
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
    let from_python = std::fs::read(&out).unwrap();
    let from_rust = format::pack_dir(&repo_rules(), "2026.12").unwrap();
    assert_eq!(Sha256::digest(&from_python), Sha256::digest(&from_rust), "byte-identical bundles");
    assert_eq!(from_python.len(), from_rust.len());

    // the Rust reader unpacks the Python bundle, every file as in the folder
    let (header, entries) = format::unpack(&from_python).unwrap();
    assert_eq!(header.version, "2026.12");
    assert_eq!(header.sources, vec!["malpedia", "omnia", "reversinglabs"]);
    assert_eq!(entries, format::collect_dir(&repo_rules()).unwrap());
    assert!(entries.iter().any(|(p, _)| p == "ATTRIBUTION.md") && entries.iter().any(|(p, _)| p == "reversinglabs/LICENSE"));
    assert!(entries.len() > 1900, "{}", entries.len());

    // the summary line for the release tool
    let summary: Value = serde_json::from_slice(&run.stdout).unwrap();
    assert_eq!(summary["sha256"], hex::encode(Sha256::digest(&from_python)));
    assert_eq!((summary["files"].as_u64(), summary["size"].as_u64()), (Some(header.files as u64), Some(from_python.len() as u64)));
    assert_eq!(summary["sources"], json!(["malpedia", "omnia", "reversinglabs"]));

    // no rule text in plain on disk (what antivirus programs flag)
    let hay = String::from_utf8_lossy(&from_python);
    // (long needles only: short ones occur by chance in 16 MB of masked bytes)
    for needle in ["Omnia_EICAR_Test_File", "EICAR-STANDARD-ANTIVIRUS", "condition:", "strings:", "rule Omnia_", "Copyright (c) 2020 ReversingLabs"] {
        assert!(!hay.contains(needle), "{needle} visible");
    }

    // refusals of the Python packer: bad version, a rule file that cannot be packed
    let bad = std::process::Command::new(python).arg("-I").arg(&script).args(["--rules-dir", &repo_rules().to_string_lossy(), "--version", "2026-12", "--out", &out.to_string_lossy()]).output().unwrap();
    assert!(!bad.status.success());
    let loose = temp_root("pack-loose");
    std::fs::write(loose.join("loose.yar"), rule("L", "L1")).unwrap();
    let bad = std::process::Command::new(python).arg("-I").arg(&script).args(["--rules-dir", &loose.to_string_lossy(), "--version", "2026.12", "--out", &out.to_string_lossy()]).output().unwrap();
    assert!(!bad.status.success() && String::from_utf8_lossy(&bad.stderr).contains("loose.yar"));
    std::fs::remove_dir_all(out.parent().unwrap()).unwrap();
    std::fs::remove_dir_all(&loose).unwrap();
}

#[test]
fn the_engine_loads_a_signed_bundle_else_the_built_in_rules() {
    base();
    let root = temp_root("engine");
    let builtin = root.join(RULES_DIR).join("omnia");
    std::fs::create_dir_all(&builtin).unwrap();
    std::fs::write(builtin.join("builtin.yara"), rule("Omnia_Builtin_Test", &marker("BUILTIN"))).unwrap();
    let probe = format!("x {} y {} z", marker("BUILTIN"), marker("SIGNED"));
    let bundle = format::encode(
        "2026.12",
        &[("omnia/LICENSE".into(), b"own".to_vec()), ("omnia/signed.yar".into(), rule("Omnia_Signed_Test", &marker("SIGNED"))), ("unknown/x.yar".into(), rule("Unknown_Source", "y"))],
    )
    .unwrap();

    // no bundle: built-in
    assert_eq!(yara_hits(&Engine::new(&root, false), &probe), vec!["yara:Omnia_Builtin_Test"]);
    assert_eq!(rules_bundle::status_of(&root)["source"], "builtin");

    // signed bundle: it replaces the built-in rules (unknown sources ignored, as in the folder)
    install_bundle(&root, &bundle, Some(&sign(&bundle)));
    let engine = Engine::new(&root, false);
    assert_eq!(yara_hits(&engine, &probe), vec!["yara:Omnia_Signed_Test"]);
    let status = engine.status();
    assert_eq!(status["yara_sources"].as_array().unwrap().len(), 1, "{status}");
    assert_eq!((status["yara_sources"][0]["files"].as_u64(), status["yara_rules"].as_u64()), (Some(1), Some(1)), "{status}");
    let rules = rules_bundle::status_of(&root);
    assert_eq!(rules, json!({ "version": "2026.12", "installed_at": rules["installed_at"], "source": "bundle", "verified": true }));
    assert!(rules["installed_at"].as_str().is_some_and(|t| t.ends_with('Z')));
    // decoded in memory only: nothing written next to it
    let names: Vec<String> = std::fs::read_dir(root.join("data/rules")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    assert_eq!(names.len(), 2, "{names:?}");

    // tampered (one byte), unsigned, signed by another key, broken: built-in again
    let mut tampered = bundle.clone();
    let at = tampered.len() - 3;
    tampered[at] ^= 0x20;
    let foreign = STANDARD.encode(SigningKey::from_bytes(&[3u8; 32]).sign(&bundle).to_bytes());
    for (bytes, sig) in [(tampered.clone(), Some(sign(&bundle))), (bundle.clone(), None), (bundle.clone(), Some(foreign)), (b"OMNIARB1 garbage".to_vec(), Some(sign(b"OMNIARB1 garbage")))] {
        install_bundle(&root, &bytes, sig.as_deref());
        assert_eq!(yara_hits(&Engine::new(&root, false), &probe), vec!["yara:Omnia_Builtin_Test"]);
        let status = rules_bundle::status_of(&root);
        assert_eq!((status["source"].as_str(), status["verified"].as_bool()), (Some("builtin"), Some(false)));
    }

    // signed but no rule compiles: built-in
    let broken = format::encode("2026.12", &[("omnia/bad.yar".into(), b"rule { nonsense".to_vec())]).unwrap();
    install_bundle(&root, &broken, Some(&sign(&broken)));
    assert_eq!(yara_hits(&Engine::new(&root, false), &probe), vec!["yara:Omnia_Builtin_Test"]);
    std::fs::remove_dir_all(&root).unwrap();
}

// ---- install_from_release through the GitHub mock ------------------------------------------------

const DOWNLOAD: &str = "/o/r/releases/download";

struct Published {
    release: Release,
    bundle: Vec<u8>,
}

/// Publishes a rules release on the mock; `tweak` may change the files before they are served.
fn publish(version: &str, rules: &[(&str, Vec<u8>)], tweak: impl FnOnce(&mut HashMap<String, Vec<u8>>)) -> Published {
    let entries: Vec<(String, Vec<u8>)> = rules.iter().map(|(p, d)| (p.to_string(), d.clone())).collect();
    let bundle = format::encode(version, &entries).unwrap();
    let sources: Vec<String> = format::read_header(&bundle).unwrap().0.sources;
    let file = format!("omnia-rules-{version}.bundle");
    let manifest = json!({ "schema": 1, "version": version, "published_at": "2026-12-07T09:00:00Z", "file": file,
                           "sha256": hex::encode(Sha256::digest(&bundle)), "size": bundle.len(), "sources": sources })
    .to_string()
    .into_bytes();
    let tag = format!("rules-{version}");
    let mut files = HashMap::new();
    files.insert(format!("{DOWNLOAD}/{tag}/omnia-rules-manifest.json.sig"), sign(&manifest).into_bytes());
    files.insert(format!("{DOWNLOAD}/{tag}/omnia-rules-manifest.json"), manifest);
    files.insert(format!("{DOWNLOAD}/{tag}/{file}.sig"), sign(&bundle).into_bytes());
    files.insert(format!("{DOWNLOAD}/{tag}/{file}"), bundle.clone());
    tweak(&mut files);
    let assets: Vec<Value> = files.keys().map(|path| json!({ "name": path.rsplit('/').next().unwrap(), "browser_download_url": format!("https://github.com{path}"), "size": 1 })).collect();
    let release: Release = serde_json::from_value(json!({ "tag_name": tag, "prerelease": false, "draft": false, "assets": assets })).unwrap();
    ASSETS.lock().unwrap().get_or_insert_with(HashMap::new).extend(files);
    Published { release, bundle }
}

async fn history(app: &TestApp) -> Vec<(String, String, String, String, String)> {
    sqlx::query_as("SELECT kind, from_version, to_version, result, code FROM update_history ORDER BY id").fetch_all(&app.pool).await.unwrap_or_default()
}

fn good_rules(marker_name: &str) -> Vec<(&'static str, Vec<u8>)> {
    vec![("ATTRIBUTION.md", b"# test".to_vec()), ("omnia/test.yar", rule("Omnia_Release_Test", &marker(marker_name)))]
}

#[tokio::test]
async fn a_signed_release_is_installed_and_the_old_one_kept() {
    let client = Client::for_tests(base());
    let _serial = SERIAL.lock().await;
    let app = TestApp::new("rules-install").await;
    let first = publish("2026.11", &good_rules("NOV"), |_| {});
    let installed = rules_bundle::install_from_release(&app.ctx, &client, &first.release).await.unwrap();
    assert_eq!(installed, "2026.11");
    let current = rules_bundle::current_path(&app.root);
    assert_eq!(std::fs::read(&current).unwrap(), first.bundle);
    assert_eq!(rules_bundle::rules_status(&app.ctx).await["version"], "2026.11");

    // the same version again: nothing to do, nothing recorded
    assert_eq!(rules_bundle::install_from_release(&app.ctx, &client, &first.release).await.unwrap_err(), UpdateError::NoUpdate);

    let second = publish("2026.12", &good_rules("DEC"), |_| {});
    assert_eq!(rules_bundle::install_from_release(&app.ctx, &client, &second.release).await.unwrap(), "2026.12");
    assert_eq!(std::fs::read(&current).unwrap(), second.bundle);
    let previous = app.root.join("data/rules/previous.bundle");
    assert_eq!(std::fs::read(&previous).unwrap(), first.bundle);
    assert_eq!(std::fs::read_to_string(signature_path(&previous)).unwrap(), sign(&first.bundle));
    assert!(!app.root.join("data/rules/incoming.bundle").exists());
    // the engine of this installation now uses the new rules
    let engine = omnia_backend_rust::malware_engine::engine(&app.ctx);
    assert_eq!(yara_hits(&engine, &marker("DEC")), vec!["yara:Omnia_Release_Test"]);
    assert!(yara_hits(&engine, &marker("NOV")).is_empty());
    assert_eq!(
        history(&app).await,
        vec![
            ("rules".into(), "".into(), "2026.11".into(), "ok".into(), "".into()),
            ("rules".into(), "2026.11".into(), "2026.12".into(), "ok".into(), "".into())
        ]
    );
}

#[tokio::test]
async fn broken_or_forged_releases_are_refused_and_nothing_changes() {
    let client = Client::for_tests(base());
    let _serial = SERIAL.lock().await;
    let app = TestApp::new("rules-refused").await;
    let good = publish("2027.01", &good_rules("JAN"), |_| {});
    rules_bundle::install_from_release(&app.ctx, &client, &good.release).await.unwrap();
    let current = rules_bundle::current_path(&app.root);

    let forged_manifest = publish("2027.02", &good_rules("FEB"), |files| {
        let other = SigningKey::from_bytes(&[4u8; 32]);
        let manifest = files[&format!("{DOWNLOAD}/rules-2027.02/omnia-rules-manifest.json")].clone();
        files.insert(format!("{DOWNLOAD}/rules-2027.02/omnia-rules-manifest.json.sig"), STANDARD.encode(other.sign(&manifest).to_bytes()).into_bytes());
    });
    assert_eq!(rules_bundle::install_from_release(&app.ctx, &client, &forged_manifest.release).await.unwrap_err(), UpdateError::BadSignature);

    let swapped_bundle = publish("2027.03", &good_rules("MAR"), |files| {
        // another bundle of the same size: the manifest hash no longer matches
        let path = format!("{DOWNLOAD}/rules-2027.03/omnia-rules-2027.03.bundle");
        let last = files[&path].len() - 1;
        files.get_mut(&path).unwrap()[last] ^= 1;
    });
    assert_eq!(rules_bundle::install_from_release(&app.ctx, &client, &swapped_bundle.release).await.unwrap_err(), UpdateError::BadChecksum);
    assert!(!app.root.join("data/rules/incoming.bundle").exists(), "partial download removed");

    let forged_bundle_sig = publish("2027.04", &good_rules("APR"), |files| {
        files.insert(format!("{DOWNLOAD}/rules-2027.04/omnia-rules-2027.04.bundle.sig"), sign(b"something else").into_bytes());
    });
    assert_eq!(rules_bundle::install_from_release(&app.ctx, &client, &forged_bundle_sig.release).await.unwrap_err(), UpdateError::BadSignature);

    // signed and well formed, but no rule compiles: refused before the switch
    let not_compiling = publish("2027.05", &[("omnia/bad.yar", b"rule { nonsense".to_vec())], |_| {});
    assert_eq!(rules_bundle::install_from_release(&app.ctx, &client, &not_compiling.release).await.unwrap_err(), UpdateError::BadAnswer);
    // the daily check retrying the same release records the failure once
    assert_eq!(rules_bundle::install_from_release(&app.ctx, &client, &not_compiling.release).await.unwrap_err(), UpdateError::BadAnswer);

    let missing = publish("2027.06", &good_rules("JUN"), |files| {
        files.remove(&format!("{DOWNLOAD}/rules-2027.06/omnia-rules-2027.06.bundle.sig"));
    });
    let mut missing_release = missing.release.clone();
    missing_release.assets.retain(|a| !a.name.ends_with(".bundle.sig"));
    assert_eq!(rules_bundle::install_from_release(&app.ctx, &client, &missing_release).await.unwrap_err(), UpdateError::NotFound);

    assert_eq!(std::fs::read(&current).unwrap(), good.bundle, "the installed bundle is untouched");
    assert_eq!(rules_bundle::rules_status(&app.ctx).await["version"], "2027.01");
    let codes: Vec<(String, String, String)> = history(&app).await.into_iter().map(|(_, _, to, result, code)| (to, result, code)).collect();
    assert_eq!(
        codes,
        vec![
            ("2027.01".into(), "ok".into(), "".into()),
            ("2027.02".into(), "failed".into(), "bad_signature".into()),
            ("2027.03".into(), "failed".into(), "bad_checksum".into()),
            ("2027.04".into(), "failed".into(), "bad_signature".into()),
            ("2027.05".into(), "failed".into(), "bad_answer".into()),
            ("2027.06".into(), "failed".into(), "not_found".into()),
        ]
    );
}

#[test]
fn the_real_rules_compile_the_same_from_a_signed_bundle() {
    base();
    let root = temp_root("real");
    let bundle = format::pack_dir(&repo_rules(), "2026.12").unwrap();
    install_bundle(&root, &bundle, Some(&sign(&bundle)));
    let started = std::time::Instant::now();
    let from_bundle = Engine::new(&root, false).rules().expect("bundle compiles").iter().len();
    eprintln!("bundle: {from_bundle} rules compiled in {} ms", started.elapsed().as_millis());
    let builtin = Engine::new(Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap(), false).rules().unwrap().iter().len();
    assert_eq!(from_bundle, builtin);
    std::fs::remove_dir_all(&root).unwrap();
}
