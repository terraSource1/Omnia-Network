// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Deep file analysis inside the directory malware scan: fake suspicious files built here give
//! `fileinspect:<id>` findings with their explanation key, the Lua interpreter + obfuscated
//! script trio of one folder is reported, the findings become a threat, and
//! `OMNIA_FILE_INSPECT=off` turns it all off. One test only: it changes the environment.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{TestApp, LAN_CLIENT};
use omnia_backend_rust::malware_engine::FILE_INSPECT_ENV;
use omnia_backend_rust::sessions;
use serde_json::{json, Value};
use std::path::Path;
use tower::ServiceExt;

async fn scan(app: &TestApp, token: &str, dir: &Path) -> Value {
    let body = json!({ "target_type": "directory", "target_path": dir.to_string_lossy(), "lang": "en" });
    let req = Request::builder()
        .method("POST")
        .uri("/api/security/scan-directory")
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.from(LAN_CLIENT).oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn rules(answer: &Value) -> Vec<String> {
    answer["threats"].as_array().unwrap().iter().filter_map(|t| t["rule"].as_str().map(String::from)).collect()
}

#[tokio::test]
async fn suspicious_files_are_explained_and_the_switch_turns_it_off() {
    let app = TestApp::new("file-inspect-scan").await;
    sqlx::query("DROP TABLE Asset_Hardware").execute(&app.pool).await.unwrap();
    omnia_backend_rust::schema::init_db(&app.pool).await.unwrap();
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();

    let dir = app.root.join("downloaded");
    std::fs::create_dir_all(&dir).unwrap();
    // macOS reports the temp folder through the /private symlink; the app returns the real path
    #[cfg(target_os = "macos")]
    let dir = dir.canonicalize().unwrap();
    std::fs::write(dir.join("run.ps1"), "[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')\n").unwrap();
    let escaped: String = "print('x')".bytes().map(|b| format!("\\{b}")).collect::<String>().repeat(10);
    std::fs::write(dir.join("main.lua"), format!("local s = \"{escaped}\"\nloadstring(s)()\n")).unwrap();
    std::fs::write(dir.join("luajit.exe"), b"not a real interpreter").unwrap();
    std::fs::write(dir.join("notes.md"), b"meeting at ten").unwrap();

    let answer = scan(&app, &admin, &dir).await;
    let found = rules(&answer);
    for rule in ["fileinspect:ps_amsi_bypass", "fileinspect:lua_load_encoded", "fileinspect:lua_malware_trio"] {
        assert!(found.iter().any(|r| r == rule), "{rule} missing: {answer}");
    }
    for threat in answer["threats"].as_array().unwrap() {
        let Some(id) = threat["rule"].as_str().unwrap_or_default().strip_prefix("fileinspect:") else { continue };
        assert_eq!(threat["explanation_key"], format!("fileinspect.{id}"));
        assert_eq!(threat["threat_type"], "MALWARE_FILE_DETECTED");
    }
    let trio = answer["threats"].as_array().unwrap().iter().find(|t| t["rule"] == "fileinspect:lua_malware_trio").unwrap();
    assert_eq!(trio["severity"], "CRITICAL");
    assert_eq!(trio["file"], dir.join("main.lua").to_string_lossy().as_ref());
    let rows: Vec<(String, String)> = sqlx::query_as("SELECT severity, details FROM Network_Threats").fetch_all(&app.pool).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, "CRITICAL");
    assert!(rows[0].1.contains("fileinspect:lua_malware_trio"), "{}", rows[0].1);

    std::env::set_var(FILE_INSPECT_ENV, "off");
    let answer = scan(&app, &admin, &dir).await;
    std::env::remove_var(FILE_INSPECT_ENV);
    assert_eq!(answer["threats_count"], 0, "{answer}");
}

#[test]
fn every_finding_is_explained_in_the_five_languages() {
    let locales = Path::new(env!("CARGO_MANIFEST_DIR")).join("../frontend/js/locales");
    for lang in ["it", "de", "en", "fr", "es"] {
        let text = std::fs::read_to_string(locales.join(format!("{lang}.json"))).unwrap();
        let keys: Value = serde_json::from_str(&text).unwrap();
        for kind in file_inspect::Kind::ALL {
            let key = kind.explanation_key();
            assert!(keys[&key].as_str().is_some_and(|t| !t.is_empty()), "{lang}: {key} missing");
        }
    }
}
