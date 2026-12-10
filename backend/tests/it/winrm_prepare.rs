// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 20a-ssh part B: "Prepare a PC". `GET /api/winrm/prepare` and the two PowerShell scripts
//! are Admin only (reads included); a download gives the repository file byte for byte as a
//! plain-text attachment and leaves one line in the security audit log; the scripts are built into
//! the binary, so an installed copy without the repository serves them too. The scripts stay pure
//! ASCII (Windows PowerShell 5.1 reads a file without BOM in the ANSI code page).

use crate::common;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use common::{TestApp, LAN_CLIENT};
use tower::ServiceExt;

const SETUP: &[u8] = include_bytes!("../../deploy/windows_vm/setup_winrm_https.ps1");
const UNDO: &[u8] = include_bytes!("../../deploy/windows_vm/undo_winrm_https.ps1");

async fn get(app: &TestApp, role: &str, uri: &str) -> axum::response::Response {
    let token = common::session_with_user(&app.pool, &format!("user-{}", role.replace(' ', "-")), role).await;
    let request = Request::builder().uri(uri).header("cookie", format!("omnia_session={token}")).body(Body::empty()).unwrap();
    app.from(LAN_CLIENT).oneshot(request).await.unwrap()
}

async fn bytes(response: axum::response::Response) -> Vec<u8> {
    axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap().to_vec()
}

fn audit_log(app: &TestApp) -> String {
    std::fs::read_to_string(app.root.join("logs/security_audit.log")).unwrap_or_default()
}

#[tokio::test]
async fn the_admin_downloads_the_repository_scripts_and_each_download_is_audited() {
    let app = TestApp::new("winrm-prepare-download").await;
    for (name, expected) in [("setup_winrm_https.ps1", SETUP), ("undo_winrm_https.ps1", UNDO)] {
        let response = get(&app, "Administrator", &format!("/api/winrm/prepare/{name}")).await;
        assert_eq!(response.status(), StatusCode::OK, "{name}");
        assert_eq!(response.headers()[header::CONTENT_TYPE], "text/plain; charset=utf-8");
        assert_eq!(response.headers()[header::CONTENT_DISPOSITION], format!("attachment; filename=\"{name}\"").as_str());
        assert_eq!(bytes(response).await, expected, "{name}: not the repository file");
    }
    let audit = audit_log(&app);
    let lines: Vec<&str> = audit.lines().filter(|l| l.contains("[WINRM_SCRIPT_DOWNLOADED]")).collect();
    assert_eq!(lines.len(), 2, "{audit}");
    assert!(lines[0].contains("setup_winrm_https.ps1") && lines[0].contains("user-Administrator"), "{}", lines[0]);
    assert!(lines[1].contains("undo_winrm_https.ps1"), "{}", lines[1]);
}

#[tokio::test]
async fn the_panel_gets_the_address_and_the_script_names() {
    let app = TestApp::new("winrm-prepare-info").await;
    let response = get(&app, "Administrator", "/api/winrm/prepare").await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = common::json_body(response).await;
    assert!(body["omnia_address"].as_str().is_some_and(|a| !a.is_empty()), "{body}");
    assert_eq!(body["scripts"], serde_json::json!(["setup_winrm_https.ps1", "undo_winrm_https.ps1"]));
}

#[tokio::test]
async fn below_admin_nothing_is_served_and_nothing_is_audited() {
    let app = TestApp::new("winrm-prepare-levels").await;
    // "IT Manager" is Admin level (access_control::role_level)
    for role in ["Manager", "Worker", "Viewer"] {
        for uri in ["/api/winrm/prepare", "/api/winrm/prepare/setup_winrm_https.ps1", "/api/winrm/prepare/undo_winrm_https.ps1"] {
            assert_eq!(get(&app, role, uri).await.status(), StatusCode::FORBIDDEN, "{role} {uri}");
        }
    }
    let request = Request::builder().uri("/api/winrm/prepare/setup_winrm_https.ps1").body(Body::empty()).unwrap();
    assert_eq!(app.from(LAN_CLIENT).oneshot(request).await.unwrap().status(), StatusCode::UNAUTHORIZED);
    assert!(!audit_log(&app).contains("WINRM_SCRIPT_DOWNLOADED"));
}

#[tokio::test]
async fn the_scripts_are_served_without_the_repository_files() {
    let app = TestApp::new("winrm-prepare-embedded").await;
    assert!(!app.root.join("backend/deploy/windows_vm").exists());
    let response = get(&app, "Administrator", "/api/winrm/prepare/undo_winrm_https.ps1").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(bytes(response).await, UNDO);
}

#[test]
fn the_scripts_are_ascii_and_the_setup_keeps_its_promises() {
    for (name, script) in [("setup", SETUP), ("undo", UNDO)] {
        assert!(script.is_ascii(), "{name}: non-ASCII byte (PowerShell 5.1 would misread it)");
    }
    let setup = std::str::from_utf8(SETUP).unwrap();
    // the network profile is checked before the first change (the state folder)
    let check = setup.find("Get-NetConnectionProfile").unwrap();
    assert!(check < setup.find("New-Item -ItemType Directory").unwrap());
    assert!(setup.contains("-Profile Domain, Private") && !setup.contains("-Profile Any"));
    // the framed block follows the order of the "Add PC" form
    let order = ["Name (optional)", "PC IP address or name", "Port   ", "Dedicated local account", "Password   ", "Certificate SHA-256 fingerprint"];
    let at: Vec<usize> = order.iter().map(|label| setup.find(&format!("  {label}")).unwrap_or_else(|| panic!("{label}"))).collect();
    assert!(at.windows(2).all(|w| w[0] < w[1]), "{at:?}");
    assert!(setup.contains("COPY THESE INTO OMNIA"));
    // never a Group Policy, never written to disk by the script
    assert!(!setup.contains("gpupdate") && !setup.contains("GroupPolicy"));
    assert!(!setup.contains("$plain |") && !setup.contains("Out-File"));
}
