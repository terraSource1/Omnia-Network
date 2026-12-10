// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `/.well-known/security.txt` (RFC 9116, session 20a part C): served from `frontend/.well-known/`
//! to anyone, without a session, as plain text, with a contact and an expiry date still ahead.

use crate::common;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use common::{TestApp, LAN_CLIENT};
use tower::ServiceExt;

fn repository_frontend() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../frontend")
}

async fn get(app: &TestApp, uri: &str) -> (StatusCode, String, String) {
    let res = app.from(LAN_CLIENT).oneshot(Request::get(uri).body(Body::empty()).unwrap()).await.unwrap();
    let status = res.status();
    let content_type = res.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let bytes = axum::body::to_bytes(res.into_body(), 64 * 1024).await.unwrap();
    (status, content_type, String::from_utf8(bytes.to_vec()).unwrap())
}

#[tokio::test]
async fn security_txt_is_served_without_a_session() {
    let app = TestApp::with_web_dir("security_txt", Some(repository_frontend())).await;
    let (status, content_type, body) = get(&app, "/.well-known/security.txt").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(content_type.starts_with("text/plain"), "{content_type}");
    assert_eq!(body, std::fs::read_to_string(repository_frontend().join(".well-known/security.txt")).unwrap());

    let field = |name: &str| body.lines().find_map(|l| l.strip_prefix(&format!("{name}: "))).map(str::to_string);
    let contact = field("Contact").expect("Contact is required");
    assert!(contact.starts_with("mailto:") || contact.starts_with("https://"), "{contact}");
    // RFC 9116: Expires is required and must stay in the future; renew it before each release
    let expires = field("Expires").expect("Expires is required");
    let expires = chrono::DateTime::parse_from_rfc3339(&expires).expect("Expires is an RFC 3339 date");
    let now = chrono::Utc::now();
    assert!(expires > now, "security.txt expired on {expires}: set a new Expires (at most one year ahead)");
    assert!(expires < now + chrono::Duration::days(400), "Expires should be at most about a year ahead");
    assert_eq!(body.lines().filter(|l| l.starts_with("Expires:")).count(), 1);
}

#[tokio::test]
async fn other_well_known_paths_are_not_found() {
    let app = TestApp::with_web_dir("security_txt_missing", Some(repository_frontend())).await;
    let (status, _, _) = get(&app, "/.well-known/change-password").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
