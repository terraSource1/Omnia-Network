// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 4l (Omnia as an installed web app): the real `frontend/` folder serves what a browser
//! needs to offer "Install app". `/sw.js` comes from the root (so its scope is the whole app) as
//! JavaScript, always revalidated (`no-cache`, so a new version replaces the old one) and without
//! signing in; `/manifest.json` is JSON with the icons it names, served as PNG. No server change was
//! needed: these are ordinary static files of the fallback (static_files.rs).

use crate::common;

use axum::body::Body;
use axum::http::{header, HeaderMap, Request, StatusCode};
use common::{TestApp, LAN_CLIENT};
use std::path::PathBuf;
use tower::ServiceExt;

async fn get(app: &TestApp, uri: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
    let res = app.from(LAN_CLIENT).oneshot(Request::get(uri).body(Body::empty()).unwrap()).await.unwrap();
    let (status, headers) = (res.status(), res.headers().clone());
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
    (status, headers, bytes.to_vec())
}

fn header_of(headers: &HeaderMap, name: header::HeaderName) -> &str {
    headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("")
}

#[tokio::test]
async fn the_service_worker_and_the_manifest_are_served_for_installing_the_app() {
    let web = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../frontend");
    let app = TestApp::with_web_dir("pwa-static", Some(web)).await;

    // no session cookie: the browser fetches the worker and the manifest on its own
    let (status, headers, body) = get(&app, "/sw.js").await;
    assert_eq!(status, StatusCode::OK);
    assert!(header_of(&headers, header::CONTENT_TYPE).starts_with("text/javascript"), "{headers:?}");
    assert_eq!(header_of(&headers, header::CACHE_CONTROL), "no-cache", "a new version must replace the old one");
    assert!(header_of(&headers, header::HeaderName::from_static("content-security-policy")).contains("default-src 'self'"));
    let script = String::from_utf8(body).unwrap();
    assert!(script.contains("notificationclick"), "{script}");

    let (status, headers, body) = get(&app, "/manifest.json").await;
    assert_eq!(status, StatusCode::OK);
    assert!(header_of(&headers, header::CONTENT_TYPE).starts_with("application/json"), "{headers:?}");
    let manifest: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(manifest["name"], "Omnia-Network");
    assert_eq!(manifest["display"], "standalone");
    let icons = manifest["icons"].as_array().unwrap();
    assert!(icons.iter().any(|i| i["purpose"] == "maskable"));
    for icon in icons {
        let (status, headers, _) = get(&app, &format!("/{}", icon["src"].as_str().unwrap())).await;
        assert_eq!((status, header_of(&headers, header::CONTENT_TYPE)), (StatusCode::OK, "image/png"), "{icon}");
    }
}
