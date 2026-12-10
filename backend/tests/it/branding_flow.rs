// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The branding is read only (session 4g): the logo, the company name and the colours come from a
//! signed customisation pack (`tests/packs.rs`), a TerraSource service. The old upload, reset and
//! company-name routes are gone and change nothing.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp};
use image::{DynamicImage, ImageFormat};
use std::io::Cursor;
use tower::ServiceExt;

const LOCAL_CONSOLE: &str = "127.0.0.1:50000";
const BOUNDARY: &str = "omnia-test-boundary";

fn upload(bytes: &[u8]) -> Request<Body> {
    let mut body = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"logo.png\"\r\nContent-Type: application/octet-stream\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(bytes);
    body.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
    Request::post("/api/system/branding/logo")
        .header("content-type", format!("multipart/form-data; boundary={BOUNDARY}"))
        .body(Body::from(body))
        .unwrap()
}

async fn branding(app: &TestApp) -> serde_json::Value {
    let res = app.from(LOCAL_CONSOLE).oneshot(Request::get("/api/system/branding").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    json_body(res).await["branding"].clone()
}

#[tokio::test]
async fn the_branding_can_only_be_read() {
    let app = TestApp::new("branding").await;
    let before = branding(&app).await;
    assert_eq!(before["has_custom_logo"], false);
    assert_eq!(before["company_name"], "Omnia-Network");

    let mut png = Vec::new();
    DynamicImage::new_rgba8(120, 30).write_to(&mut Cursor::new(&mut png), ImageFormat::Png).unwrap();
    let uploaded = app.from(LOCAL_CONSOLE).oneshot(upload(&png)).await.unwrap().status();
    assert!(uploaded.is_client_error(), "{uploaded}");
    let name = Request::post("/api/system/branding/name").header("content-type", "application/json").body(Body::from(r#"{"company_name":"Acme"}"#)).unwrap();
    assert_eq!(app.from(LOCAL_CONSOLE).oneshot(name).await.unwrap().status(), StatusCode::NOT_FOUND);
    let reset = Request::delete("/api/system/branding/logo").body(Body::empty()).unwrap();
    assert_eq!(app.from(LOCAL_CONSOLE).oneshot(reset).await.unwrap().status(), StatusCode::NOT_FOUND);

    assert!(!app.root.join("data/branding/custom_logo.png").exists());
    assert_eq!(branding(&app).await, before, "nothing changed");
}
