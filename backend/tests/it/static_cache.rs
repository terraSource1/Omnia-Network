// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 4c (server acceptance tests): after a go-live the open page showed a dash in every card
//! until a reload. The page reads the server's build id (`GET /api/system/version`, nothing else in
//! it), loads every module as `js/x.js?v=<build>` (frontend/js/boot_guard.js) and the static files
//! are always revalidated: `no-cache` with an ETag that follows the file, `no-store` for `/` and
//! the login page. A changed frontend gives a new build id, so new module URLs.

use crate::common;

use axum::body::Body;
use axum::http::{header, HeaderMap, Request, StatusCode};
use common::{json_body, session_with_user, TestApp, LAN_CLIENT};
use std::path::{Path, PathBuf};
use tower::ServiceExt;

fn frontend(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("omnia-static-cache-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("js")).unwrap();
    std::fs::write(dir.join("index.html"), "<html><script src=\"js/boot_guard.js\"></script></html>").unwrap();
    std::fs::write(dir.join("login.html"), "<html>login</html>").unwrap();
    std::fs::write(dir.join("style.css"), "body{}").unwrap();
    std::fs::write(dir.join("js/core.js"), "// core v1").unwrap();
    dir
}

async fn get(app: &TestApp, uri: &str, headers: &[(&str, &str)]) -> (StatusCode, HeaderMap, String) {
    let mut request = Request::get(uri);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let res = app.from(LAN_CLIENT).oneshot(request.body(Body::empty()).unwrap()).await.unwrap();
    let (status, headers) = (res.status(), res.headers().clone());
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
    (status, headers, String::from_utf8_lossy(&bytes).into_owned())
}

fn header_of<'a>(headers: &'a HeaderMap, name: header::HeaderName) -> &'a str {
    headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("")
}

async fn build_of(app: &TestApp) -> String {
    let token = session_with_user(&app.pool, "viewer", "Viewer").await;
    let res = app
        .from(LAN_CLIENT)
        .oneshot(Request::get("/api/system/version").header("cookie", format!("omnia_session={token}")).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = json_body(res).await;
    // the version and the build id only: no path, host or other detail of the install
    let mut keys: Vec<&String> = body.as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(keys, ["build", "version"], "{body}");
    body["build"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn the_build_id_follows_the_frontend_and_tags_the_module_urls() {
    let web = frontend("build");
    let first = TestApp::with_web_dir("static-cache-build-1", Some(web.clone())).await;
    let build = build_of(&first).await;
    assert!(build.len() == 16 && build.chars().all(|c| c.is_ascii_hexdigit()), "{build}");
    assert_eq!(build, &*first.ctx.build_id);

    // the versioned URL a page asks for is the same file (the query is not part of the path)
    let (status, headers, body) = get(&first, &format!("/js/core.js?v={build}"), &[]).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "// core v1"));
    assert_eq!(header_of(&headers, header::CACHE_CONTROL), "no-cache");
    let etag = header_of(&headers, header::ETAG).to_string();
    assert!(etag.starts_with('"') && etag.len() > 2, "{etag}");

    // a go-live: a changed module, a new start, a new build id (so new module URLs) and a new ETag
    std::fs::write(web.join("js/core.js"), "// core v2, a newer module").unwrap();
    let second = TestApp::with_web_dir("static-cache-build-2", Some(web.clone())).await;
    let newer = build_of(&second).await;
    assert_ne!(build, newer, "a changed frontend gives a new build id");
    let (status, headers, body) = get(&second, &format!("/js/core.js?v={newer}"), &[("if-none-match", &etag)]).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "// core v2, a newer module"), "the old ETag does not match the new file");
    assert_ne!(header_of(&headers, header::ETAG), etag);
    let _ = std::fs::remove_dir_all(&web);
}

#[tokio::test]
async fn static_files_are_always_revalidated() {
    let web = frontend("headers");
    let app = TestApp::with_web_dir("static-cache-headers", Some(web.clone())).await;
    for uri in ["/js/core.js", "/js/core.js?v=0123456789abcdef", "/style.css", "/index.html"] {
        let (status, headers, _) = get(&app, uri, &[]).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        let cache = header_of(&headers, header::CACHE_CONTROL);
        assert_eq!(cache, "no-cache", "{uri}: the browser asks again every time");
        assert!(!header_of(&headers, header::ETAG).is_empty(), "{uri}: an ETag makes the revalidation cheap");
        // the answer to a revalidation keeps the same rule
        let etag = header_of(&headers, header::ETAG).to_string();
        let (status, headers, body) = get(&app, uri, &[("if-none-match", &etag)]).await;
        assert_eq!((status, body.as_str()), (StatusCode::NOT_MODIFIED, ""), "{uri}");
        assert_eq!(header_of(&headers, header::CACHE_CONTROL), "no-cache", "{uri}: 304");
    }
    // the page shell and the frozen login page are never stored at all
    for uri in ["/", "/login.html"] {
        let (status, headers, _) = get(&app, uri, &[]).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        assert_eq!(header_of(&headers, header::CACHE_CONTROL), "no-store, no-cache, must-revalidate, max-age=0", "{uri}");
    }
    let _ = std::fs::remove_dir_all(Path::new(&web));
}
