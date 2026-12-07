// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Nothing is forwarded to another backend: an unknown `/api/...` or `/ws/...` path is a clean
//! 404 JSON answered here, even with a leftover `OMNIA_UPSTREAM`, and static files still work.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp};
use std::time::Duration;
use tower::ServiceExt;

const LOCAL: &str = "127.0.0.1:50000";

#[tokio::test]
async fn unknown_api_path_is_a_404_json_and_nothing_is_forwarded() {
    // a listener where an old upstream would be: it must never see a connection
    let trap = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    std::env::set_var("OMNIA_UPSTREAM", format!("http://{}", trap.local_addr().unwrap()));
    let app = TestApp::new("unknown-routes-api").await;

    for (method, path) in [("GET", "/api/x"), ("POST", "/api/no/such/route"), ("DELETE", "/api"), ("GET", "/ws/no-such-socket")] {
        let request = Request::builder().method(method).uri(path).body(Body::empty()).unwrap();
        let response = app.from(LOCAL).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {path}");
        assert_eq!(response.headers()["content-type"], "application/json", "{method} {path}");
        assert_eq!(response.headers()["x-content-type-options"], "nosniff", "{method} {path}");
        assert_eq!(json_body(response).await, serde_json::json!({ "detail": "Not Found" }), "{method} {path}");
    }

    let attempt = tokio::time::timeout(Duration::from_millis(300), trap.accept()).await;
    assert!(attempt.is_err(), "the app opened a connection to the old upstream address");
}

#[tokio::test]
async fn static_files_are_still_served() {
    let app = TestApp::new("unknown-routes-static").await;
    std::fs::create_dir_all(app.root.join("frontend")).unwrap();
    std::fs::write(app.root.join("frontend/hello.html"), "<p>hi</p>").unwrap();
    // the web folder is mounted when the router is built, so build it again with the folder in place
    let router = omnia_backend_rust::app::router(app.ctx.clone())
        .layer(axum::extract::connect_info::MockConnectInfo(LOCAL.parse::<std::net::SocketAddr>().unwrap()));

    let page = router.clone().oneshot(Request::get("/hello.html").header("host", LOCAL).body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let body = axum::body::to_bytes(page.into_body(), 1 << 16).await.unwrap();
    assert_eq!(&body[..], b"<p>hi</p>");

    let missing = router.oneshot(Request::get("/no-such-page.html").header("host", LOCAL).body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    assert_eq!(json_body(missing).await, serde_json::json!({ "detail": "Not Found" }));
}
