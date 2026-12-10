// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Idle session expiry beyond session_timeout.rs: the session cookie, the local console, the
//! WebSocket handshake, and sessions that stay valid. Sessions are aged by moving `last_active`
//! back in the test database instead of sleeping.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::sessions;
use tower::ServiceExt;

const TIMEOUT_PATH: &str = "/api/settings/session-timeout";
const LOCAL_CONSOLE: &str = "127.0.0.1:51000";

async fn send(app: &TestApp, peer: &str, request: Request<Body>) -> Response {
    app.from(peer).oneshot(request).await.unwrap()
}

fn with_cookie(uri: &str, token: &str) -> axum::http::request::Builder {
    Request::get(uri).header("cookie", format!("theme=dark; omnia_session={token}"))
}

fn with_session(uri: &str, token: &str) -> Request<Body> {
    Request::get(uri).header("cookie", format!("omnia_session={token}")).body(Body::empty()).unwrap()
}

/// A session idle for `secs` seconds.
async fn idle_session(app: &TestApp, secs: f64) -> String {
    let token = sessions::create(&app.pool, "someone", "Worker", "10.99.0.7").await.unwrap();
    sqlx::query("UPDATE user_sessions SET last_active = last_active - ? WHERE token_hash = ?")
        .bind(secs)
        .bind(sessions::token_hash(&token))
        .execute(&app.pool)
        .await
        .unwrap();
    token
}

/// Seconds since the session's last recorded activity (None: the session row is gone).
async fn idle_secs(app: &TestApp, token: &str) -> Option<f64> {
    sqlx::query_scalar("SELECT CAST(strftime('%s', 'now') AS REAL) - last_active FROM user_sessions WHERE token_hash = ?")
        .bind(sessions::token_hash(token))
        .fetch_optional(&app.pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn an_expired_cookie_session_gets_the_expired_401() {
    let app = TestApp::new("expiry-cookie").await;
    sessions::set_idle_minutes(&app.pool, 5).await.unwrap();
    let token = idle_session(&app, 6.0 * 60.0).await;
    let response = send(&app, LAN_CLIENT, with_cookie(TIMEOUT_PATH, &token).body(Body::empty()).unwrap()).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(response.headers().get("x-omnia-session").and_then(|v| v.to_str().ok()), Some("expired"));
    assert_eq!(json_body(response).await["detail"], "Session expired");
    assert_eq!(idle_secs(&app, &token).await, None, "the session row is deleted");
}

// last_active is rewritten at most once a minute, so the sessions below idle past that first
#[tokio::test]
async fn the_background_header_works_with_the_cookie_too() {
    let app = TestApp::new("expiry-cookie-background").await;
    sessions::set_idle_minutes(&app.pool, 5).await.unwrap();
    let token = idle_session(&app, 120.0).await;
    let request = with_cookie(TIMEOUT_PATH, &token).header("x-omnia-background", "1").body(Body::empty()).unwrap();
    assert_eq!(send(&app, LAN_CLIENT, request).await.status(), StatusCode::OK);
    assert!(idle_secs(&app, &token).await.unwrap() >= 119.0, "background polling keeps the idle time");
    let request = with_cookie(TIMEOUT_PATH, &token).body(Body::empty()).unwrap();
    assert_eq!(send(&app, LAN_CLIENT, request).await.status(), StatusCode::OK);
    assert!(idle_secs(&app, &token).await.unwrap() < 5.0, "an ordinary request is activity");
}

#[tokio::test]
async fn a_session_within_the_timeout_stays_valid() {
    let app = TestApp::new("expiry-within").await;
    sessions::set_idle_minutes(&app.pool, 5).await.unwrap();
    let token = idle_session(&app, 4.0 * 60.0).await;
    assert_eq!(send(&app, LAN_CLIENT, with_session(TIMEOUT_PATH, &token)).await.status(), StatusCode::OK);
    assert!(idle_secs(&app, &token).await.unwrap() < 5.0);
}

#[tokio::test]
async fn with_an_explicit_never_a_long_idle_session_keeps_working_until_its_lifetime() {
    let app = TestApp::new("expiry-never-old").await;
    sessions::set_idle_minutes(&app.pool, 0).await.unwrap();
    let token = idle_session(&app, 11.0 * 3600.0).await;
    assert_eq!(send(&app, LAN_CLIENT, with_session(TIMEOUT_PATH, &token)).await.status(), StatusCode::OK);
    assert!(idle_secs(&app, &token).await.is_some(), "the session is kept");
}

#[tokio::test]
async fn the_local_console_gets_no_exception_with_an_expired_session() {
    let app = TestApp::new("expiry-local-console").await;
    sessions::set_idle_minutes(&app.pool, 5).await.unwrap();
    let token = idle_session(&app, 6.0 * 60.0).await;
    // loopback is no implicit admin (ADR 0001, section 8): an expired session ends like anywhere else
    let response = send(&app, LOCAL_CONSOLE, with_session(TIMEOUT_PATH, &token)).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(response.headers().get("x-omnia-session").map(|v| v.to_str().unwrap()), Some("expired"));
    assert_eq!(idle_secs(&app, &token).await, None, "the expired session is deleted");
    // and with no session at all
    assert_eq!(send(&app, LOCAL_CONSOLE, Request::get(TIMEOUT_PATH).body(Body::empty()).unwrap()).await.status(), StatusCode::UNAUTHORIZED);
}

/// Status code of a WebSocket handshake on /ws/it-assets carrying `token` as the session cookie.
/// The upgrade needs a real connection (oneshot answers 426), so the app is served on a loopback
/// port; the LAN Host keeps it from counting as the local console.
async fn websocket_handshake(app: &TestApp, token: &str) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let service = app.router.clone().into_make_service_with_connect_info::<std::net::SocketAddr>();
    let server = tokio::spawn(async move { axum::serve(listener, service).await });
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let request = format!(
        "GET /ws/it-assets HTTP/1.1\r\nHost: {LAN_CLIENT}\r\nOrigin: http://{LAN_CLIENT}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nCookie: omnia_session={token}\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut head = [0u8; 12];
    stream.read_exact(&mut head).await.unwrap();
    server.abort();
    String::from_utf8_lossy(&head[9..12]).parse().unwrap()
}

#[tokio::test]
async fn a_websocket_handshake_with_an_expired_session_is_refused() {
    let app = TestApp::new("expiry-websocket").await;
    sessions::set_idle_minutes(&app.pool, 5).await.unwrap();
    let token = idle_session(&app, 6.0 * 60.0).await;
    assert_eq!(websocket_handshake(&app, &token).await, 403);
    assert_eq!(idle_secs(&app, &token).await, None, "the session row is deleted");
}

// browsers cannot mark a WebSocket as background, and the fleet monitor reconnects every 5 s
#[tokio::test]
async fn a_websocket_handshake_is_not_activity() {
    let app = TestApp::new("expiry-websocket-idle").await;
    sessions::set_idle_minutes(&app.pool, 5).await.unwrap();
    let token = idle_session(&app, 120.0).await;
    assert_eq!(websocket_handshake(&app, &token).await, 101);
    assert!(idle_secs(&app, &token).await.unwrap() >= 119.0, "the handshake keeps the idle time");
}
