// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Security test 2026-11-16, group G4: cross-site requests (B2), the old broadcast route and
//! WebSockets of revoked sessions (B7), sessions after a credential reset (B4) and the public
//! setup status (I4). The logo format (I2) is checked on pack logos (`packs.rs`): since session 4g
//! there is no logo upload.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, session_with_user, TestApp, LAN_CLIENT};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

const HOST: &str = "omnia.lan:8000";
const RESCUE_KEY: &str = "OMNIA-RESCUE-AAAA-BBBB-CCCC-DDDD";
const STRONG: &str = "Tram-Verde-Lago-42";
const DISMISS_ALL: &str = "/api/security/threats/dismiss-all";
const PROTECTED: &str = "/api/settings/session-timeout";
const BOUNDARY: &str = "omnia-test-boundary";

async fn send(app: &TestApp, request: Request<Body>) -> Response {
    app.from(LAN_CLIENT).oneshot(request).await.unwrap()
}

/// A request of the admin's browser: cookie session, Host `HOST`, the extra headers given.
fn request(method: &str, uri: &str, token: &str, headers: &[(&str, &str)], body: impl Into<Body>) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri).header("host", HOST).header("cookie", format!("omnia_session={token}"));
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder.body(body.into()).unwrap()
}

async fn status(app: &TestApp, method: &str, uri: &str, token: &str, headers: &[(&str, &str)]) -> StatusCode {
    send(app, request(method, uri, token, headers, Body::empty())).await.status()
}

fn multipart(filename: &str, bytes: &[u8]) -> (String, Vec<u8>) {
    let mut body = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(bytes);
    body.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={BOUNDARY}"), body)
}

// ---------- B2: cross-site requests ----------

#[tokio::test]
async fn a_state_changing_request_from_another_origin_is_refused() {
    let app = TestApp::new("s20o-csrf-origin").await;
    let token = session_with_user(&app.pool, "boss", "Administrator").await;
    let post = |headers: &'static [(&'static str, &'static str)]| status(&app, "POST", DISMISS_ALL, &token, headers);

    assert_eq!(post(&[("origin", "http://evil.example")]).await, StatusCode::FORBIDDEN);
    assert_eq!(post(&[("origin", "http://omnia.lan:9000")]).await, StatusCode::FORBIDDEN, "another port of the same host");
    assert_eq!(post(&[("origin", "null")]).await, StatusCode::FORBIDDEN);
    assert_eq!(post(&[("referer", "http://evil.example/page.html")]).await, StatusCode::FORBIDDEN);
    assert_eq!(post(&[("origin", "http://evil.example"), ("referer", "http://omnia.lan:8000/")]).await, StatusCode::FORBIDDEN);

    assert_eq!(post(&[("origin", "http://omnia.lan:8000")]).await, StatusCode::OK);
    assert_eq!(post(&[("origin", "https://OMNIA.lan:8000")]).await, StatusCode::OK, "host and port count, not the scheme");
    assert_eq!(post(&[("referer", "http://omnia.lan:8000/index.html#x")]).await, StatusCode::OK);
    // security test 2026-11-17 (M5): a configured CORS origin never writes with the session cookie
    assert_eq!(post(&[("origin", "http://localhost:8000")]).await, StatusCode::FORBIDDEN, "a configured CORS origin, with the cookie");
    // T-015: a cookie write that names no page is refused (a browser always sends Origin) ...
    let bare = app.script_from(LAN_CLIENT).oneshot(request("POST", DISMISS_ALL, &token, &[], Body::empty())).await.unwrap();
    assert_eq!(bare.status(), StatusCode::FORBIDDEN, "the session cookie without Origin or Referer");
    // ... a client without the cookie (agents, scripts, curl) sends neither header and meets the session check
    let anonymous = Request::post(DISMISS_ALL).header("host", HOST).body(Body::empty()).unwrap();
    assert_eq!(app.script_from(LAN_CLIENT).oneshot(anonymous).await.unwrap().status(), StatusCode::UNAUTHORIZED);

    // behind Caddy: Host without port, the page's origin is https on the default port
    let behind_proxy = |origin: &'static str| {
        let request = Request::post(DISMISS_ALL)
            .header("host", "192.0.2.251")
            .header("origin", origin)
            .header("cookie", format!("omnia_session={token}"))
            .body(Body::empty())
            .unwrap();
        send(&app, request)
    };
    assert_eq!(behind_proxy("https://192.0.2.251").await.status(), StatusCode::OK);
    assert_eq!(behind_proxy("https://192.0.2.251:8443").await.status(), StatusCode::FORBIDDEN);

    // a trusted proxy (OMNIA_TRUSTED_PROXY) names the browser's address in X-Forwarded-Host and -Proto
    // (process-wide: an address no other test of this binary uses, never unset)
    omnia_backend_rust::firewall::set_trusted_proxies("127.0.0.9");
    let via_caddy = |peer: &'static str, origin: Option<&'static str>, forwarded_proto: &'static str| {
        let mut builder = Request::post(DISMISS_ALL)
            .header("host", "127.0.0.9:8000")
            .header("x-forwarded-host", "192.0.2.251")
            .header("x-forwarded-proto", forwarded_proto)
            .header("x-forwarded-for", "192.0.2.40")
            .header("cookie", format!("omnia_session={token}"));
        if let Some(origin) = origin {
            builder = builder.header("origin", origin);
        }
        app.script_from(peer).oneshot(builder.body(Body::empty()).unwrap())
    };
    assert_eq!(via_caddy("127.0.0.9:40000", Some("https://192.0.2.251"), "https").await.unwrap().status(), StatusCode::OK);
    assert_eq!(via_caddy("127.0.0.9:40000", None, "https").await.unwrap().status(), StatusCode::FORBIDDEN, "no page named, behind the proxy too");
    assert_eq!(via_caddy("127.0.0.9:40000", Some("http://192.0.2.251"), "https").await.unwrap().status(), StatusCode::FORBIDDEN, "an http page for an https address");
    assert_eq!(via_caddy("127.0.0.9:40000", Some("http://127.0.0.9:8000"), "https").await.unwrap().status(), StatusCode::FORBIDDEN, "the proxy's upstream is not the page");
    // the same forwarded headers from a peer that is not trusted are ignored: the Host counts
    assert_eq!(via_caddy("127.0.0.10:40000", Some("https://192.0.2.251"), "https").await.unwrap().status(), StatusCode::FORBIDDEN);

    // reads are left alone
    assert_eq!(status(&app, "GET", "/api/system/branding", &token, &[("origin", "http://evil.example")]).await, StatusCode::OK);
}

#[tokio::test]
async fn form_bodies_are_refused_on_api_writes() {
    let app = TestApp::new("s20o-csrf-forms").await;
    let token = session_with_user(&app.pool, "boss", "Administrator").await;
    let same = ("origin", "http://omnia.lan:8000");
    for content_type in ["application/x-www-form-urlencoded", "text/plain;charset=UTF-8", "TEXT/PLAIN", "multipart/form-data; boundary=x"] {
        let response = send(&app, request("POST", DISMISS_ALL, &token, &[same, ("content-type", content_type)], "a=1")).await;
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE, "{content_type}");
    }
    let json = send(&app, request("POST", DISMISS_ALL, &token, &[same, ("content-type", "application/json")], "{}")).await;
    assert_eq!(json.status(), StatusCode::OK);

    // the upload routes take multipart
    let (content_type, body) = multipart("assets.csv", b"name\n");
    let upload = send(&app, request("POST", "/api/fleet/assets/import-csv", &token, &[same, ("content-type", &content_type)], body)).await;
    assert_eq!(upload.status(), StatusCode::OK);
}

#[tokio::test]
async fn a_backup_is_created_by_post_only() {
    let app = TestApp::new("s20o-backup-post").await;
    let token = session_with_user(&app.pool, "boss", "Administrator").await;
    assert_eq!(status(&app, "GET", "/api/system/backup/download", &token, &[]).await, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(status(&app, "GET", "/api/system/backup/download?format=csv", &token, &[]).await, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(status(&app, "GET", "/api/system/backup-db", &token, &[]).await, StatusCode::METHOD_NOT_ALLOWED);
    let backups = app.root.join("data/backups");
    let count = || std::fs::read_dir(&backups).map(|d| d.count()).unwrap_or(0);
    assert_eq!(count(), 0, "a refused GET creates nothing");

    let created = send(&app, request("POST", "/api/system/backup/download", &token, &[("origin", "http://omnia.lan:8000")], Body::empty())).await;
    assert_eq!(created.status(), StatusCode::OK);
    let disposition = created.headers()["content-disposition"].to_str().unwrap().to_string();
    let name = disposition.split('"').nth(1).unwrap().to_string();
    assert!(backups.join(&name).exists());
    assert_eq!(status(&app, "POST", "/api/system/backup/download", &token, &[("origin", "http://evil.example")]).await, StatusCode::FORBIDDEN);

    // downloading a backup that exists stays a plain link
    let before = count();
    let download = status(&app, "GET", &format!("/api/system/backup/download?filename={name}"), &token, &[]).await;
    assert_eq!(download, StatusCode::OK);
    assert_eq!(count(), before, "a download creates nothing");
}

// ---------- B7: broadcast route and revoked WebSockets ----------

#[tokio::test]
async fn the_internal_broadcast_route_is_gone() {
    let app = TestApp::new("s20o-broadcast").await;
    let request = Request::post("/internal/broadcast")
        .header("host", "127.0.0.1:8000")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"type":"verify","message":"hello"}"#))
        .unwrap();
    let response = app.from("127.0.0.1:50000").oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

/// One WebSocket frame: (opcode, payload); None when the connection ended.
async fn read_frame(stream: &mut tokio::net::TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await.ok()?;
    let len = match head[1] & 0x7f {
        126 => {
            let mut ext = [0u8; 2];
            stream.read_exact(&mut ext).await.ok()?;
            u16::from_be_bytes(ext) as usize
        }
        127 => {
            let mut ext = [0u8; 8];
            stream.read_exact(&mut ext).await.ok()?;
            u64::from_be_bytes(ext) as usize
        }
        n => n as usize,
    };
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await.ok()?;
    Some((head[0] & 0x0f, payload))
}

#[tokio::test]
async fn an_open_websocket_closes_after_logout() {
    let app = TestApp::new("s20o-ws-logout").await;
    let token = session_with_user(&app.pool, "mara", "Worker").await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = app.router.clone();
    tokio::spawn(async move {
        axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });

    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    // a non-loopback Host: the local console would not need the session at all
    let handshake = format!(
        "GET /ws/it-assets HTTP/1.1\r\nHost: omnia.lan\r\nOrigin: http://omnia.lan\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: omnia_session={token}\r\n\r\n"
    );
    stream.write_all(handshake.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    while !answer.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).await.unwrap();
        answer.push(byte[0]);
    }
    assert!(String::from_utf8_lossy(&answer).starts_with("HTTP/1.1 101"), "{}", String::from_utf8_lossy(&answer));
    let (opcode, welcome) = read_frame(&mut stream).await.unwrap();
    assert_eq!(opcode, 1);
    assert!(String::from_utf8_lossy(&welcome).contains("connected"));

    let logout = Request::post("/api/logout").header("host", "omnia.lan").header("cookie", format!("omnia_session={token}")).body(Body::empty()).unwrap();
    assert_eq!(send(&app, logout).await.status(), StatusCode::OK);

    let closed = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match read_frame(&mut stream).await {
                None => return true,
                Some((8, _)) => return true,
                Some(_) => continue,
            }
        }
    })
    .await;
    assert_eq!(closed, Ok(true), "the socket of a revoked session must close");
}

// ---------- B4: sessions after a credential reset ----------

async fn with_rescue_key(app: &TestApp) {
    sqlx::query("INSERT INTO system_settings (key, value) VALUES ('recovery_key_hash', ?)")
        .bind(omnia_backend_rust::passwords::hash_password(RESCUE_KEY))
        .execute(&app.pool)
        .await
        .unwrap();
}

fn rescue(username: &str) -> Request<Body> {
    Request::post("/api/setup/rescue-reset")
        .header("host", HOST)
        .header("content-type", "application/json")
        .body(Body::from(format!(r#"{{"username":"{username}","rescue_key":"{RESCUE_KEY}","new_password":"{STRONG}"}}"#)))
        .unwrap()
}

#[tokio::test]
async fn the_rescue_reset_ends_the_sessions_of_the_account() {
    let app = TestApp::new("s20o-rescue-sessions").await;
    with_rescue_key(&app).await;
    let token = session_with_user(&app.pool, "boss", "Administrator").await;
    assert_eq!(status(&app, "GET", PROTECTED, &token, &[]).await, StatusCode::OK);
    let done = send(&app, rescue("boss")).await;
    assert_eq!(done.status(), StatusCode::OK);
    assert_eq!(status(&app, "GET", PROTECTED, &token, &[]).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_rescue_key_resets_administrators_only() {
    let app = TestApp::new("s20o-rescue-admins").await;
    with_rescue_key(&app).await;
    session_with_user(&app.pool, "mara", "Worker").await;
    session_with_user(&app.pool, "boss", "Manager").await;
    session_with_user(&app.pool, "itm", "IT Manager").await;
    for user in ["mara", "boss"] {
        let refused = send(&app, rescue(user)).await;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{user}");
        assert_eq!(json_body(refused).await["code"], "rescue_not_admin");
        let password: String = sqlx::query_scalar("SELECT password FROM users WHERE username = ?").bind(user).fetch_one(&app.pool).await.unwrap();
        assert_eq!(password, "x", "{user}'s password is unchanged");
    }
    // the key was not used up by the refusals
    assert_eq!(send(&app, rescue("itm")).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn reset_admin_ends_the_sessions_of_the_account() {
    let app = TestApp::new("s20o-reset-admin").await;
    let token = session_with_user(&app.pool, "boss", "Administrator").await;
    let other = session_with_user(&app.pool, "anna", "Administrator").await;
    assert_eq!(status(&app, "GET", PROTECTED, &token, &[]).await, StatusCode::OK);
    omnia_backend_rust::reset_admin::reset_or_create_admin(&app.pool, "boss", STRONG, false).await.unwrap();
    assert_eq!(status(&app, "GET", PROTECTED, &token, &[]).await, StatusCode::UNAUTHORIZED);
    assert_eq!(status(&app, "GET", PROTECTED, &other, &[]).await, StatusCode::OK, "other accounts keep theirs");
}

// ---------- I4: the public setup status ----------

#[tokio::test]
async fn the_setup_status_does_not_count_administrators() {
    let app = TestApp::new("s20o-setup-status").await;
    session_with_user(&app.pool, "boss", "Administrator").await;
    let response = send(&app, Request::get("/api/setup/status").header("host", HOST).body(Body::empty()).unwrap()).await;
    let body = json_body(response).await;
    assert_eq!(body["initialized"], true);
    assert_eq!(body["can_setup"], false);
    assert!(body.get("admin_count").is_none(), "{body}");
}
