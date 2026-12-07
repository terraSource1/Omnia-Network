// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Webhook and Telegram alert channels: HMAC signature, SSRF refusals, masked secrets,
//! Admin-only test route, and the POLICY_CHANGED alert on an Autopilot level change or a channel
//! switched off. A local receiver is reachable only through the test override
//! (`OMNIA_TESTING=1` + `OMNIA_TEST_WEBHOOK_PORT`), set once for this whole binary.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, TestApp, LAN_CLIENT};
use hmac::{Hmac, Mac};
use omnia_backend_rust::{alert_channels, secret_box, sessions};
use serde_json::{json, Value};
use sha2::Sha256;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use tower::ServiceExt;

const BOT_TOKEN: &str = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawQ";

struct Received {
    signature: String,
    body: Vec<u8>,
}

static RECEIVED: Mutex<Vec<Received>> = Mutex::new(Vec::new());

/// A tiny HTTP receiver on loopback, started once; its port is the test override.
fn receiver_port() -> u16 {
    static PORT: OnceLock<u16> = OnceLock::new();
    *PORT.get_or_init(|| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::env::set_var("OMNIA_TESTING", "1");
        std::env::set_var("OMNIA_TEST_WEBHOOK_PORT", port.to_string());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let _ = handle(stream);
            }
        });
        port
    })
}

fn handle(mut stream: std::net::TcpStream) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let (mut length, mut signature) = (0usize, String::new());
    loop {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            match name.trim().to_ascii_lowercase().as_str() {
                "content-length" => length = value.trim().parse().unwrap_or(0),
                "x-omnia-signature" => signature = value.trim().to_string(),
                _ => {}
            }
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    RECEIVED.lock().unwrap().push(Received { signature, body });
    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}

/// Waits for a delivery whose body contains `marker` and returns (signature, parsed body).
async fn delivery(marker: &str) -> (String, Vec<u8>) {
    for _ in 0..100 {
        if let Some(r) = RECEIVED.lock().unwrap().iter().find(|r| String::from_utf8_lossy(&r.body).contains(marker)) {
            return (r.signature.clone(), r.body.clone());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no webhook delivery containing {marker}");
}

fn hmac_hex(secret: &str, body: &[u8]) -> String {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

async fn send(app: &TestApp, token: &str, method: &str, uri: &str, body: &str) -> Response {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    app.from(LAN_CLIENT).oneshot(request).await.unwrap()
}

async fn admin(app: &TestApp) -> String {
    sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap()
}

async fn set_webhook(app: &TestApp, token: &str, secret: &str) {
    let url = format!("http://127.0.0.1:{}/hook", receiver_port());
    let body = json!({ "enabled": true, "url": url, "secret": secret, "min_severity": "LOW" }).to_string();
    let response = send(app, token, "POST", "/api/notifications/webhook", &body).await;
    assert_eq!(response.status(), StatusCode::OK, "{}", json_body(response).await);
}

#[test]
fn signature_is_the_hex_hmac_of_the_body() {
    let message = alert_channels::ChannelMessage {
        event: "TEST".into(),
        severity: "HIGH".into(),
        title: "t".into(),
        details: "d".into(),
        timestamp: "2026-11-03T10:00:00Z".into(),
    };
    let body = alert_channels::webhook_body(&message);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({ "event": "TEST", "severity": "HIGH", "title": "t", "details": "d", "timestamp": "2026-11-03T10:00:00Z" })
    );
    assert_eq!(alert_channels::signature("s3cret", &body), hmac_hex("s3cret", &body));
}

#[tokio::test]
async fn ssrf_targets_are_refused() {
    let port = receiver_port();
    let app = TestApp::new("alert-ext-ssrf").await;
    let token = admin(&app).await;
    for url in [
        "https://127.0.0.1/hook".to_string(),
        format!("http://127.0.0.1:{}/hook", port + 1),
        "https://169.254.169.254/latest/meta-data/".to_string(),
        "https://localhost/hook".to_string(),
        "https://[::1]/hook".to_string(),
        "https://0.0.0.0/hook".to_string(),
        "http://8.8.8.8/hook".to_string(),
        "ftp://files.acme.it/hook".to_string(),
        "https://user:pw@10.0.0.5/hook".to_string(),
    ] {
        let body = json!({ "enabled": true, "url": url, "secret": "x".repeat(20) }).to_string();
        let response = send(&app, &token, "POST", "/api/notifications/webhook", &body).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{url}");
    }
    let stored: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'webhook_alert_config'").fetch_optional(&app.pool).await.unwrap();
    assert!(stored.is_none(), "a refused URL was stored");
    // plain http to a private LAN host is allowed (not enabled: no send)
    let body = json!({ "enabled": false, "url": "http://192.168.1.20:8080/hook", "secret": "abc" }).to_string();
    assert_eq!(send(&app, &token, "POST", "/api/notifications/webhook", &body).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn secrets_are_masked_and_kept() {
    receiver_port();
    let app = TestApp::new("alert-ext-mask").await;
    let token = admin(&app).await;
    set_webhook(&app, &token, "webhook-secret-mask-1").await;
    let body = json!({ "enabled": true, "bot_token": BOT_TOKEN, "chat_id": "-1001234567890", "min_severity": "high" }).to_string();
    let response = send(&app, &token, "POST", "/api/notifications/telegram", &body).await;
    assert_eq!(response.status(), StatusCode::OK);

    for (uri, field) in [("/api/notifications/webhook", "secret"), ("/api/notifications/telegram", "bot_token")] {
        let response = send(&app, &token, "GET", uri, "").await;
        let config = json_body(response).await["config"].clone();
        assert_eq!(config[field], "********", "{uri}");
        let text = config.to_string();
        assert!(!text.contains("webhook-secret-mask-1") && !text.contains("AAHdq"), "{text}");
    }

    // a masked or empty secret keeps the stored one
    let masked = json!({ "enabled": true, "bot_token": "********", "chat_id": "@omnia_alerts", "min_severity": "HIGH" }).to_string();
    assert_eq!(send(&app, &token, "POST", "/api/notifications/telegram", &masked).await.status(), StatusCode::OK);
    let stored: String = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'telegram_alert_config'").fetch_one(&app.pool).await.unwrap();
    let stored: Value = serde_json::from_str(&stored).unwrap();
    // the token is kept, sealed at rest (`secret_box`)
    assert_eq!(secret_box::open(stored["bot_token"].as_str().unwrap()).unwrap(), BOT_TOKEN, "{stored}");
    assert_eq!(stored["chat_id"], "@omnia_alerts", "{stored}");

    // a token that could rewrite the fixed API URL is refused
    let bad = json!({ "enabled": true, "bot_token": "1/../../evil", "chat_id": "@omnia_alerts" }).to_string();
    assert_eq!(send(&app, &token, "POST", "/api/notifications/telegram", &bad).await.status(), StatusCode::BAD_REQUEST);

    let viewer = sessions::create(&app.pool, "eye", "Viewer", "10.99.0.7").await.unwrap();
    let status = json_body(send(&app, &viewer, "GET", "/api/alerts/status", "").await).await;
    assert_eq!(status["webhook"], json!({ "configured": true, "enabled": true, "min_severity": "LOW" }));
    assert_eq!(status["telegram"], json!({ "configured": true, "enabled": true, "min_severity": "HIGH" }));
    let text = status.to_string();
    assert!(!text.contains("127.0.0.1") && !text.contains("omnia_alerts") && !text.contains("AAHdq"), "{text}");
    // settings themselves are Admin only
    assert_eq!(send(&app, &viewer, "GET", "/api/notifications/webhook", "").await.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_route_is_admin_only_and_signed() {
    receiver_port();
    let app = TestApp::new("alert-ext-test-route").await;
    let token = admin(&app).await;
    set_webhook(&app, &token, "webhook-secret-test-2").await;
    for role in ["Manager", "Worker", "Viewer"] {
        let other = sessions::create(&app.pool, "someone", role, "10.99.0.7").await.unwrap();
        assert_eq!(send(&app, &other, "POST", "/api/alerts/test/webhook", "").await.status(), StatusCode::FORBIDDEN, "{role}");
    }
    assert_eq!(send(&app, &token, "POST", "/api/alerts/test/pigeon", "").await.status(), StatusCode::NOT_FOUND);
    assert_eq!(send(&app, &token, "POST", "/api/alerts/test/telegram", "").await.status(), StatusCode::BAD_REQUEST);

    // the receiver cannot tell two tests apart by content, so it checks the signature of each
    let response = send(&app, &token, "POST", "/api/alerts/test/webhook", "").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["success"], true);
    let found = RECEIVED.lock().unwrap().iter().any(|r| {
        let body: Value = serde_json::from_slice(&r.body).unwrap_or_default();
        body["event"] == "TEST" && r.signature == hmac_hex("webhook-secret-test-2", &r.body)
    });
    assert!(found, "test alert not received with a valid signature");
}

#[tokio::test]
async fn level_change_sends_a_policy_alert() {
    receiver_port();
    let app = TestApp::new("alert-ext-policy").await;
    let token = admin(&app).await;
    set_webhook(&app, &token, "webhook-secret-policy-3").await;
    let response = send(&app, &token, "PUT", "/api/automations/device_quarantine", r#"{"level": "confirm"}"#).await;
    assert_eq!(response.status(), StatusCode::OK);

    let (signature, body) = delivery("'device_quarantine' changed from off to confirm").await;
    assert_eq!(signature, hmac_hex("webhook-secret-policy-3", &body));
    let alert: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(alert["event"], "POLICY_CHANGED");
    assert_eq!(alert["severity"], "HIGH");
    assert!(alert["details"].as_str().unwrap().contains("Host: boss"), "{alert}");

    let response = send(&app, &token, "PUT", "/api/automations/new_device_triage", r#"{"level": "off"}"#).await;
    assert_eq!(response.status(), StatusCode::OK);
    let (_, body) = delivery("'new_device_triage' changed from suggest to off").await;
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap()["severity"], "MEDIUM");

    let audit = std::fs::read_to_string(app.root.join("logs/security_audit.log")).unwrap();
    assert!(audit.contains("[POLICY_CHANGED]") && audit.contains("device_quarantine") && audit.contains("by boss"), "{audit}");
}

#[tokio::test]
async fn disabling_a_channel_sends_a_last_alert_through_it() {
    receiver_port();
    let app = TestApp::new("alert-ext-disable").await;
    let token = admin(&app).await;
    set_webhook(&app, &token, "webhook-secret-off-4").await;
    let off = json!({ "enabled": false, "url": format!("http://127.0.0.1:{}/hook", receiver_port()), "secret": "", "min_severity": "LOW" }).to_string();
    assert_eq!(send(&app, &token, "POST", "/api/notifications/webhook", &off).await.status(), StatusCode::OK);
    let (signature, body) = delivery("Alert channel 'webhook' disabled").await;
    assert_eq!(signature, hmac_hex("webhook-secret-off-4", &body));
    let audit = std::fs::read_to_string(app.root.join("logs/security_audit.log")).unwrap();
    assert!(audit.contains("Alert channel 'webhook' disabled (by boss)"), "{audit}");
}
