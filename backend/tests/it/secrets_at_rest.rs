// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Secrets at rest (`secret_box`): the SMTP password, the webhook secret and the Telegram bot token
//! are stored sealed (`sb1:`), shown masked, read back in clear only inside the server; values
//! written in clear by older versions are read as they are and sealed by the startup migration.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::alert_channels::{self, Channel};
use omnia_backend_rust::{notifier, secret_box, sessions};
use serde_json::{json, Value};
use tower::ServiceExt;

const SMTP_PASSWORD: &str = "smtp-Pässword-1";
const BOT_TOKEN: &str = "123456789:AAEhBP0av28qEbX5PzD_pK8ZxkRwzr5aq1A";

async fn send(app: &TestApp, token: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let request = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}"));
    let request = match body {
        Some(body) => request.header("content-type", "application/json").body(Body::from(body.to_string())),
        None => request.body(Body::empty()),
    };
    let response = app.from(LAN_CLIENT).oneshot(request.unwrap()).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

async fn raw_setting(app: &TestApp, key: &str) -> Value {
    let raw: String = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(key).fetch_one(&app.pool).await.unwrap();
    serde_json::from_str(&raw).unwrap()
}

fn email_body(password: &str) -> Value {
    json!({
        "enabled": false, "smtp_server": "smtp.acme.it", "smtp_port": 587, "smtp_user": "omnia@acme.it",
        "smtp_password": password, "use_tls": true, "use_ssl": false, "sender_name": "Omnia",
        "sender_email": "omnia@acme.it", "recipient_emails": ["it@acme.it"], "min_severity": "HIGH",
    })
}

#[tokio::test]
async fn smtp_password_is_sealed_masked_and_kept_on_a_masked_save() {
    let app = TestApp::new("secrets-smtp").await;
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    let (status, body) = send(&app, &admin, "POST", "/api/notifications/email", Some(email_body(SMTP_PASSWORD))).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let stored = raw_setting(&app, "email_alert_config").await["smtp_password"].as_str().unwrap().to_string();
    assert!(stored.starts_with(secret_box::PREFIX), "{stored}");
    assert!(!stored.contains("Pässword"));
    let (_, shown) = send(&app, &admin, "GET", "/api/notifications/email", None).await;
    assert_eq!(shown["config"]["smtp_password"], notifier::MASKED_PASSWORD);
    assert!(!shown.to_string().contains(SMTP_PASSWORD));
    assert_eq!(notifier::load_config_map(&app.pool).await["smtp_password"], SMTP_PASSWORD, "the server reads it in clear");

    // saving the masked value keeps the stored password (sealed again, still the same secret)
    let (status, _) = send(&app, &admin, "POST", "/api/notifications/email", Some(email_body(notifier::MASKED_PASSWORD))).await;
    assert_eq!(status, StatusCode::OK);
    let again = raw_setting(&app, "email_alert_config").await["smtp_password"].as_str().unwrap().to_string();
    assert!(again.starts_with(secret_box::PREFIX));
    assert_eq!(notifier::load_config_map(&app.pool).await["smtp_password"], SMTP_PASSWORD);
}

#[tokio::test]
async fn telegram_token_is_sealed_and_masked() {
    let app = TestApp::new("secrets-telegram").await;
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    let body = json!({"enabled": true, "chat_id": "-100123456", "bot_token": BOT_TOKEN, "min_severity": "HIGH"});
    let (status, answer) = send(&app, &admin, "POST", "/api/notifications/telegram", Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let stored = raw_setting(&app, alert_channels::TELEGRAM_KEY).await["bot_token"].as_str().unwrap().to_string();
    assert!(stored.starts_with(secret_box::PREFIX) && !stored.contains("AAEhBP0"), "{stored}");
    let (_, shown) = send(&app, &admin, "GET", "/api/notifications/telegram", None).await;
    assert!(!shown.to_string().contains(BOT_TOKEN), "{shown}");
    assert_eq!(alert_channels::load(&app.pool, Channel::Telegram).await.secret, BOT_TOKEN);
}

#[tokio::test]
async fn plaintext_secrets_are_read_then_sealed_by_the_migration() {
    let app = TestApp::new("secrets-migration").await;
    let mut email = email_body(SMTP_PASSWORD);
    email["enabled"] = json!(true);
    let rows = [
        ("email_alert_config", email.to_string()),
        (alert_channels::WEBHOOK_KEY, json!({"enabled": false, "url": "https://hooks.acme.it/x", "secret": "plain-webhook-secret", "min_severity": "HIGH"}).to_string()),
        (alert_channels::TELEGRAM_KEY, json!({"enabled": false, "chat_id": "-1001", "bot_token": BOT_TOKEN, "min_severity": "HIGH"}).to_string()),
    ];
    for (key, value) in rows {
        sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?)").bind(key).bind(value).execute(&app.pool).await.unwrap();
    }
    // before the migration the plaintext values still work
    assert_eq!(notifier::load_config_map(&app.pool).await["smtp_password"], SMTP_PASSWORD);
    assert_eq!(alert_channels::load(&app.pool, Channel::Webhook).await.secret, "plain-webhook-secret");

    assert!(notifier::seal_stored_password(&app.pool).await.unwrap());
    assert_eq!(alert_channels::seal_stored_secrets(&app.pool).await.unwrap(), 2);
    let email = raw_setting(&app, "email_alert_config").await;
    assert!(email["smtp_password"].as_str().unwrap().starts_with(secret_box::PREFIX));
    assert_eq!(email["enabled"], true, "the other fields are kept");
    assert_eq!(email["recipient_emails"], json!(["it@acme.it"]));
    assert!(raw_setting(&app, alert_channels::WEBHOOK_KEY).await["secret"].as_str().unwrap().starts_with(secret_box::PREFIX));
    assert!(raw_setting(&app, alert_channels::TELEGRAM_KEY).await["bot_token"].as_str().unwrap().starts_with(secret_box::PREFIX));
    assert_eq!(notifier::load_config_map(&app.pool).await["smtp_password"], SMTP_PASSWORD);
    assert_eq!(alert_channels::load(&app.pool, Channel::Webhook).await.secret, "plain-webhook-secret");
    assert_eq!(alert_channels::load(&app.pool, Channel::Telegram).await.secret, BOT_TOKEN);

    // a second start finds nothing left in clear
    assert!(!notifier::seal_stored_password(&app.pool).await.unwrap());
    assert_eq!(alert_channels::seal_stored_secrets(&app.pool).await.unwrap(), 0);
}

#[tokio::test]
async fn an_unreadable_sealed_secret_is_never_handed_out() {
    let app = TestApp::new("secrets-broken").await;
    // sealed with another key (or tampered): it reads as empty, never as the raw `sb1:` text
    let foreign = format!("{}{}", secret_box::PREFIX, "A".repeat(80));
    let webhook = json!({"enabled": true, "url": "https://hooks.acme.it/x", "secret": foreign, "min_severity": "HIGH"});
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?)").bind(alert_channels::WEBHOOK_KEY).bind(webhook.to_string()).execute(&app.pool).await.unwrap();
    let mut email = email_body("");
    email["smtp_password"] = json!(foreign);
    sqlx::query("INSERT INTO system_settings (key, value) VALUES ('email_alert_config', ?)").bind(email.to_string()).execute(&app.pool).await.unwrap();

    let channel = alert_channels::load(&app.pool, Channel::Webhook).await;
    assert_eq!(channel.secret, "");
    assert!(!channel.is_configured(), "the Admin is asked to re-enter it");
    assert_eq!(notifier::load_config_map(&app.pool).await["smtp_password"], "");
}
