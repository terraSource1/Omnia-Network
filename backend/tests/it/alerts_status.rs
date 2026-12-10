// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `GET /api/alerts/status`: which alert channels reach someone, readable by every role and
//! without any SMTP setting in the answer.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::sessions;
use serde_json::{json, Value};
use tower::ServiceExt;

fn off() -> Value {
    json!({ "configured": false, "enabled": false, "min_severity": "MEDIUM" })
}

async fn status(app: &TestApp) -> (StatusCode, Value) {
    let viewer = sessions::create(&app.pool, "eye", "Viewer", "10.99.0.7").await.unwrap();
    let request = Request::get("/api/alerts/status").header("cookie", format!("omnia_session={viewer}")).body(Body::empty()).unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let code = response.status();
    (code, json_body(response).await)
}

async fn save_config(app: &TestApp, config: Value) {
    sqlx::query("INSERT INTO system_settings (key, value) VALUES ('email_alert_config', ?)")
        .bind(config.to_string())
        .execute(&app.pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn default_settings_report_email_not_configured() {
    let app = TestApp::new("alerts-status-default").await;
    let (code, body) = status(&app).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body, json!({ "email": { "configured": false, "enabled": false, "min_severity": "MEDIUM" }, "webhook": off(), "telegram": off(), "realtime": true }));
}

#[tokio::test]
async fn configured_email_is_reported_without_secrets() {
    let app = TestApp::new("alerts-status-configured").await;
    save_config(
        &app,
        json!({ "enabled": true, "smtp_server": "smtp.acme-secret.it", "smtp_user": "mailer@acme.it",
                "smtp_password": "hunter2-very-secret", "sender_email": "alerts@acme.it",
                "recipient_emails": ["it@acme.it"], "min_severity": "high" }),
    )
    .await;
    let (code, body) = status(&app).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body, json!({ "email": { "configured": true, "enabled": true, "min_severity": "HIGH" }, "webhook": off(), "telegram": off(), "realtime": true }));
    let text = body.to_string();
    for secret in ["smtp.acme-secret.it", "mailer@acme.it", "hunter2", "alerts@acme.it", "it@acme.it"] {
        assert!(!text.contains(secret), "{secret} leaked in {text}");
    }
}

#[tokio::test]
async fn placeholder_server_or_missing_recipients_are_not_configured() {
    let app = TestApp::new("alerts-status-placeholder").await;
    save_config(&app, json!({ "enabled": true, "smtp_server": "smtp.example.com", "recipient_emails": ["it@acme.it"], "min_severity": "bogus" })).await;
    let (_, body) = status(&app).await;
    assert_eq!(body["email"], json!({ "configured": false, "enabled": true, "min_severity": "MEDIUM" }));

    let app = TestApp::new("alerts-status-norecipient").await;
    save_config(&app, json!({ "enabled": true, "smtp_server": "smtp.acme.it", "recipient_emails": [] })).await;
    let (_, body) = status(&app).await;
    assert_eq!(body["email"]["configured"], json!(false));
}
