// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Settings and test routes of the webhook and Telegram alert channels, and the
//! `POLICY_CHANGED` alert raised when an Admin changes an Autopilot level or switches an alert
//! channel off. Levels: `/api/notifications/*` is Admin for every method, `POST
//! /api/alerts/test/:channel` is Admin as every write without a lower rule.

use crate::alert_channels::{self, Channel, ChannelConfig, ChannelMessage};
use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::iot::advice::Lang;
use crate::notifier::{self, EmailConfig};
use crate::security_routes::current_user;
use crate::threats::ThreatRecord;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use std::net::SocketAddr;

pub const POLICY_CHANGED: &str = "POLICY_CHANGED";

/// A channel switched off: the alert about it still goes out through that channel once.
pub enum Farewell {
    Email(EmailConfig),
    Channel(ChannelConfig),
}

/// Who changed what, for the audit line and the alert.
pub struct PolicyChange {
    pub actor: String,
    pub client_ip: String,
    pub details: String,
    pub severity: &'static str,
}

/// Records the change in the security audit log and sends a `POLICY_CHANGED` alert through
/// every enabled channel (and through `farewell`, the channel just disabled). Never blocks.
pub fn policy_changed(ctx: &AppContext, change: PolicyChange, farewell: Option<Farewell>) {
    ctx.audit.record(POLICY_CHANGED, &format!("{} (by {})", change.details, change.actor), &change.client_ip);
    crate::audit_chain::chain_detached(&ctx.pool, &change.actor, &change.client_ip, "settings_changed:policy", &change.details);
    let record = ThreatRecord {
        id: None,
        threat_type: POLICY_CHANGED.into(),
        source_ip: change.client_ip,
        source_mac: String::new(),
        hostname: change.actor,
        vendor: String::new(),
        switch_port: None,
        severity: change.severity.into(),
        details: change.details,
        status: "active".into(),
        timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
    };
    notifier::send_policy_alert(ctx.pool.clone(), record, farewell);
}

fn channel_of(name: &str) -> Result<Channel, Response> {
    Channel::parse(name).ok_or_else(|| detail(StatusCode::NOT_FOUND, "Unknown alert channel"))
}

pub async fn get_webhook(State(ctx): State<AppContext>) -> Response {
    get_channel(&ctx, Channel::Webhook).await
}

pub async fn get_telegram(State(ctx): State<AppContext>) -> Response {
    get_channel(&ctx, Channel::Telegram).await
}

async fn get_channel(ctx: &AppContext, channel: Channel) -> Response {
    let config = alert_channels::load(&ctx.pool, channel).await;
    Json(json!({ "success": true, "config": config.public_json() })).into_response()
}

pub async fn save_webhook(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    save_channel(&ctx, Channel::Webhook, peer, &headers, &body).await
}

pub async fn save_telegram(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    save_channel(&ctx, Channel::Telegram, peer, &headers, &body).await
}

async fn save_channel(ctx: &AppContext, channel: Channel, peer: SocketAddr, headers: &HeaderMap, body: &Bytes) -> Response {
    let Some(map) = serde_json::from_slice::<Value>(body).ok().and_then(|v| v.as_object().cloned()) else {
        return detail(StatusCode::BAD_REQUEST, "Body must be a JSON object");
    };
    if map.get("enabled").is_some_and(|v| !v.is_boolean()) {
        return detail(StatusCode::BAD_REQUEST, "enabled must be true or false");
    }
    let current = alert_channels::load(&ctx.pool, channel).await;
    let next = match alert_channels::validate_update(&current, &map).await {
        Ok(next) => next,
        Err(message) => return detail(StatusCode::BAD_REQUEST, message),
    };
    if let Err(e) = alert_channels::save(&ctx.pool, &next).await {
        tracing::error!("{} alert settings not saved: {e}", channel.as_str());
        return detail(StatusCode::INTERNAL_SERVER_ERROR, "Unable to save the alert channel settings.");
    }
    if current.enabled && !next.enabled {
        let path = format!("/api/notifications/{}", channel.as_str());
        channel_disabled(ctx, channel.as_str(), peer, headers, &path, Farewell::Channel(current)).await;
    }
    Json(json!({ "success": true, "config": next.public_json() })).into_response()
}

/// The `POLICY_CHANGED` alert for an alert channel switched off.
pub async fn channel_disabled(ctx: &AppContext, name: &str, peer: SocketAddr, headers: &HeaderMap, path: &str, farewell: Farewell) {
    let actor = current_user(ctx, peer, headers, path).await;
    let client_ip = crate::firewall::client_ip(peer.ip(), headers);
    let details = format!("Alert channel '{name}' disabled");
    policy_changed(ctx, PolicyChange { actor, client_ip, details, severity: "MEDIUM" }, Some(farewell));
}

/// `POST /api/alerts/test/:channel`: one test message now, through a configured channel
/// (enabled or not). The answer carries no URL, token or secret.
pub async fn test_channel(State(ctx): State<AppContext>, Path(name): Path<String>) -> Response {
    let channel = match channel_of(&name) {
        Ok(channel) => channel,
        Err(response) => return response,
    };
    let config = alert_channels::load(&ctx.pool, channel).await;
    if !config.is_configured() {
        return detail(StatusCode::BAD_REQUEST, "Alert channel not configured");
    }
    let (title, details) = test_texts(crate::digests::notification_lang(&ctx.pool).await);
    let message = ChannelMessage {
        event: "TEST".into(),
        severity: "LOW".into(),
        title: title.into(),
        details: details.into(),
        timestamp: chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
    };
    match alert_channels::send_now(&config, &message).await {
        Ok(()) => Json(json!({ "success": true, "message": "Test alert sent." })).into_response(),
        Err(e) => {
            tracing::warn!("test alert through {} failed: {e}", channel.as_str());
            // a fixed code for a translated tip on the common Telegram refusals (400/401/403)
            Json(json!({ "success": false, "message": e, "hint": alert_channels::telegram_hint(&e) })).into_response()
        }
    }
}

/// Title and text of the test message, in the installation's language.
fn test_texts(lang: Lang) -> (&'static str, &'static str) {
    match lang {
        Lang::It => ("Omnia-Network: avviso di prova", "Questo è un messaggio di prova di Omnia-Network. Il canale di avviso funziona."),
        Lang::De => ("Omnia-Network: Testalarm", "Dies ist eine Testnachricht von Omnia-Network. Der Alarmkanal funktioniert."),
        Lang::En => ("Omnia-Network: test alert", "This is a test message from Omnia-Network. The alert channel works."),
        Lang::Fr => ("Omnia-Network : alerte de test", "Ceci est un message de test d'Omnia-Network. Le canal d'alerte fonctionne."),
        Lang::Es => ("Omnia-Network: alerta de prueba", "Este es un mensaje de prueba de Omnia-Network. El canal de alertas funciona."),
    }
}

/// Body helper for the e-mail save route: `enabled` of a stored or submitted config.
pub fn enabled_flag(map: &Map<String, Value>) -> bool {
    map.get("enabled").and_then(Value::as_bool).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_message_follows_the_language() {
        for lang in [Lang::It, Lang::De, Lang::En, Lang::Fr, Lang::Es] {
            let (title, details) = test_texts(lang);
            assert!(!title.is_empty() && !details.is_empty(), "{lang:?}");
        }
        assert_ne!(test_texts(Lang::It), test_texts(Lang::En));
    }
}
