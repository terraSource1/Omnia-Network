// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `GET` / `POST /api/notifications/threat-news`: the summary settings. Admin for every method
//! (`/api/notifications` in `access_control::ANY_METHOD`), area `settings`: no scope rule needed.
//! The answer carries the channel states (no address, token or secret) so the page can say
//! when no channel would receive anything.

use super::{AlertSettings, Mode};
use crate::alert_channel_routes::{policy_changed, PolicyChange};
use crate::alert_channels::{self, Channel};
use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::notifier::{self, EmailConfig};
use crate::security_routes::current_user;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::net::SocketAddr;

pub const PATH: &str = "/api/notifications/threat-news";

async fn answer(ctx: &AppContext, settings: AlertSettings) -> Response {
    let email = EmailConfig::from_saved(Some(&Value::Object(notifier::load_config_map(&ctx.pool).await)));
    let webhook = alert_channels::load(&ctx.pool, Channel::Webhook).await;
    let telegram = alert_channels::load(&ctx.pool, Channel::Telegram).await;
    Json(json!({
        "success": true,
        "config": settings.to_json(),
        "channels": { "email": email.status_json(), "webhook": webhook.status_json(), "telegram": telegram.status_json() },
    }))
    .into_response()
}

pub async fn get_settings(State(ctx): State<AppContext>) -> Response {
    let settings = AlertSettings::load(&ctx.pool).await;
    answer(&ctx, settings).await
}

/// Saves the mode and hour. Switching the summaries off raises the same `POLICY_CHANGED` alert
/// as switching an alert channel off; every change is in the audit log.
pub async fn save_settings(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(body) = serde_json::from_slice::<Value>(&body) else { return detail(StatusCode::BAD_REQUEST, "Body must be a JSON object") };
    let current = AlertSettings::load(&ctx.pool).await;
    let next = match AlertSettings::parse(&body, current) {
        Ok(next) => next,
        Err(message) => return detail(StatusCode::BAD_REQUEST, message),
    };
    if let Err(e) = next.save(&ctx.pool).await {
        tracing::error!("threat news alert settings not saved: {e}");
        return detail(StatusCode::INTERNAL_SERVER_ERROR, "Unable to save the threat news alert settings.");
    }
    let actor = current_user(&ctx, peer, &headers, PATH).await;
    let client_ip = crate::firewall::client_ip(peer.ip(), &headers);
    let details = format!("Threat news summaries set to {} (daily hour {})", next.mode.as_str(), next.daily_hour);
    if current.mode != Mode::Off && next.mode == Mode::Off {
        policy_changed(&ctx, PolicyChange { actor, client_ip, details, severity: "MEDIUM" }, None);
    } else {
        ctx.audit.record("THREAT_NEWS_ALERT_SETTINGS", &format!("{details} (by {actor})"), &client_ip);
    }
    answer(&ctx, next).await
}
