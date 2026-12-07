// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part C: `GET /api/iot/advice` and `GET|PUT /api/iot/advice/settings` (Admin only: `/api/iot/advice`
//! in `access_control`). Names in the lists are device-supplied: cut to one line without control
//! or bidi characters here, escaped by the UI.

use super::advice_job::{self, AdviceSettings, LIST_CAP};
use crate::alert_channel_routes::{policy_changed, PolicyChange};
use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::security_routes::current_user;
use crate::threat_news_alerts::message::one_line;
use crate::threat_news_alerts::Mode;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};
use std::net::SocketAddr;

pub const SETTINGS_PATH: &str = "/api/iot/advice/settings";
const NAME_CHARS: usize = 128;

pub fn routes() -> Router<AppContext> {
    // literal paths: backend/tests/test_frontend_api_paths.js reads `.route("...")` calls
    Router::new()
        .route("/api/iot/advice", get(list))
        .route("/api/iot/advice/settings", get(get_settings).put(put_settings))
}

/// `{"sent": [...], "pending": [...]}`: the advice already sent (newest first) and the findings
/// waiting for one under the current minimum severity (exploited first).
pub async fn list(State(ctx): State<AppContext>) -> Response {
    let settings = AdviceSettings::load(&ctx.pool).await;
    let result = async {
        let sent: Vec<Value> = advice_job::sent(&ctx.pool, LIST_CAP)
            .await?
            .into_iter()
            .map(|(asset_kind, asset_id, name, cve_id, level, first_sent_at, last_result)| {
                json!({ "asset_kind": asset_kind, "asset_id": asset_id, "asset_name": one_line(&name, NAME_CHARS), "cve_id": cve_id,
                        "level": level, "first_sent_at": first_sent_at, "last_result": last_result })
            })
            .collect();
        let pending: Vec<Value> = advice_job::pending(&ctx.pool, settings.min_severity, LIST_CAP)
            .await?
            .into_iter()
            .map(|p| {
                json!({ "asset_kind": p.asset_kind, "asset_id": p.asset_id, "asset_name": one_line(&p.asset_name, NAME_CHARS), "cve_id": p.cve_id,
                        "severity": p.severity, "kev": p.kev, "level": p.level().as_str() })
            })
            .collect();
        Ok::<_, sqlx::Error>(json!({ "sent": sent, "pending": pending }))
    }
    .await;
    match result {
        Ok(body) => Json(body).into_response(),
        Err(e) => {
            tracing::error!("advice list not readable: {e}");
            detail(StatusCode::INTERNAL_SERVER_ERROR, "Unable to read the advice list.")
        }
    }
}

pub async fn get_settings(State(ctx): State<AppContext>) -> Response {
    Json(AdviceSettings::load(&ctx.pool).await.to_json()).into_response()
}

/// Saves the mode, the minimum severity and the per-channel full details. Switching the advice off
/// raises the same `POLICY_CHANGED` alert as switching an alert channel off; every change is in the
/// audit log, turning full details on included (device names then leave on that channel).
pub async fn put_settings(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(body) = serde_json::from_slice::<Value>(&body) else { return detail(StatusCode::BAD_REQUEST, "Body must be a JSON object") };
    let current = AdviceSettings::load(&ctx.pool).await;
    let next = match current.apply(&body) {
        Ok(next) => next,
        Err(message) => return detail(StatusCode::BAD_REQUEST, message),
    };
    if let Err(e) = next.save(&ctx.pool).await {
        tracing::error!("advice settings not saved: {e}");
        return detail(StatusCode::INTERNAL_SERVER_ERROR, "Unable to save the advice settings.");
    }
    let actor = current_user(&ctx, peer, &headers, SETTINGS_PATH).await;
    let client_ip = crate::firewall::client_ip(peer.ip(), &headers);
    let full: Vec<String> = next.full_details.iter().map(|(c, on)| format!("{c}={}", if *on { "on" } else { "off" })).collect();
    let details = format!("Vulnerability advice set to {} (minimum {}, full details {})", next.mode.as_str(), next.min_severity, full.join(","));
    if current.mode != Mode::Off && next.mode == Mode::Off {
        policy_changed(&ctx, PolicyChange { actor, client_ip, details, severity: "MEDIUM" }, None);
    } else {
        ctx.audit.record("VULN_ADVICE_SETTINGS", &format!("{details} (by {actor})"), &client_ip);
    }
    Json(next.to_json()).into_response()
}
