// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `/api/flows/*`: the collector's state, its settings (Admin), the traffic of the last
//! minutes, the hourly pairs and the threat-feed hits. Every address is serialised by Omnia
//! from parsed numbers; nothing from a packet reaches an answer as text.

use super::settings::FlowSettings;
use super::{collector, listener, store, Kind};
use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::py_compat::internal_server_error;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;

const MAX_HISTORY_HOURS: i64 = 24 * 7;
const HISTORY_ROWS: i64 = 100;

fn int_param(params: &HashMap<String, String>, name: &str, default: i64, min: i64, max: i64) -> i64 {
    params.get(name).and_then(|v| v.trim().parse::<i64>().ok()).unwrap_or(default).clamp(min, max)
}

async fn status_json(ctx: &AppContext) -> Value {
    let c = collector(ctx.settings.lite);
    let settings = FlowSettings::load(&ctx.pool).await;
    let (netflow_addr, sflow_addr) = listener::bind_addrs();
    json!({
        "env_allows": super::env_allows(),
        "settings": settings,
        "ports": { "netflow": netflow_addr, "sflow": sflow_addr },
        "listeners": listener::status().await,
        "stats": { "netflow": c.stats(Kind::Netflow).json(), "sflow": c.stats(Kind::Sflow).json() },
        "templates": c.template_count(),
        "caps": { "pairs": c.caps.pairs, "talkers": c.caps.talkers, "ports": c.caps.ports, "minutes": c.caps.summaries, "max_exporters": super::MAX_EXPORTERS },
        "lite": ctx.settings.lite,
    })
}

/// `GET /api/flows/status`
pub async fn status(State(ctx): State<AppContext>) -> Response {
    Json(status_json(&ctx).await).into_response()
}

/// `GET /api/flows/settings`
pub async fn get_settings(State(ctx): State<AppContext>) -> Response {
    Json(FlowSettings::load(&ctx.pool).await).into_response()
}

/// `PUT /api/flows/settings` (Admin): saves the switches and the exporters, then opens or
/// closes the listeners to match. Answers with the new status.
pub async fn put_settings(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(body) = serde_json::from_slice::<Value>(&body) else { return detail(StatusCode::BAD_REQUEST, "invalid_body") };
    let settings = match FlowSettings::parse(&body) {
        Ok(s) => s,
        Err(invalid) => return detail(StatusCode::BAD_REQUEST, invalid.code()),
    };
    if let Err(e) = settings.save(&ctx.pool).await {
        tracing::error!("flow settings not saved: {e}");
        return internal_server_error();
    }
    listener::apply(&ctx, &settings).await;
    let user = crate::security_routes::current_user(&ctx, peer, &headers, "/api/flows/settings").await;
    let ip = crate::firewall::client_ip(peer.ip(), &headers);
    ctx.audit.record(
        "FLOW_SETTINGS_CHANGED",
        &format!("Flow collector set by '{user}': netflow {}, sflow {}, {} exporters", settings.netflow_enabled, settings.sflow_enabled, settings.exporters.len()),
        &ip,
    );
    Json(status_json(&ctx).await).into_response()
}

/// `GET /api/flows/summary?minutes=N` (1-60): top talkers, pairs and ports of the last minutes.
pub async fn summary(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>) -> Response {
    let c = collector(ctx.settings.lite);
    let minutes = int_param(&params, "minutes", 15, 1, c.caps.summaries as i64) as usize;
    Json(c.overview(minutes)).into_response()
}

/// `GET /api/flows/history?hours=N` (1-168): the largest pairs of the hourly table.
pub async fn history(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>) -> Response {
    let hours = int_param(&params, "hours", 24, 1, MAX_HISTORY_HOURS);
    let since = crate::util_time::now_secs() as i64 - hours * 3600;
    match store::hourly_pairs(&ctx.pool, since, HISTORY_ROWS).await {
        Ok(rows) => {
            let pairs: Vec<Value> = rows
                .into_iter()
                .map(|(hour_ts, src, dst, bytes, packets, flows)| json!({ "hour_ts": hour_ts, "src": src, "dst": dst, "bytes": bytes, "packets": packets, "flows": flows }))
                .collect();
            Json(json!({ "hours": hours, "pairs": pairs })).into_response()
        }
        Err(e) => {
            tracing::error!("flow history not read: {e}");
            internal_server_error()
        }
    }
}

/// `GET /api/flows/threat-hits`: flows towards threat-feed addresses, newest first.
pub async fn threat_hits(State(ctx): State<AppContext>) -> Response {
    Json(json!({ "hits": collector(ctx.settings.lite).threat_hits() })).into_response()
}
