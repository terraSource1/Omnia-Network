// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Proactive Sentinel bus of src/core/omnia_proactive_sentinel.py: the kiosk listens on
//! `GET /api/ai/proactive-alerts` (Server-Sent Events) and Omnia speaks when an alert is
//! broadcast (`POST /api/ai/test-proactive-alert`). Both routes move together because the
//! subscribers live in the memory of the process that serves the stream. Python has no
//! background loop feeding the bus: alerts come only from the test route.
//!
//! Same bytes as Python: `: keepalive` first, `data: <json.dumps(alert)>` per alert, and
//! `: heartbeat` after 15 seconds without alerts.

use crate::context::AppContext;
use crate::sessions::{self, Validation};
use crate::validation::{parse_params, required, text, Field};
use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use std::collections::HashMap;
use std::sync::LazyLock;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::{broadcast, watch};

const HEARTBEAT: Duration = Duration::from_secs(15);
/// How often an open stream checks that its session still lives, as the WebSocket does (B7).
const SESSION_RECHECK: Duration = Duration::from_secs(10);
/// Alerts a slow subscriber may fall behind before it skips some.
const BUS_CAPACITY: usize = 256;
const PIPE_BYTES: usize = 64 * 1024;
const TEST_ALERT_FIELDS: [Field; 3] = [
    required("title").or("\"Rogue Host Non Autorizzato\""),
    required("spoken").or("\"Attenzione: Rilevato apparato non censito su indirizzo 192.168.50.98. Quarantena perimetrale attivata.\""),
    required("level").or("\"warning\""),
];

static BUS: LazyLock<broadcast::Sender<String>> = LazyLock::new(|| broadcast::channel(BUS_CAPACITY).0);
/// Set when the gateway stops, so open streams end and the graceful shutdown completes.
static CLOSING: LazyLock<watch::Sender<bool>> = LazyLock::new(|| watch::channel(false).0);

/// Ends every open stream (the browsers reconnect to the next process).
pub fn close_streams() {
    CLOSING.send_replace(true);
}

/// `broadcast_alert`: the alert as `json.dumps` writes it, to every open stream.
pub fn broadcast_alert(title: &str, text: &str, spoken: &str, level: &str) {
    let now = chrono::Utc::now();
    let timestamp = now.timestamp_micros() as f64 / 1e6;
    let alert = json!({
        "id": format!("alert_{}", now.timestamp_millis()),
        "timestamp": timestamp,
        "title": title,
        "text": text,
        "spoken": spoken,
        "level": level,
    });
    // no subscribers is not an error
    let _ = BUS.send(crate::py_json::dumps(&alert));
}

/// Whether the session token still names a live session (without refreshing its idle clock).
async fn session_alive(pool: &sqlx::SqlitePool, token: &str) -> bool {
    matches!(sessions::validate(pool, token, false).await, Ok(Validation::Active(_)))
}

/// `recheck`: the pool and session token the stream was opened with; the stream ends once that
/// session is over (logout, expiry, password or role change, user deleted: security test
/// 2026-11-17). None for a request let in without a session (the trusted local console).
async fn pump(mut out: tokio::io::DuplexStream, mut alerts: broadcast::Receiver<String>, recheck: Option<(sqlx::SqlitePool, String)>) {
    let mut closing = CLOSING.subscribe();
    if out.write_all(b": keepalive\n\n").await.is_err() {
        return;
    }
    let mut timer = tokio::time::interval_at(tokio::time::Instant::now() + SESSION_RECHECK, SESSION_RECHECK);
    // the heartbeat goes out 15 seconds after the last thing written, whatever else wakes the loop
    let mut heartbeat_at = tokio::time::Instant::now() + HEARTBEAT;
    loop {
        // no await inside the branches: the closing watch's guard must not live across one
        let chunk = tokio::select! {
            _ = closing.wait_for(|closed| *closed) => return,
            _ = timer.tick(), if recheck.is_some() => None,
            _ = tokio::time::sleep_until(heartbeat_at) => Some(": heartbeat\n\n".to_string()),
            next = alerts.recv() => match next {
                Ok(alert) => Some(format!("data: {alert}\n\n")),
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return,
            },
        };
        let Some(chunk) = chunk else {
            if let Some((pool, token)) = &recheck {
                if !session_alive(pool, token).await {
                    return;
                }
            }
            continue;
        };
        // the client went away: the read half is gone
        if out.write_all(chunk.as_bytes()).await.is_err() {
            return;
        }
        heartbeat_at = tokio::time::Instant::now() + HEARTBEAT;
    }
}

pub async fn proactive_alerts(State(ctx): State<AppContext>, headers: HeaderMap) -> Response {
    let (reader, writer) = tokio::io::duplex(PIPE_BYTES);
    // the session the stream lives on, checked again while it is open (access_control let it in)
    let recheck = crate::access_control::session_token(&headers).map(|token| (ctx.pool.clone(), token));
    // subscribe before answering, so no alert sent after the request is missed
    tokio::spawn(pump(writer, BUS.subscribe(), recheck));
    (
        [(header::CONTENT_TYPE, "text/event-stream"), (header::CACHE_CONTROL, "no-cache"), (header::CONNECTION, "keep-alive")],
        Body::from_stream(tokio_util::io::ReaderStream::new(reader)),
    )
        .into_response()
}

pub async fn test_proactive_alert(Query(params): Query<HashMap<String, String>>) -> Response {
    // test hook: outside test runs it does not exist (docs/API_ROUTES_WITHOUT_UI.md)
    if !crate::threats::is_test_env() {
        return crate::auth_routes::detail(axum::http::StatusCode::NOT_FOUND, "Not Found");
    }
    let p = match parse_params(&params, &TEST_ALERT_FIELDS, "query") {
        Ok(p) => p,
        Err(response) => return response,
    };
    let (title, spoken, level) = (text(&p, "title"), text(&p, "spoken"), text(&p, "level"));
    broadcast_alert(&title, &title, &spoken, &level);
    Json(json!({ "status": "broadcasted", "title": title, "spoken": spoken, "level": level })).into_response()
}
