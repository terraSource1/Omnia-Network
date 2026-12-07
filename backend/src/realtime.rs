// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Real-time channel to the browsers (`/ws/it-assets`), formerly served by Python.
//! Every event goes through one hub that Rust code publishes to. The Python backend's
//! `/internal/broadcast` is gone (security test 2026-11-16, B7: any local process could push
//! fake notifications to every browser), and an open socket closes once its session ends.

use crate::access_control::{self, Access};
use crate::context::AppContext;
use crate::scope_events::EventFilter;
use crate::sessions::{self, Validation};
use axum::extract::ws::{close_code, CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use sqlx::SqlitePool;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast;

/// Events kept for a slow browser before it starts skipping.
const HUB_CAPACITY: usize = 256;
const WS_PATH: &str = "/ws/it-assets";
/// How often an open socket checks that its session still exists (logout, user deleted, new
/// password): one indexed lookup per socket, not counted as activity.
const SESSION_RECHECK: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct Hub {
    tx: broadcast::Sender<Arc<str>>,
}

impl Default for Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl Hub {
    pub fn new() -> Self {
        Self { tx: broadcast::channel(HUB_CAPACITY).0 }
    }

    /// Sends a JSON text to every connected browser; returns how many received it.
    pub fn publish(&self, json_text: &str) -> usize {
        self.tx.send(Arc::from(json_text)).unwrap_or(0)
    }

    fn subscribe(&self) -> broadcast::Receiver<Arc<str>> {
        self.tx.subscribe()
    }
}

pub async fn ws_it_assets(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    if !same_origin(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    match access_control::check(&ctx.pool, &ctx.settings, &axum::http::Method::GET, WS_PATH, peer.ip(), &headers).await {
        // Python closes a refused handshake with policy violation, which clients see as HTTP 403
        Access::Unauthenticated | Access::Expired | Access::Forbidden | Access::AreaNotAllowed(_) | Access::TwoFactorRequired => StatusCode::FORBIDDEN.into_response(),
        Access::Allowed(session) => {
            // the session the socket lives on, checked again while it is open (B7)
            let recheck = session.as_ref().and_then(|_| access_control::session_token(&headers)).map(|token| (ctx.pool.clone(), token));
            // a restricted scope receives only the events about its own devices (session 10)
            let scope = match session {
                Some(session) => match crate::scope::Scope::of_session(&ctx.pool, &session).await {
                    Ok(scope) => scope,
                    Err(_) => return StatusCode::FORBIDDEN.into_response(),
                },
                None => crate::scope::Scope::unrestricted(),
            };
            let filter = EventFilter::new(scope, ctx.pool.clone());
            let events = ctx.hub.subscribe();
            ws.on_upgrade(move |socket| serve_socket(socket, events, filter, recheck))
        }
    }
}

/// A browser's handshake names the page's origin; another site's page (which would carry
/// the session cookie on a top-level navigation) is refused. Clients that send no Origin,
/// such as scripts, are left to the session check.
fn same_origin(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN) else { return true };
    let host = headers.get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or_default();
    let origin_host = origin.to_str().ok().and_then(|o| o.split_once("://")).map(|(_, rest)| rest).unwrap_or_default();
    !host.is_empty() && origin_host.eq_ignore_ascii_case(host)
}

fn welcome_message() -> String {
    serde_json::json!({
        "event": "connected",
        "message": "Connessione stabilita con il server IT Asset Management",
        "timestamp": chrono::Local::now().format("%Y-%m-%dT%H:%M:%S%.6f").to_string(),
    })
    .to_string()
}

/// Whether the session token still names a live session (without refreshing its idle clock).
async fn session_alive(pool: &SqlitePool, token: &str) -> bool {
    matches!(sessions::validate(pool, token, false).await, Ok(Validation::Active(_)))
}

async fn serve_socket(
    mut socket: WebSocket,
    mut events: broadcast::Receiver<Arc<str>>,
    mut filter: EventFilter,
    recheck: Option<(SqlitePool, String)>,
) {
    if socket.send(Message::Text(welcome_message())).await.is_err() {
        return;
    }
    let mut timer = tokio::time::interval_at(tokio::time::Instant::now() + SESSION_RECHECK, SESSION_RECHECK);
    loop {
        tokio::select! {
            _ = timer.tick(), if recheck.is_some() => {
                let Some((pool, token)) = &recheck else { break };
                if !session_alive(pool, token).await {
                    let reason = CloseFrame { code: close_code::POLICY, reason: "session ended".into() };
                    let _ = socket.send(Message::Close(Some(reason))).await;
                    break;
                }
            }
            incoming = socket.recv() => match incoming {
                Some(Ok(Message::Text(text))) if text == "ping" => {
                    if socket.send(Message::Text("pong".into())).await.is_err() {
                        break;
                    }
                }
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                Some(Ok(_)) => {}
            },
            event = events.recv() => match event {
                Ok(text) if !filter.allows(&text).await => {}
                Ok(text) => {
                    if socket.send(Message::Text(text.to_string())).await.is_err() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    tracing::warn!("slow WebSocket client skipped {skipped} events");
                }
                Err(broadcast::error::RecvError::Closed) => break,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hub_delivers_to_every_subscriber() {
        let hub = Hub::new();
        assert_eq!(hub.publish("{}"), 0);
        let (mut a, mut b) = (hub.subscribe(), hub.subscribe());
        assert_eq!(hub.publish(r#"{"event":"x"}"#), 2);
        assert_eq!(&*a.recv().await.unwrap(), r#"{"event":"x"}"#);
        assert_eq!(&*b.recv().await.unwrap(), r#"{"event":"x"}"#);
    }

    #[test]
    fn only_the_same_origin_may_open_the_socket() {
        let headers = |pairs: &[(&'static str, &'static str)]| {
            let mut map = HeaderMap::new();
            for (k, v) in pairs {
                map.insert(*k, v.parse().unwrap());
            }
            map
        };
        assert!(same_origin(&headers(&[("host", "omnia.lan:8000")])));
        assert!(same_origin(&headers(&[("host", "omnia.lan:8000"), ("origin", "http://omnia.lan:8000")])));
        assert!(same_origin(&headers(&[("host", "omnia.lan"), ("origin", "https://OMNIA.lan")])));
        assert!(!same_origin(&headers(&[("host", "omnia.lan:8000"), ("origin", "https://evil.example")])));
        assert!(!same_origin(&headers(&[("host", "omnia.lan:8000"), ("origin", "http://omnia.lan:9000")])));
        assert!(!same_origin(&headers(&[("host", "omnia.lan:8000"), ("origin", "null")])));
    }

    #[test]
    fn welcome_matches_python_handshake() {
        let msg: serde_json::Value = serde_json::from_str(&welcome_message()).unwrap();
        assert_eq!(msg["event"], "connected");
        assert_eq!(msg["message"], "Connessione stabilita con il server IT Asset Management");
        assert!(msg["timestamp"].as_str().unwrap().contains('T'));
    }
}
