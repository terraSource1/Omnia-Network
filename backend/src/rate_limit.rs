// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Per-IP request limit (session 19k, self-defence section "rate-limit", stored with
//! `self_defense_store` under the key `self_defense.rate-limit`). At most `per_minute` requests per
//! client address in each calendar minute on `/api/...` and `/ws/...` (a WebSocket upgrade is one
//! request); beyond that 429 `rate_limited` with `Retry-After` until the next minute. The loopback
//! (this machine, or a local proxy that does not forward the client's address) is never limited.
//!
//! Fixed memory: at most `MAX_TRACKED` addresses (half with `OMNIA_PROFILE=lite`); a new address
//! beyond that drops the one seen first. The section is kept in memory, read once from the database
//! on the first request and replaced by every PUT, so a request never reads the database.
//!
//! Routes (Admin): `GET/PUT /api/security/self-defense/rate-limit` → `{"enabled", "per_minute"}`.

use crate::context::AppContext;
use crate::firewall::client_ip;
use crate::self_defense_store;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::OnceCell;

pub const SECTION: &str = "rate-limit";
const PER_MINUTE_RANGE: (u32, u32) = (60, 100_000);
/// About 64 bytes per address: under 1 MB at the cap.
const MAX_TRACKED: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RateLimitSettings {
    pub enabled: bool,
    pub per_minute: u32,
}

impl Default for RateLimitSettings {
    fn default() -> Self {
        Self { enabled: true, per_minute: 600 }
    }
}

#[derive(Default)]
struct Slot {
    minute: u64,
    count: u32,
}

/// Request counts of the current minute per address, in the order the addresses were first seen.
struct Tracker {
    cap: usize,
    slots: HashMap<IpAddr, Slot>,
    order: VecDeque<IpAddr>,
}

impl Tracker {
    fn new(cap: usize) -> Self {
        Self { cap, slots: HashMap::new(), order: VecDeque::new() }
    }

    /// Counts one request of `ip` in `minute`; true while it is within `limit`.
    fn hit(&mut self, ip: IpAddr, minute: u64, limit: u32) -> bool {
        if !self.slots.contains_key(&ip) {
            while self.slots.len() >= self.cap {
                let Some(oldest) = self.order.pop_front() else { break };
                self.slots.remove(&oldest);
            }
            self.order.push_back(ip);
        }
        let slot = self.slots.entry(ip).or_default();
        if slot.minute != minute {
            *slot = Slot { minute, count: 0 };
        }
        slot.count = slot.count.saturating_add(1);
        slot.count <= limit
    }
}

/// The limiter of one app: its settings and counts. Shared by the layer and the routes.
pub struct RateLimiter {
    pool: SqlitePool,
    loaded: OnceCell<()>,
    enabled: AtomicBool,
    per_minute: AtomicU32,
    tracker: Mutex<Tracker>,
}

impl RateLimiter {
    pub fn new(pool: SqlitePool, lite: bool) -> Arc<Self> {
        let defaults = RateLimitSettings::default();
        Arc::new(Self {
            pool,
            loaded: OnceCell::new(),
            enabled: AtomicBool::new(defaults.enabled),
            per_minute: AtomicU32::new(defaults.per_minute),
            tracker: Mutex::new(Tracker::new(if lite { MAX_TRACKED / 2 } else { MAX_TRACKED })),
        })
    }

    fn apply(&self, settings: RateLimitSettings) {
        self.per_minute.store(settings.per_minute.clamp(PER_MINUTE_RANGE.0, PER_MINUTE_RANGE.1), Ordering::Relaxed);
        self.enabled.store(settings.enabled, Ordering::Relaxed);
    }

    async fn settings(&self) -> RateLimitSettings {
        self.loaded.get_or_init(|| async { self.apply(self_defense_store::load(&self.pool, SECTION).await) }).await;
        RateLimitSettings { enabled: self.enabled.load(Ordering::Relaxed), per_minute: self.per_minute.load(Ordering::Relaxed) }
    }

    /// None: let the request through; Some(seconds): refuse it, retry after that many seconds.
    fn refusal(&self, ip: IpAddr, per_minute: u32, now_secs: u64) -> Option<u64> {
        let mut tracker = self.tracker.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        (!tracker.hit(ip, now_secs / 60, per_minute)).then(|| 60 - now_secs % 60)
    }
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn counted(path: &str) -> bool {
    path == "/api" || path.starts_with("/api/") || path.starts_with("/ws/")
}

pub fn too_many_requests(retry_after: u64) -> Response {
    let body = json!({ "detail": "rate_limited", "code": "rate_limited", "error": "rate_limited" });
    let mut response = (StatusCode::TOO_MANY_REQUESTS, Json(body)).into_response();
    if let Ok(value) = HeaderValue::from_str(&retry_after.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

/// The layer (app.rs): counts the request of its client address and refuses it over the limit.
pub async fn limit(State(limiter): State<Arc<RateLimiter>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, request: Request, next: Next) -> Response {
    if !counted(request.uri().path()) {
        return next.run(request).await;
    }
    // behind a local reverse proxy the client is the forwarded address, as everywhere else
    let ip = client_ip(peer.ip(), request.headers()).parse::<IpAddr>().map_or(peer.ip(), |ip| ip).to_canonical();
    if ip.is_loopback() {
        return next.run(request).await;
    }
    let settings = limiter.settings().await;
    if settings.enabled {
        if let Some(retry_after) = limiter.refusal(ip, settings.per_minute, now_secs()) {
            return too_many_requests(retry_after);
        }
    }
    next.run(request).await
}

fn invalid_request() -> Response {
    let body = json!({ "detail": "invalid_request", "code": "invalid_request", "error": "invalid_request" });
    (StatusCode::BAD_REQUEST, Json(body)).into_response()
}

fn updated(current: RateLimitSettings, body: &Value) -> Option<RateLimitSettings> {
    let object = body.as_object()?;
    let enabled = match object.get("enabled") {
        None => current.enabled,
        Some(value) => value.as_bool()?,
    };
    let per_minute = match object.get("per_minute") {
        None => current.per_minute,
        Some(value) => {
            let n = value.as_u64().filter(|n| (u64::from(PER_MINUTE_RANGE.0)..=u64::from(PER_MINUTE_RANGE.1)).contains(n))?;
            n as u32
        }
    };
    Some(RateLimitSettings { enabled, per_minute })
}

async fn get_settings(Extension(limiter): Extension<Arc<RateLimiter>>) -> Response {
    Json(limiter.settings().await).into_response()
}

async fn put_settings(
    State(ctx): State<AppContext>,
    Extension(limiter): Extension<Arc<RateLimiter>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let current = limiter.settings().await;
    let Some(settings) = serde_json::from_slice::<Value>(&body).ok().and_then(|body| updated(current, &body)) else {
        return invalid_request();
    };
    if let Err(e) = self_defense_store::save(&ctx.pool, SECTION, &settings).await {
        tracing::error!("could not save the request limit: {e}");
        return crate::py_compat::internal_server_error();
    }
    limiter.apply(settings);
    let details = serde_json::to_string(&settings).unwrap_or_default();
    let actor = crate::password_policy::actor(&ctx, &headers).await;
    crate::audit_chain::record(&ctx.pool, &actor, &client_ip(peer.ip(), &headers), "settings_changed:rate-limit", &details).await;
    Json(settings).into_response()
}

pub fn routes() -> Router<AppContext> {
    Router::new().route("/api/security/self-defense/rate-limit", get(get_settings).put(put_settings))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, last])
    }

    #[test]
    fn an_address_is_refused_over_the_limit_until_the_next_minute() {
        let mut tracker = Tracker::new(100);
        assert!((0..3).all(|_| tracker.hit(ip(1), 7, 3)));
        assert!(!tracker.hit(ip(1), 7, 3));
        assert!(tracker.hit(ip(2), 7, 3), "other addresses have their own count");
        assert!(tracker.hit(ip(1), 8, 3), "a new minute starts from zero");
    }

    #[test]
    fn memory_stays_capped_and_the_first_seen_address_goes_first() {
        let mut tracker = Tracker::new(3);
        for last in 1..=3 {
            tracker.hit(ip(last), 1, 1);
        }
        assert!(!tracker.hit(ip(1), 1, 1));
        tracker.hit(ip(4), 1, 1);
        assert_eq!(tracker.slots.len(), 3);
        assert!(tracker.hit(ip(1), 1, 1), "address 1 was dropped, so it starts again");
        for last in 5..=250 {
            tracker.hit(ip(last), 1, 1);
        }
        assert_eq!(tracker.slots.len(), 3);
        assert_eq!(tracker.order.len(), 3, "the order list never outgrows the map");
    }

    #[tokio::test]
    async fn retry_after_counts_to_the_next_minute() {
        let limiter = RateLimiter::new(SqlitePool::connect_lazy("sqlite::memory:").unwrap(), false);
        assert_eq!(limiter.refusal(ip(1), 1, 600), None);
        assert_eq!(limiter.refusal(ip(1), 1, 615), Some(45));
        assert_eq!(limiter.refusal(ip(1), 1, 660), None);
    }

    #[test]
    fn only_api_and_websocket_paths_are_counted() {
        assert!(counted("/api/login") && counted("/ws/it-assets") && counted("/api"));
        assert!(!counted("/") && !counted("/js/app.js") && !counted("/apix"));
    }

    #[test]
    fn a_put_takes_only_values_in_range() {
        let current = RateLimitSettings::default();
        assert_eq!(updated(current, &json!({ "per_minute": 60 })), Some(RateLimitSettings { per_minute: 60, ..current }));
        assert_eq!(updated(current, &json!({ "enabled": false })), Some(RateLimitSettings { enabled: false, ..current }));
        for bad in [json!({ "per_minute": 59 }), json!({ "per_minute": 100_001 }), json!({ "enabled": 1 }), json!("x")] {
            assert_eq!(updated(current, &bad), None, "{bad}");
        }
    }
}
