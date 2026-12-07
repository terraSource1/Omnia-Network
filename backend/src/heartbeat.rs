// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `GET /api/heartbeat`: the external "is Omnia alive?" check (the edge probe calls it every
//! minute and alerts on its own when it stops answering). No session: it answers only
//! `{"ok": bool, "ts": seconds}`, nothing about the installation. `ok` is false (503) when the
//! database does not answer. Rate limited per client address and in total; the time of the last
//! answered call is kept in memory for the "Normalità della rete" card.

use crate::context::AppContext;
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{LazyLock, Mutex, PoisonError};

pub const PER_CLIENT_PER_MINUTE: u32 = 30;
pub const TOTAL_PER_MINUTE: u32 = 600;
/// Addresses counted per minute; beyond them new addresses are refused until the next minute.
const MAX_TRACKED: usize = 4096;

static LAST_SEEN: AtomicI64 = AtomicI64::new(0);
static LIMITER: LazyLock<Mutex<Limiter>> = LazyLock::new(|| Mutex::new(Limiter::default()));

/// Fixed one-minute windows.
#[derive(Default)]
pub struct Limiter {
    minute: i64,
    total: u32,
    per_client: HashMap<String, u32>,
}

impl Limiter {
    pub fn allow(&mut self, client: &str, now_secs: i64) -> bool {
        let minute = now_secs.div_euclid(60);
        if minute != self.minute {
            self.minute = minute;
            self.total = 0;
            self.per_client.clear();
        }
        if self.total >= TOTAL_PER_MINUTE {
            return false;
        }
        if !self.per_client.contains_key(client) && self.per_client.len() >= MAX_TRACKED {
            return false;
        }
        let count = self.per_client.entry(client.to_string()).or_insert(0);
        if *count >= PER_CLIENT_PER_MINUTE {
            return false;
        }
        *count += 1;
        self.total += 1;
        true
    }
}

/// When the heartbeat last answered `ok` (seconds since the epoch).
pub fn last_seen() -> Option<i64> {
    Some(LAST_SEEN.load(Ordering::Relaxed)).filter(|&t| t > 0)
}

pub async fn heartbeat(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    let now = chrono::Utc::now().timestamp();
    let client = crate::firewall::client_ip(peer.ip(), &headers);
    let allowed = LIMITER.lock().unwrap_or_else(PoisonError::into_inner).allow(&client, now);
    let (status, ok) = if !allowed {
        (StatusCode::TOO_MANY_REQUESTS, false)
    } else if sqlx::query("SELECT 1").execute(&ctx.pool).await.is_ok() {
        LAST_SEEN.store(now, Ordering::Relaxed);
        (StatusCode::OK, true)
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, false)
    };
    let mut response = (status, Json(json!({ "ok": ok, "ts": now }))).into_response();
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_client_and_total_limits_reset_each_minute() {
        let mut l = Limiter::default();
        let t = 1_760_000_040;
        for _ in 0..PER_CLIENT_PER_MINUTE {
            assert!(l.allow("10.0.0.1", t));
        }
        assert!(!l.allow("10.0.0.1", t + 5));
        assert!(l.allow("10.0.0.2", t + 5));
        // next minute
        assert!(l.allow("10.0.0.1", t + 60));
        let mut l = Limiter::default();
        let mut allowed = 0;
        for i in 0..(TOTAL_PER_MINUTE + 50) {
            allowed += l.allow(&format!("10.1.{}.{}", i / 250, i % 250), t) as u32;
        }
        assert_eq!(allowed, TOTAL_PER_MINUTE);
    }
}
