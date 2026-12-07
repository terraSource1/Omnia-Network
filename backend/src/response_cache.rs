// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The gateway's response cache and its routes (`GET /api/system/cache/status`,
//! `POST /api/system/cache/clear`), with the JSON of src/core/cache.py. Python's cache
//! belongs to the Python process, and behind the gateway nothing fills it any more (its
//! only user, `/api/it-assets/overview`, is served here), so these routes describe and
//! empty this cache instead. It is in memory only: Redis is not used by the gateway.

use crate::py_compat::round;
use crate::validation::{parse_params, required, text, Field};
use axum::extract::Query;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// The only TTL the gateway uses (the overview, as in Python).
pub const DEFAULT_TTL: Duration = Duration::from_secs(5);
const CLEAR_FIELDS: [Field; 1] = [required("prefix").or("\"\"")];

#[derive(Default)]
struct Store {
    entries: HashMap<String, (Instant, Value)>,
    hits: u64,
    misses: u64,
}

static STORE: LazyLock<Mutex<Store>> = LazyLock::new(|| Mutex::new(Store::default()));

fn store() -> MutexGuard<'static, Store> {
    STORE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The cached value while it is fresh; counts a hit or a miss.
pub fn get(key: &str) -> Option<Value> {
    let mut store = store();
    let fresh = match store.entries.get(key) {
        Some((expires, value)) if Instant::now() < *expires => Some(value.clone()),
        Some(_) => {
            store.entries.remove(key);
            None
        }
        None => None,
    };
    if fresh.is_some() {
        store.hits += 1;
    } else {
        store.misses += 1;
    }
    fresh
}

pub fn set(key: &str, value: Value, ttl: Duration) {
    store().entries.insert(key.to_string(), (Instant::now() + ttl, value));
}

/// Removes the keys starting with `prefix` (all of them when empty), expired ones included.
pub fn clear(prefix: &str) -> usize {
    let mut store = store();
    let before = store.entries.len();
    store.entries.retain(|key, _| !key.starts_with(prefix));
    before - store.entries.len()
}

pub fn status_json() -> Value {
    let store = store();
    let now = Instant::now();
    let total = store.hits + store.misses;
    let ratio = if total > 0 { round(store.hits as f64 / total as f64 * 100.0, 2) } else { 0.0 };
    json!({
        "backend": "in_memory",
        "redis_available": false,
        "redis_host": null,
        "redis_info": {},
        "in_memory_keys": store.entries.values().filter(|(expires, _)| now < *expires).count(),
        "hits": store.hits,
        "misses": store.misses,
        "hit_ratio_percent": ratio,
        "default_ttl_seconds": DEFAULT_TTL.as_secs(),
    })
}

pub async fn status() -> Response {
    Json(status_json()).into_response()
}

pub async fn clear_route(Query(params): Query<HashMap<String, String>>) -> Response {
    let p = match parse_params(&params, &CLEAR_FIELDS, "query") {
        Ok(p) => p,
        Err(response) => return response,
    };
    let count = clear(&text(&p, "prefix"));
    Json(json!({
        "status": "success",
        "message": format!("Cache cleared successfully ({count} keys removed)"),
        "cleared_keys": count,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttl_counters_and_prefix_clear() {
        set("unit:a", json!(1), DEFAULT_TTL);
        set("unit:b", json!(2), Duration::ZERO);
        set("other:c", json!(3), DEFAULT_TTL);
        assert_eq!(get("unit:a"), Some(json!(1)));
        // expired: a miss, and the key is gone
        assert_eq!(get("unit:b"), None);
        assert_eq!(clear("unit:"), 1);
        assert_eq!(get("other:c"), Some(json!(3)));
        assert_eq!(clear("other:"), 1);
        let status = status_json();
        assert!(status["hits"].as_u64().unwrap() >= 2 && status["misses"].as_u64().unwrap() >= 1);
    }
}
