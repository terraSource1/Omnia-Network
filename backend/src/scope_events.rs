// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Which WebSocket events (`/ws/it-assets`) a session's scope may receive (session 10).
//!
//! The events have many shapes, so the rule is generic and fails closed: a restricted scope
//! gets an event only when it names at least one device (a MAC or IPv4 address anywhere in
//! the JSON) and every device it names is one the scope reaches. Events naming no device
//! (scan progress, network-wide summaries) or a device of another site are not sent.
//! The reached devices are re-read at most every `REFRESH`.

use crate::scope::Scope;
use regex::Regex;
use serde_json::Value;
use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

const REFRESH: Duration = Duration::from_secs(60);
/// JSON depth searched for addresses (events are small and shallow).
const MAX_DEPTH: usize = 8;

static MAC: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$").unwrap());

pub struct EventFilter {
    scope: Scope,
    pool: sqlx::SqlitePool,
    keys: HashSet<String>,
    loaded: Option<Instant>,
}

impl EventFilter {
    pub fn new(scope: Scope, pool: sqlx::SqlitePool) -> Self {
        Self { scope, pool, keys: HashSet::new(), loaded: None }
    }

    /// Whether the event text may go to this socket.
    pub async fn allows(&mut self, text: &str) -> bool {
        if !self.scope.is_restricted() {
            return true;
        }
        let Ok(event) = serde_json::from_str::<Value>(text) else { return false };
        let mut named = HashSet::new();
        device_keys(&event, 0, &mut named);
        if named.is_empty() {
            return false;
        }
        if self.loaded.is_none_or(|at| at.elapsed() >= REFRESH) {
            match self.scope.device_keys(&self.pool).await {
                Ok(keys) => self.keys = keys,
                Err(e) => {
                    tracing::warn!("WebSocket scope refresh failed: {e}");
                    return false;
                }
            }
            self.loaded = Some(Instant::now());
        }
        named.is_subset(&self.keys)
    }
}

/// Collects MAC addresses (upper case, `:` separated) and IPv4 addresses found in string values.
fn device_keys(value: &Value, depth: usize, out: &mut HashSet<String>) {
    if depth > MAX_DEPTH {
        return;
    }
    match value {
        Value::String(s) => {
            let s = s.trim();
            if MAC.is_match(s) {
                out.insert(s.to_uppercase().replace('-', ":"));
            } else if s.parse::<Ipv4Addr>().is_ok() {
                out.insert(s.to_string());
            }
        }
        Value::Array(items) => items.iter().for_each(|v| device_keys(v, depth + 1, out)),
        Value::Object(map) => map.values().for_each(|v| device_keys(v, depth + 1, out)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scope::Reach;
    use serde_json::json;

    #[test]
    fn addresses_are_found_anywhere_in_the_event() {
        let event = json!({ "event": "x", "data": { "mac": "aa-bb-cc-dd-ee-ff", "list": [{ "ip": "10.0.0.5" }], "n": 3, "name": "PC 10" } });
        let mut keys = HashSet::new();
        device_keys(&event, 0, &mut keys);
        assert_eq!(keys, HashSet::from(["AA:BB:CC:DD:EE:FF".to_string(), "10.0.0.5".to_string()]));
    }

    #[tokio::test]
    async fn restricted_sockets_get_only_events_about_their_devices() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        let unrestricted = EventFilter::new(Scope::unrestricted(), pool.clone());
        let mut all = unrestricted;
        assert!(all.allows(r#"{"event":"scan_progress"}"#).await, "unrestricted scopes get everything");
        let local = Scope { username: "u".into(), role: "Worker".into(), reach: Reach::Site { location: "X".into(), department: None } };
        let mut filter = EventFilter::new(local, pool);
        filter.keys = HashSet::from(["AA:BB:CC:DD:EE:FF".to_string(), "10.0.0.5".to_string()]);
        filter.loaded = Some(Instant::now());
        assert!(filter.allows(r#"{"event":"alert","data":{"mac":"aa:bb:cc:dd:ee:ff"}}"#).await);
        assert!(filter.allows(r#"{"event":"alert","ip":"10.0.0.5","mac":"AA:BB:CC:DD:EE:FF"}"#).await);
        assert!(!filter.allows(r#"{"event":"alert","data":{"mac":"11:22:33:44:55:66"}}"#).await, "another site's device");
        assert!(!filter.allows(r#"{"event":"alert","a":"10.0.0.5","b":"10.0.0.6"}"#).await, "one foreign device is enough to drop it");
        assert!(!filter.allows(r#"{"event":"scan_progress","percent":40}"#).await, "names no device");
        assert!(!filter.allows("not json").await);
    }
}
