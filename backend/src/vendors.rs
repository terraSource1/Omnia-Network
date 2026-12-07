// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Hardware vendor of a MAC address, as `ThreatDetector.resolve_mac_vendor`
//! (src/core/threat_detector.py): curated prefixes first, then the offline IEEE
//! registry in `data/ieee_oui.db`.

use crate::generated_tables::KNOWN_VENDORS;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;

pub const UNKNOWN: &str = "Unbekannt";

pub struct VendorLookup {
    registry: Option<SqlitePool>,
    cache: Mutex<HashMap<String, String>>,
}

impl VendorLookup {
    /// The registry is optional: without it only the curated prefixes are known.
    pub fn new(registry_path: &Path) -> Self {
        let registry = registry_path.exists().then(|| {
            let options = SqliteConnectOptions::new().filename(registry_path).read_only(true);
            SqlitePoolOptions::new().max_connections(2).connect_lazy_with(options)
        });
        Self { registry, cache: Mutex::new(HashMap::new()) }
    }

    pub async fn resolve(&self, mac: &str) -> String {
        if mac.is_empty() {
            return UNKNOWN.to_string();
        }
        let upper = mac.trim().to_uppercase();
        let prefix: String = upper.chars().take(8).collect();
        if let Some((_, name)) = KNOWN_VENDORS.iter().find(|(p, _)| *p == prefix) {
            return name.to_string();
        }
        self.registry_lookup(&upper).await
    }

    /// The organisation the offline IEEE registry gives for the MAC's OUI, or "Unbekannt".
    pub async fn registry_lookup(&self, mac: &str) -> String {
        let clean: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_uppercase();
        if clean.len() < 6 {
            return UNKNOWN.to_string();
        }
        let oui = clean[..6].to_string();
        if let Some(hit) = self.cache.lock().unwrap_or_else(|e| e.into_inner()).get(&oui) {
            return hit.clone();
        }
        let Some(pool) = &self.registry else {
            return UNKNOWN.to_string();
        };
        let org: Option<(Option<String>,)> = sqlx::query_as("SELECT org FROM oui_registry WHERE oui = ? LIMIT 1")
            .bind(&oui)
            .fetch_optional(pool)
            .await
            .unwrap_or(None);
        let vendor = org
            .and_then(|(o,)| o)
            .map(|o| o.trim().to_string())
            .filter(|o| !o.is_empty())
            .unwrap_or_else(|| UNKNOWN.to_string());
        self.cache.lock().unwrap_or_else(|e| e.into_inner()).insert(oui, vendor.clone());
        vendor
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn curated_prefix_wins_and_unknown_without_registry() {
        let lookup = VendorLookup::new(Path::new("/nonexistent/ieee_oui.db"));
        assert_eq!(lookup.resolve("00:07:4d:11:22:33").await, "Zebra Technologies (Stampante)");
        assert_eq!(lookup.resolve("").await, UNKNOWN);
        assert_eq!(lookup.resolve("12:34:56:78:9A:BC").await, UNKNOWN);
    }
}
