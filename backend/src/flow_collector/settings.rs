// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! What an Admin set for the flow collector, stored as one JSON row of `system_settings`
//! (`flow_collector`): the two listener switches and the allowed exporters (IP addresses only).

use super::MAX_EXPORTERS;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::SqlitePool;
use std::net::IpAddr;

pub const KEY: &str = "flow_collector";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowSettings {
    #[serde(default)]
    pub netflow_enabled: bool,
    #[serde(default)]
    pub sflow_enabled: bool,
    #[serde(default)]
    pub exporters: Vec<IpAddr>,
}

/// Why a submitted settings body was refused (a code the frontend translates as `flows.error.*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invalid {
    NotAnObject,
    BadSwitch,
    BadExporter,
    TooManyExporters,
}

impl Invalid {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotAnObject => "invalid_body",
            Self::BadSwitch => "invalid_switch",
            Self::BadExporter => "invalid_exporter",
            Self::TooManyExporters => "too_many_exporters",
        }
    }
}

/// An exporter must be a unicast address: not unspecified, broadcast or multicast.
fn usable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_broadcast() && !v4.is_multicast(),
        IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_multicast(),
    }
}

impl FlowSettings {
    /// From a PUT body: `{"netflow_enabled": bool, "sflow_enabled": bool, "exporters": ["ip", ...]}`.
    /// Duplicates are dropped, order kept.
    pub fn parse(body: &Value) -> Result<Self, Invalid> {
        let object = body.as_object().ok_or(Invalid::NotAnObject)?;
        let switch = |name: &str| match object.get(name) {
            None => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => Err(Invalid::BadSwitch),
        };
        let raw = match object.get("exporters") {
            None => Vec::new(),
            Some(Value::Array(items)) => items.clone(),
            Some(_) => return Err(Invalid::BadExporter),
        };
        if raw.len() > MAX_EXPORTERS {
            return Err(Invalid::TooManyExporters);
        }
        let mut exporters: Vec<IpAddr> = Vec::new();
        for item in &raw {
            let ip = item.as_str().and_then(|s| s.trim().parse::<IpAddr>().ok()).map(super::canonical).filter(|ip| usable(*ip)).ok_or(Invalid::BadExporter)?;
            if !exporters.contains(&ip) {
                exporters.push(ip);
            }
        }
        Ok(Self { netflow_enabled: switch("netflow_enabled")?, sflow_enabled: switch("sflow_enabled")?, exporters })
    }

    pub async fn load(pool: &SqlitePool) -> Self {
        let raw: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(KEY).fetch_optional(pool).await.ok().flatten();
        raw.and_then(|r| serde_json::from_str::<Self>(&r).ok()).map(|mut s| {
            s.exporters.truncate(MAX_EXPORTERS);
            s
        }).unwrap_or_default()
    }

    pub async fn save(&self, pool: &SqlitePool) -> Result<(), sqlx::Error> {
        let value = serde_json::to_string(self).unwrap_or_else(|_| "{}".into());
        sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
            .bind(KEY)
            .bind(value)
            .execute(pool)
            .await
            .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_and_validates_the_body() {
        let s = FlowSettings::parse(&json!({ "netflow_enabled": true, "exporters": ["10.0.0.1", " 10.0.0.1 ", "::ffff:10.0.0.2", "fd00::1"] })).unwrap();
        assert!(s.netflow_enabled && !s.sflow_enabled);
        assert_eq!(s.exporters.iter().map(|i| i.to_string()).collect::<Vec<_>>(), ["10.0.0.1", "10.0.0.2", "fd00::1"]);
        assert_eq!(FlowSettings::parse(&json!([])), Err(Invalid::NotAnObject));
        assert_eq!(FlowSettings::parse(&json!({ "sflow_enabled": "yes" })), Err(Invalid::BadSwitch));
        for bad in ["<script>", "10.0.0.0/24", "0.0.0.0", "255.255.255.255", "224.0.0.1"] {
            assert_eq!(FlowSettings::parse(&json!({ "exporters": [bad] })), Err(Invalid::BadExporter), "{bad}");
        }
        assert_eq!(FlowSettings::parse(&json!({ "exporters": [1] })), Err(Invalid::BadExporter));
        let many: Vec<String> = (0..=MAX_EXPORTERS).map(|i| format!("10.0.{}.{}", i / 250, i % 250 + 1)).collect();
        assert_eq!(FlowSettings::parse(&json!({ "exporters": many })), Err(Invalid::TooManyExporters));
    }
}
