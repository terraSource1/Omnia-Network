// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Alert thresholds of the servers: a global default and, per server, an override that replaces
//! it whole. Fixed fields only: CPU, RAM and disk percent each with "for N minutes" and an on/off
//! switch, plus the offline alert on/off. Rust-only table `server_thresholds` (scope `default` or
//! the server's `srv:<source>:<id>` target), created on first use.

use super::ServerSource;
use serde_json::{json, Map, Value};
use sqlx::{Row, SqlitePool};

pub const MAX_MINUTES: i64 = 1440;
const MAX_OVERRIDES_LISTED: i64 = 1000;
pub const DEFAULT_SCOPE: &str = "default";

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rule {
    pub enabled: bool,
    /// Alert at or above this percent (1-100).
    pub percent: f64,
    /// ...held for this many minutes (0: at the first reading).
    pub minutes: i64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Thresholds {
    pub cpu: Rule,
    pub mem: Rule,
    pub disk: Rule,
    pub offline: bool,
}

/// What a fresh install alerts on (the values the server page has always marked as alarms).
pub const BUILTIN: Thresholds = Thresholds {
    cpu: Rule { enabled: true, percent: 90.0, minutes: 5 },
    mem: Rule { enabled: true, percent: 92.0, minutes: 5 },
    disk: Rule { enabled: true, percent: 90.0, minutes: 0 },
    offline: true,
};

impl Rule {
    fn to_json(self) -> Value {
        json!({ "enabled": self.enabled, "percent": self.percent, "minutes": self.minutes })
    }

    fn parse(value: Option<&Value>) -> Result<Self, &'static str> {
        let Some(Value::Object(map)) = value else { return Err("invalid_rule") };
        if map.keys().any(|k| !["enabled", "percent", "minutes"].contains(&k.as_str())) {
            return Err("invalid_rule");
        }
        let enabled = map.get("enabled").and_then(Value::as_bool).ok_or("invalid_rule")?;
        let percent = map.get("percent").and_then(Value::as_f64).filter(|p| p.is_finite() && (1.0..=100.0).contains(p)).ok_or("invalid_percent")?;
        let minutes = map.get("minutes").and_then(Value::as_i64).filter(|m| (0..=MAX_MINUTES).contains(m)).ok_or("invalid_minutes")?;
        Ok(Self { enabled, percent, minutes })
    }
}

impl Thresholds {
    pub fn to_json(&self) -> Value {
        json!({ "cpu": self.cpu.to_json(), "mem": self.mem.to_json(), "disk": self.disk.to_json(), "offline": { "enabled": self.offline } })
    }

    /// The fixed fields only; anything else is refused with a code the frontend translates.
    pub fn parse(body: &Map<String, Value>) -> Result<Self, &'static str> {
        if body.keys().any(|k| !["cpu", "mem", "disk", "offline"].contains(&k.as_str())) {
            return Err("invalid_body");
        }
        let offline = match body.get("offline") {
            Some(Value::Object(o)) if o.len() == 1 => o.get("enabled").and_then(Value::as_bool).ok_or("invalid_rule")?,
            _ => return Err("invalid_rule"),
        };
        Ok(Self { cpu: Rule::parse(body.get("cpu"))?, mem: Rule::parse(body.get("mem"))?, disk: Rule::parse(body.get("disk"))?, offline })
    }

    fn from_stored(text: &str) -> Option<Self> {
        serde_json::from_str::<Value>(text).ok().and_then(|v| v.as_object().and_then(|m| Self::parse(m).ok()))
    }
}

async fn ensure(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query("CREATE TABLE IF NOT EXISTS server_thresholds (scope TEXT PRIMARY KEY, config TEXT NOT NULL, updated_at REAL NOT NULL, updated_by TEXT NOT NULL)")
        .execute(pool)
        .await
        .map(|_| ())
}

pub fn scope_of(source: ServerSource, id: &str) -> String {
    super::target(source, id)
}

async fn load_scope(pool: &SqlitePool, scope: &str) -> Result<Option<Thresholds>, sqlx::Error> {
    ensure(pool).await?;
    let text: Option<String> = sqlx::query_scalar("SELECT config FROM server_thresholds WHERE scope = ?").bind(scope).fetch_optional(pool).await?;
    Ok(text.as_deref().and_then(Thresholds::from_stored))
}

pub async fn load_default(pool: &SqlitePool) -> Result<Thresholds, sqlx::Error> {
    Ok(load_scope(pool, DEFAULT_SCOPE).await?.unwrap_or(BUILTIN))
}

pub async fn load_override(pool: &SqlitePool, source: ServerSource, id: &str) -> Result<Option<Thresholds>, sqlx::Error> {
    load_scope(pool, &scope_of(source, id)).await
}

/// The thresholds that apply to a server: its override, else the default.
pub async fn effective(pool: &SqlitePool, source: ServerSource, id: &str) -> Result<Thresholds, sqlx::Error> {
    match load_override(pool, source, id).await? {
        Some(own) => Ok(own),
        None => load_default(pool).await,
    }
}

pub async fn save(pool: &SqlitePool, scope: &str, config: &Thresholds, actor: &str) -> Result<(), sqlx::Error> {
    ensure(pool).await?;
    sqlx::query("INSERT OR REPLACE INTO server_thresholds (scope, config, updated_at, updated_by) VALUES (?, ?, ?, ?)")
        .bind(scope)
        .bind(config.to_json().to_string())
        .bind(crate::util_time::now_secs())
        .bind(actor)
        .execute(pool)
        .await
        .map(|_| ())
}

pub async fn delete_override(pool: &SqlitePool, source: ServerSource, id: &str) -> Result<bool, sqlx::Error> {
    ensure(pool).await?;
    Ok(sqlx::query("DELETE FROM server_thresholds WHERE scope = ?").bind(scope_of(source, id)).execute(pool).await?.rows_affected() > 0)
}

/// The servers with their own thresholds: `(target, thresholds)`.
pub async fn overrides(pool: &SqlitePool) -> Result<Vec<(String, Thresholds)>, sqlx::Error> {
    ensure(pool).await?;
    let rows = sqlx::query("SELECT scope, config FROM server_thresholds WHERE scope != ? ORDER BY scope LIMIT ?")
        .bind(DEFAULT_SCOPE)
        .bind(MAX_OVERRIDES_LISTED)
        .fetch_all(pool)
        .await?;
    Ok(rows.iter().filter_map(|r| Some((r.try_get::<String, _>(0).ok()?, Thresholds::from_stored(&r.try_get::<String, _>(1).ok()?)?))).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn the_builtin_default_round_trips() {
        let parsed = Thresholds::parse(BUILTIN.to_json().as_object().unwrap()).unwrap();
        assert_eq!(parsed, BUILTIN);
    }

    #[test]
    fn only_fixed_fields_and_ranges_are_accepted() {
        let good = BUILTIN.to_json();
        let mut extra = good.clone();
        extra["script"] = json!("rm -rf /");
        assert_eq!(Thresholds::parse(&body(extra)), Err("invalid_body"));
        let mut high = good.clone();
        high["cpu"]["percent"] = json!(120);
        assert_eq!(Thresholds::parse(&body(high)), Err("invalid_percent"));
        let mut zero = good.clone();
        zero["mem"]["percent"] = json!(0);
        assert_eq!(Thresholds::parse(&body(zero)), Err("invalid_percent"));
        let mut long = good.clone();
        long["disk"]["minutes"] = json!(MAX_MINUTES + 1);
        assert_eq!(Thresholds::parse(&body(long)), Err("invalid_minutes"));
        let mut fraction = good.clone();
        fraction["disk"]["minutes"] = json!(2.5);
        assert_eq!(Thresholds::parse(&body(fraction)), Err("invalid_minutes"));
        let mut missing = good.clone();
        missing.as_object_mut().unwrap().remove("offline");
        assert_eq!(Thresholds::parse(&body(missing)), Err("invalid_rule"));
        let mut text = good.clone();
        text["cpu"]["enabled"] = json!("yes");
        assert_eq!(Thresholds::parse(&body(text)), Err("invalid_rule"));
        let mut ok = good;
        ok["cpu"] = json!({"enabled": false, "percent": 75.5, "minutes": 10});
        let parsed = Thresholds::parse(&body(ok)).unwrap();
        assert_eq!(parsed.cpu, Rule { enabled: false, percent: 75.5, minutes: 10 });
    }
}
