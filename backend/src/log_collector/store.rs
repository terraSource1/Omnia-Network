// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `log_events` (created on first use) and the settings row `log_collector` of `system_settings`.
//!
//! The table keeps at most `row_cap` rows (100 000, 25 000 in Lite: the oldest go first) and
//! nothing older than the Admin's retention (1-365 days, default 30). Rows hold only cleaned,
//! capped text; the search uses bound parameters and `LIKE` with escaped wildcards.

use super::syslog;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{QueryBuilder, Row, Sqlite, SqlitePool};
use std::net::IpAddr;

pub const KEY: &str = "log_collector";
const ROW_CAP: i64 = 100_000;
const ROW_CAP_LITE: i64 = 25_000;
pub const DEFAULT_RETENTION_DAYS: i64 = 30;
pub const MAX_RETENTION_DAYS: i64 = 365;
pub const DEFAULT_BRUTE_THRESHOLD: i64 = 5;
pub const DEFAULT_BRUTE_WINDOW_MINUTES: i64 = 5;
pub const MAX_SEARCH_ROWS: i64 = 500;
const MAX_QUERY_CHARS: usize = 100;

pub fn row_cap(lite: bool) -> i64 {
    if lite { ROW_CAP_LITE } else { ROW_CAP }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Syslog,
    Agent,
    Fim,
    Wazuh,
}

impl Origin {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Syslog => "syslog",
            Self::Agent => "agent",
            Self::Fim => "fim",
            Self::Wazuh => "wazuh",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "syslog" => Some(Self::Syslog),
            "agent" => Some(Self::Agent),
            "fim" => Some(Self::Fim),
            "wazuh" => Some(Self::Wazuh),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct NewEvent {
    pub received_at: f64,
    pub event_ts: Option<f64>,
    pub origin: Origin,
    pub agent_id: Option<i64>,
    pub host: String,
    pub facility: Option<u8>,
    pub severity: u8,
    pub app: String,
    pub event_id: Option<u32>,
    pub rule_id: Option<String>,
    /// Counts towards the brute-force threshold (set by a rule, not by the sender).
    pub failure: bool,
    pub src_ip: Option<IpAddr>,
    pub user_name: Option<String>,
    pub message: String,
}

impl NewEvent {
    pub fn new(origin: Origin, received_at: f64, host: String, message: String) -> Self {
        Self {
            received_at,
            event_ts: None,
            origin,
            agent_id: None,
            host,
            facility: None,
            severity: super::rules::SEV_NOTICE,
            app: String::new(),
            event_id: None,
            rule_id: None,
            failure: false,
            src_ip: None,
            user_name: None,
            message,
        }
    }
}

/// `IF NOT EXISTS` statements: cheap enough to run before each use (one pool per test database).
pub async fn ensure_tables(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS log_events (id INTEGER PRIMARY KEY AUTOINCREMENT, received_at REAL NOT NULL, event_ts REAL, \
         origin TEXT NOT NULL, agent_id INTEGER, host TEXT NOT NULL DEFAULT '', facility INTEGER, severity INTEGER NOT NULL, \
         app TEXT NOT NULL DEFAULT '', event_id INTEGER, rule_id TEXT, src_ip TEXT, user_name TEXT, message TEXT NOT NULL)",
    )
    .execute(pool)
    .await?;
    sqlx::query("CREATE INDEX IF NOT EXISTS idx_log_events_received ON log_events (received_at)").execute(pool).await?;
    sqlx::query("CREATE INDEX IF NOT EXISTS idx_log_events_rule ON log_events (rule_id)").execute(pool).await?;
    super::fim::ensure_tables(pool).await
}

/// Stores a batch in one transaction, then trims the table to the row cap.
pub async fn insert_events(pool: &SqlitePool, events: &[NewEvent], lite: bool) -> Result<usize, sqlx::Error> {
    ensure_tables(pool).await?;
    let mut tx = pool.begin().await?;
    for e in events {
        sqlx::query(
            "INSERT INTO log_events (received_at, event_ts, origin, agent_id, host, facility, severity, app, event_id, rule_id, src_ip, user_name, message) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(e.received_at)
        .bind(e.event_ts)
        .bind(e.origin.as_str())
        .bind(e.agent_id)
        .bind(&e.host)
        .bind(e.facility.map(i64::from))
        .bind(i64::from(e.severity.min(7)))
        .bind(&e.app)
        .bind(e.event_id.map(i64::from))
        .bind(&e.rule_id)
        .bind(e.src_ip.map(|ip| ip.to_string()))
        .bind(&e.user_name)
        .bind(&e.message)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query("DELETE FROM log_events WHERE id <= (SELECT MAX(id) FROM log_events) - ?").bind(row_cap(lite)).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(events.len())
}

/// Drops what is older than the retention and anything over the row cap.
pub async fn apply_retention(pool: &SqlitePool, days: i64, lite: bool) -> Result<u64, sqlx::Error> {
    ensure_tables(pool).await?;
    let cutoff = crate::util_time::now_secs() - days.clamp(1, MAX_RETENTION_DAYS) as f64 * 86_400.0;
    let old = sqlx::query("DELETE FROM log_events WHERE received_at < ?").bind(cutoff).execute(pool).await?.rows_affected();
    let over = sqlx::query("DELETE FROM log_events WHERE id <= (SELECT MAX(id) FROM log_events) - ?").bind(row_cap(lite)).execute(pool).await?.rows_affected();
    Ok(old + over)
}

/// What the search may filter on; every field validated by the route.
#[derive(Debug, Clone, Default)]
pub struct Search {
    pub text: Option<String>,
    pub rule_id: Option<String>,
    pub origin: Option<Origin>,
    pub max_severity: Option<u8>,
    pub since: Option<f64>,
    pub before_id: Option<i64>,
    pub agent_id: Option<i64>,
    pub limit: i64,
}

fn like_pattern(text: &str) -> String {
    let escaped: String = text.chars().take(MAX_QUERY_CHARS).flat_map(|c| if matches!(c, '%' | '_' | '\\') { vec!['\\', c] } else { vec![c] }).collect();
    format!("%{escaped}%")
}

pub async fn search(pool: &SqlitePool, s: &Search) -> Result<Vec<Value>, sqlx::Error> {
    ensure_tables(pool).await?;
    let mut q: QueryBuilder<Sqlite> = QueryBuilder::new(
        "SELECT id, received_at, event_ts, origin, agent_id, host, facility, severity, app, event_id, rule_id, src_ip, user_name, message FROM log_events WHERE 1 = 1",
    );
    if let Some(text) = s.text.as_deref().filter(|t| !t.is_empty()) {
        let pattern = like_pattern(text);
        q.push(" AND (message LIKE ").push_bind(pattern.clone()).push(" ESCAPE '\\' OR host LIKE ").push_bind(pattern.clone());
        q.push(" ESCAPE '\\' OR user_name LIKE ").push_bind(pattern.clone()).push(" ESCAPE '\\' OR src_ip LIKE ").push_bind(pattern).push(" ESCAPE '\\')");
    }
    if let Some(rule) = &s.rule_id {
        q.push(" AND rule_id = ").push_bind(rule.clone());
    }
    if let Some(origin) = s.origin {
        q.push(" AND origin = ").push_bind(origin.as_str());
    }
    if let Some(sev) = s.max_severity {
        q.push(" AND severity <= ").push_bind(i64::from(sev));
    }
    if let Some(since) = s.since {
        q.push(" AND received_at >= ").push_bind(since);
    }
    if let Some(before) = s.before_id {
        q.push(" AND id < ").push_bind(before);
    }
    if let Some(agent) = s.agent_id {
        q.push(" AND agent_id = ").push_bind(agent);
    }
    q.push(" ORDER BY id DESC LIMIT ").push_bind(s.limit.clamp(1, MAX_SEARCH_ROWS));
    let rows = q.build().fetch_all(pool).await?;
    Ok(rows
        .iter()
        .map(|r| {
            json!({
                "id": r.get::<i64, _>("id"),
                "received_at": r.get::<f64, _>("received_at"),
                "event_ts": r.get::<Option<f64>, _>("event_ts"),
                "origin": r.get::<String, _>("origin"),
                "agent_id": r.get::<Option<i64>, _>("agent_id"),
                "host": r.get::<String, _>("host"),
                "facility": r.get::<Option<i64>, _>("facility"),
                "severity": r.get::<i64, _>("severity"),
                "app": r.get::<String, _>("app"),
                "event_id": r.get::<Option<i64>, _>("event_id"),
                "rule_id": r.get::<Option<String>, _>("rule_id"),
                "src_ip": r.get::<Option<String>, _>("src_ip"),
                "user_name": r.get::<Option<String>, _>("user_name"),
                "message": r.get::<String, _>("message"),
            })
        })
        .collect())
}

/// Rows, and per rule the count of the last 24 hours.
pub async fn summary(pool: &SqlitePool) -> Result<Value, sqlx::Error> {
    ensure_tables(pool).await?;
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM log_events").fetch_one(pool).await?;
    let since = crate::util_time::now_secs() - 86_400.0;
    let per_rule: Vec<(String, i64)> = sqlx::query_as("SELECT rule_id, COUNT(*) FROM log_events WHERE rule_id IS NOT NULL AND received_at >= ? GROUP BY rule_id ORDER BY 2 DESC LIMIT 50")
        .bind(since)
        .fetch_all(pool)
        .await?;
    let rules: serde_json::Map<String, Value> = per_rule.into_iter().map(|(r, n)| (r, json!(n))).collect();
    Ok(json!({ "rows": rows, "rules_24h": rules }))
}

// ---------- settings ----------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogSettings {
    #[serde(default)]
    pub syslog_enabled: bool,
    /// IPs or CIDRs, validated (`syslog::parse_allow_list`).
    #[serde(default)]
    pub syslog_allow: Vec<String>,
    #[serde(default = "default_retention")]
    pub retention_days: i64,
    #[serde(default = "default_threshold")]
    pub brute_threshold: i64,
    #[serde(default = "default_window")]
    pub brute_window_minutes: i64,
}

fn default_retention() -> i64 {
    DEFAULT_RETENTION_DAYS
}
fn default_threshold() -> i64 {
    DEFAULT_BRUTE_THRESHOLD
}
fn default_window() -> i64 {
    DEFAULT_BRUTE_WINDOW_MINUTES
}

impl Default for LogSettings {
    fn default() -> Self {
        Self {
            syslog_enabled: false,
            syslog_allow: Vec::new(),
            retention_days: DEFAULT_RETENTION_DAYS,
            brute_threshold: DEFAULT_BRUTE_THRESHOLD,
            brute_window_minutes: DEFAULT_BRUTE_WINDOW_MINUTES,
        }
    }
}

impl LogSettings {
    /// From a PUT body; missing fields keep `current`. Err is a fixed code (`logs.error.<code>`).
    pub fn parse(body: &Value, current: &Self) -> Result<Self, &'static str> {
        let o = body.as_object().ok_or("invalid_body")?;
        let mut s = current.clone();
        if let Some(v) = o.get("syslog_enabled") {
            s.syslog_enabled = v.as_bool().ok_or("bad_bool")?;
        }
        if let Some(v) = o.get("syslog_allow") {
            let items = v.as_array().ok_or("bad_allow_list")?;
            let texts: Vec<String> = items.iter().map(|i| i.as_str().map(|t| t.trim().to_string()).ok_or("bad_allow_list")).collect::<Result<_, _>>()?;
            let texts: Vec<String> = texts.into_iter().filter(|t| !t.is_empty()).collect();
            let nets = syslog::parse_allow_list(&texts).map_err(|_| "bad_allow_list")?;
            let mut out: Vec<String> = Vec::new();
            for net in nets {
                let text = syslog::show_net(&net);
                if !out.contains(&text) {
                    out.push(text);
                }
            }
            s.syslog_allow = out;
        }
        let int = |name: &str, min: i64, max: i64, code: &'static str| -> Result<Option<i64>, &'static str> {
            match o.get(name) {
                None => Ok(None),
                Some(v) => v.as_i64().filter(|n| (min..=max).contains(n)).map(Some).ok_or(code),
            }
        };
        if let Some(n) = int("retention_days", 1, MAX_RETENTION_DAYS, "bad_retention")? {
            s.retention_days = n;
        }
        if let Some(n) = int("brute_threshold", 3, 100, "bad_threshold")? {
            s.brute_threshold = n;
        }
        if let Some(n) = int("brute_window_minutes", 1, 60, "bad_window")? {
            s.brute_window_minutes = n;
        }
        Ok(s)
    }

    pub async fn load(pool: &SqlitePool) -> Self {
        let raw: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(KEY).fetch_optional(pool).await.ok().flatten();
        let mut s = raw.and_then(|r| serde_json::from_str::<Self>(&r).ok()).unwrap_or_default();
        s.retention_days = s.retention_days.clamp(1, MAX_RETENTION_DAYS);
        s.brute_threshold = s.brute_threshold.clamp(3, 100);
        s.brute_window_minutes = s.brute_window_minutes.clamp(1, 60);
        s
    }

    pub async fn save(&self, pool: &SqlitePool) -> Result<(), sqlx::Error> {
        set_setting(pool, KEY, &serde_json::to_string(self).unwrap_or_else(|_| "{}".into())).await
    }
}

pub async fn set_setting(pool: &SqlitePool, key: &str, value: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(key)
        .bind(value)
        .execute(pool)
        .await
        .map(|_| ())
}

pub async fn get_setting(pool: &SqlitePool, key: &str) -> Option<String> {
    sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(key).fetch_optional(pool).await.ok().flatten()
}

#[cfg(test)]
pub(crate) async fn test_pool() -> SqlitePool {
    let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
    sqlx::query("CREATE TABLE system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)").execute(&pool).await.unwrap();
    pool
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_parse_validates_and_keeps_missing_fields() {
        let base = LogSettings::default();
        let s = LogSettings::parse(&json!({ "syslog_enabled": true, "syslog_allow": ["10.0.0.5", " 10.0.0.5 ", "192.168.1.9/24", ""], "retention_days": 7 }), &base).unwrap();
        assert!(s.syslog_enabled);
        assert_eq!(s.syslog_allow, ["10.0.0.5", "192.168.1.0/24"]);
        assert_eq!((s.retention_days, s.brute_threshold), (7, DEFAULT_BRUTE_THRESHOLD));
        for (body, code) in [
            (json!([]), "invalid_body"),
            (json!({ "syslog_enabled": 1 }), "bad_bool"),
            (json!({ "syslog_allow": ["host.lan"] }), "bad_allow_list"),
            (json!({ "syslog_allow": [3] }), "bad_allow_list"),
            (json!({ "retention_days": 0 }), "bad_retention"),
            (json!({ "retention_days": 366 }), "bad_retention"),
            (json!({ "brute_threshold": 2 }), "bad_threshold"),
            (json!({ "brute_window_minutes": 61 }), "bad_window"),
        ] {
            assert_eq!(LogSettings::parse(&body, &base), Err(code), "{body}");
        }
    }

    #[tokio::test]
    async fn rows_are_capped_and_search_escapes_wildcards() {
        let pool = test_pool().await;
        let mut events: Vec<NewEvent> = (0..30).map(|i| NewEvent::new(Origin::Syslog, 1000.0 + i as f64, "h".into(), format!("line {i}"))).collect();
        events.push(NewEvent { rule_id: Some("linux.ssh_failed_password".into()), ..NewEvent::new(Origin::Agent, 2000.0, "web".into(), "100% sure_thing".into()) });
        insert_events(&pool, &events, false).await.unwrap();
        let all = search(&pool, &Search { limit: 1000, ..Search::default() }).await.unwrap();
        assert_eq!(all.len(), 31);
        assert_eq!(all[0]["message"], "100% sure_thing");
        let pct = search(&pool, &Search { text: Some("0%".into()), limit: 50, ..Search::default() }).await.unwrap();
        assert_eq!(pct.len(), 1);
        let underscore = search(&pool, &Search { text: Some("e_t".into()), limit: 50, ..Search::default() }).await.unwrap();
        assert_eq!(underscore.len(), 1);
        let by_rule = search(&pool, &Search { rule_id: Some("linux.ssh_failed_password".into()), origin: Some(Origin::Agent), limit: 50, ..Search::default() }).await.unwrap();
        assert_eq!(by_rule.len(), 1);
        let page = search(&pool, &Search { before_id: Some(5), limit: 50, ..Search::default() }).await.unwrap();
        assert_eq!(page.len(), 4);
        // retention by age, then the row cap
        assert_eq!(apply_retention(&pool, 1, false).await.unwrap(), 31);
    }
}
