// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Threat news summaries by e-mail, webhook and Telegram (session 11, "Centro minacce").
//!
//! Only items that are already exploited (CISA KEV, `NewsItem::exploited`) or that touch the
//! inventory through a CVE match (`threat_news::relevance`; product-only matches do not) qualify; each item goes out once (`threat_news_alerted`,
//! Rust-only, created on first use); nothing qualifying means no message. Mode `off` (default),
//! `immediate` (every tick with new items, at most one summary per tick) or `daily` (one summary
//! a day from `daily_hour`, server local time). Sent through the existing channels only:
//! `notifier::send_report` (e-mail report recipients) and `alert_channels::send_now` on each
//! enabled and configured channel. Like the e-mail reports, the summaries are not filtered by the
//! channels' minimum severity: choosing a mode is the opt-in. Every summary is written to the
//! security audit log by item id (titles are feed text). A delivery that fails is logged and not
//! retried, so a broken channel never repeats the same items.
//! `OMNIA_THREAT_NEWS=off` stops the job with the rest of the threat news area.

pub mod message;
pub mod routes;
#[cfg(test)]
mod tests;

use crate::alert_channels::{self, Channel};
use crate::audit::AuditLog;
use crate::context::AppContext;
use crate::notifier::{self, EmailConfig};
use crate::threat_news::{relevance, NewsItem};
use crate::util_parse::switch_is_on;
use chrono::{DateTime, Duration as ChronoDuration, Local, NaiveDate, NaiveDateTime, Utc};
use message::{Entry, Summary};
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::collections::HashSet;
use std::time::Duration;

pub const ENABLE_ENV: &str = crate::threat_news::job::ENABLE_ENV;
pub const SETTINGS_KEY: &str = "threat_news_alert_config";
const LAST_DAILY_KEY: &str = "threat_news_alert_last_daily";
const TICK: Duration = Duration::from_secs(10 * 60);
/// Items published longer ago than this are not news any more.
const LOOKBACK_DAYS: i64 = 7;
/// Dedup rows older than this are dropped (the items left the lookback window long before).
const SENT_KEEP_DAYS: i64 = 60;
const DEFAULT_HOUR: u32 = 8;
const DATE_FORMAT: &str = "%Y-%m-%d";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Off,
    Immediate,
    Daily,
}

impl Mode {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "off" => Some(Self::Off),
            "immediate" => Some(Self::Immediate),
            "daily" => Some(Self::Daily),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Immediate => "immediate",
            Self::Daily => "daily",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlertSettings {
    pub mode: Mode,
    /// 0-23, server local time; used by `daily`.
    pub daily_hour: u32,
}

impl Default for AlertSettings {
    fn default() -> Self {
        Self { mode: Mode::Off, daily_hour: DEFAULT_HOUR }
    }
}

impl AlertSettings {
    pub fn to_json(self) -> Value {
        json!({ "mode": self.mode.as_str(), "daily_hour": self.daily_hour })
    }

    /// A settings body: `mode` required, `daily_hour` optional (kept from `current`).
    pub fn parse(body: &Value, current: AlertSettings) -> Result<Self, &'static str> {
        let object = body.as_object().ok_or("Body must be a JSON object")?;
        let mode = object.get("mode").and_then(Value::as_str).and_then(Mode::parse).ok_or("mode must be off, immediate or daily")?;
        let daily_hour = match object.get("daily_hour") {
            None | Some(Value::Null) => current.daily_hour,
            Some(v) => v.as_u64().filter(|h| *h <= 23).ok_or("daily_hour must be an integer from 0 to 23")? as u32,
        };
        Ok(Self { mode, daily_hour })
    }

    /// The stored settings; missing or unreadable values give the defaults (off).
    pub async fn load(pool: &SqlitePool) -> Self {
        let raw: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(SETTINGS_KEY).fetch_optional(pool).await.unwrap_or_else(|e| {
            tracing::warn!("threat news alert settings unreadable: {e}");
            None
        });
        raw.and_then(|r| serde_json::from_str::<Value>(&r).ok()).and_then(|v| Self::parse(&v, Self::default()).ok()).unwrap_or_default()
    }

    pub async fn save(self, pool: &SqlitePool) -> Result<(), sqlx::Error> {
        set_setting(pool, SETTINGS_KEY, &self.to_json().to_string()).await
    }
}

async fn set_setting(pool: &SqlitePool, key: &str, value: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(key)
        .bind(value)
        .execute(pool)
        .await
        .map(|_| ())
}

pub async fn ensure_table(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query("CREATE TABLE IF NOT EXISTS threat_news_alerted (item_id INTEGER PRIMARY KEY, sent_at TEXT NOT NULL)").execute(pool).await.map(|_| ())
}

/// Where a summary goes. The live one uses the existing channels; the tests use a fake.
#[allow(async_fn_in_trait)]
pub trait Deliver {
    /// True when at least one channel would receive a summary now.
    async fn available(&self) -> bool;
    /// Sends the summary; one `(channel, outcome)` per channel tried.
    async fn deliver(&self, summary: &Summary) -> Vec<(&'static str, Result<(), String>)>;
}

/// E-mail (report recipients), webhook and Telegram, each when enabled and configured.
pub struct LiveChannels<'a> {
    pub pool: &'a SqlitePool,
}

impl LiveChannels<'_> {
    async fn email_ready(&self) -> bool {
        let map = notifier::load_config_map(self.pool).await;
        !EmailConfig::from_saved(Some(&Value::Object(map))).report_recipients().is_empty()
    }

    async fn ready_channels(&self) -> Vec<alert_channels::ChannelConfig> {
        let mut ready = Vec::new();
        for channel in [Channel::Webhook, Channel::Telegram] {
            let config = alert_channels::load(self.pool, channel).await;
            if config.enabled && config.is_configured() {
                ready.push(config);
            }
        }
        ready
    }
}

impl Deliver for LiveChannels<'_> {
    async fn available(&self) -> bool {
        self.email_ready().await || !self.ready_channels().await.is_empty()
    }

    async fn deliver(&self, summary: &Summary) -> Vec<(&'static str, Result<(), String>)> {
        let mut outcomes = Vec::new();
        let lang = crate::digests::notification_lang(self.pool).await;
        if self.email_ready().await {
            let sent = notifier::send_report(self.pool, &message::email_subject(summary, lang), message::email_html(summary, lang), None).await;
            outcomes.push(("email", sent.map(|_| ())));
        }
        let text = message::channel_message(summary, &Local::now().format("%Y-%m-%d %H:%M:%S").to_string(), lang);
        for config in self.ready_channels().await {
            outcomes.push((config.channel.as_str(), alert_channels::send_now(&config, &text).await));
        }
        outcomes
    }
}

/// The items that qualify: exploited or relevant, not sent yet.
pub fn qualifying(items: &[NewsItem], relevant: &HashSet<i64>, sent: &HashSet<i64>) -> Vec<Entry> {
    items
        .iter()
        .filter(|i| !sent.contains(&i.id))
        .filter(|i| i.exploited || relevant.contains(&i.id))
        .map(|i| Entry::new(i.id, &i.title, &i.source, &i.published, &i.link, i.exploited, relevant.contains(&i.id)))
        .collect()
}

async fn sent_ids(pool: &SqlitePool, items: &[NewsItem]) -> Result<HashSet<i64>, sqlx::Error> {
    let mut sent = HashSet::new();
    for chunk in items.chunks(500) {
        let marks = vec!["?"; chunk.len()].join(",");
        let sql = format!("SELECT item_id FROM threat_news_alerted WHERE item_id IN ({marks})");
        let mut query = sqlx::query_scalar::<_, i64>(&sql);
        for item in chunk {
            query = query.bind(item.id);
        }
        sent.extend(query.fetch_all(pool).await?);
    }
    Ok(sent)
}

/// Marks the entries as sent; keeps only those this call claimed (another run may race).
async fn claim(pool: &SqlitePool, entries: Vec<Entry>, now: &str) -> Result<Vec<Entry>, sqlx::Error> {
    let mut claimed = Vec::new();
    for entry in entries {
        let inserted = sqlx::query("INSERT OR IGNORE INTO threat_news_alerted (item_id, sent_at) VALUES (?, ?)").bind(entry.id).bind(now).execute(pool).await?;
        if inserted.rows_affected() == 1 {
            claimed.push(entry);
        }
    }
    Ok(claimed)
}

async fn prune(pool: &SqlitePool, now: DateTime<Utc>) -> Result<(), sqlx::Error> {
    let cutoff = rfc3339(now - ChronoDuration::days(SENT_KEEP_DAYS));
    sqlx::query("DELETE FROM threat_news_alerted WHERE sent_at < ?").bind(cutoff).execute(pool).await.map(|_| ())
}

fn rfc3339(at: DateTime<Utc>) -> String {
    at.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// One pass: collects the new qualifying items and sends them as one summary. Returns how many
/// items went into it (0: nothing qualified or no channel is ready, nothing sent or claimed).
pub async fn run_once(pool: &SqlitePool, audit: &AuditLog, lite: bool, deliver: &impl Deliver, now: DateTime<Utc>) -> Result<usize, String> {
    if !deliver.available().await {
        return Ok(0);
    }
    ensure_table(pool).await.map_err(|e| e.to_string())?;
    let since = rfc3339(now - ChronoDuration::days(LOOKBACK_DAYS));
    let items = crate::threat_news::recent_since(pool, &since).await.map_err(|e| e.to_string())?;
    if items.is_empty() {
        return Ok(0);
    }
    let relevant = cve_matched(pool, lite, &items).await.map_err(|e| e.to_string())?;
    let sent = sent_ids(pool, &items).await.map_err(|e| e.to_string())?;
    let entries = qualifying(&items, &relevant, &sent);
    if entries.is_empty() {
        return Ok(0);
    }
    let claimed = claim(pool, entries, &rfc3339(now)).await.map_err(|e| e.to_string())?;
    if claimed.is_empty() {
        return Ok(0);
    }
    let all_ids: Vec<String> = claimed.iter().map(|e| e.id.to_string()).collect();
    let summary = Summary::new(claimed);
    let outcomes = deliver.deliver(&summary).await;
    let report: Vec<String> = outcomes
        .iter()
        .map(|(channel, outcome)| match outcome {
            Ok(()) => format!("{channel}:sent"),
            Err(e) => {
                tracing::warn!("threat news summary through {channel} not sent: {e}");
                format!("{channel}:failed")
            }
        })
        .collect();
    audit.record("THREAT_NEWS_ALERT_SENT", &format!("items={} channels={}", all_ids.join(","), report.join(",")), "system");
    if let Err(e) = prune(pool, now).await {
        tracing::warn!("threat news alert history not pruned: {e}");
    }
    Ok(summary.total)
}

/// The items among `items` with a CVE match on any device (agent B's matcher, no scope: the
/// summary goes to the administrators' channels). A product-only match says the product is
/// installed, not that its version is affected, so it does not make an item alert-worthy.
async fn cve_matched(pool: &SqlitePool, lite: bool, items: &[NewsItem]) -> Result<HashSet<i64>, sqlx::Error> {
    let ids: Vec<i64> = items.iter().map(|i| i.id).collect();
    let touching = relevance::touching(pool, lite, &ids).await?;
    let candidates: Vec<i64> = ids.into_iter().filter(|id| touching.contains(id)).collect();
    let mut out = HashSet::new();
    for chunk in candidates.chunks(500) {
        let marks = vec!["?"; chunk.len()].join(",");
        let sql = format!("SELECT DISTINCT item_id FROM threat_news_matches WHERE via = ? AND item_id IN ({marks})");
        let mut query = sqlx::query_scalar::<_, i64>(&sql).bind(relevance::VIA_CVE);
        for id in chunk {
            query = query.bind(id);
        }
        out.extend(query.fetch_all(pool).await?);
    }
    Ok(out)
}

async fn last_daily(pool: &SqlitePool) -> Option<NaiveDate> {
    let raw: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(LAST_DAILY_KEY).fetch_optional(pool).await.ok()?;
    raw.and_then(|v| NaiveDate::parse_from_str(v.trim(), DATE_FORMAT).ok())
}

/// One tick of the job at local time `local` (UTC `now`): runs per the stored mode. A daily run
/// marks its day even when it sent nothing or failed, so it never retries every tick.
pub async fn tick(pool: &SqlitePool, audit: &AuditLog, lite: bool, deliver: &impl Deliver, local: NaiveDateTime, now: DateTime<Utc>) -> Result<usize, String> {
    let settings = AlertSettings::load(pool).await;
    match settings.mode {
        Mode::Off => Ok(0),
        Mode::Immediate => run_once(pool, audit, lite, deliver, now).await,
        Mode::Daily => {
            let schedule = crate::digest_schedule::Schedule::Daily { hour: settings.daily_hour };
            if !crate::digest_schedule::due(local, schedule, last_daily(pool).await) {
                return Ok(0);
            }
            let outcome = run_once(pool, audit, lite, deliver, now).await;
            if let Err(e) = set_setting(pool, LAST_DAILY_KEY, &local.date().format(DATE_FORMAT).to_string()).await {
                tracing::warn!("threat news daily summary: last run day not saved: {e}");
            }
            outcome
        }
    }
}

pub fn env_enabled() -> bool {
    switch_is_on(std::env::var(ENABLE_ENV).ok().as_deref())
}

/// Starts the summary job (not in test runs, not with `OMNIA_THREAT_NEWS=off`). With mode `off`
/// each tick is one settings read.
pub fn spawn(ctx: AppContext) {
    if crate::threats::is_test_env() || !env_enabled() {
        tracing::info!("Threat news summaries are off");
        return;
    }
    tokio::spawn(async move {
        loop {
            let live = LiveChannels { pool: &ctx.pool };
            if let Err(e) = tick(&ctx.pool, &ctx.audit, ctx.settings.lite, &live, Local::now().naive_local(), Utc::now()).await {
                tracing::warn!("threat news summary run failed: {e}");
            }
            tokio::time::sleep(TICK).await;
        }
    });
}
