// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part C: after each matcher run, one message per asset and CVE not yet in `vuln_advisories`.
//!
//! Which findings: KEV always, then CRITICAL, HIGH (and MEDIUM) down to `iot_advice_min_severity`
//! (default HIGH), exploited first. Mode `iot_advice_mode`, as the threat news summaries: `off`,
//! `immediate` (default: after each matcher run and on the job's tick) or `daily` (once a day from
//! `DAILY_HOUR`, server local time). Sent through the existing channels only, chosen as
//! `threat_news_alerts` chooses them: `notifier::send_report` (the company's e-mail report
//! recipients) and `alert_channels::send_now` on each enabled and configured channel, in the
//! language of the digests (`digests::language`). The webhook / Telegram text names no device
//! unless `iot_advice_full_details_<channel>` is on. Each message is claimed in `vuln_advisories`
//! before it goes out, so it goes out once; the outcome is stored there and in the security audit
//! log (ids only). A delivery that fails is logged and not retried. Nothing ready to receive: nothing
//! is claimed. At most `MAX_PER_RUN` messages per run (the rest wait for the next run), paced.
//! The first run on a database (no `vuln_advisories` row yet) sends no per-device message: the
//! findings that qualify then are recorded as `skipped` and one summary with counts only goes to
//! each ready channel (in mode `off`: recorded, nothing sent). Later findings get their own advice.
//! Session 20a-ssh: the same happens to the backlog when a channel becomes ready after a run found
//! none (`CHANNELS_READY_KEY`; missing counts as none): the findings that waited are recorded as
//! `skipped` and one summary with counts goes out, so enabling the first channel never floods it.
//! A finding flagged `distro_may_have_patched` on every product it was matched on (a Debian /
//! Ubuntu package compared by its upstream version: possibly already fixed) is never an immediate
//! message, KEV included: it goes into one daily "to check" summary (`advice_to_check`), sent once
//! per finding (`RESULT_TO_CHECK_SENT` / `RESULT_TO_CHECK_FAILED`).

use super::advice::{self, Case, Lang, Level};
use super::advice_to_check as to_check;
use crate::alert_channels::{self, Channel, ChannelMessage};
use crate::context::AppContext;
use crate::notifier::{self, EmailConfig};
use crate::threat_news_alerts::Mode;
use crate::vuln::store::{get_setting, set_setting};
use chrono::{Local, NaiveDate, NaiveDateTime};
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::time::Duration;

pub const MODE_KEY: &str = "iot_advice_mode";
pub const MIN_SEVERITY_KEY: &str = "iot_advice_min_severity";
/// `iot_advice_full_details_<channel>` = `1`: that channel's messages name the device.
pub const FULL_DETAILS_PREFIX: &str = "iot_advice_full_details_";
const LAST_DAILY_KEY: &str = "iot_advice_last_daily";
/// The day the last "to check" summary was due (`send_to_check`).
const LAST_TO_CHECK_KEY: &str = "iot_advice_last_to_check";
/// `1` when the last run found something ready to receive, `0` when it found nothing.
pub const CHANNELS_READY_KEY: &str = "iot_advice_channels_ready";
const DATE_FORMAT: &str = "%Y-%m-%d";
/// The daily send, server local time.
pub const DAILY_HOUR: u32 = 8;
pub const MIN_SEVERITIES: [&str; 3] = ["CRITICAL", "HIGH", "MEDIUM"];
pub const DEFAULT_MIN_SEVERITY: &str = "HIGH";
/// The non-e-mail channels, each with its own "full details" switch.
pub const CHANNELS: [Channel; 2] = [Channel::Telegram, Channel::Webhook];
/// Messages per run at most: an immediate run, and the daily send.
pub const MAX_PER_RUN: usize = 15;
pub const MAX_PER_DAY: usize = 60;
/// Rows listed by `GET /api/iot/advice`.
pub const LIST_CAP: i64 = 500;
const TICK: Duration = Duration::from_secs(10 * 60);
/// Pause after each message on a chat channel (Telegram allows about 20 a minute in a group).
const PACE: Duration = Duration::from_secs(3);

/// `vuln_advisories.last_result`: every channel took the message, or at least one did not (the
/// per-channel outcome is in the security audit log).
pub const RESULT_SENT: &str = "sent";
pub const RESULT_FAILED: &str = "failed";
/// The finding was named or counted in a daily "to check" summary that every channel took, or
/// that at least one did not.
pub const RESULT_TO_CHECK_SENT: &str = "to_check_sent";
pub const RESULT_TO_CHECK_FAILED: &str = "to_check_failed";

/// One run at a time: a finding is never sent twice by two runs racing.
static RUN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Debug, Clone, PartialEq)]
pub struct AdviceSettings {
    pub mode: Mode,
    pub min_severity: &'static str,
    /// (channel, full details) for every channel of `CHANNELS`.
    pub full_details: Vec<(&'static str, bool)>,
}

fn min_severity(text: &str) -> Option<&'static str> {
    MIN_SEVERITIES.into_iter().find(|s| *s == text)
}

impl AdviceSettings {
    /// The stored settings; missing or unreadable values give the defaults.
    pub async fn load(pool: &SqlitePool) -> Self {
        let mode = get_setting(pool, MODE_KEY).await.and_then(|v| Mode::parse(v.trim())).unwrap_or(Mode::Immediate);
        let min_severity = get_setting(pool, MIN_SEVERITY_KEY).await.and_then(|v| min_severity(v.trim())).unwrap_or(DEFAULT_MIN_SEVERITY);
        let mut full_details = Vec::new();
        for channel in CHANNELS {
            let on = get_setting(pool, &format!("{FULL_DETAILS_PREFIX}{}", channel.as_str())).await.is_some_and(|v| v == "1");
            full_details.push((channel.as_str(), on));
        }
        Self { mode, min_severity, full_details }
    }

    pub fn full_details_for(&self, channel: &str) -> bool {
        self.full_details.iter().any(|(c, on)| *c == channel && *on)
    }

    /// `{"iot_advice_mode", "iot_advice_min_severity", "full_details": {channel: bool}, "channels": [...]}`.
    pub fn to_json(&self) -> Value {
        let full: serde_json::Map<String, Value> = self.full_details.iter().map(|(c, on)| (c.to_string(), json!(on))).collect();
        json!({
            "iot_advice_mode": self.mode.as_str(),
            "iot_advice_min_severity": self.min_severity,
            "full_details": full,
            "channels": CHANNELS.iter().map(|c| c.as_str()).collect::<Vec<_>>(),
        })
    }

    /// A `PUT` body applied to these settings: every field optional, unknown channels refused.
    pub fn apply(&self, body: &Value) -> Result<Self, &'static str> {
        let object = body.as_object().ok_or("Body must be a JSON object")?;
        let mut next = self.clone();
        if let Some(v) = object.get(MODE_KEY) {
            next.mode = v.as_str().and_then(Mode::parse).ok_or("iot_advice_mode must be off, immediate or daily")?;
        }
        if let Some(v) = object.get(MIN_SEVERITY_KEY) {
            next.min_severity = v.as_str().and_then(min_severity).ok_or("iot_advice_min_severity must be CRITICAL, HIGH or MEDIUM")?;
        }
        if let Some(v) = object.get("full_details") {
            let map = v.as_object().ok_or("full_details must be an object of channel: true/false")?;
            for (channel, on) in map {
                let on = on.as_bool().ok_or("full_details values must be true or false")?;
                let slot = next.full_details.iter_mut().find(|(c, _)| c == channel).ok_or("full_details names an unknown channel")?;
                slot.1 = on;
            }
        }
        Ok(next)
    }

    pub async fn save(&self, pool: &SqlitePool) -> Result<(), sqlx::Error> {
        set_setting(pool, MODE_KEY, self.mode.as_str()).await?;
        set_setting(pool, MIN_SEVERITY_KEY, self.min_severity).await?;
        for (channel, on) in &self.full_details {
            set_setting(pool, &format!("{FULL_DETAILS_PREFIX}{channel}"), if *on { "1" } else { "0" }).await?;
        }
        Ok(())
    }
}

pub async fn table_exists(pool: &SqlitePool, name: &str) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").bind(name).fetch_optional(pool).await?;
    Ok(found.is_some())
}

/// A finding with no advice sent yet.
#[derive(Debug, Clone, PartialEq)]
pub struct Pending {
    pub asset_kind: String,
    pub asset_id: i64,
    pub asset_name: String,
    pub cve_id: String,
    pub product: String,
    pub version: String,
    pub severity: String,
    pub kev: bool,
    pub fixed: String,
    pub aliases: String,
}

impl Pending {
    pub fn level(&self) -> Level {
        Level::of_version(&self.version)
    }
}

const RANK_SQL: &str = "CASE f.severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 1 ELSE 0 END";

type PendingRow = (String, i64, String, String, String, String, String, bool, String, String);

/// The findings at or above `min_severity` (KEV always) without advice, one per asset and CVE:
/// exploited first, then by severity and score. The ones possibly fixed by the distribution are
/// left out (`pending_to_check`).
pub async fn pending(pool: &SqlitePool, min_severity: &str, limit: i64) -> Result<Vec<Pending>, sqlx::Error> {
    pending_of(pool, min_severity, limit, false).await
}

/// `pending` for the findings flagged `distro_may_have_patched` on every product they were
/// matched on: the "to check" summary's.
pub async fn pending_to_check(pool: &SqlitePool, min_severity: &str, limit: i64) -> Result<Vec<Pending>, sqlx::Error> {
    pending_of(pool, min_severity, limit, true).await
}

async fn pending_of(pool: &SqlitePool, min_severity: &str, limit: i64, to_check: bool) -> Result<Vec<Pending>, sqlx::Error> {
    if !table_exists(pool, "vuln_findings").await? || !table_exists(pool, "vuln_assets").await? {
        return Ok(Vec::new());
    }
    let flag: Option<i64> = sqlx::query_scalar("SELECT 1 FROM pragma_table_info('vuln_findings') WHERE name = 'distro_may_have_patched'").fetch_optional(pool).await?;
    let having = match (flag.is_some(), to_check) {
        (true, _) => format!(" HAVING MIN(f.distro_may_have_patched) = {}", i32::from(to_check)),
        (false, false) => String::new(),
        (false, true) => return Ok(Vec::new()),
    };
    let not_sent = if table_exists(pool, "vuln_advisories").await? {
        " AND NOT EXISTS (SELECT 1 FROM vuln_advisories v WHERE v.asset_kind = f.asset_kind AND v.asset_id = f.asset_id AND v.cve_id = f.cve_id)"
    } else {
        ""
    };
    let sql = format!(
        "SELECT f.asset_kind, f.asset_id, COALESCE(a.name, ''), f.cve_id, f.product, f.version, f.severity, MAX(f.kev), f.fixed, f.aliases \
         FROM vuln_findings f LEFT JOIN vuln_assets a ON a.asset_kind = f.asset_kind AND a.asset_id = f.asset_id \
         WHERE (f.kev = 1 OR {RANK_SQL} >= ?){not_sent} \
         GROUP BY f.asset_kind, f.asset_id, f.cve_id{having} \
         ORDER BY MAX(f.kev) DESC, MAX({RANK_SQL}) DESC, MAX(COALESCE(f.cvss, -1)) DESC, f.asset_kind, f.asset_id, f.cve_id LIMIT ?"
    );
    let rank = i64::from(crate::vuln::matcher::severity_rank(min_severity).max(1));
    let rows: Vec<PendingRow> = sqlx::query_as(&sql).bind(rank).bind(limit).fetch_all(pool).await?;
    Ok(rows
        .into_iter()
        .map(|(asset_kind, asset_id, asset_name, cve_id, product, version, severity, kev, fixed, aliases)| Pending {
            asset_kind,
            asset_id,
            asset_name,
            cve_id,
            product,
            version,
            severity,
            kev,
            fixed,
            aliases,
        })
        .collect())
}

/// One sent advice as `GET /api/iot/advice` lists it.
pub type SentRow = (String, i64, String, String, String, String, String);

/// The advice already sent, newest first: (kind, id, name, cve, level, first_sent_at, last_result).
pub async fn sent(pool: &SqlitePool, limit: i64) -> Result<Vec<SentRow>, sqlx::Error> {
    if !table_exists(pool, "vuln_advisories").await? {
        return Ok(Vec::new());
    }
    let name = if table_exists(pool, "vuln_assets").await? {
        "COALESCE((SELECT a.name FROM vuln_assets a WHERE a.asset_kind = v.asset_kind AND a.asset_id = v.asset_id), '')"
    } else {
        "''"
    };
    let sql = format!("SELECT v.asset_kind, v.asset_id, {name}, v.cve_id, v.level, v.first_sent_at, v.last_result FROM vuln_advisories v ORDER BY v.first_sent_at DESC, v.cve_id LIMIT ?");
    sqlx::query_as(&sql).bind(limit).fetch_all(pool).await
}

/// The CISA required action of an exploited finding (its own id or one of its aliases).
async fn kev_action(pool: &SqlitePool, p: &Pending) -> Result<String, sqlx::Error> {
    let column: Option<i64> = sqlx::query_scalar("SELECT 1 FROM pragma_table_info('vuln_kev') WHERE name = 'required_action'").fetch_optional(pool).await?;
    if !p.kev || column.is_none() {
        return Ok(String::new());
    }
    for id in std::iter::once(p.cve_id.as_str()).chain(p.aliases.split(',').map(str::trim).filter(|a| !a.is_empty())) {
        let action: Option<String> = sqlx::query_scalar("SELECT required_action FROM vuln_kev WHERE cve_id = ? AND required_action != ''").bind(id).fetch_optional(pool).await?;
        if let Some(action) = action {
            return Ok(action);
        }
    }
    Ok(String::new())
}

/// Everything the rules and the message need about one pending finding.
pub async fn build_case(pool: &SqlitePool, p: &Pending) -> Result<Case, sqlx::Error> {
    let mut case = Case {
        asset_kind: p.asset_kind.clone(),
        asset_id: p.asset_id,
        name: p.asset_name.clone(),
        ip: String::new(),
        mac: String::new(),
        category: "unknown".into(),
        is_iot: false,
        cve_id: p.cve_id.clone(),
        product: p.product.clone(),
        severity: p.severity.clone(),
        kev: p.kev,
        fixed: p.fixed.clone(),
        level: p.level(),
        kev_action: kev_action(pool, p).await?,
        open_ports: Vec::new(),
    };
    match p.asset_kind.as_str() {
        crate::vuln::matcher::AGENT => {
            case.category = "computer".into();
            if table_exists(pool, "endpoint_agents").await? {
                let ip: Option<String> = sqlx::query_scalar("SELECT last_ip FROM endpoint_agents WHERE id = ?").bind(p.asset_id).fetch_optional(pool).await?;
                case.ip = ip.unwrap_or_default();
            }
        }
        crate::vuln::matcher::SNMP => {
            case.category = "router_ap".into();
            if table_exists(pool, "snmp_devices").await? {
                let ip: Option<String> = sqlx::query_scalar("SELECT ip FROM snmp_devices WHERE id = ?").bind(p.asset_id).fetch_optional(pool).await?;
                case.ip = ip.unwrap_or_default();
            }
        }
        crate::vuln::matcher::SSH => {
            case.category = "computer".into();
            if table_exists(pool, "ssh_hosts").await? {
                let ip: Option<String> = sqlx::query_scalar("SELECT address FROM ssh_hosts WHERE id = ?").bind(p.asset_id).fetch_optional(pool).await?;
                case.ip = ip.unwrap_or_default();
            }
        }
        super::VULN_ASSET_KIND if super::db::schema_present(pool).await? => {
            let device: Option<(String, String, String, bool)> =
                sqlx::query_as("SELECT mac, ip, category, is_iot FROM iot_devices WHERE rowid = ?").bind(p.asset_id).fetch_optional(pool).await?;
            if let Some((mac, ip, category, is_iot)) = device {
                let keys: Vec<String> = sqlx::query_scalar("SELECT key FROM iot_observations WHERE mac = ? AND source = ? AND value = 'open'")
                    .bind(&mac)
                    .bind(super::evidence::PORTS)
                    .fetch_all(pool)
                    .await?;
                case.open_ports = keys.iter().filter_map(|k| k.strip_prefix("port.").and_then(|n| n.parse().ok())).collect();
                (case.mac, case.ip, case.category, case.is_iot) = (mac, ip, category, is_iot);
            }
        }
        _ => {}
    }
    Ok(case.cleaned())
}

/// Where the advice goes. The live one uses the existing channels; the tests use a fake.
#[allow(async_fn_in_trait)]
pub trait AdviceDeliver {
    /// True when the e-mail report recipients and an SMTP server are configured.
    async fn email_ready(&self) -> bool;
    /// The enabled and configured non-e-mail channels.
    async fn ready_channels(&self) -> Vec<&'static str>;
    async fn send_email(&self, subject: &str, html: String) -> Result<(), String>;
    async fn send_channel(&self, channel: &'static str, message: &ChannelMessage) -> Result<(), String>;
}

/// E-mail (report recipients), Telegram and webhook, each when enabled and configured.
pub struct LiveChannels<'a> {
    pub pool: &'a SqlitePool,
}

impl AdviceDeliver for LiveChannels<'_> {
    async fn email_ready(&self) -> bool {
        let map = notifier::load_config_map(self.pool).await;
        !EmailConfig::from_saved(Some(&Value::Object(map))).report_recipients().is_empty()
    }

    async fn ready_channels(&self) -> Vec<&'static str> {
        let mut ready = Vec::new();
        for channel in CHANNELS {
            let config = alert_channels::load(self.pool, channel).await;
            if config.enabled && config.is_configured() {
                ready.push(channel.as_str());
            }
        }
        ready
    }

    async fn send_email(&self, subject: &str, html: String) -> Result<(), String> {
        notifier::send_report(self.pool, subject, html, None).await.map(|_| ())
    }

    async fn send_channel(&self, channel: &'static str, message: &ChannelMessage) -> Result<(), String> {
        let Some(channel) = Channel::parse(channel) else { return Err("unknown channel".into()) };
        let outcome = alert_channels::send_now(&alert_channels::load(self.pool, channel).await, message).await;
        tokio::time::sleep(PACE).await;
        outcome
    }
}

/// `vuln_advisories.last_result` of the findings already known at the first run (not sent one by one).
pub const RESULT_SKIPPED: &str = "skipped";

/// The findings listed at the first run (or as the backlog): how many, on how many devices, how
/// many exploited, how many possibly fixed by the distribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Baseline {
    pub findings: usize,
    pub devices: usize,
    pub exploited: usize,
    pub to_check: usize,
}

/// How many devices `list` names.
pub fn device_count(list: &[Pending]) -> usize {
    let mut devices: Vec<(&str, i64)> = list.iter().map(|p| (p.asset_kind.as_str(), p.asset_id)).collect();
    devices.sort_unstable();
    devices.dedup();
    devices.len()
}

/// True when no advice was ever recorded on this database.
async fn first_run(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    if !table_exists(pool, "vuln_advisories").await? {
        return Ok(true);
    }
    let any: Option<i64> = sqlx::query_scalar("SELECT 1 FROM vuln_advisories LIMIT 1").fetch_optional(pool).await?;
    Ok(any.is_none())
}

/// The first run on a database: every finding that qualifies now is recorded as `skipped` instead
/// of one message each (no flood on upgrade or when the downloads are first switched on). Returns
/// what was recorded; None when it is not the first run or nothing qualifies yet.
async fn baseline(ctx: &AppContext, settings: &AdviceSettings) -> Result<Option<Baseline>, sqlx::Error> {
    if !first_run(&ctx.pool).await? {
        return Ok(None);
    }
    record_known(ctx, settings, "VULN_ADVICE_BASELINE").await
}

/// Records every finding waiting now (to check included) as `skipped`, and audits it as `event`.
/// None when nothing waits.
async fn record_known(ctx: &AppContext, settings: &AdviceSettings, event: &str) -> Result<Option<Baseline>, sqlx::Error> {
    let pool = &ctx.pool;
    let mut all = pending(pool, settings.min_severity, i64::MAX).await?;
    let to_check = pending_to_check(pool, settings.min_severity, i64::MAX).await?;
    let maybe = to_check.len();
    all.extend(to_check);
    if all.is_empty() {
        return Ok(None);
    }
    super::db::ensure_schema(pool).await?;
    let now = crate::util_time::now_iso();
    let mut tx = pool.begin().await?;
    for p in &all {
        sqlx::query("INSERT OR IGNORE INTO vuln_advisories (asset_kind, asset_id, cve_id, level, first_sent_at, last_result) VALUES (?, ?, ?, ?, ?, ?)")
            .bind(&p.asset_kind)
            .bind(p.asset_id)
            .bind(&p.cve_id)
            .bind(p.level().as_str())
            .bind(&now)
            .bind(RESULT_SKIPPED)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    let b = Baseline { findings: all.len(), devices: device_count(&all), exploited: all.iter().filter(|p| p.kev).count(), to_check: maybe };
    ctx.audit.record(
        event,
        &format!("findings={} devices={} exploited={} to_check={} mode={}", b.findings, b.devices, b.exploited, b.to_check, settings.mode.as_str()),
        "system",
    );
    Ok(Some(b))
}

/// True when the last run found a channel ready to receive (missing: no).
async fn channels_were_ready(pool: &SqlitePool) -> bool {
    get_setting(pool, CHANNELS_READY_KEY).await.is_some_and(|v| v.trim() == "1")
}

async fn remember_ready(pool: &SqlitePool, was_ready: bool, ready: bool) -> Result<(), sqlx::Error> {
    if was_ready == ready {
        return Ok(());
    }
    set_setting(pool, CHANNELS_READY_KEY, if ready { "1" } else { "0" }).await
}

/// The start of every send, under `RUN_LOCK`. The first run on a database, and the first run that
/// finds a channel ready after one that found none, record what waits as `skipped` and send one
/// summary with counts (None: this run is done). Nothing ready: None, nothing claimed. Otherwise
/// what is ready: (e-mail, the other channels).
async fn open_channels(ctx: &AppContext, deliver: &impl AdviceDeliver, settings: &AdviceSettings) -> Result<Option<(bool, Vec<&'static str>)>, sqlx::Error> {
    let pool = &ctx.pool;
    let (email, channels) = (deliver.email_ready().await, deliver.ready_channels().await);
    let ready = email || !channels.is_empty();
    let was_ready = channels_were_ready(pool).await;
    let mut known = baseline(ctx, settings).await?;
    if known.is_none() && ready && !was_ready {
        known = record_known(ctx, settings, "VULN_ADVICE_BACKLOG").await?;
    }
    remember_ready(pool, was_ready, ready).await?;
    if let Some(b) = known {
        send_summary(ctx, deliver, b).await;
        return Ok(None);
    }
    Ok(ready.then_some((email, channels)))
}

/// Sends the one summary of the first run (or of the backlog) through every ready channel. Counts only: no device
/// is named, so it is the same text on every channel.
async fn send_summary(ctx: &AppContext, deliver: &impl AdviceDeliver, b: Baseline) {
    let lang = Lang::parse(&crate::digests::language(ctx).await);
    let mut outcomes: Vec<(&'static str, Result<(), String>)> = Vec::new();
    if deliver.email_ready().await {
        outcomes.push(("email", deliver.send_email(&advice::summary_subject(lang), advice::summary_html(lang, b.findings, b.devices, b.exploited, b.to_check)).await));
    }
    let message = advice::summary_message(lang, b.findings, b.devices, b.exploited, b.to_check, &Local::now().format("%Y-%m-%d %H:%M:%S").to_string());
    for channel in deliver.ready_channels().await {
        outcomes.push((channel, deliver.send_channel(channel, &message).await));
    }
    let report: Vec<String> = outcomes
        .iter()
        .map(|(channel, outcome)| match outcome {
            Ok(()) => format!("{channel}:sent"),
            Err(e) => {
                tracing::warn!("advice summary through {channel} not sent: {e}");
                format!("{channel}:failed")
            }
        })
        .collect();
    ctx.audit.record("VULN_ADVICE_SUMMARY", &format!("findings={} devices={} exploited={} to_check={} channels={}", b.findings, b.devices, b.exploited, b.to_check, report.join(",")), "system");
}

/// Sends up to `max` pending messages now, whatever the mode. Returns how many per-device messages
/// were sent (claimed). The first run on a database, and the first run with a channel ready after
/// none was, send one summary instead (`open_channels`).
pub async fn send_pending(ctx: &AppContext, deliver: &impl AdviceDeliver, settings: &AdviceSettings, max: usize) -> Result<usize, sqlx::Error> {
    let _one_run = RUN_LOCK.lock().await;
    let pool = &ctx.pool;
    let Some((email, channels)) = open_channels(ctx, deliver, settings).await? else { return Ok(0) };
    let list = pending(pool, settings.min_severity, max as i64).await?;
    if list.is_empty() {
        return Ok(0);
    }
    super::db::ensure_schema(pool).await?;
    let lang = Lang::parse(&crate::digests::language(ctx).await);
    let mut count = 0;
    for p in list {
        let case = build_case(pool, &p).await?;
        let level = case.level.as_str();
        let claimed = sqlx::query("INSERT OR IGNORE INTO vuln_advisories (asset_kind, asset_id, cve_id, level, first_sent_at, last_result) VALUES (?, ?, ?, ?, ?, '')")
            .bind(&p.asset_kind)
            .bind(p.asset_id)
            .bind(&p.cve_id)
            .bind(level)
            .bind(crate::util_time::now_iso())
            .execute(pool)
            .await?;
        if claimed.rows_affected() != 1 {
            continue;
        }
        let mut outcomes: Vec<(&'static str, Result<(), String>)> = Vec::new();
        if email {
            outcomes.push(("email", deliver.send_email(&advice::email_subject(lang, &case), advice::email_html(lang, &case)).await));
        }
        let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        for &channel in &channels {
            let message = advice::channel_message(lang, &case, settings.full_details_for(channel), &timestamp);
            outcomes.push((channel, deliver.send_channel(channel, &message).await));
        }
        let per_channel: Vec<String> = outcomes
            .iter()
            .map(|(channel, outcome)| match outcome {
                Ok(()) => format!("{channel}:sent"),
                Err(e) => {
                    tracing::warn!("advice for {}:{} {} through {channel} not sent: {e}", p.asset_kind, p.asset_id, case.cve_id);
                    format!("{channel}:failed")
                }
            })
            .collect();
        let result = per_channel.join(",");
        // the stored outcome is one word (the UI labels it): any channel failing is `failed`
        let overall = if outcomes.iter().all(|(_, o)| o.is_ok()) { RESULT_SENT } else { RESULT_FAILED };
        sqlx::query("UPDATE vuln_advisories SET last_result = ? WHERE asset_kind = ? AND asset_id = ? AND cve_id = ?")
            .bind(overall)
            .bind(&p.asset_kind)
            .bind(p.asset_id)
            .bind(&p.cve_id)
            .execute(pool)
            .await?;
        let rules = advice::rules(&case).join(",");
        ctx.audit.record("VULN_ADVICE_SENT", &format!("asset={}:{} cve={} level={level} rules={rules} channels={result}", p.asset_kind, p.asset_id, case.cve_id), "system");
        count += 1;
    }
    Ok(count)
}

/// Sends the pending advice; returns how many messages were sent. Only in mode `immediate`: the
/// daily send is the job's (`tick`).
pub async fn run(ctx: &AppContext) -> Result<usize, sqlx::Error> {
    let settings = AdviceSettings::load(&ctx.pool).await;
    if settings.mode == Mode::Off {
        return off_baseline(ctx, &LiveChannels { pool: &ctx.pool }, &settings).await;
    }
    if settings.mode != Mode::Immediate {
        return Ok(0);
    }
    send_pending(ctx, &LiveChannels { pool: &ctx.pool }, &settings, MAX_PER_RUN).await
}

/// Mode `off`: the first run still records the known findings as skipped (nothing is sent), and
/// whether a channel was ready then, so switching the advice on later does not flood the channels.
async fn off_baseline(ctx: &AppContext, deliver: &impl AdviceDeliver, settings: &AdviceSettings) -> Result<usize, sqlx::Error> {
    let _one_run = RUN_LOCK.lock().await;
    if baseline(ctx, settings).await?.is_some() {
        let ready = deliver.email_ready().await || !deliver.ready_channels().await.is_empty();
        remember_ready(&ctx.pool, channels_were_ready(&ctx.pool).await, ready).await?;
    }
    Ok(0)
}

async fn last_daily(pool: &SqlitePool) -> Option<NaiveDate> {
    get_setting(pool, LAST_DAILY_KEY).await.and_then(|v| NaiveDate::parse_from_str(v.trim(), DATE_FORMAT).ok())
}

/// One tick at local time `local`, per the stored mode, then the daily "to check" summary (not in
/// mode `off`). A daily send marks its day even when it sent nothing or failed, so it never
/// retries every tick. Returns how many per-device messages were sent.
pub async fn tick(ctx: &AppContext, deliver: &impl AdviceDeliver, local: NaiveDateTime) -> Result<usize, sqlx::Error> {
    let settings = AdviceSettings::load(&ctx.pool).await;
    let sent = match settings.mode {
        Mode::Off => return off_baseline(ctx, deliver, &settings).await,
        Mode::Immediate => send_pending(ctx, deliver, &settings, MAX_PER_RUN).await?,
        Mode::Daily => {
            let schedule = crate::digest_schedule::Schedule::Daily { hour: DAILY_HOUR };
            if !crate::digest_schedule::due(local, schedule, last_daily(&ctx.pool).await) {
                0
            } else {
                let outcome = send_pending(ctx, deliver, &settings, MAX_PER_DAY).await;
                if let Err(e) = set_setting(&ctx.pool, LAST_DAILY_KEY, &local.date().format(DATE_FORMAT).to_string()).await {
                    tracing::warn!("daily advice: last run day not saved: {e}");
                }
                outcome?
            }
        }
    };
    if let Err(e) = send_to_check(ctx, deliver, &settings, local).await {
        tracing::warn!("vulnerability \"to check\" summary failed: {e}");
    }
    Ok(sent)
}

/// The daily "to check" summary, from `DAILY_HOUR` (server local time), once a day: the findings
/// possibly fixed by the distribution that wait, claimed in `vuln_advisories` first, then counted
/// and the most serious named in one message per channel (devices named as in the advice). The
/// day is marked even when nothing went out. Returns how many findings it covered.
pub async fn send_to_check(ctx: &AppContext, deliver: &impl AdviceDeliver, settings: &AdviceSettings, local: NaiveDateTime) -> Result<usize, sqlx::Error> {
    let pool = &ctx.pool;
    let last = get_setting(pool, LAST_TO_CHECK_KEY).await.and_then(|v| NaiveDate::parse_from_str(v.trim(), DATE_FORMAT).ok());
    if settings.mode == Mode::Off || !crate::digest_schedule::due(local, crate::digest_schedule::Schedule::Daily { hour: DAILY_HOUR }, last) {
        return Ok(0);
    }
    set_setting(pool, LAST_TO_CHECK_KEY, &local.date().format(DATE_FORMAT).to_string()).await?;
    let _one_run = RUN_LOCK.lock().await;
    if pending_to_check(pool, settings.min_severity, 1).await?.is_empty() {
        return Ok(0);
    }
    let Some((email, channels)) = open_channels(ctx, deliver, settings).await? else { return Ok(0) };
    let waiting = pending_to_check(pool, settings.min_severity, i64::MAX).await?;
    super::db::ensure_schema(pool).await?;
    let mut claimed = Vec::new();
    let now = crate::util_time::now_iso();
    let mut tx = pool.begin().await?;
    for p in waiting {
        let done = sqlx::query("INSERT OR IGNORE INTO vuln_advisories (asset_kind, asset_id, cve_id, level, first_sent_at, last_result) VALUES (?, ?, ?, ?, ?, '')")
            .bind(&p.asset_kind)
            .bind(p.asset_id)
            .bind(&p.cve_id)
            .bind(p.level().as_str())
            .bind(&now)
            .execute(&mut *tx)
            .await?;
        if done.rows_affected() == 1 {
            claimed.push(p);
        }
    }
    tx.commit().await?;
    if claimed.is_empty() {
        return Ok(0);
    }
    let lang = Lang::parse(&crate::digests::language(ctx).await);
    let counts = to_check::Counts { findings: claimed.len(), devices: device_count(&claimed), exploited: claimed.iter().filter(|p| p.kev).count() };
    let top = &claimed[..claimed.len().min(to_check::TOP_ITEMS)];
    let mut outcomes: Vec<(&'static str, Result<(), String>)> = Vec::new();
    if email {
        outcomes.push(("email", deliver.send_email(&to_check::subject(lang), to_check::email_html(lang, counts, top)).await));
    }
    let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    for &channel in &channels {
        let message = to_check::channel_message(lang, counts, top, settings.full_details_for(channel), &timestamp);
        outcomes.push((channel, deliver.send_channel(channel, &message).await));
    }
    let report: Vec<String> = outcomes
        .iter()
        .map(|(channel, outcome)| match outcome {
            Ok(()) => format!("{channel}:sent"),
            Err(e) => {
                tracing::warn!("\"to check\" summary through {channel} not sent: {e}");
                format!("{channel}:failed")
            }
        })
        .collect();
    let overall = if outcomes.iter().all(|(_, o)| o.is_ok()) { RESULT_TO_CHECK_SENT } else { RESULT_TO_CHECK_FAILED };
    let mut tx = pool.begin().await?;
    for p in &claimed {
        sqlx::query("UPDATE vuln_advisories SET last_result = ? WHERE asset_kind = ? AND asset_id = ? AND cve_id = ?")
            .bind(overall)
            .bind(&p.asset_kind)
            .bind(p.asset_id)
            .bind(&p.cve_id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    ctx.audit.record(
        to_check::EVENT,
        &format!("findings={} devices={} exploited={} channels={}", counts.findings, counts.devices, counts.exploited, report.join(",")),
        "system",
    );
    Ok(claimed.len())
}

/// Starts the advice job (not in test runs). Each tick with mode `off` is a few settings reads.
pub fn spawn(ctx: AppContext) {
    if crate::threats::is_test_env() {
        return;
    }
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(TICK).await;
            if let Err(e) = tick(&ctx, &LiveChannels { pool: &ctx.pool }, Local::now().naive_local()).await {
                tracing::warn!("vulnerability advice run failed: {e}");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn defaults() -> AdviceSettings {
        AdviceSettings { mode: Mode::Immediate, min_severity: DEFAULT_MIN_SEVERITY, full_details: vec![("telegram", false), ("webhook", false)] }
    }

    #[test]
    fn settings_shape_and_updates() {
        let s = defaults();
        assert_eq!(
            s.to_json(),
            json!({ "iot_advice_mode": "immediate", "iot_advice_min_severity": "HIGH", "full_details": { "telegram": false, "webhook": false }, "channels": ["telegram", "webhook"] })
        );
        let next = s.apply(&json!({ "iot_advice_mode": "daily", "full_details": { "webhook": true } })).unwrap();
        assert_eq!((next.mode, next.min_severity, next.full_details_for("webhook"), next.full_details_for("telegram")), (Mode::Daily, "HIGH", true, false));
        for bad in [
            json!({ "iot_advice_mode": "sometimes" }),
            json!({ "iot_advice_min_severity": "LOW" }),
            json!({ "full_details": { "email": true } }),
            json!({ "full_details": { "telegram": "yes" } }),
            json!([]),
        ] {
            assert!(s.apply(&bad).is_err(), "{bad}");
        }
    }
}
