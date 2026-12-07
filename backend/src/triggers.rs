// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Metric triggers: rules built only from fixed fields — a stored target and metric (picked from
//! `metrics_store::metrics_of`), an operator from `Operator`, a number, "for N minutes", a
//! severity and the alert channels. No expressions, no code: the evaluation is `holds` below.
//!
//! The job (`evaluate_all`, every minute) reads the latest minute of each enabled trigger and
//! runs the state machine `step`: a condition must hold for the whole duration before the
//! trigger fires; it resolves when the condition stops holding. Only transitions notify (dedupe);
//! a trigger that fires again within `COOLDOWN_SECS` of its last notification changes state
//! silently. Firing and resolved go to the trigger's channels (`alert_channels::dispatch_to`, the
//! e-mail alert) and to the Autopilot action log (activity `metric_trigger`).
//! Rust-only table `metric_triggers`, created on first use.

use crate::alert_channels::{self, Channel, ChannelMessage};
use crate::automation_log::{self, NewEntry};
use crate::context::AppContext;
use crate::iot::advice::Lang;
use crate::metrics_store;
use crate::threats::ThreatRecord;
use serde_json::{json, Map, Value};
use sqlx::{Row, SqlitePool};
use std::time::Duration;

pub const INTERVAL: Duration = Duration::from_secs(60);
pub const MAX_TRIGGERS: i64 = 200;
pub const MAX_NAME_CHARS: usize = 80;
pub const MAX_FOR_MINUTES: i64 = 1440;
/// A new firing within this time of the last notification is not notified again.
pub const COOLDOWN_SECS: f64 = 15.0 * 60.0;
/// The latest sample counts only if it is at most this old (except for `absent`); ping samples
/// arrive every 5 minutes.
const FRESH_SECS: f64 = 10.0 * 60.0;
pub const SEVERITIES: [&str; 4] = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
pub const CHANNELS: [&str; 3] = ["email", "webhook", "telegram"];
pub const ACTIVITY: &str = "metric_trigger";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operator {
    Gt,
    Ge,
    Lt,
    Le,
    Eq,
    Changed,
    Absent,
}

pub const OPERATORS: [&str; 7] = [">", ">=", "<", "<=", "==", "changed", "absent"];

impl Operator {
    pub fn parse(raw: &str) -> Option<Self> {
        Some(match raw {
            ">" => Self::Gt,
            ">=" => Self::Ge,
            "<" => Self::Lt,
            "<=" => Self::Le,
            "==" => Self::Eq,
            "changed" => Self::Changed,
            "absent" => Self::Absent,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gt => ">",
            Self::Ge => ">=",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Eq => "==",
            Self::Changed => "changed",
            Self::Absent => "absent",
        }
    }
}

/// Whether the condition holds. `value` is the latest fresh value (None: no fresh sample),
/// `previous` the value seen at the last evaluation (for `changed`).
pub fn holds(op: Operator, threshold: f64, value: Option<f64>, previous: Option<f64>) -> Option<bool> {
    const EPS: f64 = 1e-9;
    match op {
        Operator::Absent => Some(value.is_none()),
        Operator::Changed => match (value, previous) {
            (Some(v), Some(p)) => Some((v - p).abs() > EPS),
            (Some(_), None) => Some(false),
            (None, _) => None,
        },
        _ => {
            let v = value?;
            Some(match op {
                Operator::Gt => v > threshold,
                Operator::Ge => v >= threshold,
                Operator::Lt => v < threshold,
                Operator::Le => v <= threshold,
                _ => (v - threshold).abs() <= EPS,
            })
        }
    }
}

/// The evaluation state stored with a trigger.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct State {
    pub firing: bool,
    /// When the condition started to hold (None: it does not hold).
    pub since: Option<f64>,
    /// When a firing was last notified.
    pub notified_at: Option<f64>,
    /// Whether the current firing was notified (so its resolution is too).
    pub firing_notified: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    None,
    Firing,
    Resolved,
}

/// One evaluation. `condition` None (no fresh data) keeps the state as it is.
pub fn step(state: State, condition: Option<bool>, now: f64, for_secs: f64) -> (State, Event) {
    let Some(condition) = condition else { return (state, Event::None) };
    if !condition {
        let next = State { firing: false, since: None, firing_notified: false, ..state };
        let event = if state.firing && state.firing_notified { Event::Resolved } else { Event::None };
        return (next, event);
    }
    let since = state.since.unwrap_or(now);
    if state.firing || now - since < for_secs {
        return (State { since: Some(since), ..state }, Event::None);
    }
    let cooled = state.notified_at.is_none_or(|at| now - at >= COOLDOWN_SECS);
    let next = State {
        firing: true,
        since: Some(since),
        notified_at: if cooled { Some(now) } else { state.notified_at },
        firing_notified: cooled,
    };
    (next, if cooled { Event::Firing } else { Event::None })
}

/// A trigger as stored.
#[derive(Debug, Clone, PartialEq)]
pub struct Trigger {
    pub id: i64,
    pub name: String,
    pub target: String,
    pub metric: String,
    pub operator: Operator,
    pub threshold: f64,
    pub for_minutes: i64,
    pub severity: String,
    pub channels: Vec<String>,
    pub enabled: bool,
    pub state: State,
    pub last_value: Option<f64>,
    pub last_event_at: Option<f64>,
}

impl Trigger {
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id, "name": self.name, "target": self.target, "metric": self.metric,
            "operator": self.operator.as_str(), "threshold": self.threshold, "for_minutes": self.for_minutes,
            "severity": self.severity, "channels": self.channels, "enabled": self.enabled,
            "status": if self.state.firing { "firing" } else { "ok" },
            "last_value": self.last_value, "last_event_at": self.last_event_at,
        })
    }
}

/// The fields an Admin sends, validated.
#[derive(Debug, Clone, PartialEq)]
pub struct TriggerInput {
    pub name: String,
    pub target: String,
    pub metric: String,
    pub operator: Operator,
    pub threshold: f64,
    pub for_minutes: i64,
    pub severity: String,
    pub channels: Vec<String>,
    pub enabled: bool,
}

/// Validates a create/update body. The metric must be one stored for the target (checked by
/// the caller with `metrics_store::metrics_of`, since it needs the database).
pub fn parse_input(body: &Map<String, Value>) -> Result<TriggerInput, &'static str> {
    let text = |key: &str| body.get(key).and_then(Value::as_str).map(str::trim).unwrap_or("").to_string();
    let name = text("name");
    if name.is_empty() || name.chars().count() > MAX_NAME_CHARS || name.chars().any(char::is_control) {
        return Err("invalid_name");
    }
    let (target, metric) = (text("target"), text("metric"));
    if target.is_empty() || metric.is_empty() || target.chars().count() > metrics_store::MAX_KEY_CHARS || metric.chars().count() > metrics_store::MAX_KEY_CHARS {
        return Err("invalid_metric");
    }
    let operator = Operator::parse(&text("operator")).ok_or("invalid_operator")?;
    let threshold = match operator {
        Operator::Changed | Operator::Absent => body.get("threshold").and_then(Value::as_f64).unwrap_or(0.0),
        _ => body.get("threshold").and_then(Value::as_f64).ok_or("invalid_threshold")?,
    };
    if !threshold.is_finite() || threshold.abs() > 1e15 {
        return Err("invalid_threshold");
    }
    let for_minutes = body.get("for_minutes").map_or(Some(0), Value::as_i64).ok_or("invalid_duration")?;
    if !(0..=MAX_FOR_MINUTES).contains(&for_minutes) {
        return Err("invalid_duration");
    }
    let severity = text("severity").to_uppercase();
    if !SEVERITIES.contains(&severity.as_str()) {
        return Err("invalid_severity");
    }
    let channels: Vec<String> = match body.get("channels") {
        None => Vec::new(),
        Some(Value::Array(items)) => {
            let mut out = Vec::new();
            for item in items {
                let name = item.as_str().ok_or("invalid_channels")?;
                if !CHANNELS.contains(&name) {
                    return Err("invalid_channels");
                }
                if !out.iter().any(|c| c == name) {
                    out.push(name.to_string());
                }
            }
            out
        }
        Some(_) => return Err("invalid_channels"),
    };
    let enabled = match body.get("enabled") {
        None => true,
        Some(v) => v.as_bool().ok_or("invalid_enabled")?,
    };
    Ok(TriggerInput { name, target, metric, operator, threshold, for_minutes, severity, channels, enabled })
}

pub async fn ensure_table(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS metric_triggers (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, target TEXT NOT NULL, \
         metric TEXT NOT NULL, operator TEXT NOT NULL, threshold REAL NOT NULL DEFAULT 0, for_minutes INTEGER NOT NULL DEFAULT 0, \
         severity TEXT NOT NULL, channels_json TEXT NOT NULL DEFAULT '[]', enabled INTEGER NOT NULL DEFAULT 1, \
         firing INTEGER NOT NULL DEFAULT 0, since_ts REAL, notified_at REAL, firing_notified INTEGER NOT NULL DEFAULT 0, \
         last_value REAL, last_event_at REAL, created_at TEXT NOT NULL, created_by TEXT NOT NULL DEFAULT '')",
    )
    .execute(pool)
    .await
    .map(|_| ())
}

const COLUMNS: &str = "id, name, target, metric, operator, threshold, for_minutes, severity, channels_json, enabled, firing, since_ts, \
                       notified_at, firing_notified, last_value, last_event_at";

fn from_row(row: &sqlx::sqlite::SqliteRow) -> Option<Trigger> {
    Some(Trigger {
        id: row.try_get("id").ok()?,
        name: row.try_get("name").ok()?,
        target: row.try_get("target").ok()?,
        metric: row.try_get("metric").ok()?,
        operator: Operator::parse(&row.try_get::<String, _>("operator").ok()?)?,
        threshold: row.try_get("threshold").ok()?,
        for_minutes: row.try_get("for_minutes").ok()?,
        severity: row.try_get("severity").ok()?,
        channels: serde_json::from_str(&row.try_get::<String, _>("channels_json").ok()?).unwrap_or_default(),
        enabled: row.try_get::<i64, _>("enabled").ok()? != 0,
        state: State {
            firing: row.try_get::<i64, _>("firing").ok()? != 0,
            since: row.try_get("since_ts").ok()?,
            notified_at: row.try_get("notified_at").ok()?,
            firing_notified: row.try_get::<i64, _>("firing_notified").ok()? != 0,
        },
        last_value: row.try_get("last_value").ok()?,
        last_event_at: row.try_get("last_event_at").ok()?,
    })
}

pub async fn list(pool: &SqlitePool) -> Result<Vec<Trigger>, sqlx::Error> {
    ensure_table(pool).await?;
    let rows = sqlx::query(&format!("SELECT {COLUMNS} FROM metric_triggers ORDER BY id")).fetch_all(pool).await?;
    Ok(rows.iter().filter_map(from_row).collect())
}

pub async fn get(pool: &SqlitePool, id: i64) -> Result<Option<Trigger>, sqlx::Error> {
    ensure_table(pool).await?;
    let row = sqlx::query(&format!("SELECT {COLUMNS} FROM metric_triggers WHERE id = ?")).bind(id).fetch_optional(pool).await?;
    Ok(row.as_ref().and_then(from_row))
}

pub async fn count(pool: &SqlitePool) -> Result<i64, sqlx::Error> {
    ensure_table(pool).await?;
    sqlx::query_scalar("SELECT COUNT(*) FROM metric_triggers").fetch_one(pool).await
}

pub async fn insert(pool: &SqlitePool, input: &TriggerInput, actor: &str) -> Result<i64, sqlx::Error> {
    ensure_table(pool).await?;
    let id = sqlx::query(
        "INSERT INTO metric_triggers (name, target, metric, operator, threshold, for_minutes, severity, channels_json, enabled, created_at, created_by) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&input.name)
    .bind(&input.target)
    .bind(&input.metric)
    .bind(input.operator.as_str())
    .bind(input.threshold)
    .bind(input.for_minutes)
    .bind(&input.severity)
    .bind(json!(input.channels).to_string())
    .bind(input.enabled)
    .bind(crate::util_time::now_iso())
    .bind(actor)
    .execute(pool)
    .await?
    .last_insert_rowid();
    Ok(id)
}

/// Replaces the fields and resets the evaluation state. False when the trigger does not exist.
pub async fn update(pool: &SqlitePool, id: i64, input: &TriggerInput) -> Result<bool, sqlx::Error> {
    ensure_table(pool).await?;
    let done = sqlx::query(
        "UPDATE metric_triggers SET name = ?, target = ?, metric = ?, operator = ?, threshold = ?, for_minutes = ?, severity = ?, \
         channels_json = ?, enabled = ?, firing = 0, since_ts = NULL, firing_notified = 0, last_value = NULL WHERE id = ?",
    )
    .bind(&input.name)
    .bind(&input.target)
    .bind(&input.metric)
    .bind(input.operator.as_str())
    .bind(input.threshold)
    .bind(input.for_minutes)
    .bind(&input.severity)
    .bind(json!(input.channels).to_string())
    .bind(input.enabled)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() > 0)
}

pub async fn delete(pool: &SqlitePool, id: i64) -> Result<bool, sqlx::Error> {
    ensure_table(pool).await?;
    Ok(sqlx::query("DELETE FROM metric_triggers WHERE id = ?").bind(id).execute(pool).await?.rows_affected() > 0)
}

async fn save_state(pool: &SqlitePool, id: i64, state: State, last_value: Option<f64>, event_at: Option<f64>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE metric_triggers SET firing = ?, since_ts = ?, notified_at = ?, firing_notified = ?, last_value = ?, \
         last_event_at = COALESCE(?, last_event_at) WHERE id = ?",
    )
    .bind(state.firing)
    .bind(state.since)
    .bind(state.notified_at)
    .bind(state.firing_notified)
    .bind(last_value)
    .bind(event_at)
    .bind(id)
    .execute(pool)
    .await
    .map(|_| ())
}

/// The fixed words of a trigger notification; `{name}`, `{min}` and `{value}` are replaced.
struct Words {
    firing: &'static str,
    resolved: &'static str,
    no_data: &'static str,
    changed: &'static str,
}

fn words(lang: Lang) -> Words {
    match lang {
        Lang::It => Words { firing: "Trigger '{name}' scattato", resolved: "Trigger '{name}' rientrato", no_data: "nessun dato da {min} min", changed: "valore cambiato in {value}" },
        Lang::De => Words { firing: "Trigger '{name}' ausgelöst", resolved: "Trigger '{name}' aufgehoben", no_data: "keine Daten seit {min} Min.", changed: "Wert geändert auf {value}" },
        Lang::En => Words { firing: "Trigger '{name}' firing", resolved: "Trigger '{name}' resolved", no_data: "no data for {min} min", changed: "value changed to {value}" },
        Lang::Fr => Words { firing: "Déclencheur '{name}' activé", resolved: "Déclencheur '{name}' résolu", no_data: "aucune donnée depuis {min} min", changed: "valeur passée à {value}" },
        Lang::Es => Words { firing: "Disparador '{name}' activado", resolved: "Disparador '{name}' resuelto", no_data: "sin datos desde hace {min} min", changed: "valor cambiado a {value}" },
    }
}

fn describe(trigger: &Trigger, value: Option<f64>, lang: Lang) -> String {
    let value = value.map_or_else(|| "-".to_string(), |v| format!("{v}"));
    let w = words(lang);
    match trigger.operator {
        Operator::Absent => format!("{} {}: {}", trigger.target, trigger.metric, w.no_data.replace("{min}", &trigger.for_minutes.max(1).to_string())),
        Operator::Changed => format!("{} {}: {}", trigger.target, trigger.metric, w.changed.replace("{value}", &value)),
        op => format!("{} {} = {value} ({} {})", trigger.target, trigger.metric, op.as_str(), trigger.threshold),
    }
}

/// The notification title, e.g. "Trigger 'CPU' firing".
fn title(trigger: &Trigger, event: Event, lang: Lang) -> String {
    let w = words(lang);
    let template = if event == Event::Resolved { w.resolved } else { w.firing };
    template.replace("{name}", &trigger.name)
}

async fn notify(ctx: &AppContext, trigger: &Trigger, event: Event, value: Option<f64>) {
    let (status, severity) = match event {
        Event::Firing => ("firing", trigger.severity.clone()),
        Event::Resolved => ("resolved", "LOW".to_string()),
        Event::None => return,
    };
    let lang = crate::digests::notification_lang(&ctx.pool).await;
    let details = describe(trigger, value, lang);
    let timestamp = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let title = title(trigger, event, lang);
    let channels: Vec<Channel> = trigger.channels.iter().filter_map(|c| Channel::parse(c)).collect();
    if !channels.is_empty() {
        let message = ChannelMessage { event: "METRIC_TRIGGER".into(), severity: severity.clone(), title: title.clone(), details: details.clone(), timestamp: timestamp.clone() };
        alert_channels::dispatch_to(&ctx.pool, &message, &channels).await;
    }
    if trigger.channels.iter().any(|c| c == "email") {
        let record = ThreatRecord {
            id: None,
            threat_type: "METRIC_TRIGGER".into(),
            source_ip: String::new(),
            source_mac: String::new(),
            hostname: String::new(),
            vendor: String::new(),
            switch_port: None,
            severity: severity.clone(),
            details: format!("{title}\n{details}"),
            status: "active".into(),
            timestamp,
        };
        crate::notifier::email_only_alert(&ctx.pool, &record).await;
    }
    let entry = NewEntry {
        activity: ACTIVITY.into(),
        action: format!("trigger_{status}"),
        target: format!("{} {}", trigger.target, trigger.metric),
        level: "auto".into(),
        status: "done".into(),
        // the action log keeps its English wording
        reason: describe(trigger, value, Lang::En),
        actor: "system".into(),
        details: json!({ "trigger_id": trigger.id, "name": trigger.name, "severity": severity, "value": value }),
        undo: None,
    };
    if let Err(e) = automation_log::record(ctx, entry).await {
        tracing::warn!("metric trigger {}: action log entry not written: {e}", trigger.id);
    }
}

/// Evaluates every enabled trigger once at `now`; returns the events raised.
pub async fn evaluate_all(ctx: &AppContext, now: f64) -> Result<Vec<(i64, Event)>, sqlx::Error> {
    let mut events = Vec::new();
    for trigger in list(&ctx.pool).await?.into_iter().filter(|t| t.enabled) {
        let window = match trigger.operator {
            Operator::Absent => trigger.for_minutes.max(1) as f64 * 60.0,
            _ => FRESH_SECS,
        };
        let value = metrics_store::latest(&ctx.pool, &trigger.target, &trigger.metric, now - window).await.map(|(_, v)| v);
        let condition = holds(trigger.operator, trigger.threshold, value, trigger.last_value);
        // `absent` already waited for its window; the others wait `for_minutes` in `step`
        let for_secs = if trigger.operator == Operator::Absent { 0.0 } else { trigger.for_minutes as f64 * 60.0 };
        let (state, event) = step(trigger.state, condition, now, for_secs);
        let event_at = (event != Event::None).then_some(now);
        save_state(&ctx.pool, trigger.id, state, value.or(trigger.last_value), event_at).await?;
        if event != Event::None {
            notify(ctx, &trigger, event, value).await;
            events.push((trigger.id, event));
        }
    }
    Ok(events)
}

/// The background loop; does nothing while no trigger exists.
pub async fn run(ctx: AppContext) {
    let mut ticker = tokio::time::interval(INTERVAL);
    loop {
        ticker.tick().await;
        let exists = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'metric_triggers'")
            .fetch_one(&ctx.pool)
            .await
            .is_ok_and(|n| n > 0);
        if !exists {
            continue;
        }
        if let Err(e) = evaluate_all(&ctx, crate::util_time::now_secs()).await {
            tracing::warn!("metric trigger evaluation failed: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operators_round_trip_and_unknown_is_refused() {
        for raw in OPERATORS {
            assert_eq!(Operator::parse(raw).unwrap().as_str(), raw);
        }
        assert!(Operator::parse("x > 1").is_none());
        assert!(Operator::parse("").is_none());
    }

    #[test]
    fn conditions() {
        assert_eq!(holds(Operator::Gt, 10.0, Some(11.0), None), Some(true));
        assert_eq!(holds(Operator::Gt, 10.0, Some(10.0), None), Some(false));
        assert_eq!(holds(Operator::Ge, 10.0, Some(10.0), None), Some(true));
        assert_eq!(holds(Operator::Lt, 10.0, Some(9.0), None), Some(true));
        assert_eq!(holds(Operator::Le, 10.0, Some(11.0), None), Some(false));
        assert_eq!(holds(Operator::Eq, 1.0, Some(1.0), None), Some(true));
        assert_eq!(holds(Operator::Gt, 10.0, None, None), None);
        assert_eq!(holds(Operator::Absent, 0.0, None, None), Some(true));
        assert_eq!(holds(Operator::Absent, 0.0, Some(3.0), None), Some(false));
        assert_eq!(holds(Operator::Changed, 0.0, Some(3.0), None), Some(false));
        assert_eq!(holds(Operator::Changed, 0.0, Some(3.0), Some(3.0)), Some(false));
        assert_eq!(holds(Operator::Changed, 0.0, Some(4.0), Some(3.0)), Some(true));
    }

    #[test]
    fn fires_only_after_the_duration_and_once() {
        let s = State::default();
        let (s, e) = step(s, Some(true), 1000.0, 300.0);
        assert_eq!((e, s.firing, s.since), (Event::None, false, Some(1000.0)));
        let (s, e) = step(s, Some(true), 1200.0, 300.0);
        assert_eq!(e, Event::None);
        let (s, e) = step(s, Some(true), 1300.0, 300.0);
        assert_eq!((e, s.firing), (Event::Firing, true));
        let (s, e) = step(s, Some(true), 1360.0, 300.0);
        assert_eq!(e, Event::None, "deduplicated while firing");
        let (s, e) = step(s, None, 1420.0, 300.0);
        assert_eq!((e, s.firing), (Event::None, true), "no data keeps the state");
        let (s, e) = step(s, Some(false), 1480.0, 300.0);
        assert_eq!((e, s.firing, s.since), (Event::Resolved, false, None));
    }

    #[test]
    fn a_short_blip_does_not_fire() {
        let (s, _) = step(State::default(), Some(true), 0.0, 120.0);
        let (s, e) = step(s, Some(false), 60.0, 120.0);
        assert_eq!((e, s.since), (Event::None, None));
        let (_, e) = step(s, Some(true), 120.0, 120.0);
        assert_eq!(e, Event::None);
    }

    #[test]
    fn cooldown_silences_a_flapping_trigger() {
        let (s, e) = step(State::default(), Some(true), 0.0, 0.0);
        assert_eq!(e, Event::Firing);
        let (s, e) = step(s, Some(false), 60.0, 0.0);
        assert_eq!(e, Event::Resolved);
        let (s, e) = step(s, Some(true), 120.0, 0.0);
        assert_eq!((e, s.firing, s.firing_notified), (Event::None, true, false));
        let (s, e) = step(s, Some(false), 180.0, 0.0);
        assert_eq!(e, Event::None, "an unnotified firing resolves silently");
        let (_, e) = step(s, Some(true), COOLDOWN_SECS + 1.0, 0.0);
        assert_eq!(e, Event::Firing);
    }

    #[test]
    fn notification_texts_follow_the_language() {
        let mut trigger = Trigger {
            id: 1,
            name: "CPU".into(),
            target: "dev:1".into(),
            metric: "cpu".into(),
            operator: Operator::Absent,
            threshold: 0.0,
            for_minutes: 5,
            severity: "HIGH".into(),
            channels: vec![],
            enabled: true,
            state: State::default(),
            last_value: None,
            last_event_at: None,
        };
        assert_eq!(describe(&trigger, None, Lang::En), "dev:1 cpu: no data for 5 min");
        assert_eq!(title(&trigger, Event::Firing, Lang::En), "Trigger 'CPU' firing");
        assert_eq!(title(&trigger, Event::Resolved, Lang::En), "Trigger 'CPU' resolved");
        for lang in [Lang::It, Lang::De, Lang::En, Lang::Fr, Lang::Es] {
            assert!(title(&trigger, Event::Firing, lang).contains("'CPU'"), "{lang:?}");
            assert!(describe(&trigger, None, lang).contains('5'), "{lang:?}");
            trigger.operator = Operator::Changed;
            assert!(describe(&trigger, Some(7.0), lang).contains('7'), "{lang:?}");
            trigger.operator = Operator::Absent;
        }
        assert_ne!(title(&trigger, Event::Firing, Lang::It), title(&trigger, Event::Firing, Lang::En));
        assert_ne!(describe(&trigger, None, Lang::It), describe(&trigger, None, Lang::En));
    }

    fn body(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn input_is_fixed_fields_only() {
        let ok = body(json!({"name": "CPU", "target": "dev:1", "metric": "cpu", "operator": ">", "threshold": 90, "for_minutes": 5, "severity": "high", "channels": ["email", "email", "webhook"]}));
        let input = parse_input(&ok).unwrap();
        assert_eq!((input.operator, input.severity.as_str(), input.channels.len(), input.enabled), (Operator::Gt, "HIGH", 2, true));
        let mut bad = ok.clone();
        bad.insert("operator".into(), json!("value > 90 && 1"));
        assert_eq!(parse_input(&bad), Err("invalid_operator"));
        let mut bad = ok.clone();
        bad.insert("channels".into(), json!(["sms"]));
        assert_eq!(parse_input(&bad), Err("invalid_channels"));
        let mut bad = ok.clone();
        bad.insert("severity".into(), json!("urgent"));
        assert_eq!(parse_input(&bad), Err("invalid_severity"));
        let mut bad = ok.clone();
        bad.insert("for_minutes".into(), json!(99999));
        assert_eq!(parse_input(&bad), Err("invalid_duration"));
        let mut bad = ok.clone();
        bad.remove("threshold");
        assert_eq!(parse_input(&bad), Err("invalid_threshold"));
        let mut absent = ok;
        absent.insert("operator".into(), json!("absent"));
        absent.remove("threshold");
        assert!(parse_input(&absent).is_ok());
    }
}
