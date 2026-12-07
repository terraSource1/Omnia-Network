// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 20a-man part B: the daily maintenance job.
//!
//! - Once a day (first tick of the day): `store::sync_all` creates the missing due items (a new
//!   device of a category plan gets its own) and drops those of devices no longer covered.
//! - From `DAILY_HOUR` (08:00 server local time), once a day: one summary of the overdue and
//!   due-soon items through the existing channels, chosen as the vulnerability advice chooses them
//!   (`iot::advice_job::AdviceDeliver`: the company's e-mail report recipients, then each enabled
//!   and configured Telegram / webhook channel), in the language of the digests. Each item is
//!   reported once per state (`maintenance_due.notified_state`): due soon, then overdue.
//! - No flood: when the channels become ready after a run that found none (and on the first run on
//!   a database: `CHANNELS_READY_KEY` missing counts as none, the 20a-ssh backlog rule), the items
//!   waiting are marked as reported and the summary carries counts only. Nothing ready: nothing is
//!   marked, the items wait.
//! - The Telegram / webhook text names no device; the e-mail to the report recipients names up to
//!   `TOP_ITEMS`, escaped.
//!
//! The job checks `sqlite_master` and never creates the tables; it does not start under
//! `threats::is_test_env()` (the tests drive `tick` with a fake delivery).

use super::store;
use crate::alert_channels::ChannelMessage;
use crate::context::AppContext;
use crate::iot::advice::Lang;
use crate::iot::advice_job::{AdviceDeliver, LiveChannels};
use crate::notifier::escape;
use crate::threat_news_alerts::message::one_line;
use crate::vuln::store::{get_setting, set_setting};
use chrono::{Local, NaiveDate, NaiveDateTime};
use sqlx::SqlitePool;
use std::time::Duration;

pub const DAILY_HOUR: u32 = 8;
pub const EVENT: &str = "MAINTENANCE_DUE_SUMMARY";
/// `1` when the last summary run found a channel ready, `0` when it found none.
pub const CHANNELS_READY_KEY: &str = "maintenance_due_channels_ready";
const LAST_SYNC_KEY: &str = "maintenance_due_last_sync";
const LAST_SUMMARY_KEY: &str = "maintenance_due_last_summary";
/// Items the e-mail names at most; the rest are counted.
pub const TOP_ITEMS: usize = 10;
/// Items marked as reported in one run at most (the rest wait for the next day).
const MAX_PER_RUN: i64 = 5000;
const FIRST_TICK: Duration = Duration::from_secs(120);
const TICK: Duration = Duration::from_secs(10 * 60);
const NAME_CHARS: usize = 80;

static RUN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// What one summary reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Summary {
    pub overdue: usize,
    pub due_soon: usize,
    /// True when it was the backlog summary (counts only).
    pub backlog: bool,
}

/// One item of the summary.
#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    pub id: i64,
    pub asset_key: String,
    pub kind: String,
    pub due_date: String,
    pub state: String,
}

fn kind_name(lang: Lang, kind: &str) -> &'static str {
    let names: [&str; 5] = match kind {
        "preventive" => ["Preventiva", "Vorbeugende Wartung", "Preventive", "Préventive", "Preventivo"],
        "inspection" => ["Ispezione", "Inspektion", "Inspection", "Inspection", "Inspección"],
        "cleaning" => ["Pulizia", "Reinigung", "Cleaning", "Nettoyage", "Limpieza"],
        "calibration" => ["Calibrazione", "Kalibrierung", "Calibration", "Étalonnage", "Calibración"],
        "safety" => ["Verifica di sicurezza", "Sicherheitsprüfung", "Safety check", "Contrôle de sécurité", "Control de seguridad"],
        "replacement" => ["Sostituzione", "Austausch", "Replacement", "Remplacement", "Sustitución"],
        _ => ["Manutenzione", "Wartung", "Maintenance", "Maintenance", "Mantenimiento"],
    };
    names[lang_index(lang)]
}

fn lang_index(lang: Lang) -> usize {
    match lang {
        Lang::It => 0,
        Lang::De => 1,
        Lang::En => 2,
        Lang::Fr => 3,
        Lang::Es => 4,
    }
}

pub fn title(lang: Lang) -> &'static str {
    ["Omnia: manutenzioni in scadenza", "Omnia: fällige Wartungen", "Omnia: maintenance due", "Omnia : maintenances à prévoir", "Omnia: mantenimientos pendientes"][lang_index(lang)]
}

/// The counts and what to do.
pub fn text(lang: Lang, s: Summary) -> String {
    let (o, d) = (s.overdue, s.due_soon);
    let mut out = match lang {
        Lang::It => format!("{o} manutenzioni sono scadute e {d} sono in scadenza. Apri Omnia > Manutenzione."),
        Lang::De => format!("{o} Wartungen sind überfällig und {d} sind bald fällig. Omnia > Wartung öffnen."),
        Lang::En => format!("{o} maintenance tasks are overdue and {d} are due soon. Open Omnia > Maintenance."),
        Lang::Fr => format!("{o} maintenances sont en retard et {d} sont à prévoir bientôt. Ouvrez Omnia > Maintenance."),
        Lang::Es => format!("{o} mantenimientos están vencidos y {d} vencen pronto. Abre Omnia > Mantenimiento."),
    };
    if s.backlog {
        out.push(' ');
        out.push_str(match lang {
            Lang::It => "Riepilogo iniziale: d'ora in poi ogni manutenzione viene segnalata una volta quando entra in scadenza e una volta quando scade.",
            Lang::De => "Erste Übersicht: Ab jetzt wird jede Wartung einmal gemeldet, wenn sie bald fällig wird, und einmal, wenn sie überfällig wird.",
            Lang::En => "First summary: from now on each task is reported once when it becomes due soon and once when it becomes overdue.",
            Lang::Fr => "Premier récapitulatif : désormais chaque maintenance est signalée une fois quand elle approche et une fois quand elle est en retard.",
            Lang::Es => "Primer resumen: a partir de ahora cada mantenimiento se avisa una vez cuando está por vencer y otra cuando vence.",
        });
    }
    out
}

fn state_word(lang: Lang, state: &str) -> &'static str {
    let words: [&str; 5] = if state == "overdue" {
        ["scaduta", "überfällig", "overdue", "en retard", "vencido"]
    } else {
        ["in scadenza", "bald fällig", "due soon", "à prévoir", "por vencer"]
    };
    words[lang_index(lang)]
}

fn item_line(lang: Lang, item: &Item, name: &str) -> String {
    let device = one_line(if name.trim().is_empty() { &item.asset_key } else { name }, NAME_CHARS);
    format!("{} · {} · {} · {device}", kind_name(lang, &item.kind), one_line(&item.due_date, 10), state_word(lang, &item.state))
}

/// The Telegram / webhook form: counts only, no device.
pub fn channel_message(lang: Lang, s: Summary, timestamp: &str) -> ChannelMessage {
    let severity = if s.overdue > 0 { "MEDIUM" } else { "LOW" };
    ChannelMessage { event: EVENT.into(), severity: severity.into(), title: title(lang).into(), details: text(lang, s), timestamp: timestamp.into() }
}

/// The e-mail for the report recipients: the counts and, outside the backlog summary, the first
/// items with their device (every value escaped).
pub fn email_html(lang: Lang, s: Summary, top: &[(Item, String)]) -> String {
    let items: String = top.iter().map(|(item, name)| format!("<li>{}</li>", escape(&item_line(lang, item, name)))).collect();
    let list = if items.is_empty() { String::new() } else { format!("<ul style=\"font-size: 13px;\">{items}</ul>") };
    format!(
        r#"<html><body style="font-family: Arial, sans-serif; color: #1e293b; background: #f8fafc; padding: 20px;">
<div style="max-width: 760px; margin: auto; background: #ffffff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 20px;">
<h2 style="margin-top: 0; color: #0f172a;">{}</h2>
<p style="font-size: 13px;">{}</p>
{list}
</div></body></html>"#,
        escape(title(lang)),
        escape(&text(lang, s)),
    )
}

/// The open items overdue or due soon on `today` whose state was not reported yet.
pub async fn waiting(pool: &SqlitePool, today: NaiveDate, limit: i64) -> Result<Vec<Item>, sqlx::Error> {
    let state = store::state_sql(today);
    let sql = format!(
        "SELECT d.id, d.asset_key, d.plan_kind, d.due_date, {state} AS s FROM maintenance_due d LEFT JOIN maintenance_plans p ON p.id = d.plan_id \
         WHERE d.state = 'open' AND {state} IN ('overdue', 'due_soon') AND (d.notified_state IS NULL OR d.notified_state != {state}) \
         ORDER BY CASE {state} WHEN 'overdue' THEN 0 ELSE 1 END, d.due_date, d.id LIMIT ?"
    );
    let rows: Vec<(i64, String, String, String, String)> = sqlx::query_as(&sql).bind(limit).fetch_all(pool).await?;
    Ok(rows.into_iter().map(|(id, asset_key, kind, due_date, state)| Item { id, asset_key, kind, due_date, state }).collect())
}

async fn mark_reported(pool: &SqlitePool, items: &[Item]) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    for item in items {
        sqlx::query("UPDATE maintenance_due SET notified_state = ? WHERE id = ?").bind(&item.state).bind(item.id).execute(&mut *tx).await?;
    }
    tx.commit().await
}

/// One summary on `today` (the daily send). None when nothing was ready to receive (nothing is
/// marked) or nothing waits.
pub async fn send_summary(ctx: &AppContext, deliver: &impl AdviceDeliver, today: NaiveDate) -> Result<Option<Summary>, sqlx::Error> {
    let _one_run = RUN_LOCK.lock().await;
    let pool = &ctx.pool;
    if !store::tables_exist(pool).await? {
        return Ok(None);
    }
    let (email, channels) = (deliver.email_ready().await, deliver.ready_channels().await);
    let ready = email || !channels.is_empty();
    let was_ready = get_setting(pool, CHANNELS_READY_KEY).await.is_some_and(|v| v.trim() == "1");
    if was_ready != ready {
        set_setting(pool, CHANNELS_READY_KEY, if ready { "1" } else { "0" }).await?;
    }
    if !ready {
        return Ok(None);
    }
    let items = waiting(pool, today, MAX_PER_RUN).await?;
    if items.is_empty() {
        return Ok(None);
    }
    mark_reported(pool, &items).await?;
    let summary = Summary {
        overdue: items.iter().filter(|i| i.state == "overdue").count(),
        due_soon: items.iter().filter(|i| i.state == "due_soon").count(),
        backlog: !was_ready,
    };
    let lang = Lang::parse(&crate::digests::language(ctx).await);
    let mut outcomes: Vec<(&'static str, Result<(), String>)> = Vec::new();
    if email {
        let top = if summary.backlog { Vec::new() } else { with_names(ctx, &items[..items.len().min(TOP_ITEMS)]).await? };
        outcomes.push(("email", deliver.send_email(title(lang), email_html(lang, summary, &top)).await));
    }
    let message = channel_message(lang, summary, &Local::now().format("%Y-%m-%d %H:%M:%S").to_string());
    for &channel in &channels {
        outcomes.push((channel, deliver.send_channel(channel, &message).await));
    }
    let report: Vec<String> = outcomes
        .iter()
        .map(|(channel, outcome)| match outcome {
            Ok(()) => format!("{channel}:sent"),
            Err(e) => {
                tracing::warn!("maintenance summary through {channel} not sent: {e}");
                format!("{channel}:failed")
            }
        })
        .collect();
    ctx.audit.record(EVENT, &format!("overdue={} due_soon={} backlog={} channels={}", summary.overdue, summary.due_soon, summary.backlog, report.join(",")), "system");
    Ok(Some(summary))
}

/// The items with their device name (empty when unknown).
async fn with_names(ctx: &AppContext, items: &[Item]) -> Result<Vec<(Item, String)>, sqlx::Error> {
    let (devices, _) = store::known_devices(ctx).await?;
    Ok(items.iter().map(|i| (i.clone(), devices.iter().find(|d| d.key == i.asset_key).map(|d| d.name.clone()).unwrap_or_default())).collect())
}

fn stored_day(value: Option<String>) -> Option<NaiveDate> {
    value.and_then(|v| store::parse_day(&v))
}

/// One tick at local time `local`: the day's sync (first tick of the day), then the summary from
/// `DAILY_HOUR`. Both mark their day before working, so a failure never retries every tick.
pub async fn tick(ctx: &AppContext, deliver: &impl AdviceDeliver, local: NaiveDateTime) -> Result<Option<Summary>, sqlx::Error> {
    let pool = &ctx.pool;
    if !store::tables_exist(pool).await? {
        return Ok(None);
    }
    let today = local.date();
    if stored_day(get_setting(pool, LAST_SYNC_KEY).await) != Some(today) {
        set_setting(pool, LAST_SYNC_KEY, &store::day(today)).await?;
        let (created, removed) = store::sync_all(ctx, today).await?;
        if created + removed > 0 {
            tracing::info!("maintenance plans: {created} due items created, {removed} removed");
        }
    }
    let schedule = crate::digest_schedule::Schedule::Daily { hour: DAILY_HOUR };
    if !crate::digest_schedule::due(local, schedule, stored_day(get_setting(pool, LAST_SUMMARY_KEY).await)) {
        return Ok(None);
    }
    set_setting(pool, LAST_SUMMARY_KEY, &store::day(today)).await?;
    send_summary(ctx, deliver, today).await
}

/// Starts the job (not in test runs). A tick with no plan saved is one `sqlite_master` read.
pub fn spawn(ctx: AppContext) {
    if crate::threats::is_test_env() {
        return;
    }
    tokio::spawn(async move {
        tokio::time::sleep(FIRST_TICK).await;
        loop {
            if let Err(e) = tick(&ctx, &LiveChannels { pool: &ctx.pool }, Local::now().naive_local()).await {
                tracing::warn!("maintenance job failed: {e}");
            }
            tokio::time::sleep(TICK).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts_in_every_language_and_the_email_escapes() {
        let s = Summary { overdue: 3, due_soon: 4, backlog: false };
        for lang in [Lang::It, Lang::De, Lang::En, Lang::Fr, Lang::Es] {
            let m = channel_message(lang, s, "t");
            assert!(m.details.contains('3') && m.details.contains('4') && !title(lang).is_empty(), "{lang:?}");
            assert_eq!(m.severity, "MEDIUM");
            assert!(text(lang, Summary { backlog: true, ..s }).len() > text(lang, s).len());
            for kind in crate::maintenance::codes::PLAN_KINDS {
                assert!(!kind_name(lang, kind).is_empty());
            }
        }
        assert_eq!(channel_message(Lang::En, Summary { overdue: 0, ..s }, "t").severity, "LOW");
        let item = Item { id: 1, asset_key: "it:AA".into(), kind: "cleaning".into(), due_date: "2026-11-20".into(), state: "overdue".into() };
        let html = email_html(Lang::En, s, &[(item, "<b>pr\u{202E}inter</b>".into())]);
        assert!(html.contains("Cleaning · 2026-11-20 · overdue · &lt;b&gt;pr inter&lt;/b&gt;"), "{html}");
        assert!(!html.contains("<b>"));
    }
}
