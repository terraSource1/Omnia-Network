// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia Shield VP5: a reminder before a temporary protection expires, through the existing alert
//! channels (e-mail, webhook, Telegram, each with its own minimum severity). A protection an Admin
//! acted on (copied, applied, recorded only, verified) gets one reminder when it has at most
//! `REMINDER_DAYS` left; once per expiry value, so a renewed protection is reminded again. At most
//! `MAX_PER_PASS` per pass, the rest at the next one. The message names the protection id, the CVE
//! and the date, never the device (names come from scanned devices).
//!
//! Called by the verification job (`verify::spawn`), so `OMNIA_SHIELD_VERIFY=off` stops it too.
//! What was reminded is kept in `shield_reminders` (Rust-only table).

use super::protections::{self as store, Protection, DAY_SECS};
use crate::threats::ThreatRecord;
use sqlx::SqlitePool;
use std::collections::HashMap;

pub const EVENT: &str = "SHIELD_PROTECTION_EXPIRING";
pub const REMINDER_DAYS: f64 = 3.0;
/// The channels drop more than 20 alerts a minute.
pub const MAX_PER_PASS: usize = 10;

async fn ensure_table(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query("CREATE TABLE IF NOT EXISTS shield_reminders (protection_id INTEGER PRIMARY KEY, expires_at REAL NOT NULL, sent_at REAL NOT NULL)")
        .execute(pool)
        .await?;
    Ok(())
}

/// True when `p` should be reminded now: active, not expired yet, within `REMINDER_DAYS`, and not
/// already reminded for this expiry.
pub fn due(p: &Protection, now: f64, reminded_for: Option<f64>) -> bool {
    let left = p.expires_at - now;
    p.is_active() && left > 0.0 && left <= REMINDER_DAYS * DAY_SECS && reminded_for != Some(p.expires_at)
}

fn date_of(secs: f64) -> String {
    chrono::DateTime::from_timestamp(secs as i64, 0).map(|d| d.format("%Y-%m-%d %H:%M UTC").to_string()).unwrap_or_default()
}

fn record_for(p: &Protection) -> ThreatRecord {
    ThreatRecord {
        id: None,
        threat_type: EVENT.into(),
        source_ip: String::new(),
        source_mac: String::new(),
        hostname: String::new(),
        vendor: String::new(),
        switch_port: None,
        severity: "MEDIUM".into(),
        details: format!(
            "Omnia Shield: temporary protection #{} for {} expires on {}. After that the vulnerability is exposed again: fix it or create a new proposal.",
            p.id,
            p.cve,
            date_of(p.expires_at)
        ),
        status: "open".into(),
        timestamp: crate::util_time::now_iso(),
    }
}

/// One pass: hands every due reminder to `send` and records it. Returns how many went out.
pub async fn check_once(pool: &SqlitePool, now: f64, send: impl Fn(ThreatRecord)) -> Result<usize, sqlx::Error> {
    let active = store::active(pool).await?;
    if active.is_empty() {
        return Ok(0);
    }
    ensure_table(pool).await?;
    let reminded: HashMap<i64, f64> = sqlx::query_as::<_, (i64, f64)>("SELECT protection_id, expires_at FROM shield_reminders")
        .fetch_all(pool)
        .await?
        .into_iter()
        .collect();
    let mut sent = 0;
    for p in active.iter().filter(|p| due(p, now, reminded.get(&p.id).copied())).take(MAX_PER_PASS) {
        send(record_for(p));
        sqlx::query(
            "INSERT INTO shield_reminders (protection_id, expires_at, sent_at) VALUES (?, ?, ?) \
             ON CONFLICT(protection_id) DO UPDATE SET expires_at = excluded.expires_at, sent_at = excluded.sent_at",
        )
        .bind(p.id)
        .bind(p.expires_at)
        .bind(now)
        .execute(pool)
        .await?;
        sent += 1;
    }
    Ok(sent)
}

/// The job's pass: reminders through the alert channels.
pub async fn run(pool: &SqlitePool, now: f64) -> Result<usize, sqlx::Error> {
    let channel_pool = pool.clone();
    check_once(pool, now, move |record| crate::notifier::send_threat_alert(channel_pool.clone(), record)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shield::protections::{Change, NewProposal, APPLIED, ENFORCEMENT_FIREWALL};
    use sqlx::sqlite::SqlitePoolOptions;
    use std::sync::Mutex;

    async fn pool() -> SqlitePool {
        SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap()
    }

    async fn protection(pool: &SqlitePool, cve: &str, expires_at: f64, act: bool) -> i64 {
        let id = store::insert(
            pool,
            &NewProposal {
                asset_kind: "agent",
                asset_id: 1,
                cve,
                measure_id: "smb",
                measure_kind: "block_port",
                ip: "10.0.0.9",
                ports: &[("tcp".to_string(), 445)],
                allowed_sources: &[],
                rule_text: &serde_json::json!({}),
                created_by: "admin",
                created_at: 0.0,
                expires_at,
            },
        )
        .await
        .unwrap();
        if act {
            let to = Change { state: APPLIED, enforcement: ENFORCEMENT_FIREWALL, host_chain: "INPUT", applied_by: "admin", expires_at };
            assert!(store::transition(pool, id, &[store::PROPOSED], &to).await.unwrap());
        }
        id
    }

    #[tokio::test]
    async fn reminds_once_per_expiry_and_never_names_the_device() {
        let pool = pool().await;
        let now = 1_000_000.0;
        let soon = protection(&pool, "CVE-2017-0144", now + DAY_SECS, true).await;
        protection(&pool, "CVE-2019-0708", now + 10.0 * DAY_SECS, true).await; // not yet
        protection(&pool, "CVE-2020-0796", now + DAY_SECS, false).await; // only proposed
        let sent = Mutex::new(Vec::new());
        assert_eq!(check_once(&pool, now, |r| sent.lock().unwrap().push(r)).await.unwrap(), 1);
        let first = sent.lock().unwrap()[0].clone();
        assert_eq!(first.threat_type, EVENT);
        assert!(first.details.contains(&format!("#{soon}")) && first.details.contains("CVE-2017-0144"));
        assert!(!first.details.contains("10.0.0.9") && first.source_ip.is_empty() && first.hostname.is_empty());
        // the next pass sends nothing for the same expiry
        assert_eq!(check_once(&pool, now + 60.0, |r| sent.lock().unwrap().push(r)).await.unwrap(), 0);
        // a renewed expiry is reminded again
        sqlx::query("UPDATE shield_protections SET expires_at = ? WHERE id = ?").bind(now + 2.0 * DAY_SECS).bind(soon).execute(&pool).await.unwrap();
        assert_eq!(check_once(&pool, now + 120.0, |r| sent.lock().unwrap().push(r)).await.unwrap(), 1);
    }

    #[tokio::test]
    async fn expired_or_removed_protections_are_not_reminded() {
        let pool = pool().await;
        let now = 1_000_000.0;
        protection(&pool, "CVE-2017-0144", now - 1.0, true).await;
        let removed = protection(&pool, "CVE-2019-0708", now + DAY_SECS, true).await;
        assert!(store::mark_removed(&pool, removed, store::REMOVED_BY_ADMIN, now).await.unwrap());
        assert_eq!(check_once(&pool, now, |_| panic!("nothing is due")).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn at_most_max_per_pass() {
        let pool = pool().await;
        let now = 1_000_000.0;
        for i in 0..(MAX_PER_PASS + 2) {
            protection(&pool, &format!("CVE-2024-{:04}", 1000 + i), now + DAY_SECS, true).await;
        }
        assert_eq!(check_once(&pool, now, |_| {}).await.unwrap(), MAX_PER_PASS);
        assert_eq!(check_once(&pool, now, |_| {}).await.unwrap(), 2);
    }
}
