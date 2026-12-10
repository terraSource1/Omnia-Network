// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Migration `good_neighbour_v1` (release 0.3.0, ADR 0001 section 2), run once at startup.
//!
//! On a database whose first-run setup is complete, every new setting that is still absent gets the
//! value that was in effect before the upgrade, so an upgrade never switches protection off:
//! decoy ports on (bind `0.0.0.0`), outbound consent granted with every group on, and the host
//! firewall mode `own_chain` when automatic blocking was in use, else `propose`. On a fresh database
//! the passive values are written instead: decoys off, consent `unset`, groups off, `propose`.
//! The listen default is recorded the same way (`listen_default_addr`): `0.0.0.0:8000` on an
//! upgraded install, `127.0.0.1:8000` on a fresh one; an explicit `OMNIA_GATEWAY_ADDR` always wins.
//!
//! A read error is never taken for "absent": it stops the migration, which [`run_at_startup`]
//! tries once more; when it still fails on an existing install, that run keeps the old behaviour.
//!
//! A value already stored is never replaced, so the migration is idempotent; the marker
//! `migration_good_neighbour_v1` makes later starts skip it, and the outcome is logged once.

use crate::egress::{Consent, Group, KEY_CONSENT};
use serde_json::{json, Map, Value};
use sqlx::SqlitePool;

pub const MARKER: &str = "migration_good_neighbour_v1";
pub const KEY_FIREWALL_MODE: &str = "host_firewall_mode";
/// The listen address used when `OMNIA_GATEWAY_ADDR` is unset (`config::choose_listen_addr`).
pub const KEY_LISTEN_DEFAULT: &str = "listen_default_addr";
const TRAPS_KEY: &str = "self_defense.traps";
const LOGIN_KEY: &str = "self_defense.login";
const OLD_DECOY_BIND: &str = "0.0.0.0";

async fn get(pool: &SqlitePool, key: &str) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(key).fetch_optional(pool).await
}

async fn put(pool: &SqlitePool, key: &str, value: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(key)
        .bind(value)
        .execute(pool)
        .await
        .map(|_| ())
}

/// Writes `value` unless the key already has one.
async fn put_if_absent(pool: &SqlitePool, key: &str, value: &str) -> Result<(), sqlx::Error> {
    if get(pool, key).await?.is_none() {
        put(pool, key, value).await?;
    }
    Ok(())
}

fn section(raw: Option<String>) -> Map<String, Value> {
    raw.and_then(|r| serde_json::from_str::<Value>(&r).ok()).and_then(|v| v.as_object().cloned()).unwrap_or_default()
}

async fn table_exists(pool: &SqlitePool, table: &str) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").bind(table).fetch_optional(pool).await?;
    Ok(found.is_some())
}

/// Rows of `sql` (a COUNT) when `table` exists, else 0.
async fn count_in(pool: &SqlitePool, table: &str, sql: &str) -> Result<i64, sqlx::Error> {
    if !table_exists(pool, table).await? {
        return Ok(0);
    }
    sqlx::query_scalar(sql).fetch_one(pool).await
}

/// Whether automatic IP blocking was in effect before 0.3.0: the canary block or the login ban was
/// on (both are on unless an admin switched them off), a device was already quarantined, or an
/// Omnia Shield protection had its rules in this host's firewall.
async fn blocking_was_in_use(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    let canary = section(get(pool, TRAPS_KEY).await?).get("canary_block_enabled").and_then(Value::as_bool).unwrap_or(true);
    let login = section(get(pool, LOGIN_KEY).await?).get("ban_enabled").and_then(Value::as_bool).unwrap_or(true);
    if canary || login {
        return Ok(true);
    }
    if count_in(pool, "Quarantined_Devices", "SELECT COUNT(*) FROM Quarantined_Devices").await? > 0 {
        return Ok(true);
    }
    let shield = "SELECT COUNT(*) FROM shield_protections WHERE state IN ('applied', 'verified') AND enforcement = 'firewall' AND host_chain <> ''";
    Ok(count_in(pool, crate::shield::protections::TABLE, shield).await? > 0)
}

/// Whether first-run setup is complete (`setup_routes::is_initialized`, with read errors kept).
pub async fn is_existing_install(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    if get(pool, "system_initialized").await?.is_some_and(|v| v == "true") {
        return Ok(true);
    }
    Ok(count_in(pool, "users", "SELECT COUNT(*) FROM users WHERE role = 'Administrator'").await? > 0)
}

/// The listen default recorded by the migration (None before it ran).
pub async fn recorded_listen_default(pool: &SqlitePool) -> Result<Option<String>, sqlx::Error> {
    get(pool, KEY_LISTEN_DEFAULT).await
}

/// The traps section with the decoy keys that are absent filled in.
async fn fill_traps(pool: &SqlitePool, decoys_on: bool) -> Result<(), sqlx::Error> {
    let mut traps = section(get(pool, TRAPS_KEY).await?);
    traps.entry("decoy_ports_enabled").or_insert(json!(decoys_on));
    traps.entry("decoy_ports_bind").or_insert(if decoys_on { json!([OLD_DECOY_BIND]) } else { json!([]) });
    put(pool, TRAPS_KEY, &Value::Object(traps).to_string()).await
}

/// Runs the migration when it has not run; returns whether it ran now.
pub async fn run(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    if get(pool, MARKER).await?.is_some() {
        return Ok(false);
    }
    let upgrade = is_existing_install(pool).await?;
    fill_traps(pool, upgrade).await?;
    let consent = if upgrade { Consent::Granted } else { Consent::Unset };
    put_if_absent(pool, KEY_CONSENT, consent.as_str()).await?;
    for group in Group::ALL {
        put_if_absent(pool, &group.key(), if upgrade { "true" } else { "false" }).await?;
    }
    let mode = if upgrade && blocking_was_in_use(pool).await? { "own_chain" } else { "propose" };
    put_if_absent(pool, KEY_FIREWALL_MODE, mode).await?;
    let listen = if upgrade { crate::config::LEGACY_LISTEN_ADDR } else { crate::config::DEFAULT_LISTEN_ADDR };
    put_if_absent(pool, KEY_LISTEN_DEFAULT, listen).await?;
    put(pool, MARKER, "done").await?;
    tracing::info!(
        "Migration good_neighbour_v1 on {} database: decoy ports {}, outbound consent {}, firewall mode {mode}",
        if upgrade { "an existing" } else { "a fresh" },
        if upgrade { "on (as before)" } else { "off" },
        consent.as_str()
    );
    Ok(true)
}

/// The migration at startup, tried twice. Returns whether this run must keep the behaviour from
/// before 0.3.0 because the migration failed on an existing install (its settings may be missing,
/// and missing means passive). When even that cannot be read, the passive values stay.
pub async fn run_at_startup(pool: &SqlitePool) -> bool {
    let mut failure = None;
    for attempt in 1..=2 {
        match run(pool).await {
            Ok(_) => return false,
            Err(e) => {
                tracing::error!("Migration good_neighbour_v1 failed (attempt {attempt} of 2): {e}");
                failure = Some(e);
            }
        }
    }
    match is_existing_install(pool).await {
        Ok(true) => {
            tracing::error!(
                "Migration good_neighbour_v1 failed on an existing install ({}): this run keeps the behaviour from before 0.3.0 \
                 (outbound connections allowed, listening on all interfaces unless gateway_addr is set); it is tried again at the next start",
                failure.map(|e| e.to_string()).unwrap_or_default()
            );
            true
        }
        Ok(false) => false,
        Err(e) => {
            tracing::error!("Migration good_neighbour_v1: whether this install is new cannot be read ({e}): the passive values stay in force");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn pool() -> SqlitePool {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::query("CREATE TABLE system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)").execute(&pool).await.unwrap();
        sqlx::query("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, role TEXT)").execute(&pool).await.unwrap();
        pool
    }

    async fn setup_done(pool: &SqlitePool) {
        put(pool, "system_initialized", "true").await.unwrap();
    }

    async fn stored(pool: &SqlitePool, key: &str) -> String {
        get(pool, key).await.unwrap().unwrap_or_default()
    }

    #[tokio::test]
    async fn a_fresh_database_gets_the_passive_values() {
        let pool = pool().await;
        assert!(run(&pool).await.unwrap());
        let traps: Value = serde_json::from_str(&stored(&pool, TRAPS_KEY).await).unwrap();
        assert_eq!(traps["decoy_ports_enabled"], json!(false));
        assert_eq!(stored(&pool, KEY_CONSENT).await, "unset");
        for group in Group::ALL {
            assert_eq!(stored(&pool, &group.key()).await, "false", "{}", group.id());
        }
        assert_eq!(stored(&pool, KEY_FIREWALL_MODE).await, "propose");
        assert_eq!(stored(&pool, KEY_LISTEN_DEFAULT).await, "127.0.0.1:8000");
    }

    #[tokio::test]
    async fn a_complete_database_keeps_what_it_had_before_the_upgrade() {
        let pool = pool().await;
        setup_done(&pool).await;
        assert!(run(&pool).await.unwrap());
        let traps: Value = serde_json::from_str(&stored(&pool, TRAPS_KEY).await).unwrap();
        assert_eq!(traps["decoy_ports_enabled"], json!(true));
        assert_eq!(traps["decoy_ports_bind"], json!(["0.0.0.0"]));
        assert_eq!(stored(&pool, KEY_CONSENT).await, "granted");
        for group in Group::ALL {
            assert_eq!(stored(&pool, &group.key()).await, "true", "{}", group.id());
        }
        assert_eq!(stored(&pool, KEY_FIREWALL_MODE).await, "own_chain");
        assert_eq!(stored(&pool, KEY_LISTEN_DEFAULT).await, "0.0.0.0:8000", "an upgrade keeps listening on all interfaces");
    }

    #[tokio::test]
    async fn an_active_shield_protection_in_the_host_firewall_means_own_chain() {
        let pool = pool().await;
        setup_done(&pool).await;
        put(&pool, TRAPS_KEY, r#"{"canary_block_enabled":false}"#).await.unwrap();
        put(&pool, LOGIN_KEY, r#"{"ban_enabled":false}"#).await.unwrap();
        crate::shield::protections::ensure_table(&pool).await.unwrap();
        let insert = "INSERT INTO shield_protections (asset_kind, asset_id, cve, measure_id, state, host_chain, created_at, expires_at, enforcement) \
                      VALUES ('asset', 1, 'CVE-2017-0144', 'smb.restrict_445', ?, ?, 0, 9e12, ?)";
        // copied and removed rows put nothing in this host's firewall
        sqlx::query(insert).bind("copied").bind("").bind("copy").execute(&pool).await.unwrap();
        sqlx::query(insert).bind("removed").bind("INPUT").bind("firewall").execute(&pool).await.unwrap();
        assert!(!blocking_was_in_use(&pool).await.unwrap());
        sqlx::query(insert).bind("applied").bind("INPUT").bind("firewall").execute(&pool).await.unwrap();
        run(&pool).await.unwrap();
        assert_eq!(stored(&pool, KEY_FIREWALL_MODE).await, "own_chain");
    }

    #[tokio::test]
    async fn a_read_error_is_never_taken_for_absent() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        // no system_settings table: every read fails, nothing is written and the migration errs
        assert!(get(&pool, MARKER).await.is_err());
        assert!(put_if_absent(&pool, KEY_CONSENT, "unset").await.is_err());
        assert!(run(&pool).await.is_err());
        assert!(!run_at_startup(&pool).await, "an unreadable install keeps the passive values");
    }

    #[tokio::test]
    async fn a_failed_migration_on_an_existing_install_keeps_the_old_behaviour_for_that_run() {
        let pool = pool().await;
        setup_done(&pool).await;
        put(&pool, KEY_CONSENT, "denied").await.unwrap();
        // the write of the listen default fails: the migration cannot finish
        sqlx::query("CREATE TRIGGER no_listen BEFORE INSERT ON system_settings WHEN NEW.key = 'listen_default_addr' BEGIN SELECT RAISE(ABORT, 'disk full'); END")
            .execute(&pool)
            .await
            .unwrap();
        assert!(run_at_startup(&pool).await, "legacy behaviour for this run");
        assert_eq!(stored(&pool, MARKER).await, "", "tried again at the next start");
        assert_eq!(stored(&pool, KEY_CONSENT).await, "denied", "a stored choice is never overwritten");
        // a fresh install whose migration fails stays passive
        let fresh = pool_with_failing_writes().await;
        assert!(!run_at_startup(&fresh).await);
    }

    async fn pool_with_failing_writes() -> SqlitePool {
        let pool = pool().await;
        sqlx::query("CREATE TRIGGER no_writes BEFORE INSERT ON system_settings BEGIN SELECT RAISE(ABORT, 'read-only'); END").execute(&pool).await.unwrap();
        pool
    }

    #[tokio::test]
    async fn existing_choices_survive_and_blocking_switched_off_means_propose() {
        let pool = pool().await;
        setup_done(&pool).await;
        // an admin had switched the canary block and the login ban off, and the WAF too
        put(&pool, TRAPS_KEY, r#"{"waf_enabled":false,"canary_block_enabled":false}"#).await.unwrap();
        put(&pool, LOGIN_KEY, r#"{"ban_enabled":false}"#).await.unwrap();
        put(&pool, "egress_threat_news", "false").await.unwrap();
        run(&pool).await.unwrap();
        let traps: Value = serde_json::from_str(&stored(&pool, TRAPS_KEY).await).unwrap();
        assert_eq!((traps["waf_enabled"].clone(), traps["decoy_ports_enabled"].clone()), (json!(false), json!(true)));
        assert_eq!(stored(&pool, "egress_threat_news").await, "false", "a stored value is never replaced");
        assert_eq!(stored(&pool, "egress_threat_feeds").await, "true");
        assert_eq!(stored(&pool, KEY_FIREWALL_MODE).await, "propose");
    }

    #[tokio::test]
    async fn it_runs_once() {
        let pool = pool().await;
        setup_done(&pool).await;
        assert!(run(&pool).await.unwrap());
        put(&pool, KEY_CONSENT, "denied").await.unwrap();
        assert!(!run(&pool).await.unwrap());
        assert_eq!(stored(&pool, KEY_CONSENT).await, "denied");
    }
}
