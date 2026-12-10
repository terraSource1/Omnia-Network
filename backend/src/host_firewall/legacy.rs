// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! One-time cleanup at the upgrade to 0.3.0 (Linux iptables only): versions before it wrote their
//! rules straight into `INPUT` and `FORWARD`, which the new code never touches again
//! (`chain`, ADR 0001 section 3). Only rules Omnia provably wrote there are taken out:
//! - `-s <ip> -j DROP` in `INPUT` and `FORWARD` for an IPv4 address whose quarantine
//!   (`Quarantined_Devices.enforcement = 'firewall'`) or login ban (`login_bans.firewall = 1`)
//!   says the rule was put in place;
//! - Omnia Shield's rules of a protection that is in this host's firewall (`applied` or
//!   `verified` with `enforcement = 'firewall'`): every one carries the comment
//!   `omnia-shield-<id>` and is rebuilt with `shield::rules::host_rules`, as the old code built it.
//!
//! Each rule is checked (`-C`) before it is deleted (`-D`, once). Nothing else in `INPUT` or
//! `FORWARD` is ever touched. The marker `host_firewall_legacy_cleanup_v1` is written only after
//! a pass that could read the firewall, so a host without the permission is cleaned at a later
//! start. In `own_chain` mode the protections then go back inside Omnia's own chains
//! (`blocks::reapply_at_boot`, `shield::proposals::follow_mode`); in `off` and `propose` mode they
//! are shown as not enforced.

use super::chain::{Family, Runner};
use sqlx::SqlitePool;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

pub const MARKER: &str = "host_firewall_legacy_cleanup_v1";
/// The chains older versions wrote into.
const OLD_CHAINS: [&str; 2] = ["INPUT", "FORWARD"];

/// One rule an older version wrote: the host chain and the arguments after it.
pub type OldRule = (&'static str, Vec<String>);

async fn table_has(pool: &SqlitePool, table: &str, column: &str) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM pragma_table_info(?) WHERE name = ?").bind(table).bind(column).fetch_optional(pool).await?;
    Ok(found.is_some())
}

fn plain_ipv4(raw: &str) -> Option<Ipv4Addr> {
    raw.trim().parse::<Ipv4Addr>().ok().filter(|a| !a.is_unspecified() && !a.is_broadcast())
}

/// The rules older versions put in `INPUT`/`FORWARD`, from what the database says they did.
pub async fn old_rules(pool: &SqlitePool) -> Result<Vec<OldRule>, sqlx::Error> {
    let mut drops: BTreeSet<Ipv4Addr> = BTreeSet::new();
    if table_has(pool, "Quarantined_Devices", "enforcement").await? {
        let ips: Vec<Option<String>> = sqlx::query_scalar("SELECT ip_address FROM Quarantined_Devices WHERE enforcement = 'firewall'").fetch_all(pool).await?;
        drops.extend(ips.iter().flatten().filter_map(|ip| plain_ipv4(ip)));
    }
    if table_has(pool, "login_bans", "firewall").await? {
        let ips: Vec<String> = sqlx::query_scalar("SELECT ip FROM login_bans WHERE firewall = 1").fetch_all(pool).await?;
        drops.extend(ips.iter().filter_map(|ip| plain_ipv4(ip)));
    }
    let mut rules: Vec<OldRule> = Vec::new();
    for ip in drops {
        for chain in OLD_CHAINS {
            rules.push((chain, ["-s", &ip.to_string(), "-j", "DROP"].iter().map(|w| w.to_string()).collect()));
        }
    }
    if table_has(pool, crate::shield::protections::TABLE, "enforcement").await? {
        for row in crate::shield::protections::not_removed(pool).await? {
            let in_firewall = row.enforcement == crate::shield::protections::ENFORCEMENT_FIREWALL && matches!(row.state.as_str(), "applied" | "verified");
            let chain = crate::shield::rules::Chain::parse(&row.host_chain);
            if let (true, Some(plan), Some(chain)) = (in_firewall, crate::shield::proposals::plan_of(&row), chain) {
                rules.extend(crate::shield::rules::host_rules(&plan, chain).into_iter().map(|r| (chain.as_str(), r)));
            }
        }
    }
    Ok(rules)
}

/// Deletes each rule that is present (blocking); returns how many were deleted.
pub fn remove(runner: &dyn Runner, rules: &[OldRule]) -> usize {
    let call = |op: &str, chain: &str, rule: &[String]| {
        let mut args = vec![op.to_string(), chain.to_string()];
        args.extend(rule.iter().cloned());
        runner.run(Family::V4, &args).ok
    };
    rules.iter().filter(|(chain, rule)| call("-C", chain, rule) && call("-D", chain, rule)).count()
}

async fn mark_done(pool: &SqlitePool) {
    let marked = sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, 'done') ON CONFLICT(key) DO UPDATE SET value = excluded.value").bind(MARKER).execute(pool).await;
    if let Err(e) = marked {
        tracing::error!("host firewall: legacy cleanup marker not stored ({e}); the check runs again at the next start");
    }
}

/// The cleanup, once per database; Some(rules deleted) when it ran now.
pub async fn run_once(pool: &SqlitePool, runner: std::sync::Arc<dyn Runner>) -> Option<usize> {
    if super::BACKEND != super::Backend::Iptables {
        return None;
    }
    let done: Result<Option<String>, _> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(MARKER).fetch_optional(pool).await;
    match done {
        Ok(Some(_)) => return None,
        Ok(None) => {}
        Err(e) => {
            tracing::error!("host firewall: legacy rule cleanup not checked ({e}); tried again at the next start");
            return None;
        }
    }
    let rules = match old_rules(pool).await {
        Ok(rules) => rules,
        Err(e) => {
            tracing::error!("host firewall: legacy rules not readable ({e}); cleanup tried again at the next start");
            return None;
        }
    };
    // nothing recorded (a fresh install, or blocking never reached the firewall): no program runs
    if rules.is_empty() {
        mark_done(pool).await;
        return Some(0);
    }
    let worker = runner.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        // without the permission to read the firewall nothing can be checked: try at a later start
        if !worker.run(Family::V4, &["-n".to_string(), "-L".to_string(), "INPUT".to_string()]).ok {
            return None;
        }
        Some(remove(worker.as_ref(), &rules))
    })
    .await
    .ok()
    .flatten();
    let Some(removed) = outcome else {
        tracing::warn!("host firewall: rules of older versions in INPUT/FORWARD not checked (firewall not readable); tried again at the next start");
        return None;
    };
    mark_done(pool).await;
    tracing::info!("host firewall: {removed} rule(s) written by older Omnia versions removed from INPUT/FORWARD");
    Some(removed)
}

#[cfg(test)]
mod tests {
    use super::super::chain::testing::Recorder;
    use super::*;

    async fn pool() -> SqlitePool {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        for sql in [
            "CREATE TABLE system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
            "CREATE TABLE Quarantined_Devices (mac_address TEXT PRIMARY KEY, ip_address TEXT, enforcement TEXT)",
            "CREATE TABLE login_bans (ip TEXT PRIMARY KEY, reason TEXT NOT NULL, since REAL NOT NULL, until REAL NOT NULL, firewall INTEGER NOT NULL DEFAULT 0, from_header INTEGER NOT NULL DEFAULT 1)",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        crate::shield::protections::ensure_table(&pool).await.unwrap();
        pool
    }

    async fn shield_row(pool: &SqlitePool, state: &str, enforcement: &str, chain: &str) {
        sqlx::query(
            "INSERT INTO shield_protections (asset_kind, asset_id, cve, measure_id, measure_kind, state, ip, ports, allowed_sources, host_chain, \
             created_at, expires_at, enforcement) VALUES ('agent', 1, 'CVE-2017-0144', 'smb.restrict_445', 'restrict_port', ?, '10.55.0.5', \
             '[[\"tcp\",445]]', '[\"10.55.1.0/24\"]', ?, 0, 9e12, ?)",
        )
        .bind(state)
        .bind(chain)
        .bind(enforcement)
        .execute(pool)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn only_rules_the_database_proves_omnia_wrote_are_listed() {
        let pool = pool().await;
        for (mac, ip, enforcement) in [("AA", "203.0.113.9", "firewall"), ("BB", "203.0.113.10", "recorded_only"), ("CC", "0.0.0.0", "firewall"), ("DD", "10.0.0.0/8", "firewall")] {
            sqlx::query("INSERT INTO Quarantined_Devices VALUES (?, ?, ?)").bind(mac).bind(ip).bind(enforcement).execute(&pool).await.unwrap();
        }
        sqlx::query("INSERT INTO login_bans VALUES ('198.51.100.4', 'x', 0, 0, 1, 0), ('198.51.100.5', 'x', 0, 0, 0, 0), ('203.0.113.9', 'x', 0, 0, 1, 0)")
            .execute(&pool)
            .await
            .unwrap();
        shield_row(&pool, "applied", "firewall", "FORWARD").await;
        shield_row(&pool, "copied", "copy", "").await;
        shield_row(&pool, "recorded_only", "recorded_only", "").await;
        let lines: Vec<String> = old_rules(&pool).await.unwrap().iter().map(|(c, r)| format!("{c} {}", r.join(" "))).collect();
        assert_eq!(
            lines,
            [
                "INPUT -s 198.51.100.4 -j DROP",
                "FORWARD -s 198.51.100.4 -j DROP",
                "INPUT -s 203.0.113.9 -j DROP",
                "FORWARD -s 203.0.113.9 -j DROP",
                "FORWARD -d 10.55.0.5 -p tcp --dport 445 -m comment --comment omnia-shield-1 -j DROP",
                "FORWARD -d 10.55.0.5 -s 10.55.1.0/24 -p tcp --dport 445 -m comment --comment omnia-shield-1 -j ACCEPT",
            ]
        );
    }

    #[tokio::test]
    async fn present_rules_are_checked_then_deleted_once_and_the_cleanup_runs_once() {
        let pool = pool().await;
        sqlx::query("INSERT INTO Quarantined_Devices VALUES ('AA', '203.0.113.9', 'firewall')").execute(&pool).await.unwrap();
        shield_row(&pool, "verified", "firewall", "INPUT").await;
        let r = std::sync::Arc::new(Recorder { present: true, ..Default::default() });
        assert_eq!(run_once(&pool, r.clone()).await, Some(4));
        let lines = r.lines();
        assert_eq!(lines[0], "iptables -n -L INPUT");
        assert!(lines.contains(&"iptables -C INPUT -s 203.0.113.9 -j DROP".to_string()));
        assert!(lines.contains(&"iptables -D FORWARD -s 203.0.113.9 -j DROP".to_string()));
        assert!(lines.contains(&"iptables -D INPUT -p tcp --dport 445 -m comment --comment omnia-shield-1 -j DROP".to_string()));
        // every delete names a rule the database proves Omnia wrote, after its check
        for line in lines.iter().filter(|l| l.contains(" -D ")) {
            assert!(lines.contains(&line.replace(" -D ", " -C ")), "{line}");
            assert!(line.ends_with("-j DROP") && line.contains("-s 203.0.113.9") || line.contains("omnia-shield-1"), "{line}");
        }
        assert_eq!(run_once(&pool, r.clone()).await, None, "once per database");
    }

    #[tokio::test]
    async fn absent_rules_are_left_alone_and_an_unreadable_firewall_is_tried_again() {
        let pool = pool().await;
        sqlx::query("INSERT INTO Quarantined_Devices VALUES ('AA', '203.0.113.9', 'firewall')").execute(&pool).await.unwrap();
        // checks fail: the firewall cannot be read, nothing is deleted, no marker
        let r = std::sync::Arc::new(Recorder::default());
        assert_eq!(run_once(&pool, r.clone()).await, None);
        assert_eq!(r.lines(), ["iptables -n -L INPUT"]);
        let marker: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(MARKER).fetch_optional(&pool).await.unwrap();
        assert_eq!(marker, None);
        // readable, but the rule is gone already: no delete
        assert_eq!(remove(&Recorder::default(), &old_rules(&pool).await.unwrap()), 0);
    }

    #[tokio::test]
    async fn a_fresh_install_runs_no_firewall_program() {
        let pool = pool().await;
        let r = std::sync::Arc::new(Recorder::default());
        assert_eq!(run_once(&pool, r.clone()).await, Some(0));
        assert!(r.lines().is_empty(), "{:?}", r.lines());
        assert_eq!(run_once(&pool, r).await, None, "marked done");
    }
}
