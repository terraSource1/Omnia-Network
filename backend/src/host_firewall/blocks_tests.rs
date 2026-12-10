// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The one block path in every mode, with a recording runner: nothing is ever run.

use super::*;
use crate::host_firewall::chain::testing::Recorder;
use sqlx::sqlite::SqlitePoolOptions;

async fn pool(mode: Option<&str>) -> SqlitePool {
    let pool = SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
    sqlx::query("CREATE TABLE system_settings (key TEXT PRIMARY KEY, value TEXT)").execute(&pool).await.unwrap();
    sqlx::query("CREATE TABLE Quarantined_Devices (mac_address TEXT PRIMARY KEY, ip_address TEXT, reason TEXT)").execute(&pool).await.unwrap();
    if let Some(mode) = mode {
        sqlx::query("INSERT INTO system_settings (key, value) VALUES ('host_firewall_mode', ?)").bind(mode).execute(&pool).await.unwrap();
    }
    pool
}

fn tool(id: &'static str) -> Tool {
    Tool { id, name: id, kind: "ips", active: true, evidence: vec!["process x".into()] }
}

fn deps(recorder: &Arc<Recorder>) -> Deps {
    Deps { runner: recorder.clone(), own: vec!["192.0.2.10".parse().unwrap()], protected: Default::default(), tools: Some(vec![tool("crowdsec")]) }
}

fn request(ip: &str) -> BlockRequest<'_> {
    BlockRequest { ip, reason: "canary /.env", source: Source::Canary, expires_at: None, firewall_allowed: true }
}

async fn count(pool: &SqlitePool, table: &str) -> i64 {
    sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table}")).fetch_one(pool).await.unwrap()
}

#[tokio::test]
async fn propose_records_the_refusal_and_the_command_and_runs_nothing() {
    for mode in [None, Some("propose"), Some("junk")] {
        let pool = pool(mode).await;
        let recorder = Arc::new(Recorder::default());
        let out = block_with(&pool, request("203.0.113.21"), deps(&recorder)).await;
        assert_eq!((out.mode, out.app_block, out.in_chain), ("propose", true, false), "{mode:?}");
        assert!(is_blocked("203.0.113.21") && is_blocked("::ffff:203.0.113.21"));
        let command: String = sqlx::query_scalar("SELECT command FROM host_firewall_proposals WHERE ip = '203.0.113.21'").fetch_one(&pool).await.unwrap();
        assert_eq!(command, "cscli decisions add --ip 203.0.113.21 --duration 24h --reason 'omnia: canary /.env'");
        assert_eq!(out.proposal.unwrap()["tool"], "crowdsec");
        assert!(recorder.lines().is_empty(), "propose never runs iptables: {:?}", recorder.lines());
        let expires: f64 = sqlx::query_scalar("SELECT expires_at FROM host_firewall_blocks").fetch_one(&pool).await.unwrap();
        assert!((expires - now_secs() - 24.0 * HOUR).abs() < 60.0, "24 h by default");
    }
}

#[tokio::test]
async fn off_records_only_the_refusal_and_runs_nothing() {
    let pool = pool(Some("off")).await;
    let recorder = Arc::new(Recorder::default());
    let out = block_with(&pool, request("203.0.113.22"), deps(&recorder)).await;
    assert_eq!((out.mode, out.app_block, out.in_chain, out.proposal), ("off", true, false, None));
    assert_eq!((count(&pool, "host_firewall_blocks").await, count(&pool, "host_firewall_proposals").await), (1, 0));
    assert!(recorder.lines().is_empty());
}

#[tokio::test]
async fn own_chain_adds_the_rule_only_to_omnias_chain() {
    let pool = pool(Some("own_chain")).await;
    let recorder = Arc::new(Recorder::default());
    let out = block_with(&pool, request("203.0.113.23"), deps(&recorder)).await;
    assert_eq!((out.mode, out.app_block, out.in_chain), ("own_chain", true, true), "{}", out.log);
    if crate::host_firewall::BACKEND == crate::host_firewall::Backend::Iptables {
        assert_eq!(recorder.lines().last().unwrap(), "iptables -I OMNIA-INPUT -s 203.0.113.23 -j DROP");
        assert!(recorder.lines().iter().all(|l| !l.contains("FORWARD") && (!l.contains(" INPUT ") || l.ends_with("-j OMNIA-INPUT"))));
    }
    assert_eq!((count(&pool, "host_firewall_rules").await, count(&pool, "host_firewall_proposals").await), (1, 0));
}

#[tokio::test]
async fn a_header_address_never_reaches_the_chain_but_gets_a_proposal() {
    let pool = pool(Some("own_chain")).await;
    let recorder = Arc::new(Recorder::default());
    let out = block_with(&pool, BlockRequest { firewall_allowed: false, ..request("203.0.113.24") }, deps(&recorder)).await;
    assert!(out.app_block && !out.in_chain && out.proposal.is_some());
    assert!(recorder.lines().is_empty());
}

#[tokio::test]
async fn refused_addresses_are_not_blocked_at_all() {
    let pool = pool(Some("own_chain")).await;
    let recorder = Arc::new(Recorder::default());
    for raw in ["127.0.0.1", "255.255.255.255", "224.0.0.1", "0.0.0.0", "192.0.2.10", "10.0.0.0/8", "fe80::1", "x; reboot"] {
        let out = block_with(&pool, request(raw), deps(&recorder)).await;
        assert!(!out.app_block && out.refused.is_some(), "{raw}");
    }
    assert!(recorder.lines().is_empty());
    assert!(!is_blocked("192.0.2.10"));
}

#[tokio::test]
async fn everything_expires_and_the_sweep_takes_it_out() {
    let pool = pool(Some("own_chain")).await;
    let recorder = Arc::new(Recorder::default());
    let soon = now_secs() + 30.0;
    let req = BlockRequest { expires_at: Some(soon), ..request("203.0.113.25") };
    assert!(block_with(&pool, req, deps(&recorder)).await.in_chain);
    sqlx::query("UPDATE system_settings SET value = 'propose'").execute(&pool).await.unwrap();
    block_with(&pool, BlockRequest { expires_at: Some(soon), ..request("203.0.113.26") }, deps(&recorder)).await;
    assert!(is_blocked("203.0.113.25") && is_blocked("203.0.113.26"));

    let before = recorder.lines().len();
    let early = sweep(&pool, recorder.clone(), now_secs()).await;
    assert_eq!((early.blocks, early.rules), (0, 0), "nothing expired yet");
    assert_eq!(recorder.lines().len(), before, "no rule expired: nothing run");

    let swept = sweep(&pool, recorder.clone(), soon + 1.0).await;
    assert_eq!((swept.blocks, swept.proposals, swept.rules), (2, 1, 1));
    assert!(!is_blocked("203.0.113.25") && !is_blocked("203.0.113.26"));
    if crate::host_firewall::BACKEND == crate::host_firewall::Backend::Iptables {
        assert_eq!(recorder.lines().last().unwrap(), "iptables -D OMNIA-INPUT -s 203.0.113.25 -j DROP");
    }
    for table in ["host_firewall_blocks", "host_firewall_proposals", "host_firewall_rules"] {
        assert_eq!(count(&pool, table).await, 0, "{table}");
    }
}

#[tokio::test]
async fn quarantines_expire_and_only_valid_ones_are_reapplied_at_boot() {
    let pool = pool(Some("own_chain")).await;
    let recorder = Arc::new(Recorder::default());
    for (mac, ip) in [("A", "203.0.113.31"), ("B", "203.0.113.32"), ("C", "203.0.113.33")] {
        sqlx::query("INSERT INTO Quarantined_Devices (mac_address, ip_address, reason) VALUES (?, ?, 'manual')").bind(mac).bind(ip).execute(&pool).await.unwrap();
    }
    ensure_quarantine_expiry(&pool).await.unwrap();
    // B ended an hour ago, C ends in an hour, A is an old row without an end
    sqlx::query("UPDATE Quarantined_Devices SET expires_at = ? WHERE mac_address = 'B'").bind(now_secs() - HOUR).execute(&pool).await.unwrap();
    sqlx::query("UPDATE Quarantined_Devices SET expires_at = ? WHERE mac_address = 'C'").bind(now_secs() + HOUR).execute(&pool).await.unwrap();

    let summary = reapply_at_boot(&pool, recorder.clone(), Some(vec![])).await;
    assert_eq!(summary["devices"], 2);
    assert_eq!(summary["enforcement"], "firewall");
    let left: Vec<String> = sqlx::query_scalar("SELECT mac_address FROM Quarantined_Devices ORDER BY mac_address").fetch_all(&pool).await.unwrap();
    assert_eq!(left, ["A", "C"], "the expired quarantine is gone");
    let a_end: Option<f64> = sqlx::query_scalar("SELECT expires_at FROM Quarantined_Devices WHERE mac_address = 'A'").fetch_one(&pool).await.unwrap();
    assert_eq!(a_end, None, "an Admin's quarantine without an end stays open-ended");
    let a_rule: f64 = sqlx::query_scalar("SELECT expires_at FROM host_firewall_rules WHERE ip = '203.0.113.31'").fetch_one(&pool).await.unwrap();
    assert_eq!(a_rule, OPEN_ENDED, "its rule is put back at boot and does not expire");
    let c_rule: f64 = sqlx::query_scalar("SELECT expires_at FROM host_firewall_rules WHERE ip = '203.0.113.33'").fetch_one(&pool).await.unwrap();
    assert!((c_rule - now_secs() - HOUR).abs() < 60.0, "the rule ends with its quarantine");
    assert!(!recorder.lines().iter().any(|l| l.contains("203.0.113.32")), "the expired one is not put back");
}

#[tokio::test]
async fn the_sweep_never_ends_an_open_quarantine_and_resolves_the_threats_of_a_lifted_one() {
    let pool = pool(Some("propose")).await;
    sqlx::query("CREATE TABLE Network_Threats (id INTEGER PRIMARY KEY, source_ip TEXT, source_mac TEXT, status TEXT, updated_at TEXT)").execute(&pool).await.unwrap();
    for (mac, ip) in [("AA:BB", "203.0.113.41"), ("IP-203.0.113.42", "203.0.113.42")] {
        sqlx::query("INSERT INTO Quarantined_Devices (mac_address, ip_address, reason) VALUES (?, ?, 'manual')").bind(mac).bind(ip).execute(&pool).await.unwrap();
    }
    ensure_quarantine_expiry(&pool).await.unwrap();
    sqlx::query("UPDATE Quarantined_Devices SET expires_at = ? WHERE mac_address = 'IP-203.0.113.42'").bind(now_secs() - 1.0).execute(&pool).await.unwrap();
    for (ip, mac, status) in [("203.0.113.41", "AA:BB", "isolated"), ("203.0.113.42", "", "isolated"), ("203.0.113.42", "", "active"), ("198.51.100.1", "", "isolated")] {
        sqlx::query("INSERT INTO Network_Threats (source_ip, source_mac, status) VALUES (?, ?, ?)").bind(ip).bind(mac).bind(status).execute(&pool).await.unwrap();
    }
    // the open quarantine stays, the ended one is lifted (a sweep far in the future would also
    // empty the process-wide memory of blocks other tests read)
    let swept = sweep(&pool, Arc::new(Recorder::default()), now_secs()).await;
    assert_eq!(swept.quarantines, 1);
    let left: Vec<(String, Option<f64>)> = sqlx::query_as("SELECT mac_address, expires_at FROM Quarantined_Devices").fetch_all(&pool).await.unwrap();
    assert_eq!(left, [("AA:BB".to_string(), None)]);
    let statuses: Vec<String> = sqlx::query_scalar("SELECT status FROM Network_Threats ORDER BY id").fetch_all(&pool).await.unwrap();
    assert_eq!(statuses, ["isolated", "resolved", "active", "isolated"]);
}

#[tokio::test]
async fn the_chain_never_holds_more_than_the_cap() {
    let pool = pool(Some("own_chain")).await;
    ensure_tables(&pool).await.unwrap();
    let until = now_secs() + HOUR;
    for n in 0..MAX_CHAIN_RULES {
        sqlx::query("INSERT INTO host_firewall_rules (ip, added_at, expires_at) VALUES (?, 0, ?)").bind(format!("2001:db8::{n:x}")).bind(until).execute(&pool).await.unwrap();
    }
    let recorder = Arc::new(Recorder::default());
    let outcome = block_with(&pool, request("2001:db8:1::1"), deps(&recorder)).await;
    assert!(outcome.app_block && !outcome.in_chain, "{outcome:?}");
    assert!(recorder.lines().is_empty(), "nothing run: {:?}", recorder.lines());
    assert_eq!(count(&pool, "host_firewall_rules").await, MAX_CHAIN_RULES);
    // an address that already has a rule is renewed
    let again = block_with(&pool, request("2001:db8::5"), deps(&recorder)).await;
    assert!(again.in_chain, "{again:?}");
}

#[tokio::test]
async fn unblock_and_clear_take_rules_out() {
    let pool = pool(Some("own_chain")).await;
    let recorder = Arc::new(Recorder::default());
    block_with(&pool, request("203.0.113.41"), deps(&recorder)).await;
    block_with(&pool, request("2001:db8::41"), deps(&recorder)).await;
    unblock_with(&pool, "203.0.113.41", recorder.clone()).await;
    assert!(!is_blocked("203.0.113.41") && is_blocked("2001:db8::41"));
    assert_eq!(count(&pool, "host_firewall_rules").await, 1);
    let lines = clear(&pool, recorder.clone()).await;
    assert_eq!(count(&pool, "host_firewall_rules").await, 0);
    assert_eq!(lines.last().unwrap(), "1 stored rule(s) deleted");
    if crate::host_firewall::BACKEND == crate::host_firewall::Backend::Iptables {
        let calls = recorder.lines();
        assert!(calls.contains(&"iptables -D OMNIA-INPUT -s 203.0.113.41 -j DROP".to_string()));
        assert!(calls.contains(&"ip6tables -I OMNIA-INPUT -s 2001:db8::41 -j DROP".to_string()));
        assert!(calls.contains(&"iptables -X OMNIA-INPUT".to_string()) && calls.contains(&"ip6tables -X OMNIA-INPUT".to_string()));
    }
}
