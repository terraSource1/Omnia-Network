// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! VP5 verification: the latest scan data decides verified / still reachable / unknown / gone,
//! a past verification never survives a scan that sees the port again, Omnia's own vantage point
//! is never taken as proof, and the ACN pack lists the protections with honest words.

use super::*;
use crate::compliance::report;

const NOW: f64 = 1_800_000_000.0;
const OMNIA: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 2);

fn candidate(asset_id: i64, reachable: Option<bool>) -> Candidate {
    Candidate { asset_kind: "agent".into(), asset_id, ip: Some(format!("192.168.1.{}", 100 + asset_id)), cve: "CVE-2017-0144".into(), kev: true, cvss: Some(8.1), reachable, priority: 200, measures: Vec::new() }
}

async fn pool() -> SqlitePool {
    let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
    store::ensure_table(&pool).await.unwrap();
    for sql in ["CREATE TABLE vuln_assets (asset_kind TEXT, asset_id INTEGER, name TEXT)", "INSERT INTO vuln_assets VALUES ('agent', 1, 'PC <b>1</b>')"] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    pool
}

/// A protection of device `asset_id` in `state` with `enforcement` and allowed `sources`.
async fn protection(pool: &SqlitePool, asset_id: i64, state: &str, enforcement: &str, sources: &str) -> i64 {
    sqlx::query(
        "INSERT INTO shield_protections (asset_kind, asset_id, cve, measure_id, measure_kind, state, ip, ports, allowed_sources, created_at, expires_at, enforcement) \
         VALUES ('agent', ?, 'CVE-2017-0144', 'smb_restrict', 'restrict_port', ?, ?, '[[\"tcp\",445]]', ?, ?, ?, ?)",
    )
    .bind(asset_id)
    .bind(state)
    .bind(format!("192.168.1.{}", 100 + asset_id))
    .bind(sources)
    .bind(NOW - 10.0)
    .bind(NOW + 14.0 * 86400.0)
    .bind(enforcement)
    .execute(pool)
    .await
    .unwrap()
    .last_insert_rowid()
}

async fn row(pool: &SqlitePool, id: i64) -> Protection {
    store::get(pool, id).await.unwrap().unwrap()
}

#[test]
fn allowed_sources_match_whole_networks_only() {
    let list = vec!["10.0.0.0/24".to_string(), "192.168.1.7".to_string()];
    assert!(allowed(Ipv4Addr::new(10, 0, 0, 200), &list));
    assert!(allowed(Ipv4Addr::new(192, 168, 1, 7), &list));
    assert!(!allowed(Ipv4Addr::new(10, 0, 1, 1), &list));
    assert!(!allowed(Ipv4Addr::new(192, 168, 1, 8), &list));
    assert!(!allowed(Ipv4Addr::new(10, 0, 0, 1), &["10.0.0.0/40".to_string(), "junk".to_string()]));
}

#[tokio::test]
async fn the_scan_decides_and_no_data_is_never_safe() {
    let pool = pool().await;
    let copied = protection(&pool, 1, store::COPIED, store::ENFORCEMENT_COPY, "[\"10.0.0.0/24\"]").await;
    let reachable = protection(&pool, 2, store::COPIED, store::ENFORCEMENT_COPY, "[\"10.0.0.0/24\"]").await;
    let no_data = protection(&pool, 3, store::RECORDED_ONLY, store::ENFORCEMENT_RECORDED_ONLY, "[\"10.0.0.0/24\"]").await;
    let gone = protection(&pool, 4, store::COPIED, store::ENFORCEMENT_COPY, "[\"10.0.0.0/24\"]").await;
    let proposal = protection(&pool, 5, store::PROPOSED, store::ENFORCEMENT_NONE, "[\"10.0.0.0/24\"]").await;
    let exposure = vec![candidate(1, Some(false)), candidate(2, Some(true)), candidate(3, None), candidate(5, Some(false))];
    let summary = run_with(&pool, exposure, &[OMNIA], NOW).await.unwrap();
    assert_eq!(summary, Summary { checked: 4, verified: 1, still_reachable: 1, unknown: 1, gone: 1 });
    let verified = row(&pool, copied).await;
    assert_eq!((verified.state.as_str(), verified.verified_at), (store::VERIFIED, Some(NOW)));
    assert_eq!(row(&pool, reachable).await.state, store::COPIED);
    assert_eq!(row(&pool, no_data).await.state, store::RECORDED_ONLY, "no port data: not verified");
    assert_eq!(row(&pool, gone).await.state, store::COPIED, "a finding gone is the expiry job's");
    assert_eq!(row(&pool, proposal).await.state, store::PROPOSED, "a proposal is not checked");
    let checks: HashMap<i64, String> = sqlx::query_as::<_, (i64, String)>("SELECT protection_id, result FROM shield_checks").fetch_all(&pool).await.unwrap().into_iter().collect();
    assert_eq!(checks.get(&copied).map(String::as_str), Some("verified"));
    assert_eq!(checks.get(&reachable).map(String::as_str), Some("still_reachable"));
    assert_eq!(checks.get(&no_data).map(String::as_str), Some("unknown"));
    assert_eq!(checks.get(&gone).map(String::as_str), Some("gone"));
    assert!(!checks.contains_key(&proposal));
}

#[tokio::test]
async fn a_port_seen_again_takes_the_verification_away() {
    let pool = pool().await;
    let copied = protection(&pool, 1, store::COPIED, store::ENFORCEMENT_COPY, "[\"10.0.0.0/24\"]").await;
    let recorded = protection(&pool, 2, store::RECORDED_ONLY, store::ENFORCEMENT_RECORDED_ONLY, "[\"10.0.0.0/24\"]").await;
    run_with(&pool, vec![candidate(1, Some(false)), candidate(2, Some(false))], &[OMNIA], NOW).await.unwrap();
    assert_eq!(row(&pool, recorded).await.state, store::VERIFIED);
    // still not reachable an hour later: the date moves on
    run_with(&pool, vec![candidate(1, Some(false)), candidate(2, Some(false))], &[OMNIA], NOW + 3600.0).await.unwrap();
    assert_eq!(row(&pool, copied).await.verified_at, Some(NOW + 3600.0));
    // the port is back: each row returns to what its enforcement says, without a verification date
    run_with(&pool, vec![candidate(1, Some(true)), candidate(2, Some(true))], &[OMNIA], NOW + 7200.0).await.unwrap();
    let (a, b) = (row(&pool, copied).await, row(&pool, recorded).await);
    assert_eq!((a.state.as_str(), a.verified_at), (store::COPIED, None));
    assert_eq!((b.state.as_str(), b.verified_at), (store::RECORDED_ONLY, None), "recorded only never turns into applied");
}

#[tokio::test]
async fn omnias_own_vantage_point_is_not_proof() {
    let pool = pool().await;
    let in_firewall = protection(&pool, 1, store::APPLIED, store::ENFORCEMENT_FIREWALL, "[\"10.0.0.0/24\"]").await;
    let omnia_allowed = protection(&pool, 2, store::COPIED, store::ENFORCEMENT_COPY, "[\"192.168.1.0/24\"]").await;
    let summary = run_with(&pool, vec![candidate(1, Some(false)), candidate(2, Some(true))], &[OMNIA], NOW).await.unwrap();
    assert_eq!(summary.unknown, 2);
    assert_eq!(row(&pool, in_firewall).await.state, store::APPLIED);
    assert_eq!(row(&pool, omnia_allowed).await.state, store::COPIED);
}

#[tokio::test]
async fn the_acn_pack_lists_protections_with_honest_states() {
    let pool = pool().await;
    protection(&pool, 1, store::RECORDED_ONLY, store::ENFORCEMENT_RECORDED_ONLY, "[]").await;
    protection(&pool, 1, store::PROPOSED, store::ENFORCEMENT_NONE, "[]").await;
    let old = protection(&pool, 1, store::REMOVED, store::ENFORCEMENT_COPY, "[]").await;
    sqlx::query("UPDATE shield_protections SET removed_at = ? WHERE id = ?").bind(crate::util_time::now_secs() - 400.0 * 86400.0).bind(old).execute(&pool).await.unwrap();
    let verified = protection(&pool, 1, store::VERIFIED, store::ENFORCEMENT_RECORDED_ONLY, "[]").await;
    sqlx::query("UPDATE shield_protections SET verified_at = ? WHERE id = ?").bind(NOW).bind(verified).execute(&pool).await.unwrap();
    let rows = evidence_rows(&pool).await;
    // proposals are not protections; removals older than the window drop out; newest first
    assert_eq!(rows.iter().map(|r| r.state.as_str()).collect::<Vec<_>>(), vec![store::VERIFIED, store::RECORDED_ONLY]);
    assert_eq!(rows[1].device, "PC <b>1</b>");
    let extras = report::AcnExtras { plan_text: String::new(), findings: Vec::new(), shield: rows };
    for lang in report::LANGS {
        let built = report::build("Omnia", lang, &crate::compliance::frameworks::ACN, &[], Some(&extras));
        let text = serde_json::to_string(&built).unwrap().to_lowercase();
        assert!(text.contains("cve-2017-0144"), "{lang}");
        for claim in ["is protected", "protetto", "geschützt", "est protégé", "está protegido"] {
            assert!(!text.contains(claim), "{lang}: {claim}");
        }
    }
    let en = serde_json::to_string(&report::build("Omnia", "en", &crate::compliance::frameworks::ACN, &[], Some(&extras))).unwrap();
    assert!(en.contains("Temporary protections"));
    // a verified protection whose rule was only recorded still says the traffic is not blocked
    assert_eq!(en.matches("recorded only, traffic not blocked").count(), 2);
    assert!(en.contains("verified on"));
    let empty = report::AcnExtras { plan_text: String::new(), findings: Vec::new(), shield: Vec::new() };
    let en = serde_json::to_string(&report::build("Omnia", "en", &crate::compliance::frameworks::ACN, &[], Some(&empty))).unwrap();
    assert!(en.contains("No temporary protection recorded"));
}

#[tokio::test]
async fn no_table_yet_means_an_empty_pack_section() {
    let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
    assert!(evidence_rows(&pool).await.is_empty());
}
