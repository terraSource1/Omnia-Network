// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! SSH hosts against a small local test list: Debian packages matched with their upstream
//! version and flagged, every NVD vendor name of a program read, OSV for Rocky unchanged and not
//! flagged, security updates counted apart, results of removed hosts dropped.

use super::*;
use sqlx::sqlite::SqlitePoolOptions;

async fn pool() -> SqlitePool {
    let pool = SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
    store::ensure_tables(&pool).await.unwrap();
    db::ensure_schema(&pool).await.unwrap();
    let list = [
        ("CVE-2099-0001", "nvd", "a", "openbsd", "openssh", "9.3p2"),
        ("CVE-2099-0002", "nvd", "a", "nginx", "nginx", "1.20.0"),
        ("CVE-2099-0003", "nvd", "a", "f5", "nginx", "1.25.0"),
        ("CVE-2099-0004", "osv", "p", "Rocky Linux:9", "openssl-libs", "1:3.0.7-28.el9"),
    ];
    for (cve, source, part, vendor, product, end_excl) in list {
        sqlx::query("INSERT INTO vuln_cves (id, severity, cvss, source) VALUES (?, 'HIGH', 7.5, ?)").bind(cve).bind(source).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO vuln_affected (cve_id, source, part, vendor, product, end_excl) VALUES (?, ?, ?, ?, ?, ?)")
            .bind(cve)
            .bind(source)
            .bind(part)
            .bind(vendor)
            .bind(product)
            .bind(end_excl)
            .execute(&pool)
            .await
            .unwrap();
    }
    pool
}

async fn host(pool: &SqlitePool, name: &str, os: (&str, &str), packages: &[(&str, &str, &str)], updates: usize) -> i64 {
    let id = sqlx::query("INSERT INTO ssh_hosts (name, address, port, username, created_at, created_by) VALUES (?, ?, 22, 'omnia', 't', 'admin')")
        .bind(name)
        .bind(format!("{name}.example.test"))
        .execute(pool)
        .await
        .unwrap()
        .last_insert_rowid();
    sqlx::query("INSERT INTO host_inventory_meta (source_kind, source_id, hostname, os_id, os_version, collected_at) VALUES ('ssh', ?, ?, ?, ?, 't')")
        .bind(id)
        .bind(name)
        .bind(os.0)
        .bind(os.1)
        .execute(pool)
        .await
        .unwrap();
    for (package, version, kind) in packages {
        sqlx::query("INSERT INTO host_packages (source_kind, source_id, name, version, kind) VALUES ('ssh', ?, ?, ?, ?)")
            .bind(id)
            .bind(package)
            .bind(version)
            .bind(kind)
            .execute(pool)
            .await
            .unwrap();
    }
    for n in 0..updates {
        sqlx::query("INSERT INTO host_security_updates (source_kind, source_id, package, origin) VALUES ('ssh', ?, ?, 'Debian-Security:12/stable-security')")
            .bind(id)
            .bind(format!("pkg{n}"))
            .execute(pool)
            .await
            .unwrap();
    }
    id
}

async fn findings(pool: &SqlitePool, id: i64) -> Vec<(String, String, bool)> {
    sqlx::query_as("SELECT cve_id, version, distro_may_have_patched FROM vuln_findings WHERE asset_kind = 'ssh' AND asset_id = ? ORDER BY cve_id")
        .bind(id)
        .fetch_all(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn debian_packages_are_flagged_and_rocky_keeps_osv() {
    let pool = pool().await;
    let caps = Caps::new(false);
    let debian = host(
        &pool,
        "web1",
        ("debian", "12"),
        &[("openssh-server", "1:9.2p1-2+deb12u3", "dpkg"), ("nginx", "1.22.1-9", "dpkg"), ("libxml2", "2.9.14+dfsg-1.3~deb12u1", "dpkg")],
        2,
    )
    .await;
    let rocky = host(&pool, "db1", ("rocky", "9.4"), &[("openssl-libs", "1:3.0.7-27.el9", "rpm"), ("bash", "5.1.8-9.el9", "rpm")], 0).await;
    let never = sqlx::query("INSERT INTO ssh_hosts (name, address, port, username, created_at, created_by) VALUES ('new', '10.0.0.9', 22, 'omnia', 't', 'admin')")
        .execute(&pool)
        .await
        .unwrap()
        .last_insert_rowid();

    assert_eq!(check_ssh_hosts(&pool, &caps).await.unwrap(), 2, "a host never collected is not checked");
    assert_eq!(
        findings(&pool, debian).await,
        vec![("CVE-2099-0001".into(), "9.2p1".into(), true), ("CVE-2099-0003".into(), "1.22.1".into(), true)],
        "upstream versions, both nginx vendor names read, 1.22.1 is past the old nginx range"
    );
    assert_eq!(findings(&pool, rocky).await, vec![("CVE-2099-0004".into(), "1:3.0.7-27.el9".into(), false)]);
    let asset: (String, i64, i64, i64, i64) =
        sqlx::query_as("SELECT name, items, identified, findings, security_updates FROM vuln_assets WHERE asset_kind = 'ssh' AND asset_id = ?")
            .bind(debian)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(asset, ("web1".into(), 3, 2, 2, 2), "security updates are counted apart from the findings");
    let reason: String = sqlx::query_scalar("SELECT reason FROM vuln_unidentified WHERE asset_kind = 'ssh' AND asset_id = ? AND item = 'libxml2'")
        .bind(debian)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(reason, identify::NO_SOURCE);
    let none: Option<i64> = sqlx::query_scalar("SELECT 1 FROM vuln_assets WHERE asset_kind = 'ssh' AND asset_id = ?").bind(never).fetch_optional(&pool).await.unwrap();
    assert!(none.is_none());

    // a removed host leaves no results behind, at the next check or at once
    sqlx::query("DELETE FROM ssh_hosts WHERE id = ?").bind(rocky).execute(&pool).await.unwrap();
    check_ssh_hosts(&pool, &caps).await.unwrap();
    assert!(findings(&pool, rocky).await.is_empty());
    forget_ssh_host(&pool, debian).await.unwrap();
    assert!(findings(&pool, debian).await.is_empty());
}

#[tokio::test]
async fn agents_get_the_same_flag_and_their_security_updates() {
    let pool = pool().await;
    sqlx::query("INSERT INTO endpoint_software_hosts (agent_id, hostname, os_id, os_version, received_at) VALUES (7, 'srv7', 'ubuntu', '22.04', 0)")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO endpoint_software (agent_id, name, version, kind) VALUES (7, 'openssh-server', '1:8.9p1-3ubuntu0.10', 'dpkg')").execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO host_security_updates (source_kind, source_id, package) VALUES ('agent', 7, 'openssl')").execute(&pool).await.unwrap();
    matcher::check_agent(&pool, &Caps::new(false), 7).await.unwrap();
    let row: (String, bool) = sqlx::query_as("SELECT cve_id, distro_may_have_patched FROM vuln_findings WHERE asset_kind = 'agent' AND asset_id = 7").fetch_one(&pool).await.unwrap();
    assert_eq!(row, ("CVE-2099-0001".into(), true));
    let count: i64 = sqlx::query_scalar("SELECT security_updates FROM vuln_assets WHERE asset_kind = 'agent' AND asset_id = 7").fetch_one(&pool).await.unwrap();
    assert_eq!(count, 1);
    sqlx::query("DELETE FROM host_security_updates").execute(&pool).await.unwrap();
    refresh_security_updates(&pool, "agent", 7).await.unwrap();
    let count: i64 = sqlx::query_scalar("SELECT security_updates FROM vuln_assets WHERE asset_kind = 'agent' AND asset_id = 7").fetch_one(&pool).await.unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
async fn old_tables_gain_the_columns() {
    let pool = SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
    sqlx::query("CREATE TABLE vuln_findings (asset_kind TEXT NOT NULL, asset_id INTEGER NOT NULL, cve_id TEXT NOT NULL, product TEXT NOT NULL, version TEXT NOT NULL, severity TEXT NOT NULL, cvss REAL, kev INTEGER NOT NULL DEFAULT 0, fixed TEXT NOT NULL DEFAULT '', source TEXT NOT NULL, aliases TEXT NOT NULL DEFAULT '', found_at REAL NOT NULL)")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO vuln_findings (asset_kind, asset_id, cve_id, product, version, severity, source, found_at) VALUES ('agent', 1, 'CVE-1', 'p', '1', 'LOW', 'nvd', 0)")
        .execute(&pool)
        .await
        .unwrap();
    store::ensure_tables(&pool).await.unwrap();
    store::ensure_tables(&pool).await.unwrap();
    let flag: bool = sqlx::query_scalar("SELECT distro_may_have_patched FROM vuln_findings").fetch_one(&pool).await.unwrap();
    assert!(!flag, "an old finding is not flagged");
    let updates: Option<i64> = sqlx::query_scalar("SELECT security_updates FROM vuln_assets").fetch_optional(&pool).await.unwrap();
    assert!(updates.is_none());
}
