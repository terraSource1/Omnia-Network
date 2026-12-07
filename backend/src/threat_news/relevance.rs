// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! "Riguarda i miei dispositivi": which news items touch the inventory, and which devices.
//!
//! No second matcher: the version-precise work is the session-8 vulnerability matcher's
//! (`crate::vuln`), whose results per PC and SNMP device are in `vuln_findings` (KEV flag
//! included). An item matches a device when
//! - `cve`: a CVE the item cites is a finding of the device (directly, or as an alias of the
//!   distribution advisory that fixes it), so the device runs an affected version;
//! - `product`: a product the item names (CPE or `vendor:product`) is a name the matcher's own
//!   `vuln::identify` reads from the device's software list or firmware. This says the product
//!   is installed, not that the installed version is affected.
//!
//! The matches are computed for every item and device at once and stored in
//! `threat_news_matches`; they are computed again when the items or the matcher's results
//! changed (`ensure_fresh`, compared through a signature row). Reads narrow them to the scope by
//! the device's IP address (`Scope::by_ip`): a PC or SNMP device whose address is not an
//! inventory device of the user's site is not shown to a Local user (fail closed). A biomedical
//! product (session 19b, kind `biomed`) is narrowed by its device's address when it is a networked
//! one; one without an address (a manual inventory item) is in every scope (`scoped`).

use crate::scope::{Filter, Scope};
use crate::vuln::identify;
use sqlx::{QueryBuilder, Sqlite, SqlitePool};
use std::collections::{HashMap, HashSet};

pub const VIA_CVE: &str = "cve";
pub const VIA_PRODUCT: &str = "product";
/// Stored matches at most (all items, all devices); Lite keeps fewer.
const MAX_MATCHES: usize = 50_000;
const MAX_MATCHES_LITE: usize = 20_000;
/// Devices listed for one item at most.
pub const MAX_DEVICES_PER_ITEM: i64 = 500;
/// Findings read per query while looking at advisory aliases.
const ALIAS_BATCH: i64 = 5_000;
/// Ids per `IN (...)` query, well under SQLite's bound-parameter limit.
const IN_CHUNK: usize = 500;
const MAX_TEXT_CHARS: usize = 128;

/// One item-device match.
#[derive(Debug, Clone, PartialEq)]
pub struct Match {
    pub item_id: i64,
    pub asset_kind: String,
    pub asset_id: i64,
    pub name: String,
    pub via: &'static str,
    /// The CVE id or the `vendor:product` the item named.
    pub matched: String,
    /// The finding that matched (CVE or distribution advisory), empty for a product match.
    pub finding: String,
    pub product: String,
    pub version: String,
    pub severity: String,
    pub kev: bool,
    pub fixed: String,
}

pub async fn ensure_tables(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    crate::vuln::store::ensure_tables(pool).await?;
    crate::endpoint_agents::ensure_tables(pool).await?;
    crate::snmp::store::ensure_tables(pool).await?;
    super::ensure_tables(pool).await?;
    for sql in [
        "CREATE TABLE IF NOT EXISTS threat_news_matches (item_id INTEGER NOT NULL, asset_kind TEXT NOT NULL, asset_id INTEGER NOT NULL, \
         name TEXT NOT NULL DEFAULT '', via TEXT NOT NULL, matched TEXT NOT NULL, finding TEXT NOT NULL DEFAULT '', product TEXT NOT NULL DEFAULT '', \
         version TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT '', kev INTEGER NOT NULL DEFAULT 0, fixed TEXT NOT NULL DEFAULT '', \
         PRIMARY KEY (item_id, asset_kind, asset_id, matched))",
        "CREATE INDEX IF NOT EXISTS idx_threat_news_matches_asset ON threat_news_matches (asset_kind, asset_id)",
        "CREATE TABLE IF NOT EXISTS threat_news_match_state (id INTEGER PRIMARY KEY CHECK (id = 1), signature TEXT NOT NULL, \
         computed_at REAL NOT NULL, matches INTEGER NOT NULL DEFAULT 0, truncated INTEGER NOT NULL DEFAULT 0)",
        // the CVE pass looks findings up by id (the matcher itself reads them by asset)
        "CREATE INDEX IF NOT EXISTS idx_vuln_findings_cve ON vuln_findings (cve_id)",
    ] {
        sqlx::query(sql).execute(pool).await?;
    }
    Ok(())
}

fn capped(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(MAX_TEXT_CHARS).collect()
}

/// A CVE id in its canonical form (`CVE-2024-12345`), None when the text is not one.
pub fn cve_key(raw: &str) -> Option<String> {
    let t = raw.trim().to_ascii_uppercase();
    let rest = t.strip_prefix("CVE-")?;
    let (year, number) = rest.split_once('-')?;
    let digits = |s: &str, min: usize, max: usize| (min..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
    (digits(year, 4, 4) && digits(number, 4, 7)).then_some(t)
}

/// The (vendor, product) of a product the item names, in the lists' spelling: CPE 2.3
/// (`cpe:2.3:a:vendor:product:...`), CPE 2.2 (`cpe:/a:vendor:product`) or `vendor:product`.
pub fn product_key(raw: &str) -> Option<(String, String)> {
    let t = raw.trim().to_ascii_lowercase();
    if t.is_empty() || t.len() > 256 {
        return None;
    }
    let (vendor, product) = if let Some(rest) = t.strip_prefix("cpe:2.3:").or_else(|| t.strip_prefix("cpe:/")) {
        let mut parts = rest.split(':');
        let _part = parts.next()?;
        (parts.next()?.to_string(), parts.next()?.to_string())
    } else {
        let (v, p) = t.split_once(':')?;
        (v.to_string(), p.to_string())
    };
    let clean = |s: &str| s.trim().replace('\\', "").split_whitespace().collect::<Vec<_>>().join("_");
    let (vendor, product) = (clean(&vendor), clean(&product));
    let wildcard = |s: &str| s.is_empty() || s == "*" || s == "-";
    (!wildcard(&vendor) && !wildcard(&product)).then_some((vendor, product))
}

/// Builds `SELECT ... WHERE column IN (?, ...)` for one chunk.
fn in_query<'a>(head: &str, ids: &'a [String]) -> QueryBuilder<'a, Sqlite> {
    let mut q = QueryBuilder::<Sqlite>::new(head);
    q.push(" IN (");
    let mut list = q.separated(", ");
    for id in ids {
        list.push_bind(id);
    }
    q.push(")");
    q
}

type FindingRow = (String, i64, String, String, String, String, bool, String);

/// Matches through the matcher's findings: the cited CVE is the finding or one of its aliases.
async fn cve_matches(pool: &SqlitePool, cited: &HashMap<String, Vec<i64>>, out: &mut Vec<Match>) -> Result<(), sqlx::Error> {
    if cited.is_empty() {
        return Ok(());
    }
    let names: HashMap<(String, i64), String> = sqlx::query_as::<_, (String, i64, String)>("SELECT asset_kind, asset_id, name FROM vuln_assets")
        .fetch_all(pool)
        .await?
        .into_iter()
        .map(|(k, id, name)| ((k, id), name))
        .collect();
    let mut push = |row: &FindingRow, cve: &str| {
        let (kind, asset_id, finding, product, version, severity, kev, fixed) = row;
        for item_id in cited.get(cve).into_iter().flatten() {
            out.push(Match {
                item_id: *item_id,
                asset_kind: kind.clone(),
                asset_id: *asset_id,
                name: names.get(&(kind.clone(), *asset_id)).cloned().unwrap_or_default(),
                via: VIA_CVE,
                matched: cve.to_string(),
                finding: finding.clone(),
                product: product.clone(),
                version: version.clone(),
                severity: severity.clone(),
                kev: *kev,
                fixed: fixed.clone(),
            });
        }
    };
    let keys: Vec<String> = cited.keys().cloned().collect();
    const COLUMNS: &str = "SELECT asset_kind, asset_id, cve_id, product, version, severity, kev, fixed FROM vuln_findings WHERE cve_id";
    for chunk in keys.chunks(IN_CHUNK) {
        let rows: Vec<FindingRow> = in_query(COLUMNS, chunk).build_query_as().fetch_all(pool).await?;
        for row in &rows {
            push(row, &row.2.to_ascii_uppercase());
        }
    }
    // distribution advisories (OSV) name the CVEs they fix as aliases: read them in batches
    let mut after = 0i64;
    loop {
        let rows: Vec<(i64, String, i64, String, String, String, String, bool, String, String)> = sqlx::query_as(
            "SELECT rowid, asset_kind, asset_id, cve_id, product, version, severity, kev, fixed, aliases FROM vuln_findings \
             WHERE rowid > ? AND aliases != '' ORDER BY rowid LIMIT ?",
        )
        .bind(after)
        .bind(ALIAS_BATCH)
        .fetch_all(pool)
        .await?;
        let Some(last) = rows.last() else { break };
        after = last.0;
        for (_, kind, asset_id, finding, product, version, severity, kev, fixed, aliases) in &rows {
            let row = (kind.clone(), *asset_id, finding.clone(), product.clone(), version.clone(), severity.clone(), *kev, fixed.clone());
            for alias in aliases.split(',').filter_map(cve_key) {
                if alias != finding.to_ascii_uppercase() {
                    push(&row, &alias);
                }
            }
        }
        if (rows.len() as i64) < ALIAS_BATCH {
            break;
        }
    }
    Ok(())
}

/// Matches through the names `vuln::identify` reads from software lists and firmware.
async fn product_matches(pool: &SqlitePool, wanted: &HashMap<(String, String), Vec<i64>>, out: &mut Vec<Match>) -> Result<(), sqlx::Error> {
    if wanted.is_empty() {
        return Ok(());
    }
    let mut add = |kind: &str, asset_id: i64, name: &str, c: &identify::Candidate| {
        if c.part == "p" {
            return;
        }
        for pair in &c.pairs {
            for item_id in wanted.get(pair).into_iter().flatten() {
                out.push(Match {
                    item_id: *item_id,
                    asset_kind: kind.to_string(),
                    asset_id,
                    name: capped(name),
                    via: VIA_PRODUCT,
                    matched: format!("{}:{}", pair.0, pair.1),
                    finding: String::new(),
                    product: format!("{} {}", pair.0, pair.1),
                    version: c.version.clone(),
                    severity: String::new(),
                    kev: false,
                    fixed: String::new(),
                });
            }
        }
    };
    let hosts: Vec<(i64, String, String, String)> =
        sqlx::query_as("SELECT agent_id, hostname, os_id, os_version FROM endpoint_software_hosts ORDER BY agent_id").fetch_all(pool).await?;
    for (agent_id, hostname, os_id, os_version) in hosts {
        // one PC at a time: its list is capped on ingest (vuln::Caps::software_per_agent)
        let rows: Vec<(String, String, String, String)> =
            sqlx::query_as("SELECT name, version, publisher, kind FROM endpoint_software WHERE agent_id = ?").bind(agent_id).fetch_all(pool).await?;
        for (name, version, publisher, kind) in rows {
            if let Ok(c) = identify::software(&name, &version, &publisher, &kind, &os_id, &os_version) {
                add(crate::vuln::matcher::AGENT, agent_id, &hostname, &c);
            }
        }
    }
    let devices: Vec<(i64, String, String, String)> =
        sqlx::query_as("SELECT id, name, sys_descr, sys_object_id FROM snmp_devices WHERE enabled = 1 ORDER BY id").fetch_all(pool).await?;
    for (id, name, descr, object_id) in devices {
        if let Ok(c) = identify::firmware(&descr, &object_id) {
            add(crate::vuln::matcher::SNMP, id, &name, &c);
        }
    }
    Ok(())
}

/// The CVEs and products the stored items name: CVE -> item ids (agent A's `threat_news_cves`),
/// (vendor, product) -> item ids. Bounded by the news table's retention cap.
pub async fn cited(pool: &SqlitePool) -> Result<(HashMap<String, Vec<i64>>, HashMap<(String, String), Vec<i64>>), sqlx::Error> {
    let mut cves: HashMap<String, Vec<i64>> = HashMap::new();
    let rows: Vec<(i64, String)> = sqlx::query_as("SELECT item_id, cve FROM threat_news_cves").fetch_all(pool).await?;
    for (item_id, cve) in rows {
        if let Some(key) = cve_key(&cve) {
            cves.entry(key).or_default().push(item_id);
        }
    }
    let mut products: HashMap<(String, String), Vec<i64>> = HashMap::new();
    let rows: Vec<(i64, String)> = sqlx::query_as("SELECT id, products FROM threat_news_items WHERE products != ''").fetch_all(pool).await?;
    for (item_id, list) in rows {
        for key in list.lines().filter_map(product_key) {
            let ids = products.entry(key).or_default();
            if !ids.contains(&item_id) {
                ids.push(item_id);
            }
        }
    }
    for ids in cves.values_mut() {
        ids.sort_unstable();
        ids.dedup();
    }
    Ok((cves, products))
}

/// Every match of the cited CVEs and products with the inventory, deduplicated and capped.
/// Returns (matches, truncated).
pub async fn compute(
    pool: &SqlitePool,
    cves: &HashMap<String, Vec<i64>>,
    products: &HashMap<(String, String), Vec<i64>>,
    cap: usize,
) -> Result<(Vec<Match>, bool), sqlx::Error> {
    let mut out = Vec::new();
    cve_matches(pool, cves, &mut out).await?;
    product_matches(pool, products, &mut out).await?;
    // newest items first, so a cap drops the oldest; the version-precise match first
    out.sort_by(|a, b| b.item_id.cmp(&a.item_id).then((a.via != VIA_CVE).cmp(&(b.via != VIA_CVE))).then(b.kev.cmp(&a.kev)));
    let mut seen = HashSet::new();
    out.retain(|m| seen.insert((m.item_id, m.asset_kind.clone(), m.asset_id, m.matched.clone())));
    let truncated = out.len() > cap;
    out.truncate(cap);
    Ok((out, truncated))
}

/// What the matches depend on: the items and the matcher's results.
async fn signature(pool: &SqlitePool) -> Result<String, sqlx::Error> {
    let items: (i64, i64) = sqlx::query_as("SELECT COALESCE(MAX(id), 0), COUNT(*) FROM threat_news_items").fetch_one(pool).await?;
    let assets: (f64, i64) = sqlx::query_as("SELECT COALESCE(MAX(checked_at), 0.0), COUNT(*) FROM vuln_assets").fetch_one(pool).await?;
    let software: (f64, i64) = sqlx::query_as("SELECT COALESCE(MAX(received_at), 0.0), COUNT(*) FROM endpoint_software_hosts").fetch_one(pool).await?;
    let snmp: (i64, i64) = sqlx::query_as("SELECT COALESCE(MAX(id), 0), COUNT(*) FROM snmp_devices WHERE enabled = 1").fetch_one(pool).await?;
    Ok(format!("{}:{}|{}:{}|{}:{}|{}:{}", items.0, items.1, assets.0, assets.1, software.0, software.1, snmp.0, snmp.1))
}

/// One computation at a time; a request that finds one running waits for it.
static COMPUTING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Computes the matches again and stores them. Returns how many were stored.
pub async fn refresh(pool: &SqlitePool, lite: bool) -> Result<usize, sqlx::Error> {
    let _guard = COMPUTING.lock().await;
    refresh_locked(pool, lite).await
}

async fn refresh_locked(pool: &SqlitePool, lite: bool) -> Result<usize, sqlx::Error> {
    ensure_tables(pool).await?;
    let sig = signature(pool).await?;
    let (cves, products) = cited(pool).await?;
    let (matches, truncated) = compute(pool, &cves, &products, if lite { MAX_MATCHES_LITE } else { MAX_MATCHES }).await?;
    drop((cves, products));
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM threat_news_matches").execute(&mut *tx).await?;
    for m in &matches {
        sqlx::query(
            "INSERT OR IGNORE INTO threat_news_matches (item_id, asset_kind, asset_id, name, via, matched, finding, product, version, severity, kev, fixed) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(m.item_id)
        .bind(&m.asset_kind)
        .bind(m.asset_id)
        .bind(capped(&m.name))
        .bind(m.via)
        .bind(capped(&m.matched))
        .bind(capped(&m.finding))
        .bind(capped(&m.product))
        .bind(capped(&m.version))
        .bind(capped(&m.severity))
        .bind(m.kev)
        .bind(capped(&m.fixed))
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query("INSERT OR REPLACE INTO threat_news_match_state (id, signature, computed_at, matches, truncated) VALUES (1, ?, ?, ?, ?)")
        .bind(&sig)
        .bind(crate::util_time::now_secs())
        .bind(matches.len() as i64)
        .bind(truncated)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(matches.len())
}

/// Computes the matches when the items or the matcher's results changed since the last time.
pub async fn ensure_fresh(pool: &SqlitePool, lite: bool) -> Result<(), sqlx::Error> {
    ensure_tables(pool).await?;
    // waits for a computation already running, then finds its signature current
    let _guard = COMPUTING.lock().await;
    let stored: Option<String> = sqlx::query_scalar("SELECT signature FROM threat_news_match_state WHERE id = 1").fetch_optional(pool).await?;
    if stored.as_deref() != Some(signature(pool).await?.as_str()) {
        refresh_locked(pool, lite).await?;
    }
    Ok(())
}

/// When the stored matches were computed, how many and whether the cap cut them.
pub async fn state(pool: &SqlitePool) -> Result<Option<(f64, i64, bool)>, sqlx::Error> {
    sqlx::query_as("SELECT computed_at, matches, truncated FROM threat_news_match_state WHERE id = 1").fetch_optional(pool).await
}

/// The joins that give a match its device address, and the scope condition on it.
const DEVICE_JOINS: &str = "LEFT JOIN endpoint_agents ea ON m.asset_kind = 'agent' AND ea.id = m.asset_id \
     LEFT JOIN snmp_devices sd ON m.asset_kind = 'snmp' AND sd.id = m.asset_id";
const DEVICE_IP: &str = "(CASE m.asset_kind WHEN 'agent' THEN COALESCE(ea.last_ip, '') ELSE COALESCE(sd.ip, '') END)";
/// The same once biomedical products exist (session 19b): a networked product has its device's
/// address, a manual product none.
const BIOMED_JOINS: &str = "LEFT JOIN endpoint_agents ea ON m.asset_kind = 'agent' AND ea.id = m.asset_id \
     LEFT JOIN snmp_devices sd ON m.asset_kind = 'snmp' AND sd.id = m.asset_id \
     LEFT JOIN biomed_assets ba ON m.asset_kind = 'biomed' AND ba.id = m.asset_id LEFT JOIN Asset_Hardware bh ON bh.ID = ba.hardware_id";
const BIOMED_IP: &str =
    "(CASE m.asset_kind WHEN 'agent' THEN COALESCE(ea.last_ip, '') WHEN 'biomed' THEN COALESCE(bh.IP_Address, '') ELSE COALESCE(sd.ip, '') END)";

/// The joins and address expression for this database.
async fn device_sql(pool: &SqlitePool) -> Result<(&'static str, &'static str, bool), sqlx::Error> {
    Ok(if crate::biomed::db::schema_present(pool).await? { (BIOMED_JOINS, BIOMED_IP, true) } else { (DEVICE_JOINS, DEVICE_IP, false) })
}

/// Narrows matches to the scope by the device address. A biomedical product without an address
/// (a manual inventory item, or a device without an IP) concerns every user of the hospital: it is
/// in every scope. Every other kind keeps the address rule (no address: not in a Local scope).
fn scoped(scope: &Scope, ip: &str, biomed: bool) -> Filter {
    let by_ip = scope.by_ip(ip);
    if !biomed || by_ip.sql.is_empty() {
        return by_ip;
    }
    Filter { sql: format!(" AND ((m.asset_kind = 'biomed' AND {ip} = '') OR {})", &by_ip.sql[" AND ".len()..]), binds: by_ip.binds }
}

/// One relevant item: how many devices of the scope it touches and how.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Relevant {
    pub item_id: i64,
    pub devices: i64,
    pub by_cve: bool,
    pub by_product: bool,
    /// A matched finding is already exploited (KEV).
    pub kev: bool,
}

/// The items touching a device of the scope, newest first, one page; plus the total.
pub async fn relevant(pool: &SqlitePool, scope: &Scope, limit: i64, offset: i64) -> Result<(Vec<Relevant>, i64), sqlx::Error> {
    let (joins, ip, biomed) = device_sql(pool).await?;
    let filter = scoped(scope, ip, biomed);
    let total_sql = format!("SELECT COUNT(DISTINCT m.item_id) FROM threat_news_matches m {joins} WHERE 1=1{}", filter.sql);
    let total: i64 = sqlx::Row::try_get(&filter.bind(sqlx::query(&total_sql)).fetch_one(pool).await?, 0)?;
    let sql = format!(
        "SELECT m.item_id, COUNT(DISTINCT m.asset_kind || ':' || m.asset_id), MAX(m.via = 'cve'), MAX(m.via = 'product'), MAX(m.kev) \
         FROM threat_news_matches m {joins} WHERE 1=1{} GROUP BY m.item_id ORDER BY m.item_id DESC LIMIT ? OFFSET ?",
        filter.sql
    );
    let mut query = sqlx::query_as::<_, (i64, i64, bool, bool, bool)>(&sql);
    for value in &filter.binds {
        query = query.bind(value);
    }
    let rows = query.bind(limit).bind(offset).fetch_all(pool).await?;
    let list = rows.into_iter().map(|(item_id, devices, by_cve, by_product, kev)| Relevant { item_id, devices, by_cve, by_product, kev }).collect();
    Ok((list, total))
}

/// The ids among `ids` that touch any device (no scope: for the alert summary, which goes to
/// the administrators' channels).
pub async fn touching(pool: &SqlitePool, lite: bool, ids: &[i64]) -> Result<HashSet<i64>, sqlx::Error> {
    ensure_fresh(pool, lite).await?;
    let mut out = HashSet::new();
    for chunk in ids.chunks(IN_CHUNK) {
        let mut q = QueryBuilder::<Sqlite>::new("SELECT DISTINCT item_id FROM threat_news_matches WHERE item_id IN (");
        let mut list = q.separated(", ");
        for id in chunk {
            list.push_bind(id);
        }
        q.push(")");
        out.extend(q.build_query_scalar::<i64>().fetch_all(pool).await?);
    }
    Ok(out)
}

/// The devices of the scope one item touches (at most `MAX_DEVICES_PER_ITEM` rows).
pub async fn devices(pool: &SqlitePool, scope: &Scope, item_id: i64) -> Result<Vec<serde_json::Value>, sqlx::Error> {
    let (joins, ip, biomed) = device_sql(pool).await?;
    let filter = scoped(scope, ip, biomed);
    let sql = format!(
        "SELECT m.asset_kind, m.asset_id, m.name, {ip}, m.via, m.matched, m.finding, m.product, m.version, m.severity, m.kev, m.fixed \
         FROM threat_news_matches m {joins} WHERE m.item_id = ?{} \
         ORDER BY m.kev DESC, m.via = 'cve' DESC, m.name, m.asset_kind, m.asset_id, m.matched LIMIT ?",
        filter.sql
    );
    type Row = (String, i64, String, String, String, String, String, String, String, String, bool, String);
    let mut query = sqlx::query_as::<_, Row>(&sql).bind(item_id);
    for value in &filter.binds {
        query = query.bind(value);
    }
    let rows = query.bind(MAX_DEVICES_PER_ITEM).fetch_all(pool).await?;
    Ok(rows
        .into_iter()
        .map(|(kind, id, name, ip, via, matched, finding, product, version, severity, kev, fixed)| {
            serde_json::json!({ "kind": kind, "id": id, "name": name, "ip": ip, "via": via, "matched": matched, "finding": finding,
                                "product": product, "version": version, "severity": severity, "kev": kev, "fixed": fixed })
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cve_ids_are_checked_and_upper_cased() {
        assert_eq!(cve_key(" cve-2024-3400 ").as_deref(), Some("CVE-2024-3400"));
        assert_eq!(cve_key("CVE-2021-4428888").as_deref(), Some("CVE-2021-4428888"));
        for bad in ["CVE-24-1234", "CVE-2024-12", "GHSA-xxxx", "CVE-2024-1234'; DROP", ""] {
            assert_eq!(cve_key(bad), None, "{bad}");
        }
    }

    #[test]
    fn products_are_read_from_cpe_and_vendor_pairs() {
        assert_eq!(product_key("cpe:2.3:a:mozilla:firefox:118.0:*:*:*:*:*:*:*"), Some(("mozilla".into(), "firefox".into())));
        assert_eq!(product_key("cpe:/o:cisco:ios:15.2"), Some(("cisco".into(), "ios".into())));
        assert_eq!(product_key("Palo Alto Networks:PAN-OS"), Some(("palo_alto_networks".into(), "pan-os".into())));
        assert_eq!(product_key("cpe:2.3:a:notepad-plus-plus:notepad\\+\\+:*"), Some(("notepad-plus-plus".into(), "notepad++".into())));
        for bad in ["firefox", "cpe:2.3:a:*:*", "", ":x", "cpe:2.3:a"] {
            assert_eq!(product_key(bad), None, "{bad}");
        }
    }
}
