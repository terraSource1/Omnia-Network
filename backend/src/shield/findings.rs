// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The open findings the Shield looks at, narrowed to the caller's scope by the device address
//! (`Scope::by_ip`, as the threat centre does): a PC (`agent`) by its last address, an SNMP
//! device by its configured one. A device whose address is not an inventory device of the
//! user's site is not shown to a Local user (fail closed).

use crate::scope::Scope;
use crate::threat_news::relevance::cve_key;
use sqlx::SqlitePool;
use std::collections::HashMap;

/// Finding rows read at most (highest KEV/CVSS first); Lite reads fewer.
const MAX_ROWS: i64 = 20_000;
const MAX_ROWS_LITE: i64 = 8_000;

const JOINS: &str = "LEFT JOIN endpoint_agents ea ON t.asset_kind = 'agent' AND ea.id = t.asset_id \
     LEFT JOIN snmp_devices sd ON t.asset_kind = 'snmp' AND sd.id = t.asset_id";
const DEVICE_IP: &str = "(CASE t.asset_kind WHEN 'agent' THEN COALESCE(ea.last_ip, '') ELSE COALESCE(sd.ip, '') END)";

#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub asset_kind: String,
    pub asset_id: i64,
    pub ip: Option<String>,
    pub cve: String,
    pub product: String,
    pub kev: bool,
    pub cvss: Option<f64>,
}

type Key = (String, i64, String);

fn merge(map: &mut HashMap<Key, Finding>, f: Finding) {
    let key = (f.asset_kind.clone(), f.asset_id, f.cve.clone());
    match map.get_mut(&key) {
        Some(old) => {
            old.kev |= f.kev;
            old.cvss = match (old.cvss, f.cvss) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
        }
        None => {
            map.insert(key, f);
        }
    }
}

fn query_rows<'a>(sql: &'a str, filter: &'a crate::scope::Filter, limit: i64) -> sqlx::query::QueryAs<'a, sqlx::Sqlite, Row, sqlx::sqlite::SqliteArguments<'a>> {
    let mut query = sqlx::query_as::<_, Row>(sql);
    for value in &filter.binds {
        query = query.bind(value);
    }
    query.bind(limit)
}

/// (kind, id, ip, id of the finding or matched CVE, finding id, product, kev, cvss)
type Row = (String, i64, String, String, String, String, bool, Option<f64>);

/// One row per device and CVE (KEV if any source says so, the highest CVSS).
pub async fn open(pool: &SqlitePool, scope: &Scope, lite: bool) -> Result<Vec<Finding>, sqlx::Error> {
    // the threat centre's matches, computed again only when items or findings changed
    crate::threat_news::relevance::ensure_fresh(pool, lite).await?;
    let limit = if lite { MAX_ROWS_LITE } else { MAX_ROWS };
    let filter = scope.by_ip(DEVICE_IP);
    let direct = format!(
        "SELECT t.asset_kind, t.asset_id, {DEVICE_IP}, t.cve_id, t.cve_id, t.product, t.kev, t.cvss FROM vuln_findings t {JOINS} \
         WHERE 1=1{} ORDER BY t.kev DESC, COALESCE(t.cvss, 0) DESC LIMIT ?",
        filter.sql
    );
    let rows = query_rows(&direct, &filter, limit).fetch_all(pool).await?;
    // CVSS of a distribution advisory, for the CVE the threat centre found behind it
    let mut advisory_cvss: HashMap<Key, Option<f64>> = HashMap::new();
    let mut map: HashMap<Key, Finding> = HashMap::new();
    for (kind, id, ip, cve, _, product, kev, cvss) in rows {
        let Some(canonical) = cve_key(&cve) else {
            advisory_cvss.insert((kind, id, cve), cvss);
            continue;
        };
        merge(&mut map, Finding { asset_kind: kind, asset_id: id, ip: Some(ip).filter(|i| !i.is_empty()), cve: canonical, product, kev, cvss });
    }
    let matched = format!(
        "SELECT t.asset_kind, t.asset_id, {DEVICE_IP}, t.matched, t.finding, t.product, t.kev, NULL FROM threat_news_matches t {JOINS} \
         WHERE t.via = 'cve'{} ORDER BY t.kev DESC LIMIT ?",
        filter.sql
    );
    for (kind, id, ip, cve, finding, product, kev, _) in query_rows(&matched, &filter, limit).fetch_all(pool).await? {
        let Some(canonical) = cve_key(&cve) else { continue };
        let cvss = advisory_cvss.get(&(kind.clone(), id, finding)).copied().flatten();
        merge(&mut map, Finding { asset_kind: kind, asset_id: id, ip: Some(ip).filter(|i| !i.is_empty()), cve: canonical, product, kev, cvss });
    }
    Ok(map.into_values().collect())
}
