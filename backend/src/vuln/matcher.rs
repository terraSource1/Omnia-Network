// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Matches the software of each PC (agents) and the firmware of each SNMP device against the
//! local lists, and stores per asset: the findings (CVE, severity, KEV flag, fixed version), the
//! counts, and the items that could not be identified with their reason. Results are sorted with
//! the vulnerabilities already exploited (KEV) first, then by severity and score.

use super::identify::{self, Candidate};
use super::Caps;
use crate::util_time::now_secs;
use sqlx::{QueryBuilder, Sqlite, SqlitePool};
use std::collections::{BTreeMap, HashMap, HashSet};

pub const AGENT: &str = "agent";
pub const SNMP: &str = "snmp";
/// A Linux server read over SSH (`ssh_hosts.id`, session 19f, `super::host_check`).
pub const SSH: &str = "ssh";
/// Affected rows read for one product at most.
const MAX_ROWS_PER_PRODUCT: i64 = 20_000;
const MAX_ITEM_CHARS: usize = 128;

#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub cve_id: String,
    pub product: String,
    pub version: String,
    pub severity: String,
    pub cvss: Option<f64>,
    pub kev: bool,
    pub fixed: String,
    pub source: String,
    pub aliases: String,
    /// A Debian / Ubuntu package matched with its upstream version: the distribution may already
    /// have fixed it (session 19f, `identify_dpkg`).
    pub distro_may_have_patched: bool,
}

/// One item of an asset to check: what it displays and its parsed form (or why it has none).
pub struct Item {
    pub label: String,
    pub version: String,
    pub candidate: Result<Candidate, &'static str>,
}

pub fn severity_rank(s: &str) -> u8 {
    match s {
        "CRITICAL" => 4,
        "HIGH" => 3,
        "MEDIUM" => 2,
        "LOW" => 1,
        _ => 0,
    }
}

async fn pair_listed(pool: &SqlitePool, part: &str, vendor: &str, product: &str) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM vuln_affected WHERE product = ? AND vendor = ? AND part = ? LIMIT 1")
        .bind(product)
        .bind(vendor)
        .bind(part)
        .fetch_optional(pool)
        .await?;
    Ok(found.is_some())
}

/// The (vendor, product) pair of `c` present in the lists, if any.
pub async fn known_pair(pool: &SqlitePool, c: &Candidate) -> Result<Option<(String, String)>, sqlx::Error> {
    for (vendor, product) in &c.pairs {
        if pair_listed(pool, c.part, vendor, product).await? {
            return Ok(Some((vendor.clone(), product.clone())));
        }
    }
    Ok(None)
}

/// Every (vendor, product) pair of `c` present in the lists (a program NVD moved to a new vendor
/// name has CVEs under both).
async fn known_pairs(pool: &SqlitePool, c: &Candidate) -> Result<Vec<(String, String)>, sqlx::Error> {
    let mut out = Vec::new();
    for (vendor, product) in &c.pairs {
        if pair_listed(pool, c.part, vendor, product).await? {
            out.push((vendor.clone(), product.clone()));
        }
    }
    Ok(out)
}

/// An affected row with its CVE's severity, score and aliases (LEFT JOIN: NULL when the CVE row is gone).
type AffectedRow = (String, String, String, String, String, String, String, Option<String>, Option<f64>, Option<String>);

/// Ids per `IN (...)` query, well under SQLite's bound-parameter limit.
const IN_CHUNK: usize = 500;

/// The ids of `ids` that are in the KEV list.
async fn kev_ids(pool: &SqlitePool, ids: &[String]) -> Result<HashSet<String>, sqlx::Error> {
    let mut out = HashSet::new();
    for chunk in ids.chunks(IN_CHUNK) {
        let mut q = QueryBuilder::<Sqlite>::new("SELECT cve_id FROM vuln_kev WHERE cve_id IN (");
        let mut list = q.separated(", ");
        for id in chunk {
            list.push_bind(id);
        }
        q.push(")");
        out.extend(q.build_query_scalar::<String>().fetch_all(pool).await?);
    }
    Ok(out)
}

/// Severity and score of the CVE rows among `ids`.
async fn cve_meta(pool: &SqlitePool, ids: &[String]) -> Result<HashMap<String, (String, Option<f64>)>, sqlx::Error> {
    let mut out = HashMap::new();
    for chunk in ids.chunks(IN_CHUNK) {
        let mut q = QueryBuilder::<Sqlite>::new("SELECT id, severity, cvss FROM vuln_cves WHERE id IN (");
        let mut list = q.separated(", ");
        for id in chunk {
            list.push_bind(id);
        }
        q.push(")");
        let rows: Vec<(String, String, Option<f64>)> = q.build_query_as().fetch_all(pool).await?;
        out.extend(rows.into_iter().map(|(id, s, score)| (id, (s, score))));
    }
    Ok(out)
}

struct Hit {
    source: String,
    fixed: String,
    severity: String,
    cvss: Option<f64>,
    aliases: String,
}

/// The findings for one identified product: one query for the ranges and their CVE rows, one
/// for the KEV flags and one for the alias severities (no query per CVE).
async fn findings_for(pool: &SqlitePool, c: &Candidate, vendor: &str, product: &str) -> Result<Vec<Finding>, sqlx::Error> {
    let rows: Vec<AffectedRow> = sqlx::query_as(
        "SELECT a.cve_id, a.source, a.exact, a.start_incl, a.start_excl, a.end_incl, a.end_excl, c.severity, c.cvss, c.aliases \
         FROM vuln_affected a LEFT JOIN vuln_cves c ON c.id = a.cve_id WHERE a.product = ? AND a.vendor = ? AND a.part = ? LIMIT ?",
    )
    .bind(product)
    .bind(vendor)
    .bind(c.part)
    .bind(MAX_ROWS_PER_PRODUCT)
    .fetch_all(pool)
    .await?;
    let mut hits: BTreeMap<String, Hit> = BTreeMap::new();
    for (cve, source, exact, start_incl, start_excl, end_incl, end_excl, severity, cvss, aliases) in rows {
        let range = super::version::Range { exact, start_incl, start_excl, end_incl, end_excl };
        if !range.contains(c.scheme, &c.version) {
            continue;
        }
        let hit = hits.entry(cve).or_insert_with(|| Hit {
            source,
            fixed: String::new(),
            severity: severity.unwrap_or_else(|| "UNKNOWN".into()),
            cvss,
            aliases: aliases.unwrap_or_default(),
        });
        if hit.fixed.is_empty() {
            hit.fixed = range.end_excl;
        }
    }
    let alias_ids = |h: &Hit| h.aliases.split(',').filter(|a| !a.is_empty()).map(str::to_string).collect::<Vec<_>>();
    let mut all_ids: Vec<String> = hits.keys().cloned().collect();
    let mut unknown_aliases: Vec<String> = Vec::new();
    for h in hits.values() {
        let aliases = alias_ids(h);
        if h.severity == "UNKNOWN" {
            unknown_aliases.extend(aliases.iter().cloned());
        }
        all_ids.extend(aliases);
    }
    all_ids.sort();
    all_ids.dedup();
    unknown_aliases.sort();
    unknown_aliases.dedup();
    let kev = kev_ids(pool, &all_ids).await?;
    let alias_meta = cve_meta(pool, &unknown_aliases).await?;
    let mut out = Vec::with_capacity(hits.len());
    for (cve, h) in hits {
        let aliases = alias_ids(&h);
        let is_kev = kev.contains(&cve) || aliases.iter().any(|a| kev.contains(a));
        let (mut severity, mut cvss) = (h.severity, h.cvss);
        // an OSV advisory without a severity takes the worst of the CVEs it fixes
        if severity == "UNKNOWN" {
            for (s, score) in aliases.iter().filter_map(|a| alias_meta.get(a)) {
                if severity_rank(s) > severity_rank(&severity) {
                    severity = s.clone();
                    cvss = *score;
                }
            }
        }
        out.push(Finding {
            cve_id: cve,
            product: format!("{vendor} {product}"),
            version: c.version.clone(),
            severity,
            cvss,
            kev: is_kev,
            fixed: h.fixed,
            source: h.source,
            aliases: h.aliases,
            distro_may_have_patched: false,
        });
    }
    Ok(out)
}

pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        b.kev
            .cmp(&a.kev)
            .then(severity_rank(&b.severity).cmp(&severity_rank(&a.severity)))
            .then(b.cvss.unwrap_or(-1.0).total_cmp(&a.cvss.unwrap_or(-1.0)))
            .then(a.cve_id.cmp(&b.cve_id))
    });
}

fn capped(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(MAX_ITEM_CHARS).collect()
}

/// Checks every item of one asset and replaces its stored results. `list_truncated`: the asset
/// sent more items than were kept (shown as truncated, like a findings list over its cap).
pub async fn check_asset(pool: &SqlitePool, caps: &Caps, kind: &str, asset_id: i64, name: &str, items: Vec<Item>, list_truncated: bool) -> Result<(), sqlx::Error> {
    let items = items.into_iter().map(|item| (item, false)).collect();
    check_flagged_asset(pool, caps, kind, asset_id, name, items, list_truncated).await
}

/// `check_asset` where an item may be flagged `distro_may_have_patched` (a Debian / Ubuntu
/// package matched with its upstream version): its findings carry the flag, and every listed
/// (vendor, product) pair of it is read.
pub async fn check_flagged_asset(
    pool: &SqlitePool,
    caps: &Caps,
    kind: &str,
    asset_id: i64,
    name: &str,
    items: Vec<(Item, bool)>,
    list_truncated: bool,
) -> Result<(), sqlx::Error> {
    let mut findings = Vec::new();
    let mut unidentified: Vec<(String, String, &'static str)> = Vec::new();
    let mut identified = 0i64;
    let total = items.len() as i64;
    for (item, flagged) in items {
        let reason = match &item.candidate {
            Err(reason) => Some(*reason),
            Ok(c) => {
                let pairs = if flagged { known_pairs(pool, c).await? } else { known_pair(pool, c).await?.into_iter().collect() };
                if pairs.is_empty() {
                    Some(identify::UNKNOWN_PRODUCT)
                } else {
                    identified += 1;
                    for (vendor, product) in pairs {
                        let found = findings_for(pool, c, &vendor, &product).await?;
                        findings.extend(found.into_iter().map(|f| Finding { distro_may_have_patched: flagged, ..f }));
                    }
                    None
                }
            }
        };
        if let Some(reason) = reason {
            if unidentified.len() < caps.unidentified_per_asset {
                unidentified.push((capped(&item.label), capped(&item.version), reason));
            }
        }
    }
    sort_findings(&mut findings);
    findings.dedup_by(|a, b| a.cve_id == b.cve_id && a.product == b.product);
    let truncated = list_truncated || findings.len() > caps.findings_per_asset;
    findings.truncate(caps.findings_per_asset);
    let kev = findings.iter().filter(|f| f.kev).count() as i64;
    let critical = findings.iter().filter(|f| f.severity == "CRITICAL").count() as i64;
    let now = now_secs();
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM vuln_findings WHERE asset_kind = ? AND asset_id = ?").bind(kind).bind(asset_id).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM vuln_unidentified WHERE asset_kind = ? AND asset_id = ?").bind(kind).bind(asset_id).execute(&mut *tx).await?;
    for f in &findings {
        sqlx::query(
            "INSERT INTO vuln_findings (asset_kind, asset_id, cve_id, product, version, severity, cvss, kev, fixed, source, aliases, found_at, \
             distro_may_have_patched) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(kind)
        .bind(asset_id)
        .bind(&f.cve_id)
        .bind(&f.product)
        .bind(&f.version)
        .bind(&f.severity)
        .bind(f.cvss)
        .bind(f.kev)
        .bind(&f.fixed)
        .bind(&f.source)
        .bind(&f.aliases)
        .bind(now)
        .bind(f.distro_may_have_patched)
        .execute(&mut *tx)
        .await?;
    }
    for (item, version, reason) in &unidentified {
        sqlx::query("INSERT INTO vuln_unidentified (asset_kind, asset_id, item, version, reason) VALUES (?, ?, ?, ?, ?)")
            .bind(kind)
            .bind(asset_id)
            .bind(item)
            .bind(version)
            .bind(*reason)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query(
        "INSERT OR REPLACE INTO vuln_assets (asset_kind, asset_id, name, items, identified, not_identified, findings, kev, critical, truncated, checked_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(kind)
    .bind(asset_id)
    .bind(capped(name))
    .bind(total)
    .bind(identified)
    .bind(total - identified)
    .bind(findings.len() as i64)
    .bind(kev)
    .bind(critical)
    .bind(truncated)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

/// Items of one asset whose manufacturer Omnia knows by name but whose product the lists do not
/// hold (many medical, industrial and logistics vendors have no NVD entry) are identified with no
/// known vulnerability: their "not identified" rows go and the asset's counts follow. `labels`:
/// the item labels as given to `check_asset`.
pub async fn mark_recognised(pool: &SqlitePool, kind: &str, asset_id: i64, labels: &[String]) -> Result<(), sqlx::Error> {
    if labels.is_empty() {
        return Ok(());
    }
    for label in labels {
        sqlx::query("DELETE FROM vuln_unidentified WHERE asset_kind = ? AND asset_id = ? AND item = ? AND reason = ?")
            .bind(kind)
            .bind(asset_id)
            .bind(capped(label))
            .bind(identify::UNKNOWN_PRODUCT)
            .execute(pool)
            .await?;
    }
    sqlx::query(
        "UPDATE vuln_assets SET not_identified = (SELECT COUNT(*) FROM vuln_unidentified u WHERE u.asset_kind = vuln_assets.asset_kind \
         AND u.asset_id = vuln_assets.asset_id), identified = items - (SELECT COUNT(*) FROM vuln_unidentified u \
         WHERE u.asset_kind = vuln_assets.asset_kind AND u.asset_id = vuln_assets.asset_id) WHERE asset_kind = ? AND asset_id = ?",
    )
    .bind(kind)
    .bind(asset_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// The hardware items of one PC from its last inventory (session 15): CPU, and BIOS with the
/// board. The BIOS is looked up under the system model when the PC reports one (vendors list
/// their BIOS updates by laptop / desktop model), else under the board.
async fn hardware_items(pool: &SqlitePool, agent_id: i64) -> Result<Vec<Item>, sqlx::Error> {
    let present: Option<i64> = sqlx::query_scalar("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'endpoint_inventory'").fetch_optional(pool).await?;
    if present.is_none() {
        return Ok(Vec::new());
    }
    let raw: Option<String> = sqlx::query_scalar("SELECT data_json FROM endpoint_inventory WHERE agent_id = ?").bind(agent_id).fetch_optional(pool).await?;
    let Some(hw) = raw.and_then(|r| serde_json::from_str::<serde_json::Value>(&r).ok()).map(|v| v["hardware"].clone()) else { return Ok(Vec::new()) };
    let text = |key: &str| hw[key].as_str().unwrap_or("").to_string();
    let (bios_version, board_vendor, board_model) = (text("bios_version"), text("board_vendor"), text("board_model"));
    let (system_vendor, system_model) = (text("manufacturer"), text("model"));
    let sent_firmware = !(bios_version.is_empty() && board_vendor.is_empty() && board_model.is_empty());
    let (vendor, model) = if sent_firmware && !system_vendor.is_empty() && !system_model.is_empty() { (system_vendor, system_model) } else { (board_vendor, board_model) };
    let items = super::identify_hardware::candidates(&text("cpu_model"), &text("bios_vendor"), &bios_version, &vendor, &model)
        .into_iter()
        .map(|(label, candidate)| {
            let version = if label.starts_with(super::identify_hardware::BIOS_LABEL) { bios_version.clone() } else { String::new() };
            Item { label, version, candidate }
        })
        .collect();
    Ok(items)
}

/// The finding products ("vendor product") the hardware items of one PC can produce, so the UI
/// lists CPU / BIOS findings apart from the software.
pub async fn hardware_products(pool: &SqlitePool, agent_id: i64) -> Result<HashSet<String>, sqlx::Error> {
    Ok(hardware_items(pool, agent_id)
        .await?
        .into_iter()
        .filter_map(|item| item.candidate.ok())
        .flat_map(|c| c.pairs.into_iter().map(|(vendor, product)| format!("{vendor} {product}")))
        .collect())
}

/// Whether a "not identified" item is a hardware item (CPU, BIOS).
pub fn is_hardware_label(item: &str) -> bool {
    item.starts_with(super::identify_hardware::CPU_LABEL) || item.starts_with(super::identify_hardware::BIOS_LABEL)
}

/// The items without the Windows Store packages a desktop install of the same product supersedes:
/// a `store` item whose product is also an `app`/`user` item with a version at least as new (Edge's
/// Store stub stays at an old version while the desktop Edge updates itself, 4f M1). Its findings
/// would be about a version that does not run.
pub fn without_superseded_store_items(items: Vec<(String, Item)>) -> Vec<(String, Item)> {
    let superseded = |c: &Candidate| {
        items.iter().any(|(kind, other)| {
            matches!(kind.as_str(), "app" | "user")
                && other.candidate.as_ref().is_ok_and(|d| {
                    d.part == c.part && d.pairs.iter().any(|p| c.pairs.contains(p)) && super::version::compare(c.scheme, &d.version, &c.version).is_ge()
                })
        })
    };
    let drop: Vec<bool> = items.iter().map(|(kind, item)| kind == "store" && item.candidate.as_ref().is_ok_and(superseded)).collect();
    items.into_iter().zip(drop).filter(|(_, d)| !d).map(|(i, _)| i).collect()
}

/// Re-checks one PC from the software it last sent and the hardware of its last inventory.
pub async fn check_agent(pool: &SqlitePool, caps: &Caps, agent_id: i64) -> Result<(), sqlx::Error> {
    let host: Option<(String, String, String, bool)> =
        sqlx::query_as("SELECT hostname, os_id, os_version, truncated FROM endpoint_software_hosts WHERE agent_id = ?").bind(agent_id).fetch_optional(pool).await?;
    let Some((hostname, os_id, os_version, list_truncated)) = host else { return Ok(()) };
    let rows: Vec<(String, String, String, String)> =
        sqlx::query_as("SELECT name, version, publisher, kind FROM endpoint_software WHERE agent_id = ?").bind(agent_id).fetch_all(pool).await?;
    let listed: Vec<(String, Item)> = rows
        .into_iter()
        .map(|(name, version, publisher, kind)| {
            let item = Item { candidate: identify::software(&name, &version, &publisher, &kind, &os_id, &os_version), label: name, version };
            (kind, item)
        })
        .collect();
    let mut items: Vec<(Item, bool)> = without_superseded_store_items(listed).into_iter().map(|(kind, item)| (item, kind == "dpkg")).collect();
    items.extend(hardware_items(pool, agent_id).await?.into_iter().map(|item| (item, false)));
    check_flagged_asset(pool, caps, AGENT, agent_id, &hostname, items, list_truncated).await?;
    // session 19f: the security updates the agent reported (`host_security_updates`, part B)
    super::host_check::set_security_updates(pool, crate::host_inventory::AGENT, agent_id).await
}

/// Re-checks every enabled SNMP device from its last sysDescr/sysObjectID.
pub async fn check_snmp_devices(pool: &SqlitePool, caps: &Caps) -> Result<usize, sqlx::Error> {
    crate::snmp::store::ensure_tables(pool).await?;
    let devices: Vec<(i64, String, String, String)> =
        sqlx::query_as("SELECT id, name, sys_descr, sys_object_id FROM snmp_devices WHERE enabled = 1 ORDER BY id").fetch_all(pool).await?;
    let n = devices.len();
    for (id, name, descr, object_id) in devices {
        let label = descr.lines().next().unwrap_or("").to_string();
        let item = Item { candidate: identify::firmware(&descr, &object_id), label, version: String::new() };
        check_asset(pool, caps, SNMP, id, &name, vec![item], false).await?;
    }
    // devices removed from SNMP monitoring leave no results behind
    for table in ["vuln_findings", "vuln_unidentified", "vuln_assets"] {
        sqlx::query(&format!("DELETE FROM {table} WHERE asset_kind = 'snmp' AND asset_id NOT IN (SELECT id FROM snmp_devices WHERE enabled = 1)")).execute(pool).await?;
    }
    Ok(n)
}

/// Re-checks every recognised IoT device (`iot_devices`, asset kind `iot`, asset id = rowid) from
/// its vendor, model and firmware. PCs are left to their agents. A finding without a version
/// (`version` empty) came from the hardware only: it is "probable", not "confirmed". A device of a
/// vendor Omnia knows by name whose model the lists do not hold is identified with no finding
/// (session 19e: logistics and office vendors often have no NVD entry).
pub async fn check_iot_devices(pool: &SqlitePool, caps: &Caps) -> Result<usize, sqlx::Error> {
    if !crate::iot::db::schema_present(pool).await? {
        return Ok(0);
    }
    super::store::ensure_tables(pool).await?;
    let kind = crate::iot::VULN_ASSET_KIND;
    let devices: Vec<(i64, String, String, String, String)> =
        sqlx::query_as("SELECT rowid, ip, vendor, model, firmware FROM iot_devices WHERE vendor != '' AND category != 'computer' ORDER BY rowid")
            .fetch_all(pool)
            .await?;
    let n = devices.len();
    for (id, ip, vendor, model, firmware) in devices {
        let name = crate::iot::policy::label(&vendor, &model, &ip);
        let label = format!("{vendor} {model}").trim().to_string();
        let candidate = super::identify_device::candidate(&vendor, &model, &firmware);
        let by_name = match &candidate {
            Ok(c) => super::identify_device::is_known_vendor(&vendor) && known_pair(pool, c).await?.is_none(),
            Err(_) => false,
        };
        let item = Item { candidate, label: label.clone(), version: firmware };
        check_asset(pool, caps, kind, id, &name, vec![item], false).await?;
        if by_name {
            mark_recognised(pool, kind, id, &[label]).await?;
        }
    }
    // devices no longer recognised leave no results behind
    for table in ["vuln_findings", "vuln_unidentified", "vuln_assets"] {
        sqlx::query(&format!(
            "DELETE FROM {table} WHERE asset_kind = ? AND asset_id NOT IN \
             (SELECT rowid FROM iot_devices WHERE vendor != '' AND category != 'computer')"
        ))
        .bind(kind)
        .execute(pool)
        .await?;
    }
    Ok(n)
}

/// Re-checks every asset (after the lists changed).
pub async fn check_all(pool: &SqlitePool, caps: &Caps) -> Result<(), sqlx::Error> {
    let agents: Vec<i64> = sqlx::query_scalar("SELECT agent_id FROM endpoint_software_hosts ORDER BY agent_id").fetch_all(pool).await?;
    for agent in agents {
        check_agent(pool, caps, agent).await?;
    }
    check_snmp_devices(pool, caps).await?;
    check_iot_devices(pool, caps).await?;
    super::host_check::check_ssh_hosts(pool, caps).await?;
    Ok(())
}
