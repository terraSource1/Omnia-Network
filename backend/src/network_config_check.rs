// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia Autopilot `network_config_change`: fixed checks over the registered assets, the latest
//! LAN scan and the department rules that find network configuration problems. The activity only
//! suggests (its maximum level is `suggest`): every finding becomes a `proposed` entry with the
//! action `review_network_config` and there is no handler. Omnia never changes the network here.
//!
//! Each check is a pure function over rows. Only values Omnia parsed itself reach an entry: IPv4
//! addresses (`Ipv4Addr`), MACs in `AA:BB:CC:DD:EE:FF` form, CIDRs and integer ids. Asset names,
//! hostnames and vendors are never read.
//!
//! Runs after every LAN scan (`device_triage::after_scan`), once a day at `network_check_hour`
//! (server local time, 0-23, default 6, `JOB`) and when an administrator switches the activity on.
//! `GET /api/automations/network-check` -> `{"hour": n}`; `PUT` with `{"hour": n}` saves it, like
//! `nightly-scan`.

use crate::automation::{self, AutomationLevel};
use crate::automation_log::{self, NewEntry};
use crate::context::AppContext;
use crate::device_assignment::{valid_mac, Cidr};
use crate::digest_schedule::{DigestJob, RunFuture};
use axum::body::Bytes;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::LazyLock;

pub const ACTIVITY: &str = "network_config_change";
pub const ACTION: &str = "review_network_config";
const ACTOR: &str = "omnia";
const REJECT_COOLDOWN_DAYS: i64 = 30;
/// Lists in an entry's details hold at most this many items (`count` is the full number).
const MAX_LIST_ITEMS: usize = 20;
/// `subnet_nearly_full` looks only at scanned subnets with a prefix in this range.
const FULL_MIN_PREFIX: u8 = 22;
const FULL_MAX_PREFIX: u8 = 30;
/// Share of usable addresses (in percent) that makes a subnet nearly full.
const FULL_PERCENT: usize = 90;
/// `asset_outside_rules` groups the assets by this prefix.
const GROUP_PREFIX: u8 = 24;

pub const DUPLICATE_IP: &str = "duplicate_ip";
pub const DUPLICATE_MAC: &str = "duplicate_mac";
pub const IP_CONFLICT_SEEN: &str = "ip_conflict_seen";
pub const SUBNET_NEARLY_FULL: &str = "subnet_nearly_full";
pub const ASSET_OUTSIDE_RULES: &str = "asset_outside_rules";

/// Runs happen one at a time, so two of them cannot both find no open entry and write one each.
static RUN_LOCK: LazyLock<tokio::sync::Mutex<()>> = LazyLock::new(|| tokio::sync::Mutex::new(()));

pub const HOUR_KEY: &str = "network_check_hour";
pub const DEFAULT_HOUR: u32 = 6;
const MAX_HOUR: u32 = 23;

/// The daily run at `network_check_hour` (server local time).
pub static JOB: DigestJob = DigestJob { name: "network_check", weekday_setting: None, hour_setting: (HOUR_KEY, DEFAULT_HOUR), run: run_job };

pub async fn get_settings(State(ctx): State<AppContext>) -> Response {
    Json(json!({ "hour": crate::digest_schedule::int_setting(&ctx, HOUR_KEY, DEFAULT_HOUR, 0, MAX_HOUR).await })).into_response()
}

pub async fn put_settings(State(ctx): State<AppContext>, body: Bytes) -> Response {
    crate::nightly_scan::put_hour(&ctx, HOUR_KEY, &body).await
}

fn run_job(ctx: AppContext) -> RunFuture {
    Box::pin(async move { run(&ctx).await.map(|written| written.map(|n| n as i64)).map_err(|e| e.to_string()) })
}

/// A registered asset as the checks see it: only its id and the addresses that parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    pub id: i64,
    pub ip: Option<Ipv4Addr>,
    pub mac: Option<String>,
}

impl Asset {
    pub fn from_row(id: i64, ip: Option<&str>, mac: Option<&str>) -> Self {
        Self { id, ip: ip.and_then(|ip| ip.trim().parse().ok()), mac: mac.and_then(valid_mac) }
    }
}

/// The latest LAN scan: the subnet it covered, every IP that answered and the IP → MAC pairs
/// whose MAC is known.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scan {
    pub subnet: Option<Cidr>,
    pub answered: Vec<Ipv4Addr>,
    pub seen: Vec<(Ipv4Addr, String)>,
}

impl Scan {
    /// From a `lan_scan_history` row. Devices without a valid IP are dropped; a pending or
    /// malformed MAC only drops the pair, the IP still answered.
    pub fn from_row(subnet: &str, devices_json: &str) -> Self {
        let devices: Vec<Value> = serde_json::from_str(devices_json).unwrap_or_default();
        let mut scan = Scan { subnet: Cidr::parse(subnet), ..Scan::default() };
        for device in &devices {
            let ip = device["ip_address"].as_str().or(device["ip"].as_str()).and_then(|ip| ip.trim().parse::<Ipv4Addr>().ok());
            let Some(ip) = ip else { continue };
            scan.answered.push(ip);
            if let Some(mac) = device["mac_address"].as_str().or(device["mac"].as_str()).and_then(valid_mac) {
                scan.seen.push((ip, mac));
            }
        }
        scan.answered.sort();
        scan.answered.dedup();
        scan
    }
}

/// One problem found by a check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub check: &'static str,
    /// A validated IP, MAC or CIDR: the entry's target is `<check>:<subject>`.
    pub subject: String,
    pub count: usize,
    pub ips: Vec<String>,
    pub macs: Vec<String>,
    pub cidr: Option<String>,
    pub asset_ids: Vec<i64>,
}

impl Finding {
    pub fn target(&self) -> String {
        format!("{}:{}", self.check, self.subject)
    }

    pub fn details(&self) -> Value {
        let cut = |items: &[String]| items.iter().take(MAX_LIST_ITEMS).cloned().collect::<Vec<_>>();
        json!({
            "check": self.check,
            "count": self.count,
            "ips": cut(&self.ips),
            "macs": cut(&self.macs),
            "cidr": self.cidr,
            "asset_ids": self.asset_ids.iter().take(MAX_LIST_ITEMS).collect::<Vec<_>>(),
        })
    }
}

fn sorted_unique<T: Ord + Clone>(items: impl IntoIterator<Item = T>) -> Vec<T> {
    let mut items: Vec<T> = items.into_iter().collect();
    items.sort();
    items.dedup();
    items
}

/// `duplicate_ip`: two or more assets registered with the same IP.
pub fn duplicate_ips(assets: &[Asset]) -> Vec<Finding> {
    let mut by_ip: BTreeMap<Ipv4Addr, Vec<&Asset>> = BTreeMap::new();
    for asset in assets {
        if let Some(ip) = asset.ip {
            by_ip.entry(ip).or_default().push(asset);
        }
    }
    by_ip
        .into_iter()
        .filter(|(_, group)| group.len() > 1)
        .map(|(ip, group)| Finding {
            check: DUPLICATE_IP,
            subject: ip.to_string(),
            count: group.len(),
            ips: vec![ip.to_string()],
            macs: sorted_unique(group.iter().filter_map(|a| a.mac.clone())),
            cidr: None,
            asset_ids: sorted_unique(group.iter().map(|a| a.id)),
        })
        .collect()
}

/// `duplicate_mac`: the same MAC (after normalising) registered on two or more assets.
pub fn duplicate_macs(assets: &[Asset]) -> Vec<Finding> {
    let mut by_mac: BTreeMap<&str, Vec<&Asset>> = BTreeMap::new();
    for asset in assets {
        if let Some(mac) = &asset.mac {
            by_mac.entry(mac).or_default().push(asset);
        }
    }
    by_mac
        .into_iter()
        .filter(|(_, group)| group.len() > 1)
        .map(|(mac, group)| Finding {
            check: DUPLICATE_MAC,
            subject: mac.to_string(),
            count: group.len(),
            ips: sorted_unique(group.iter().filter_map(|a| a.ip)).iter().map(Ipv4Addr::to_string).collect(),
            macs: vec![mac.to_string()],
            cidr: None,
            asset_ids: sorted_unique(group.iter().map(|a| a.id)),
        })
        .collect()
}

/// `ip_conflict_seen`: the scan saw an IP answer with a MAC that none of the assets registered on
/// that IP has. `macs` lists the MAC seen first, then the registered ones; `count` is the number
/// of assets registered on the IP.
pub fn ip_conflicts(assets: &[Asset], scan: &Scan) -> Vec<Finding> {
    let mut found = BTreeMap::new();
    for (ip, seen_mac) in &scan.seen {
        let registered: Vec<&Asset> = assets.iter().filter(|a| a.ip == Some(*ip) && a.mac.is_some()).collect();
        if registered.is_empty() || registered.iter().any(|a| a.mac.as_deref() == Some(seen_mac.as_str())) {
            continue;
        }
        let mut macs = vec![seen_mac.clone()];
        macs.extend(sorted_unique(registered.iter().filter_map(|a| a.mac.clone())));
        found.entry(*ip).or_insert(Finding {
            check: IP_CONFLICT_SEEN,
            subject: ip.to_string(),
            count: registered.len(),
            ips: vec![ip.to_string()],
            macs,
            cidr: None,
            asset_ids: sorted_unique(registered.iter().map(|a| a.id)),
        });
    }
    found.into_values().collect()
}

/// Usable host addresses of a /22–/30 subnet (network and broadcast excluded).
fn usable_hosts(prefix: u8) -> usize {
    (1usize << (32 - u32::from(prefix))) - 2
}

/// `subnet_nearly_full`: at least 90 % of the usable addresses of the scanned subnet answered.
/// `count` is the number of addresses that answered; the usable total follows from the prefix.
pub fn subnet_nearly_full(scan: &Scan) -> Option<Finding> {
    let subnet = scan.subnet.filter(|s| (FULL_MIN_PREFIX..=FULL_MAX_PREFIX).contains(&s.prefix()))?;
    let answered: Vec<Ipv4Addr> = scan.answered.iter().copied().filter(|ip| subnet.contains(*ip)).collect();
    if answered.len() * 100 < usable_hosts(subnet.prefix()) * FULL_PERCENT {
        return None;
    }
    Some(Finding {
        check: SUBNET_NEARLY_FULL,
        subject: subnet.to_string(),
        count: answered.len(),
        ips: Vec::new(),
        macs: Vec::new(),
        cidr: Some(subnet.to_string()),
        asset_ids: Vec::new(),
    })
}

/// `asset_outside_rules`: department rules exist but some assets' IPs match none of them. One
/// finding per /24 holding such assets.
pub fn outside_rules(assets: &[Asset], rules: &[Cidr]) -> Vec<Finding> {
    if rules.is_empty() {
        return Vec::new();
    }
    let mut by_group: BTreeMap<String, Vec<&Asset>> = BTreeMap::new();
    for asset in assets {
        let Some(ip) = asset.ip else { continue };
        if rules.iter().any(|rule| rule.contains(ip)) {
            continue;
        }
        if let Some(group) = Cidr::parse(&format!("{ip}/{GROUP_PREFIX}")) {
            by_group.entry(group.to_string()).or_default().push(asset);
        }
    }
    by_group
        .into_iter()
        .map(|(cidr, group)| Finding {
            check: ASSET_OUTSIDE_RULES,
            subject: cidr.clone(),
            count: group.len(),
            ips: sorted_unique(group.iter().filter_map(|a| a.ip)).iter().map(Ipv4Addr::to_string).collect(),
            macs: sorted_unique(group.iter().filter_map(|a| a.mac.clone())),
            cidr: Some(cidr),
            asset_ids: sorted_unique(group.iter().map(|a| a.id)),
        })
        .collect()
}

/// Every check, in a fixed order. Without a scan the scan checks are skipped.
pub fn findings(assets: &[Asset], scan: Option<&Scan>, rules: &[Cidr]) -> Vec<Finding> {
    let mut all = duplicate_ips(assets);
    all.extend(duplicate_macs(assets));
    if let Some(scan) = scan {
        all.extend(ip_conflicts(assets, scan));
        all.extend(subnet_nearly_full(scan));
    }
    all.extend(outside_rules(assets, rules));
    all
}

async fn load_assets(ctx: &AppContext) -> Result<Vec<Asset>, sqlx::Error> {
    let rows: Vec<(i64, Option<String>, Option<String>)> = sqlx::query_as("SELECT ID, IP_Address, MAC_Address FROM Asset_Hardware ORDER BY ID;").fetch_all(&ctx.pool).await?;
    Ok(rows.into_iter().map(|(id, ip, mac)| Asset::from_row(id, ip.as_deref(), mac.as_deref())).collect())
}

/// The latest recorded LAN scan; none (or no history table) skips the scan checks.
async fn load_scan(ctx: &AppContext) -> Option<Scan> {
    let row: Option<(String, String)> = sqlx::query_as("SELECT subnet, devices_json FROM lan_scan_history ORDER BY id DESC LIMIT 1;")
        .fetch_optional(&ctx.pool)
        .await
        .map_err(|e| tracing::debug!("network check: no scan history: {e}"))
        .ok()
        .flatten();
    row.map(|(subnet, devices)| Scan::from_row(&subnet, &devices))
}

/// The department rules' subnets; the table appears only once a rule was added.
async fn load_rules(ctx: &AppContext) -> Vec<Cidr> {
    let rows: Vec<(String,)> = sqlx::query_as("SELECT cidr FROM device_assignment_rules;").fetch_all(&ctx.pool).await.unwrap_or_default();
    rows.iter().filter_map(|(cidr,)| Cidr::parse(cidr)).collect()
}

/// Runs every check and writes a `proposed` entry per new finding. `Ok(None)` when the activity
/// is off, else the number of entries written. A finding with an open entry, or rejected within
/// 30 days, is not written again; entries of problems that went away stay as they are.
pub async fn run(ctx: &AppContext) -> Result<Option<usize>, sqlx::Error> {
    if automation::level(ctx, ACTIVITY).await == AutomationLevel::Off {
        return Ok(None);
    }
    let _guard = RUN_LOCK.lock().await;
    let assets = load_assets(ctx).await?;
    let scan = load_scan(ctx).await;
    let rules = load_rules(ctx).await;
    let mut written = 0;
    for finding in findings(&assets, scan.as_ref(), &rules) {
        let target = finding.target();
        if automation_log::has_open(ctx, ACTIVITY, ACTION, &target).await
            || automation_log::recently_rejected(ctx, ACTIVITY, ACTION, &target, REJECT_COOLDOWN_DAYS).await
        {
            continue;
        }
        let entry = NewEntry {
            activity: ACTIVITY.into(),
            action: ACTION.into(),
            target,
            // the catalogue caps this activity at `suggest`: there is no other path
            level: AutomationLevel::Suggest.as_str().into(),
            status: "proposed".into(),
            reason: finding.check.into(),
            actor: ACTOR.into(),
            details: finding.details(),
            undo: None,
        };
        automation_log::record(ctx, entry).await?;
        written += 1;
    }
    Ok(Some(written))
}

/// `run` for the callers that only log a failure (after a scan, on switching the activity on).
pub async fn check(ctx: &AppContext) {
    if let Err(e) = run(ctx).await {
        tracing::warn!("network configuration check failed: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC_A: &str = "AA:BB:CC:00:00:01";
    const MAC_B: &str = "AA:BB:CC:00:00:02";
    const MAC_C: &str = "AA:BB:CC:00:00:03";

    fn asset(id: i64, ip: &str, mac: &str) -> Asset {
        Asset::from_row(id, Some(ip), Some(mac))
    }

    fn scan(subnet: &str, devices: &[(&str, &str)]) -> Scan {
        let devices: Vec<Value> = devices.iter().map(|(ip, mac)| json!({ "ip_address": ip, "mac_address": mac, "hostname": "<b>x</b>" })).collect();
        Scan::from_row(subnet, &Value::from(devices).to_string())
    }

    fn cidrs(list: &[&str]) -> Vec<Cidr> {
        list.iter().map(|c| Cidr::parse(c).unwrap()).collect()
    }

    #[test]
    fn rows_keep_only_values_that_parse() {
        assert_eq!(Asset::from_row(1, Some(" 10.0.0.1 "), Some("aa:bb:cc:00:00:01")), asset(1, "10.0.0.1", MAC_A));
        let bad = Asset::from_row(2, Some("10.0.0.300"), Some("N/D (Pending ARP)"));
        assert_eq!((bad.ip, bad.mac), (None, None));
        assert_eq!(Asset::from_row(3, None, None).ip, None);
        let s = scan("10.0.0.0/24", &[("10.0.0.5", "N/D (Pending ARP)"), ("10.0.0.6", "aa:bb:cc:00:00:02"), ("bad", MAC_A), ("10.0.0.6", MAC_B)]);
        assert_eq!(s.answered, vec!["10.0.0.5".parse::<Ipv4Addr>().unwrap(), "10.0.0.6".parse().unwrap()]);
        assert_eq!(s.seen.len(), 2);
        assert_eq!(Scan::from_row("garbage", "not json"), Scan::default());
    }

    #[test]
    fn duplicate_ip_needs_two_assets_on_one_ip() {
        let assets = [asset(1, "10.0.0.1", MAC_A), asset(2, "10.0.0.1", MAC_B), asset(3, "10.0.0.2", MAC_C), Asset::from_row(4, Some("x"), None)];
        let found = duplicate_ips(&assets);
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].target(), found[0].count, found[0].asset_ids.clone()), ("duplicate_ip:10.0.0.1".into(), 2, vec![1, 2]));
        assert_eq!(found[0].macs, vec![MAC_A, MAC_B]);
        assert!(duplicate_ips(&assets[2..]).is_empty());
    }

    #[test]
    fn duplicate_mac_compares_normalised_macs() {
        let assets = [Asset::from_row(1, Some("10.0.0.1"), Some("aa:bb:cc:00:00:01")), asset(2, "10.0.0.2", MAC_A), asset(3, "10.0.0.3", MAC_B)];
        let found = duplicate_macs(&assets);
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].target(), found[0].ips.clone()), (format!("duplicate_mac:{MAC_A}"), vec!["10.0.0.1".to_string(), "10.0.0.2".into()]));
        assert!(duplicate_macs(&assets[1..]).is_empty());
    }

    #[test]
    fn ip_conflict_is_a_known_ip_answering_with_another_mac() {
        let assets = [asset(1, "10.0.0.1", MAC_A), asset(2, "10.0.0.2", MAC_B)];
        let s = scan("10.0.0.0/24", &[("10.0.0.1", MAC_C), ("10.0.0.2", MAC_B), ("10.0.0.9", MAC_C), ("10.0.0.2", "N/D (Pending ARP)")]);
        let found = ip_conflicts(&assets, &s);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!((found[0].target(), found[0].macs.clone(), found[0].asset_ids.clone()), ("ip_conflict_seen:10.0.0.1".into(), vec![MAC_C.to_string(), MAC_A.into()], vec![1]));
        assert!(ip_conflicts(&assets, &Scan::default()).is_empty());
    }

    #[test]
    fn subnet_nearly_full_counts_answers_inside_a_22_to_30_subnet() {
        let hosts = |n: usize| (1..=n).map(|i| (format!("10.0.0.{i}"), "N/D")).collect::<Vec<_>>();
        let full = |subnet: &str, n: usize| {
            let h = hosts(n);
            subnet_nearly_full(&scan(subnet, &h.iter().map(|(ip, m)| (ip.as_str(), *m)).collect::<Vec<_>>()))
        };
        // /24: 254 usable, 90 % = 228.6
        assert_eq!(full("10.0.0.0/24", 229).map(|f| (f.target(), f.count, f.cidr)), Some(("subnet_nearly_full:10.0.0.0/24".into(), 229, Some("10.0.0.0/24".into()))));
        assert_eq!(full("10.0.0.0/24", 228), None);
        // /30: 2 usable
        assert!(full("10.0.0.0/30", 2).is_some());
        assert_eq!(full("10.0.0.0/30", 1), None);
        // prefixes outside /22–/30 are not checked
        assert_eq!(full("10.0.0.0/31", 2), None);
        assert_eq!(full("10.0.0.0/21", 254), None);
        // answers outside the subnet do not count
        assert_eq!(full("10.0.1.0/24", 254), None);
    }

    #[test]
    fn outside_rules_groups_by_24_and_needs_rules() {
        let assets = [asset(1, "10.1.0.5", MAC_A), asset(2, "192.168.7.10", MAC_B), asset(3, "192.168.7.20", MAC_C), asset(4, "192.168.8.1", "zz")];
        assert!(outside_rules(&assets, &[]).is_empty());
        let found = outside_rules(&assets, &cidrs(&["10.1.0.0/16"]));
        assert_eq!(found.iter().map(Finding::target).collect::<Vec<_>>(), vec!["asset_outside_rules:192.168.7.0/24", "asset_outside_rules:192.168.8.0/24"]);
        assert_eq!((found[0].count, found[0].asset_ids.clone(), found[0].macs.len()), (2, vec![2, 3], 2));
        assert_eq!(found[1].macs.len(), 0);
        assert!(outside_rules(&assets, &cidrs(&["10.0.0.0/8", "192.168.0.0/16"])).is_empty());
    }

    #[test]
    fn details_have_the_fixed_shape_and_cut_lists_at_20() {
        let assets: Vec<Asset> = (1..=25).map(|i| Asset::from_row(i, Some("10.0.0.1"), Some(&format!("AA:BB:CC:00:00:{i:02X}")))).collect();
        let finding = &duplicate_ips(&assets)[0];
        let details = finding.details();
        assert_eq!(details["check"], "duplicate_ip");
        assert_eq!(details["count"], 25);
        assert_eq!(details["macs"].as_array().unwrap().len(), 20);
        assert_eq!(details["asset_ids"].as_array().unwrap().len(), 20);
        assert_eq!(details["ips"], json!(["10.0.0.1"]));
        assert_eq!(details["cidr"], Value::Null);
        assert_eq!(details.as_object().unwrap().len(), 6);
    }

    #[test]
    fn findings_skip_scan_checks_without_a_scan() {
        let assets = [asset(1, "10.0.0.1", MAC_A), asset(2, "10.0.0.1", MAC_B)];
        let checks = |scan: Option<&Scan>| findings(&assets, scan, &[]).iter().map(|f| f.check).collect::<Vec<_>>();
        assert_eq!(checks(None), vec![DUPLICATE_IP]);
        let s = scan("10.0.0.0/30", &[("10.0.0.1", MAC_C), ("10.0.0.2", MAC_C)]);
        assert_eq!(checks(Some(&s)), vec![DUPLICATE_IP, IP_CONFLICT_SEEN, SUBNET_NEARLY_FULL]);
    }
}
