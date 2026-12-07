// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 20a-man part A: one automatic list of every registered device.
//!
//! `GET /api/maintenance/assets?kind=&category=&q=&key=&limit=&offset=` (Operational, narrowed to
//! the user's scope) answers `{items, total, limit, offset}`; each item is
//! `{key, kind, name, address, category, vendor, model, last_seen, online, area, also}`.
//!
//! - **Sources** (one indexed read each, at most [`PER_KIND_MAX`] rows; a table that was never
//!   created is skipped, never created here): the IT inventory (`Asset_Hardware`, decommissioned
//!   rows left out), Omnia IoT devices counted as IoT (`iot_devices`, keyed by `rowid` as the
//!   vulnerability findings are), SNMP devices, SSH servers, Windows PCs, endpoint agents (not
//!   revoked), biomedical products (not retired) and OT assets.
//! - **Keys:** `<kind>:<id>` ([`format_key`], [`parse_key`]); `it` uses the MAC address in upper case
//!   with colons, every other kind its numeric id.
//! - **Duplicates:** records sharing a MAC address, an IP address, a server name (SSH host, agent
//!   and Windows PC only) or an explicit link (a biomedical product's `hardware_id`, an IoT
//!   device's `asset_id`) are one device. The record of the first kind in [`PRIMARY_ORDER`] gives
//!   the key; the others are listed in `also`, and fill what it lacks.
//! - **Category:** from what the source knows ([`hardware_category`], [`iot_category`], the SNMP
//!   template's category, the kind itself for servers, PCs, medical and OT); anything else is
//!   `other`, never a guess.
//! - **Scope:** a restricted user sees a device only when it has a record placed in a site (IT,
//!   OT, biomedical) and every such record is in the user's reach (`Scope`).
//! - **Memory:** the whole list is built per request and kept at most [`CACHE_SECS`] in memory, at
//!   most [`CACHE_ENTRIES_MAX`] lists, reaches and signal lists at once.

mod sources;

use super::codes::CATEGORIES;
use crate::context::AppContext;
use crate::py_compat::internal_server_error;
use crate::scope::Scope;
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use serde_json::json;
use sqlx::{Row, SqlitePool};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

/// Rows read from one source at most.
pub const PER_KIND_MAX: i64 = 5000;
/// How long a built list (and a scope's reach) is reused.
pub const CACHE_SECS: u64 = 60;
/// Lists, reaches and signal lists kept in memory at once.
pub const CACHE_ENTRIES_MAX: usize = 16;
pub const PAGE_DEFAULT: usize = 100;
pub const PAGE_MAX: usize = 1000;
/// Characters kept of the `q` filter.
const QUERY_MAX_CHARS: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    It,
    Iot,
    Snmp,
    Ssh,
    Winrm,
    Agent,
    Biomed,
    Ot,
}

/// Every kind, in the order of the shared contract.
pub const KINDS: [Kind; 8] = [Kind::It, Kind::Iot, Kind::Snmp, Kind::Ssh, Kind::Winrm, Kind::Agent, Kind::Biomed, Kind::Ot];
/// Which record of a duplicate gives the device its key: the user's own registers first.
pub const PRIMARY_ORDER: [Kind; 8] = [Kind::It, Kind::Biomed, Kind::Ot, Kind::Agent, Kind::Ssh, Kind::Winrm, Kind::Snmp, Kind::Iot];

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::It => "it",
            Kind::Iot => "iot",
            Kind::Snmp => "snmp",
            Kind::Ssh => "ssh",
            Kind::Winrm => "winrm",
            Kind::Agent => "agent",
            Kind::Biomed => "biomed",
            Kind::Ot => "ot",
        }
    }

    pub fn parse(raw: &str) -> Option<Kind> {
        KINDS.into_iter().find(|k| k.as_str() == raw)
    }

    fn rank(self) -> usize {
        PRIMARY_ORDER.iter().position(|k| *k == self).unwrap_or(PRIMARY_ORDER.len())
    }

    /// Records placed in a site (the scope decides on them).
    fn placed(self) -> bool {
        matches!(self, Kind::It | Kind::Ot | Kind::Biomed)
    }
}

/// A MAC address in upper case with colons; None when it is not six hex octets or is all zeros / all ones.
pub fn normalize_mac(raw: &str) -> Option<String> {
    let mac = raw.trim().to_uppercase().replace('-', ":");
    let parts: Vec<&str> = mac.split(':').collect();
    let valid = parts.len() == 6 && parts.iter().all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()));
    (valid && mac != "00:00:00:00:00:00" && mac != "FF:FF:FF:FF:FF:FF").then_some(mac)
}

/// The id of an `it` key: the stored MAC in upper case with colons (kept as stored when it is not
/// a MAC address, so every inventory row has a key).
fn it_id(raw: &str) -> Option<String> {
    let id = raw.trim().to_uppercase().replace('-', ":");
    (!id.is_empty() && id.chars().count() <= 64 && !id.chars().any(char::is_control)).then_some(id)
}

/// `<kind>:<id>` for a record (`it`: its MAC address, every other kind: its numeric id).
pub fn format_key(kind: Kind, id: &str) -> String {
    let id = if kind == Kind::It { it_id(id).unwrap_or_default() } else { id.trim().to_string() };
    format!("{}:{id}", kind.as_str())
}

/// The kind and id of a key, None when it is not a valid key. The id comes back canonical.
pub fn parse_key(key: &str) -> Option<(Kind, String)> {
    let (kind, id) = key.trim().split_once(':')?;
    let kind = Kind::parse(kind)?;
    let id = match kind {
        Kind::It => it_id(id)?,
        _ => id.parse::<i64>().ok().filter(|n| *n > 0)?.to_string(),
    };
    Some((kind, id))
}

/// The maintenance category of an inventory type (`Asset_Hardware.Tipo_Dispositivo`, free text or
/// one of the catalogue types): from the words the type itself carries, `other` when none fits.
/// Short names (`pc`, `ap`, `nas`, `plc`) count only as whole words.
pub fn hardware_category(device_type: &str) -> &'static str {
    let text = device_type.to_lowercase();
    let words: HashSet<&str> = text.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).collect();
    let has = |needles: &[&str]| needles.iter().any(|n| if n.contains(' ') || n.len() > 4 { text.contains(n) } else { words.contains(n) });
    // the hospital preset's medical devices (`hardware_triage::catalogue`), then generic names
    if has(&["monitor parametrico", "pompa infusionale", "elettromedicale", "analizzatore", "workstation radiologia", "medical device", "medizingerät", "biomedical", "biomedicale"]) {
        return "medical";
    }
    if has(&["plc", "hmi", "cnc", "sps", "scada", "robot industriale", "industrial robot"]) {
        return "ot";
    }
    if has(&["stampante", "printer", "drucker", "imprimante", "impresora"]) {
        return "printer";
    }
    if has(&["laptop", "notebook", "portatile"]) {
        return "laptop";
    }
    if has(&["server", "nas", "hypervisor"]) {
        return "server";
    }
    if has(&["access point", "ap", "switch", "router", "firewall", "wlan controller"]) {
        return "network";
    }
    if has(&["telecamera", "camera", "kamera", "cámara", "caméra", "nvr", "dvr"]) {
        return "camera";
    }
    if has(&["smartphone", "tablet", "palmare", "handheld", "rugged"]) {
        return "mobile";
    }
    if has(&["iiot", "iot", "sensore", "sensor", "voip", "videoconferenza", "videoconference"]) {
        return "iot";
    }
    if has(&["pc", "computer", "workstation", "desktop", "thin client", "terminale fisso", "carrello medico"]) {
        return "computer";
    }
    "other"
}

/// The maintenance category of an Omnia IoT category (`iot::CATEGORIES`).
pub fn iot_category(category: &str) -> &'static str {
    match category {
        "camera" => "camera",
        "printer" => "printer",
        "router_ap" => "network",
        "nas" => "server",
        "computer" => "computer",
        "phone_tablet" => "mobile",
        "medical" => "medical",
        "industrial" => "ot",
        "smart_appliance" | "tv_media" | "speaker" | "smart_plug_light" | "hub" | "voip" | "game_console" | "access_control" | "av_conference" => "iot",
        _ => "other",
    }
}

/// The maintenance category of an SNMP template category (`snmp::templates`).
pub fn snmp_category(template_category: &str) -> &'static str {
    match template_category {
        "printer" => "printer",
        "switch" | "router" => "network",
        _ => "other",
    }
}

/// One device of the list.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Asset {
    pub key: String,
    pub kind: &'static str,
    pub name: String,
    pub address: String,
    pub category: &'static str,
    pub vendor: String,
    pub model: String,
    pub last_seen: Option<String>,
    pub online: Option<bool>,
    pub area: Option<String>,
    pub also: Vec<String>,
}

/// One record of one source, before duplicates are merged.
#[derive(Debug, Clone, Default)]
struct Record {
    kind: Option<Kind>,
    id: String,
    name: String,
    address: String,
    category: &'static str,
    vendor: String,
    model: String,
    last_seen: Option<String>,
    online: Option<bool>,
    area: Option<String>,
    /// MAC addresses, IP addresses, server names and links that identify the same device.
    tokens: Vec<String>,
}

impl Record {
    fn new(kind: Kind, id: impl ToString, category: &'static str) -> Self {
        Self { kind: Some(kind), id: id.to_string(), category, ..Default::default() }
    }

    fn kind(&self) -> Kind {
        self.kind.unwrap_or(Kind::It)
    }

    fn key(&self) -> String {
        format_key(self.kind(), &self.id)
    }

    fn mac(mut self, raw: Option<&str>) -> Self {
        if let Some(mac) = raw.and_then(normalize_mac) {
            self.tokens.push(format!("mac:{mac}"));
        }
        self
    }

    /// An address that is an IP is matched as one; a name only for server kinds (`host`).
    fn addr(mut self, raw: Option<&str>, host: bool) -> Self {
        let raw = raw.unwrap_or("").trim();
        match raw.parse::<IpAddr>() {
            Ok(ip) if !ip.is_loopback() && !ip.is_unspecified() => self.tokens.push(format!("ip:{ip}")),
            Ok(_) => {}
            Err(_) if host => self = self.host(Some(raw)),
            Err(_) => {}
        }
        self
    }

    fn host(mut self, raw: Option<&str>) -> Self {
        let name = raw.unwrap_or("").trim().trim_end_matches('.').to_lowercase();
        if name.len() >= 3 && name != "localhost" && !name.starts_with("localhost.") && name.parse::<IpAddr>().is_err() {
            self.tokens.push(format!("host:{name}"));
        }
        self
    }

    fn link(mut self, token: String) -> Self {
        self.tokens.push(token);
        self
    }
}

/// The merged list, with the indexes the signals use to find a device.
#[derive(Debug, Default)]
pub struct AssetList {
    pub assets: Vec<Asset>,
    /// Every record's key (primary or in `also`) → index in `assets`.
    members: HashMap<String, usize>,
    /// MAC (upper case, colons) and IP → index in `assets`.
    by_mac: HashMap<String, usize>,
    by_ip: HashMap<String, usize>,
    /// Keys of the records placed in a site, per device.
    placed: Vec<Vec<String>>,
}

impl AssetList {
    /// The device a record belongs to (by any of its keys).
    pub fn find(&self, key: &str) -> Option<&Asset> {
        let key = parse_key(key).map(|(k, id)| format_key(k, &id))?;
        self.members.get(&key).map(|i| &self.assets[*i])
    }

    pub fn find_by_mac(&self, mac: &str) -> Option<&Asset> {
        normalize_mac(mac).and_then(|m| self.by_mac.get(&m)).map(|i| &self.assets[*i])
    }

    pub fn find_by_ip(&self, ip: &str) -> Option<&Asset> {
        let ip = ip.trim().parse::<IpAddr>().ok()?.to_string();
        self.by_ip.get(&ip).map(|i| &self.assets[*i])
    }
}

// ---------------------------------------------------------------------------------------------
// reading the sources

pub(crate) async fn table_present(pool: &SqlitePool, table: &str) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").bind(table).fetch_optional(pool).await?;
    Ok(found.is_some())
}

pub(crate) async fn column_present(pool: &SqlitePool, table: &str, column: &str) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM pragma_table_info(?) WHERE name = ?").bind(table).bind(column).fetch_optional(pool).await?;
    Ok(found.is_some())
}

/// Seconds since the epoch as `YYYY-MM-DDTHH:MM:SSZ`.
pub(crate) fn epoch_iso(secs: Option<f64>) -> Option<String> {
    let secs = secs.filter(|s| s.is_finite() && *s > 0.0)?;
    chrono::DateTime::from_timestamp(secs as i64, 0).map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string())
}

/// A stored time as `YYYY-MM-DDTHH:MM:SSZ`: RFC 3339 as is, a time without zone as local time
/// (what the network monitor writes).
pub(crate) fn text_iso(raw: Option<&str>) -> Option<String> {
    let raw = raw?.trim();
    if raw.is_empty() {
        return None;
    }
    if let Ok(t) = chrono::DateTime::parse_from_rfc3339(raw) {
        return Some(t.with_timezone(&chrono::Utc).format("%Y-%m-%dT%H:%M:%SZ").to_string());
    }
    let naive = ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"]
        .iter()
        .find_map(|f| chrono::NaiveDateTime::parse_from_str(raw, f).ok())?;
    let local = naive.and_local_timezone(chrono::Local).earliest()?;
    Some(local.with_timezone(&chrono::Utc).format("%Y-%m-%dT%H:%M:%SZ").to_string())
}

// ---------------------------------------------------------------------------------------------
// merging duplicates

fn find_root(parent: &mut [usize], mut i: usize) -> usize {
    while parent[i] != i {
        parent[i] = parent[parent[i]];
        i = parent[i];
    }
    i
}

/// Joins records that share a token and builds the list, sorted by name then key.
fn merge(records: Vec<Record>) -> AssetList {
    let mut parent: Vec<usize> = (0..records.len()).collect();
    let mut owner: HashMap<&str, usize> = HashMap::new();
    for (i, record) in records.iter().enumerate() {
        for token in &record.tokens {
            match owner.get(token.as_str()) {
                Some(&j) => {
                    let (a, b) = (find_root(&mut parent, i), find_root(&mut parent, j));
                    parent[a.max(b)] = a.min(b);
                }
                None => {
                    owner.insert(token, i);
                }
            }
        }
    }
    let mut groups: HashMap<usize, Vec<usize>> = HashMap::new();
    for i in 0..records.len() {
        let root = find_root(&mut parent, i);
        groups.entry(root).or_default().push(i);
    }
    let mut merged: Vec<(Asset, Vec<&Record>)> = groups
        .into_values()
        .map(|mut members| {
            members.sort_by_key(|i| (records[*i].kind().rank(), *i));
            let group: Vec<&Record> = members.iter().map(|i| &records[*i]).collect();
            (merge_group(&group), group)
        })
        .collect();
    merged.sort_by(|a, b| a.0.name.to_lowercase().cmp(&b.0.name.to_lowercase()).then_with(|| a.0.key.cmp(&b.0.key)));
    let mut list = AssetList::default();
    for (index, (asset, group)) in merged.into_iter().enumerate() {
        let mut placed = Vec::new();
        for record in group {
            let key = record.key();
            if record.kind().placed() {
                placed.push(key.clone());
            }
            list.members.insert(key, index);
            for token in &record.tokens {
                if let Some(mac) = token.strip_prefix("mac:") {
                    list.by_mac.entry(mac.to_string()).or_insert(index);
                } else if let Some(ip) = token.strip_prefix("ip:") {
                    list.by_ip.entry(ip.to_string()).or_insert(index);
                }
            }
        }
        list.placed.push(placed);
        list.assets.push(asset);
    }
    list
}

/// One device from its records, best first: the first record gives the key and kind, the first
/// category that is not `other` the category; empty fields come from the next records.
fn merge_group(group: &[&Record]) -> Asset {
    let first = group[0];
    let pick = |f: fn(&Record) -> &str| group.iter().map(|r| f(r).trim()).find(|v| !v.is_empty()).unwrap_or("").to_string();
    let online = if group.iter().any(|r| r.online == Some(true)) {
        Some(true)
    } else if group.iter().any(|r| r.online == Some(false)) {
        Some(false)
    } else {
        None
    };
    Asset {
        key: first.key(),
        kind: first.kind().as_str(),
        name: pick(|r| &r.name),
        address: pick(|r| &r.address),
        category: group.iter().map(|r| r.category).find(|c| *c != "other").unwrap_or("other"),
        vendor: pick(|r| &r.vendor),
        model: pick(|r| &r.model),
        last_seen: group.iter().filter_map(|r| r.last_seen.clone()).max(),
        online,
        area: group.iter().find_map(|r| r.area.clone()),
        also: group[1..].iter().map(|r| r.key()).collect(),
    }
}

/// Reads every source and merges the duplicates (no cache).
pub async fn build(ctx: &AppContext) -> Result<AssetList, sqlx::Error> {
    let pool = &ctx.pool;
    let mut records = sources::read_it(pool).await?;
    records.extend(sources::read_iot(pool).await?);
    records.extend(sources::read_snmp(ctx).await?);
    records.extend(sources::read_ssh(pool).await?);
    records.extend(sources::read_winrm(pool).await?);
    records.extend(sources::read_agents(pool).await?);
    records.extend(sources::read_biomed(pool).await?);
    records.extend(sources::read_ot(pool).await?);
    Ok(merge(records))
}

// ---------------------------------------------------------------------------------------------
// cache and scope

#[derive(Clone)]
enum Cached {
    List(Arc<AssetList>),
    Reach(Arc<HashSet<String>>),
    Signals(Arc<Vec<super::signals::Signal>>),
}

static CACHE: LazyLock<Mutex<HashMap<String, (Instant, Cached)>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn cache_get(key: &str) -> Option<Cached> {
    let cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let (at, value) = cache.get(key)?;
    (at.elapsed() < Duration::from_secs(CACHE_SECS)).then(|| value.clone())
}

fn cache_put(key: String, value: Cached) {
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    cache.retain(|_, (at, _)| at.elapsed() < Duration::from_secs(CACHE_SECS));
    while cache.len() >= CACHE_ENTRIES_MAX {
        let Some(oldest) = cache.iter().min_by_key(|(_, (at, _))| *at).map(|(k, _)| k.clone()) else { break };
        cache.remove(&oldest);
    }
    cache.insert(key, (Instant::now(), value));
}

/// Forgets every cached list, reach and signal list (tests, and writers that need a fresh list).
pub fn invalidate() {
    CACHE.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

fn cache_key(ctx: &AppContext, what: &str) -> String {
    format!("{what}|{}", ctx.settings.db_path.display())
}

/// The whole list, reused for [`CACHE_SECS`].
pub async fn all(ctx: &AppContext) -> Result<Arc<AssetList>, sqlx::Error> {
    let key = cache_key(ctx, "assets");
    if let Some(Cached::List(list)) = cache_get(&key) {
        return Ok(list);
    }
    let list = Arc::new(build(ctx).await?);
    cache_put(key, Cached::List(list.clone()));
    Ok(list)
}

pub(super) fn cached_signals(ctx: &AppContext) -> Option<Arc<Vec<super::signals::Signal>>> {
    match cache_get(&cache_key(ctx, "signals")) {
        Some(Cached::Signals(s)) => Some(s),
        _ => None,
    }
}

pub(super) fn store_signals(ctx: &AppContext, signals: Arc<Vec<super::signals::Signal>>) {
    cache_put(cache_key(ctx, "signals"), Cached::Signals(signals));
}

async fn keys_of(pool: &SqlitePool, sql: &str, binds: &[serde_json::Value], kind: Kind) -> Result<Vec<String>, sqlx::Error> {
    let rows = crate::db_json::bind_values(sqlx::query(sql), binds).fetch_all(pool).await?;
    Ok(rows
        .iter()
        .filter_map(|r| match kind {
            Kind::It => r.try_get::<Option<String>, _>(0).ok().flatten().and_then(|m| it_id(&m)).map(|id| format_key(Kind::It, &id)),
            _ => r.try_get::<i64, _>(0).ok().map(|id| format_key(kind, &id.to_string())),
        })
        .collect())
}

/// The keys of the placed records (IT, OT, biomedical) a restricted scope reaches.
async fn reached(ctx: &AppContext, scope: &Scope) -> Result<Arc<HashSet<String>>, sqlx::Error> {
    let key = cache_key(ctx, &format!("reach|{:?}", scope.reach));
    if let Some(Cached::Reach(set)) = cache_get(&key) {
        return Ok(set);
    }
    let pool = &ctx.pool;
    let mut set = HashSet::new();
    let hw = scope.hardware("a");
    let binds: Vec<serde_json::Value> = hw.json_binds().collect();
    set.extend(keys_of(pool, &format!("SELECT a.MAC_Address FROM Asset_Hardware a WHERE 1=1{} LIMIT {PER_KIND_MAX}", hw.sql), &binds, Kind::It).await?);
    if table_present(pool, "ot_assets").await? {
        let ot = scope.ot("o");
        let binds: Vec<serde_json::Value> = ot.json_binds().collect();
        set.extend(keys_of(pool, &format!("SELECT o.id FROM ot_assets o WHERE 1=1{} LIMIT {PER_KIND_MAX}", ot.sql), &binds, Kind::Ot).await?);
    }
    if table_present(pool, "biomed_assets").await? {
        let (sql, binds) = crate::biomed::routes::store::scope_filter(scope);
        let sql = format!("SELECT b.id FROM biomed_assets b LEFT JOIN Asset_Hardware a ON a.ID = b.hardware_id WHERE 1=1{sql} LIMIT {PER_KIND_MAX}");
        set.extend(keys_of(pool, &sql, &binds, Kind::Biomed).await?);
    }
    let set = Arc::new(set);
    cache_put(key, Cached::Reach(set.clone()));
    Ok(set)
}

/// Whether device `index` of `list` is visible: always for an unrestricted scope; for a restricted
/// one when it has placed records and the scope reaches every one of them.
fn visible(list: &AssetList, index: usize, reach: Option<&HashSet<String>>) -> bool {
    let Some(reach) = reach else { return true };
    let placed = &list.placed[index];
    !placed.is_empty() && placed.iter().all(|k| reach.contains(k))
}

/// The list and, for a restricted scope, the placed keys it reaches (None: everything).
pub async fn for_scope(ctx: &AppContext, scope: &Scope) -> Result<(Arc<AssetList>, Option<Arc<HashSet<String>>>), sqlx::Error> {
    let list = all(ctx).await?;
    let reach = if scope.is_restricted() { Some(reached(ctx, scope).await?) } else { None };
    Ok((list, reach))
}

/// Every key (primary and `also`) of the devices the scope sees; None when it sees everything.
/// For the other maintenance parts: a due item or a check of a key outside this set is hidden.
pub async fn visible_keys(ctx: &AppContext, scope: &Scope) -> Result<Option<HashSet<String>>, sqlx::Error> {
    let (list, reach) = for_scope(ctx, scope).await?;
    let Some(reach) = reach else { return Ok(None) };
    Ok(Some(
        list.assets
            .iter()
            .enumerate()
            .filter(|(i, _)| visible(&list, *i, Some(&reach)))
            .flat_map(|(_, a)| std::iter::once(a.key.clone()).chain(a.also.iter().cloned()))
            .collect(),
    ))
}

/// Whether the scope sees the device of `key` (any of its keys, canonical).
pub(super) fn sees(list: &AssetList, reach: Option<&HashSet<String>>, key: &str) -> bool {
    list.members.get(key).is_some_and(|i| visible(list, *i, reach))
}

// ---------------------------------------------------------------------------------------------
// route

/// `limit` (1..=max, default) and `offset` of a list request; anything unreadable is the default.
pub(super) fn page(params: &HashMap<String, String>, default: usize, max: usize) -> (usize, usize) {
    let limit = params.get("limit").and_then(|l| l.trim().parse::<usize>().ok()).filter(|l| *l > 0).unwrap_or(default).min(max);
    let offset = params.get("offset").and_then(|o| o.trim().parse::<usize>().ok()).unwrap_or(0);
    (limit, offset)
}

fn matches(asset: &Asset, kind: Option<&str>, category: Option<&str>, q: &str, key: Option<&str>) -> bool {
    let kind_ok = kind.is_none_or(|k| asset.kind == k || asset.also.iter().any(|a| a.split_once(':').is_some_and(|(ak, _)| ak == k)));
    let key_ok = key.is_none_or(|k| asset.key == k || asset.also.iter().any(|a| a == k));
    let q_ok = q.is_empty() || [&asset.name, &asset.address, &asset.vendor, &asset.model, &asset.key].iter().any(|f| f.to_lowercase().contains(q));
    kind_ok && key_ok && q_ok && category.is_none_or(|c| asset.category == c)
}

/// `GET /api/maintenance/assets`. Filters: `kind` (the device has a record of that kind),
/// `category`, `q` (name, address, vendor, model, key), `key` (any of the device's keys). An
/// unknown kind, category or key matches nothing.
pub async fn list(State(ctx): State<AppContext>, scope: Scope, Query(params): Query<HashMap<String, String>>) -> Response {
    let (list, reach) = match for_scope(&ctx, &scope).await {
        Ok(found) => found,
        Err(e) => {
            tracing::error!("maintenance assets not readable: {e}");
            return internal_server_error();
        }
    };
    let (limit, offset) = page(&params, PAGE_DEFAULT, PAGE_MAX);
    let filter = |name: &str| params.get(name).map(|v| v.trim()).filter(|v| !v.is_empty());
    let (category, kind) = (filter("category"), filter("kind"));
    let key = filter("key").map(|k| parse_key(k).map(|(kind, id)| format_key(kind, &id)).unwrap_or_default());
    let q: String = filter("q").unwrap_or("").to_lowercase().chars().take(QUERY_MAX_CHARS).collect();
    let known = category.is_none_or(|c| CATEGORIES.contains(&c)) && kind.is_none_or(|k| Kind::parse(k).is_some());
    let found: Vec<&Asset> = list
        .assets
        .iter()
        .enumerate()
        .filter(|(i, a)| known && visible(&list, *i, reach.as_deref()) && matches(a, kind, category, &q, key.as_deref()))
        .map(|(_, a)| a)
        .collect();
    let items: Vec<&Asset> = found.iter().skip(offset).take(limit).copied().collect();
    Json(json!({ "items": items, "total": found.len(), "limit": limit, "offset": offset })).into_response()
}

pub fn routes() -> Router<AppContext> {
    Router::new().route("/api/maintenance/assets", get(list))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_round_trip_and_reject_garbage() {
        assert_eq!(format_key(Kind::It, "aa-bb-cc-dd-ee-0f"), "it:AA:BB:CC:DD:EE:0F");
        assert_eq!(parse_key("it:aa:bb:cc:dd:ee:0f"), Some((Kind::It, "AA:BB:CC:DD:EE:0F".into())));
        assert_eq!(parse_key("snmp:12"), Some((Kind::Snmp, "12".into())));
        assert_eq!(parse_key(&format_key(Kind::Biomed, "7")), Some((Kind::Biomed, "7".into())));
        for bad in ["", "it", "it:", "snmp:x", "snmp:-1", "snmp:0", "printer:1", "agent:1.5"] {
            assert_eq!(parse_key(bad), None, "{bad}");
        }
    }

    #[test]
    fn categories_come_from_the_type_words_or_stay_other() {
        for (t, c) in [
            ("Stampante Etichette", "printer"),
            ("Stampante Mobile", "printer"),
            ("PC Fisso", "computer"),
            ("PC Industriale", "computer"),
            ("Terminale Rugged", "mobile"),
            ("Smartphone", "mobile"),
            ("Access Point", "network"),
            ("AP Medical Grade", "network"),
            ("Switch Industriale DIN", "network"),
            ("Server Rack", "server"),
            ("Laptop Aziendale", "laptop"),
            ("Monitor Parametrico", "medical"),
            ("Workstation Radiologia", "medical"),
            ("PLC Siemens", "ot"),
            ("HMI Touchscreen", "ot"),
            ("Sensore IIoT", "iot"),
            ("Telefono VoIP", "iot"),
            ("Carrello Elevatore", "other"),
            ("Scanner", "other"),
            ("", "other"),
            ("Apparecchio", "other"),
        ] {
            assert_eq!(hardware_category(t), c, "{t}");
        }
        assert_eq!(iot_category("router_ap"), "network");
        assert_eq!(iot_category("unknown"), "other");
        assert_eq!(snmp_category("ups"), "other");
        for c in ["printer", "network", "server", "computer", "mobile", "medical", "ot", "iot", "camera", "laptop", "other"] {
            assert!(CATEGORIES.contains(&c));
        }
    }

    #[test]
    fn records_sharing_a_mac_ip_or_name_are_one_device() {
        let it = Record::new(Kind::It, "AA:BB:CC:DD:EE:01", "other").mac(Some("aa:bb:cc:dd:ee:01")).addr(Some("10.0.0.5"), false);
        let mut agent = Record::new(Kind::Agent, 3, "computer").addr(Some("10.0.0.9"), false).host(Some("srv1.example"));
        agent.name = "srv1".into();
        let ssh = Record::new(Kind::Ssh, 4, "server").addr(Some("srv1.example"), true);
        let iot = Record::new(Kind::Iot, 9, "camera").mac(Some("AA-BB-CC-DD-EE-01"));
        let lonely = Record::new(Kind::Snmp, 1, "network").addr(Some("127.0.0.1"), false);
        let list = merge(vec![iot, ssh, it, agent, lonely]);
        assert_eq!(list.assets.len(), 3);
        let device = list.find("iot:9").unwrap();
        assert_eq!((device.key.as_str(), device.category), ("it:AA:BB:CC:DD:EE:01", "camera"), "IT gives the key, the IoT record the category");
        let server = list.find("ssh:4").unwrap();
        assert_eq!((server.key.as_str(), server.also.clone()), ("agent:3", vec!["ssh:4".to_string()]));
        assert!(list.find_by_ip("10.0.0.5").is_some() && list.find_by_mac("aa:bb:cc:dd:ee:01").is_some());
    }

    #[test]
    fn times_become_utc() {
        assert_eq!(epoch_iso(Some(0.0)), None);
        assert_eq!(epoch_iso(Some(1_700_000_000.0)).as_deref(), Some("2023-11-14T22:13:20Z"));
        assert_eq!(text_iso(Some("2026-11-12T08:00:00Z")).as_deref(), Some("2026-11-12T08:00:00Z"));
        assert!(text_iso(Some("2026-11-12 08:00:00")).is_some() && text_iso(Some("2026-11-12T08:00:00.123456")).is_some());
        assert_eq!(text_iso(Some("never")), None);
    }
}
