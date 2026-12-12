// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Login defence (session 19k, part A), on top of the in-memory per-IP lockout of `brute_force`
//! (5 failures in 10 minutes lock an address for 15 minutes, unchanged):
//! - **Ban**: `ban_after_failures` failed logins from one address within `ban_window_minutes`
//!   ban it for `ban_minutes`. The ban is always a refusal by Omnia itself (403 `ip_banned` on
//!   every request, see [`ban_guard`]) and goes through `host_firewall::block`, which by mode adds
//!   a proposal for the host's own tool or a rule in Omnia's chain `OMNIA-INPUT`. Bans live in
//!   the lazy table `login_bans`: they survive a restart (the block is put back) and are lifted
//!   when they expire.
//!   Loopback, unparseable addresses and `trusted_networks` are never banned.
//! - **Account lock, by hand only** (decision of 2026-11-16, security test I6): wrong passwords
//!   never lock an account, or anyone could lock out the administrator by typing wrong passwords
//!   on purpose; only the address that guesses is limited (`brute_force`, the ban). An
//!   Administrator locks a user name ([`lock_account_by_admin`]) until they unlock it; a locked
//!   name answers 429 `account_locked` before its password is checked. Locks of older versions
//!   (taken automatically, with an end) are still honoured until they end.
//! - **New address**: an Administrator-level login from an address that is not among that
//!   user's last 20 is a notification (threat centre `ADMIN_LOGIN_NEW_IP`) and an alert on the
//!   configured channels. A user's first login only records the address.
//!
//! The switches and numbers are the `login` section of `self_defense_store`, kept in memory and
//! refreshed by the PUT. Switching the ban off stops new bans; bans in place stay listed until
//! they expire or an Admin lifts them. Every change is recorded with `audit_chain::record`.
//!
//! The ban counts failures in a window (`ban_window_minutes`), which opens at an address's first
//! failure. Memory is capped: at most `MAX_TRACKED` addresses are counted (the oldest dropped),
//! at most `MAX_ACTIVE` bans and as many account locks are held.
//!
//! Security test 2026-11-17: a complete login forgets only the failures of its own user name
//! from that address (A2), never those of other names, so a login with one's own account cannot
//! reset the count of guesses at another. A ban made while a trusted proxy was configured (its
//! address may come from `X-Forwarded-For`) is stored with `from_header` and never put into the
//! host firewall, not even after a restart without the proxy (B10). The last unlocked
//! Administrator cannot be locked (B15); lock changes are serialised, so two administrators
//! cannot lock each other at the same moment.

pub mod routes;

use crate::access_control::{role_level, Level};
use crate::audit_chain;
use crate::context::AppContext;
use crate::firewall::client_ip;
use crate::self_defense_store;
use crate::server_msg::Msg;
use crate::threats::NewThreat;
use crate::util_time::now_secs;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::ops::RangeInclusive;
use std::sync::{Mutex, RwLock};
use std::time::Duration;

/// The `self_defense_store` section.
pub const SECTION: &str = "login";
/// The threat type of the new-address notification.
pub const NEW_IP_THREAT: &str = "ADMIN_LOGIN_NEW_IP";
/// The reason of a ban made by this module (a fixed code the UI translates).
pub const REASON_FAILED_LOGINS: &str = "failed_logins";
/// Addresses remembered per user for the new-address alert.
const KNOWN_IPS_PER_USER: i64 = 20;
/// Addresses whose failures are counted at once.
const MAX_TRACKED: usize = 2048;
/// User names whose failures are told apart per address; failures of further names stay counted
/// for the address but no success forgets them.
const MAX_USERS_PER_ADDRESS: usize = 16;
/// Bans and account locks held at once.
const MAX_ACTIVE: usize = 5000;
const SWEEP_EVERY: Duration = Duration::from_secs(60);

pub const FAILURES_RANGE: RangeInclusive<i64> = 1..=1000;
pub const WINDOW_MINUTES_RANGE: RangeInclusive<i64> = 1..=10_080;
pub const BAN_MINUTES_RANGE: RangeInclusive<i64> = 1..=525_600;
/// The end stored for a lock an Administrator made by hand: none (year 9999, never reached).
pub const MANUAL_LOCK_UNTIL: f64 = 253_402_300_799.0;
/// Settings keys of the automatic account lock removed by I6: a page opened before the update
/// may still send them, they are accepted and ignored.
const RETIRED_KEYS: [&str; 3] = ["account_lock_enabled", "account_lock_after", "account_lock_minutes"];
pub const MAX_TRUSTED_NETWORKS: usize = 64;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LoginSettings {
    pub ban_enabled: bool,
    pub ban_after_failures: i64,
    pub ban_window_minutes: i64,
    pub ban_minutes: i64,
    pub trusted_networks: Vec<String>,
    pub new_ip_alert_enabled: bool,
}

impl Default for LoginSettings {
    fn default() -> Self {
        Self {
            ban_enabled: true,
            ban_after_failures: 20,
            ban_window_minutes: 60,
            ban_minutes: 1440,
            trusted_networks: Vec::new(),
            new_ip_alert_enabled: true,
        }
    }
}

fn parse_network(text: &str) -> Option<IpNet> {
    let text = text.trim();
    text.parse::<IpNet>().ok().or_else(|| text.parse::<IpAddr>().ok().map(IpNet::from)).map(|net| net.trunc())
}

impl LoginSettings {
    /// A stored value edited by hand is brought back into the allowed ranges.
    fn sanitized(mut self) -> Self {
        let clamp = |v: i64, r: &RangeInclusive<i64>| v.clamp(*r.start(), *r.end());
        self.ban_after_failures = clamp(self.ban_after_failures, &FAILURES_RANGE);
        self.ban_window_minutes = clamp(self.ban_window_minutes, &WINDOW_MINUTES_RANGE);
        self.ban_minutes = clamp(self.ban_minutes, &BAN_MINUTES_RANGE);
        let mut nets: Vec<String> = self.trusted_networks.iter().filter_map(|n| parse_network(n)).map(|n| n.to_string()).collect();
        nets.dedup();
        nets.truncate(MAX_TRUSTED_NETWORKS);
        self.trusted_networks = nets;
        self
    }

    fn networks(&self) -> Vec<IpNet> {
        self.trusted_networks.iter().filter_map(|n| parse_network(n)).collect()
    }
}

/// The settings after a PUT body (a JSON object holding any of the keys), or None when a key
/// is unknown or a value has the wrong type or is out of range.
pub fn apply_update(current: &LoginSettings, body: &Map<String, Value>) -> Option<LoginSettings> {
    let mut next = current.clone();
    for (key, value) in body {
        let number = |range: &RangeInclusive<i64>| value.as_i64().filter(|v| range.contains(v));
        match key.as_str() {
            "ban_enabled" => next.ban_enabled = value.as_bool()?,
            "new_ip_alert_enabled" => next.new_ip_alert_enabled = value.as_bool()?,
            "ban_after_failures" => next.ban_after_failures = number(&FAILURES_RANGE)?,
            "ban_window_minutes" => next.ban_window_minutes = number(&WINDOW_MINUTES_RANGE)?,
            "ban_minutes" => next.ban_minutes = number(&BAN_MINUTES_RANGE)?,
            key if RETIRED_KEYS.contains(&key) => {}
            "trusted_networks" => {
                let items = value.as_array().filter(|a| a.len() <= MAX_TRUSTED_NETWORKS)?;
                let mut nets: Vec<String> = Vec::new();
                for item in items {
                    let net = item.as_str().filter(|s| s.len() <= 64).and_then(parse_network)?.to_string();
                    if !nets.contains(&net) {
                        nets.push(net);
                    }
                }
                next.trusted_networks = nets;
            }
            _ => return None,
        }
    }
    Some(next)
}

/// One key's count: failures since the window opened at `first`, and the latest one, with the
/// share of each user name tried.
#[derive(Clone)]
struct Count {
    first: f64,
    last: f64,
    count: usize,
    by_user: HashMap<String, usize>,
}

/// Failure counts per address. A window opens at the first
/// failure and counts for `window` seconds; then the next failure opens a new one. A fixed
/// size per key whatever the threshold, and at most `MAX_TRACKED` keys.
#[derive(Default)]
struct Failures {
    by_key: HashMap<String, Count>,
}

impl Failures {
    /// Counts one failure at `now` and returns how many the key has in its current window.
    #[cfg(test)]
    fn push(&mut self, key: &str, now: f64, window: f64) -> usize {
        self.push_for(key, None, now, window)
    }

    /// [`Self::push`] for a failure of `user` (lower case), which a success of that user forgets.
    fn push_for(&mut self, key: &str, user: Option<&str>, now: f64, window: f64) -> usize {
        if !self.by_key.contains_key(key) && self.by_key.len() >= MAX_TRACKED {
            // the key whose latest failure is the oldest goes
            let oldest = self.by_key.iter().min_by(|a, b| a.1.last.total_cmp(&b.1.last)).map(|(k, _)| k.clone());
            if let Some(oldest) = oldest {
                self.by_key.remove(&oldest);
            }
        }
        let fresh = || Count { first: now, last: now, count: 0, by_user: HashMap::new() };
        let entry = self.by_key.entry(key.to_string()).or_insert_with(fresh);
        if now - entry.first >= window {
            *entry = fresh();
        }
        entry.count += 1;
        entry.last = now;
        if let Some(user) = user {
            if entry.by_user.contains_key(user) || entry.by_user.len() < MAX_USERS_PER_ADDRESS {
                *entry.by_user.entry(user.to_string()).or_default() += 1;
            }
        }
        entry.count
    }

    fn clear(&mut self, key: &str) {
        self.by_key.remove(key);
    }

    /// Forgets the failures of `user` (lower case) from `key`; the others stay.
    fn clear_user(&mut self, key: &str, user: &str) {
        let Some(entry) = self.by_key.get_mut(key) else { return };
        if let Some(own) = entry.by_user.remove(user) {
            entry.count = entry.count.saturating_sub(own);
        }
        if entry.count == 0 {
            self.by_key.remove(key);
        }
    }
}

/// What one failed login led to.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct FailureOutcome {
    pub banned: bool,
}

impl FailureOutcome {
    /// The answer to give instead of the usual 401, if any.
    pub fn response(self) -> Option<Response> {
        self.banned.then(|| refusal(StatusCode::FORBIDDEN, "ip_banned"))
    }
}

/// `{"detail": code, "code": code, "error": code}`
pub(crate) fn refusal(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({ "detail": code, "code": code, "error": code }))).into_response()
}

fn account_locked_response(remaining: u64) -> Response {
    let mut response = refusal(StatusCode::TOO_MANY_REQUESTS, "account_locked");
    if let Ok(v) = HeaderValue::from_str(&remaining.max(1).to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, v);
    }
    response
}

fn user_key(username: &str) -> String {
    username.trim().to_lowercase()
}

/// Never banned: loopback, addresses that do not parse, the unspecified address and the
/// trusted networks.
fn exempt(ip: &str, trusted: &[IpNet]) -> bool {
    let Ok(addr) = ip.trim().parse::<IpAddr>().map(|a| a.to_canonical()) else { return true };
    addr.is_loopback() || addr.is_unspecified() || trusted.iter().any(|net| net.contains(&addr))
}

/// The in-memory side of the login defence (one per process, in `AppContext`).
pub struct LoginDefense {
    settings: RwLock<(LoginSettings, Vec<IpNet>)>,
    ip_failures: Mutex<Failures>,
    /// address -> ban end (seconds)
    bans: RwLock<HashMap<String, f64>>,
    /// lower-case user name -> lock end (seconds)
    locks: RwLock<HashMap<String, f64>>,
    /// Held while account locks change (lock, unlock, the sweep): the last-Administrator rule
    /// reads the locks and must not race another lock.
    lock_changes: tokio::sync::Mutex<()>,
}

async fn ensure_tables(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for statement in [
        "CREATE TABLE IF NOT EXISTS login_bans (ip TEXT PRIMARY KEY, reason TEXT NOT NULL, since REAL NOT NULL, until REAL NOT NULL, firewall INTEGER NOT NULL DEFAULT 0, from_header INTEGER NOT NULL DEFAULT 1)",
        "CREATE TABLE IF NOT EXISTS login_account_locks (username TEXT PRIMARY KEY, since REAL NOT NULL, until REAL NOT NULL)",
        "CREATE TABLE IF NOT EXISTS login_known_ips (username TEXT NOT NULL, ip TEXT NOT NULL, last_seen REAL NOT NULL, PRIMARY KEY (username, ip))",
    ] {
        sqlx::query(statement).execute(pool).await?;
    }
    ensure_from_header_column(pool).await
}

async fn has_from_header_column(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM pragma_table_info('login_bans') WHERE name = 'from_header'").fetch_optional(pool).await?;
    Ok(found.is_some())
}

/// `login_bans.from_header` (security test 2026-11-17, B10): whether the banned address may have
/// come from `X-Forwarded-For`. Bans stored before it are counted as such (1): they stay refused by
/// Omnia, but a restart no longer puts them into the host firewall.
async fn ensure_from_header_column(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    if has_from_header_column(pool).await? {
        return Ok(());
    }
    if let Err(e) = sqlx::query("ALTER TABLE login_bans ADD COLUMN from_header INTEGER NOT NULL DEFAULT 1").execute(pool).await {
        // two requests racing: the loser's ALTER fails and the column is there
        if !has_from_header_column(pool).await? {
            return Err(e);
        }
    }
    Ok(())
}

async fn active_rows(pool: &SqlitePool, sql: &str, now: f64) -> HashMap<String, f64> {
    sqlx::query_as::<_, (String, f64)>(sql).bind(now).fetch_all(pool).await.unwrap_or_default().into_iter().take(MAX_ACTIVE).collect()
}

impl LoginDefense {
    /// Settings, bans and account locks as stored (creates the tables on first use).
    pub async fn load(pool: &SqlitePool) -> Self {
        if let Err(e) = ensure_tables(pool).await {
            tracing::error!("login defence tables not created: {e}");
        }
        let settings = self_defense_store::load::<LoginSettings>(pool, SECTION).await.sanitized();
        let now = now_secs();
        let bans = active_rows(pool, "SELECT ip, until FROM login_bans WHERE until > ?", now).await;
        let locks = active_rows(pool, "SELECT username, until FROM login_account_locks WHERE until > ?", now).await;
        let networks = settings.networks();
        Self {
            settings: RwLock::new((settings, networks)),
            ip_failures: Mutex::default(),
            bans: RwLock::new(bans),
            locks: RwLock::new(locks),
            lock_changes: tokio::sync::Mutex::new(()),
        }
    }

    pub fn settings(&self) -> LoginSettings {
        self.settings.read().unwrap_or_else(|e| e.into_inner()).0.clone()
    }

    fn set_settings(&self, settings: LoginSettings) {
        let networks = settings.networks();
        *self.settings.write().unwrap_or_else(|e| e.into_inner()) = (settings, networks);
    }

    fn is_exempt(&self, ip: &str) -> bool {
        exempt(ip, &self.settings.read().unwrap_or_else(|e| e.into_inner()).1)
    }

    /// Whether requests from `ip` are refused (hot path: memory only).
    pub fn is_banned(&self, ip: &str) -> bool {
        let bans = self.bans.read().unwrap_or_else(|e| e.into_inner());
        !bans.is_empty() && bans.get(ip).is_some_and(|until| *until > now_secs())
    }

    /// Seconds left on the lock of `username`, when the name is locked.
    pub fn locked_for(&self, username: &str) -> Option<u64> {
        let now = now_secs();
        let locks = self.locks.read().unwrap_or_else(|e| e.into_inner());
        locks.get(&user_key(username)).filter(|until| **until > now).map(|until| (until - now).ceil() as u64)
    }

    /// Marks `ip` banned until `until`; false when it already was or the cap is reached.
    fn mark_banned(&self, ip: &str, until: f64, now: f64) -> bool {
        let mut bans = self.bans.write().unwrap_or_else(|e| e.into_inner());
        if bans.get(ip).is_some_and(|u| *u > now) {
            return false;
        }
        bans.retain(|_, u| *u > now);
        if bans.len() >= MAX_ACTIVE {
            tracing::warn!("login defence: {MAX_ACTIVE} bans already active, {ip} not banned");
            return false;
        }
        bans.insert(ip.to_string(), until);
        true
    }

    fn mark_locked(&self, key: &str, until: f64, now: f64) -> bool {
        let mut locks = self.locks.write().unwrap_or_else(|e| e.into_inner());
        if locks.get(key).is_some_and(|u| *u > now) {
            return false;
        }
        locks.retain(|_, u| *u > now);
        if locks.len() >= MAX_ACTIVE {
            tracing::warn!("login defence: {MAX_ACTIVE} accounts already locked, one more not locked");
            return false;
        }
        locks.insert(key.to_string(), until);
        true
    }

    fn forget_ban(&self, ip: &str) {
        self.bans.write().unwrap_or_else(|e| e.into_inner()).remove(ip);
        self.ip_failures.lock().unwrap_or_else(|e| e.into_inner()).clear(ip);
    }

    fn forget_lock(&self, key: &str) {
        self.locks.write().unwrap_or_else(|e| e.into_inner()).remove(key);
    }
}

/// Refuses every request of a banned address with 403 `ip_banned` (the outermost layer, so the
/// static pages and the WebSocket too).
pub async fn ban_guard(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, req: Request, next: Next) -> Response {
    let client = client_ip(peer.ip(), req.headers());
    // a failed-login ban, or a block of the host firewall module (canary, quarantine): Omnia's own refusal
    if ctx.login_defense.is_banned(&client) || crate::host_firewall::is_blocked(&client) {
        return refusal(StatusCode::FORBIDDEN, "ip_banned");
    }
    next.run(req).await
}

/// The 429 `account_locked` for a locked user name (checked before the password, whether the
/// account exists or not).
pub fn refuse_locked_account(ctx: &AppContext, ip: &str, username: &str) -> Option<Response> {
    let remaining = ctx.login_defense.locked_for(username)?;
    ctx.audit.record("LOGIN_BLOCKED_ACCOUNT_LOCKED", &format!("Login refused, account locked. Username={username}"), ip);
    Some(account_locked_response(remaining))
}

/// Counts a failed login (wrong password or second factor) for the address and bans it when its
/// count is reached. Wrong passwords never lock an account (I6): `username` only lets a later
/// complete login of that same name forget its own failures ([`on_login_success`]).
pub async fn on_login_failure(ctx: &AppContext, ip: &str, username: Option<&str>) -> FailureOutcome {
    let user = username.map(user_key);
    let defense = &ctx.login_defense;
    let settings = defense.settings();
    let now = now_secs();
    let window = settings.ban_window_minutes as f64 * 60.0;
    let mut outcome = FailureOutcome::default();
    if settings.ban_enabled && !defense.is_exempt(ip) {
        let count = defense.ip_failures.lock().unwrap_or_else(|e| e.into_inner()).push_for(ip, user.as_deref(), now, window);
        if count >= settings.ban_after_failures as usize {
            outcome.banned = ban(ctx, ip, &settings, count, now).await;
        }
    }
    outcome
}

async fn ban(ctx: &AppContext, ip: &str, settings: &LoginSettings, failures: usize, now: f64) -> bool {
    let until = now + settings.ban_minutes as f64 * 60.0;
    if !ctx.login_defense.mark_banned(ip, until, now) {
        return false;
    }
    ctx.login_defense.ip_failures.lock().unwrap_or_else(|e| e.into_inner()).clear(ip);
    // behind a trusted proxy the address may come from X-Forwarded-For: remembered, so that a
    // restart without the proxy never puts it into the host firewall (B10)
    let from_header = !crate::firewall::host_firewall_bans_allowed();
    let firewall = firewall_drop(&ctx.pool, ip, until).await;
    // a restored backup from before 19k has no table: create it again before writing
    let _ = ensure_tables(&ctx.pool).await;
    let stored = sqlx::query("INSERT OR REPLACE INTO login_bans (ip, reason, since, until, firewall, from_header) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(ip)
        .bind(REASON_FAILED_LOGINS)
        .bind(now)
        .bind(until)
        .bind(firewall)
        .bind(from_header)
        .execute(&ctx.pool)
        .await;
    if let Err(e) = stored {
        // still refused by this process until it restarts
        tracing::error!("login defence: ban of {ip} not stored: {e}");
    }
    let details = format!("{failures} failed logins in {} minutes, banned for {} minutes, firewall={firewall}", settings.ban_window_minutes, settings.ban_minutes);
    tracing::warn!("login defence: {ip} banned ({details})");
    audit_chain::record(&ctx.pool, "system", ip, "ip_banned", &details).await;
    true
}

/// The ban through the one block path of `host_firewall` (refusal, then proposal or chain rule by
/// mode) until `until`; whether a rule is in Omnia's chain.
async fn firewall_drop(pool: &SqlitePool, ip: &str, until: f64) -> bool {
    // behind a trusted proxy the address may come from X-Forwarded-For: never into the host firewall (security test B1)
    let firewall_allowed = crate::firewall::host_firewall_bans_allowed();
    let req = crate::host_firewall::BlockRequest { ip, reason: REASON_FAILED_LOGINS, source: crate::host_firewall::Source::Login, expires_at: Some(until), firewall_allowed };
    crate::host_firewall::block(pool, req).await.in_chain
}

/// Ends the block of `ip`, unless a quarantine of the same address still needs it.
async fn firewall_release(pool: &SqlitePool, ip: &str) {
    let Ok(addr) = ip.parse::<IpAddr>().map(|a| a.to_canonical()) else { return };
    let quarantined: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM Quarantined_Devices WHERE TRIM(ip_address) = ? LIMIT 1").bind(addr.to_string()).fetch_optional(pool).await.unwrap_or(None);
    if quarantined.is_some() {
        return;
    }
    crate::host_firewall::unblock(pool, &addr.to_string()).await;
}

/// What [`lock_account_by_admin`] did.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum LockOutcome {
    Locked,
    /// Locked already (or the cap of locks is reached).
    AlreadyLocked,
    /// The name is the last Administrator not locked: refused (B15).
    LastAdministrator,
}

/// Whether a user named `key` (lower case, any case variant) is an Administrator.
async fn is_administrator_key(pool: &SqlitePool, key: &str) -> Result<bool, sqlx::Error> {
    let found: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM users WHERE LOWER(username) = ? AND role = 'Administrator' LIMIT 1").bind(key).fetch_optional(pool).await?;
    Ok(found.is_some())
}

/// True when locking `key` would leave no Administrator able to log in.
async fn is_last_unlocked_administrator(ctx: &AppContext, key: &str) -> Result<bool, sqlx::Error> {
    if !is_administrator_key(&ctx.pool, key).await? {
        return Ok(false);
    }
    let admins: Vec<String> = sqlx::query_scalar("SELECT DISTINCT LOWER(username) FROM users WHERE role = 'Administrator'").fetch_all(&ctx.pool).await?;
    Ok(!admins.iter().any(|other| other != key && ctx.login_defense.locked_for(other).is_none()))
}

/// An Administrator (or IT Manager) locks `username` by hand until they unlock it: its logins are
/// refused and its open sessions end. The last unlocked Administrator is never locked.
pub async fn lock_account_by_admin(ctx: &AppContext, username: &str, actor: &str, client: &str) -> Result<LockOutcome, sqlx::Error> {
    let key = user_key(username);
    if key.is_empty() {
        return Ok(LockOutcome::AlreadyLocked);
    }
    let _serial = ctx.login_defense.lock_changes.lock().await;
    if ctx.login_defense.locked_for(&key).is_some() {
        return Ok(LockOutcome::AlreadyLocked);
    }
    if is_last_unlocked_administrator(ctx, &key).await? {
        return Ok(LockOutcome::LastAdministrator);
    }
    let now = now_secs();
    if !ctx.login_defense.mark_locked(&key, MANUAL_LOCK_UNTIL, now) {
        return Ok(LockOutcome::AlreadyLocked);
    }
    let stored = async {
        ensure_tables(&ctx.pool).await?;
        sqlx::query("INSERT OR REPLACE INTO login_account_locks (username, since, until) VALUES (?, ?, ?)")
            .bind(&key)
            .bind(now)
            .bind(MANUAL_LOCK_UNTIL)
            .execute(&ctx.pool)
            .await
    }
    .await;
    if let Err(e) = stored {
        ctx.login_defense.forget_lock(&key);
        return Err(e);
    }
    crate::sessions::revoke_user(&ctx.pool, &key, "", true).await?;
    audit_chain::record(&ctx.pool, actor, client, "account_locked", &format!("user '{key}' locked by an administrator")).await;
    Ok(LockOutcome::Locked)
}

/// Lifts the ban of `ip` (an Admin, or its expiry): firewall rule, row and memory. False when
/// there was no ban.
pub async fn lift_ban(ctx: &AppContext, ip: &str, actor: &str, client: &str, why: &str) -> Result<bool, sqlx::Error> {
    let firewall: Option<bool> = sqlx::query_scalar("SELECT firewall FROM login_bans WHERE ip = ?").bind(ip).fetch_optional(&ctx.pool).await?;
    let in_memory = ctx.login_defense.bans.read().unwrap_or_else(|e| e.into_inner()).contains_key(ip);
    ctx.login_defense.forget_ban(ip);
    if firewall.is_none() && !in_memory {
        return Ok(false);
    }
    if firewall == Some(true) {
        firewall_release(&ctx.pool, ip).await;
    }
    sqlx::query("DELETE FROM login_bans WHERE ip = ?").bind(ip).execute(&ctx.pool).await?;
    audit_chain::record(&ctx.pool, actor, client, "ip_unbanned", &format!("{ip} ({why})")).await;
    Ok(true)
}

/// Unlocks a user name (an Admin, a reset of its password by the rescue key, or its expiry).
/// False when it was not locked.
pub async fn unlock_account(ctx: &AppContext, username: &str, actor: &str, client: &str, why: &str) -> Result<bool, sqlx::Error> {
    let key = user_key(username);
    let _serial = ctx.login_defense.lock_changes.lock().await;
    unlock_key(ctx, &key, actor, client, why).await
}

/// Removes the lock of `key` (the caller holds `lock_changes`).
async fn unlock_key(ctx: &AppContext, key: &str, actor: &str, client: &str, why: &str) -> Result<bool, sqlx::Error> {
    let key = key.to_string();
    let in_memory = ctx.login_defense.locks.read().unwrap_or_else(|e| e.into_inner()).contains_key(&key);
    ctx.login_defense.forget_lock(&key);
    let deleted = sqlx::query("DELETE FROM login_account_locks WHERE username = ?").bind(&key).execute(&ctx.pool).await?.rows_affected();
    if deleted == 0 && !in_memory {
        return Ok(false);
    }
    audit_chain::record(&ctx.pool, actor, client, "account_unlocked", &format!("user '{key}' ({why})")).await;
    Ok(true)
}

/// After a complete login (password and, when enrolled, second factor): forgets the failures of
/// this user name from the address (never those of other names, A2) and remembers the address; a
/// new one for an Administrator-level user is notified.
pub async fn on_login_success(ctx: &AppContext, username: &str, role: &str, ip: &str) {
    let key = user_key(username);
    ctx.login_defense.ip_failures.lock().unwrap_or_else(|e| e.into_inner()).clear_user(ip, &key);
    let (new_address, known) = match remember_ip(&ctx.pool, &key, ip).await {
        Ok(found) => found,
        Err(e) => {
            tracing::warn!("login defence: known addresses of {username} not updated: {e}");
            return;
        }
    };
    if new_address && role_level(role) >= Level::Admin && ctx.login_defense.settings().new_ip_alert_enabled {
        notify_new_ip(ctx, username, ip, new_ip_severity(ip, &known)).await;
    }
}

/// Stores `ip` among the user's last addresses; true when it is new and the user had others,
/// with the addresses known before.
async fn remember_ip(pool: &SqlitePool, key: &str, ip: &str) -> Result<(bool, Vec<String>), sqlx::Error> {
    ensure_tables(pool).await?;
    let known: Vec<String> = sqlx::query_scalar("SELECT ip FROM login_known_ips WHERE username = ?").bind(key).fetch_all(pool).await?;
    sqlx::query("INSERT INTO login_known_ips (username, ip, last_seen) VALUES (?, ?, ?) ON CONFLICT(username, ip) DO UPDATE SET last_seen = excluded.last_seen")
        .bind(key)
        .bind(ip)
        .bind(now_secs())
        .execute(pool)
        .await?;
    sqlx::query("DELETE FROM login_known_ips WHERE username = ? AND ip NOT IN (SELECT ip FROM login_known_ips WHERE username = ? ORDER BY last_seen DESC LIMIT ?)")
        .bind(key)
        .bind(key)
        .bind(KNOWN_IPS_PER_USER)
        .execute(pool)
        .await?;
    Ok((!known.is_empty() && !known.iter().any(|k| k == ip), known))
}

/// HIGH only for an outside address the user never came from. LOW for a LAN or loopback address
/// and for an IPv6 address in the same /64 as a known one (a home line's rotating private
/// addresses). The notice is kept either way; the alert channels filter by severity.
pub fn new_ip_severity(ip: &str, known: &[String]) -> &'static str {
    use std::net::IpAddr;
    let Ok(addr) = ip.parse::<IpAddr>() else { return "HIGH" };
    let local = match addr {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local() || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64),
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6.is_loopback() || (first & 0xFE00) == 0xFC00 || (first & 0xFFC0) == 0xFE80 || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_private() || v4.is_loopback())
        }
    };
    let same_line = match addr {
        IpAddr::V6(v6) => known.iter().filter_map(|k| k.parse::<std::net::Ipv6Addr>().ok()).any(|k| k.segments()[..4] == v6.segments()[..4]),
        IpAddr::V4(_) => false,
    };
    if local || same_line { "LOW" } else { "HIGH" }
}

async fn notify_new_ip(ctx: &AppContext, username: &str, ip: &str, severity: &str) {
    let threat = NewThreat {
        threat_type: NEW_IP_THREAT.into(),
        source_ip: ip.to_string(),
        details: format!("Administrator '{username}' signed in from an address not seen before: {ip}."),
        details_msg: Some(Msg::new("self_defense.new_ip_login").with("user", username).with("ip", ip)),
        severity: severity.into(),
        hostname: Some(username.to_string()),
        // a notice about this server's own accounts: not filtered by the safe-list, merged only
        // with an earlier notice of the same kind, never raised to CRITICAL by a CTI match
        scan_finding: true,
        no_cti_escalation: true,
        ..Default::default()
    };
    if let Err(e) = ctx.threats.record_threat(threat).await {
        tracing::warn!("login defence: new-address notice not recorded: {e}");
    }
    audit_chain::record(&ctx.pool, username, ip, "new_ip_login", &format!("first login of '{username}' from {ip}")).await;
}

/// Lifts the bans and account locks that ended by `now`.
pub async fn sweep(ctx: &AppContext, now: f64) {
    let bans: Vec<String> = sqlx::query_scalar("SELECT ip FROM login_bans WHERE until <= ?").bind(now).fetch_all(&ctx.pool).await.unwrap_or_default();
    for ip in bans {
        if let Err(e) = lift_ban(ctx, &ip, "system", "", "expired").await {
            tracing::warn!("login defence: expired ban of {ip} not lifted: {e}");
        }
    }
    let _serial = ctx.login_defense.lock_changes.lock().await;
    let locks: Vec<String> =
        sqlx::query_scalar("SELECT username FROM login_account_locks WHERE until <= ?").bind(now).fetch_all(&ctx.pool).await.unwrap_or_default();
    for username in locks {
        if let Err(e) = unlock_key(ctx, &username, "system", "", "expired").await {
            tracing::warn!("login defence: expired account lock not lifted: {e}");
        }
    }
    ctx.login_defense.bans.write().unwrap_or_else(|e| e.into_inner()).retain(|_, until| *until > now);
    // the stored locks are the truth: `reset-admin` (another process) may have removed one
    match sqlx::query_scalar::<_, String>("SELECT username FROM login_account_locks WHERE until > ?").bind(now).fetch_all(&ctx.pool).await {
        Ok(stored) => {
            ctx.login_defense.locks.write().unwrap_or_else(|e| e.into_inner()).retain(|key, until| *until > now && stored.contains(key));
        }
        Err(e) => {
            tracing::warn!("login defence: stored account locks not read: {e}");
            ctx.login_defense.locks.write().unwrap_or_else(|e| e.into_inner()).retain(|_, until| *until > now);
        }
    }
}

/// `reset-admin` (run on the database, the service may be running): the account it reset is
/// unlocked. A running server drops the lock from memory at its next sweep (within a minute).
pub async fn unlock_in_database(pool: &SqlitePool, username: &str) -> Result<bool, sqlx::Error> {
    ensure_tables(pool).await?;
    let deleted = sqlx::query("DELETE FROM login_account_locks WHERE username = ?").bind(user_key(username)).execute(pool).await?;
    Ok(deleted.rows_affected() > 0)
}

/// Puts the drop rules of the active bans back (iptables rules do not survive a reboot) and
/// stores whether each one is in place. A ban whose address may have come from
/// `X-Forwarded-For` (`from_header`) stays a refusal by Omnia only (B10).
pub async fn restore_firewall(ctx: &AppContext, now: f64) {
    if let Err(e) = ensure_tables(&ctx.pool).await {
        tracing::warn!("login defence: bans not restored: {e}");
        return;
    }
    let rows: Vec<(String, f64)> =
        sqlx::query_as("SELECT ip, until FROM login_bans WHERE until > ? AND from_header = 0").bind(now).fetch_all(&ctx.pool).await.unwrap_or_default();
    for (ip, until) in rows {
        let firewall = firewall_drop(&ctx.pool, &ip, until).await;
        if let Err(e) = sqlx::query("UPDATE login_bans SET firewall = ? WHERE ip = ?").bind(firewall).bind(&ip).execute(&ctx.pool).await {
            tracing::warn!("login defence: firewall state of the ban of {ip} not stored: {e}");
        }
    }
}

/// Background job: lifts expired bans at start, puts the firewall rules of the others back,
/// then lifts expired bans and locks every minute. Off in test runs.
pub async fn run(ctx: AppContext) {
    if crate::threats::is_test_env() {
        return;
    }
    sweep(&ctx, now_secs()).await;
    restore_firewall(&ctx, now_secs()).await;
    let mut tick = tokio::time::interval(SWEEP_EVERY);
    tick.tick().await;
    loop {
        tick.tick().await;
        sweep(&ctx, now_secs()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failures_count_within_the_window_and_memory_is_capped() {
        let mut failures = Failures::default();
        assert_eq!(failures.push("10.0.0.1", 0.0, 60.0), 1);
        assert_eq!(failures.push("10.0.0.1", 30.0, 60.0), 2);
        assert_eq!(failures.push("10.0.0.1", 59.0, 60.0), 3);
        // the window opened at 0 is over: a new one starts
        assert_eq!(failures.push("10.0.0.1", 61.0, 60.0), 1);
        assert_eq!(failures.push("10.0.0.1", 62.0, 60.0), 2);
        for n in 0..MAX_TRACKED + 10 {
            failures.push(&format!("k{n}"), 100.0 + n as f64, 60.0);
        }
        assert_eq!(failures.by_key.len(), MAX_TRACKED);
        assert!(!failures.by_key.contains_key("10.0.0.1"), "the oldest key went first");
        assert!(failures.by_key.contains_key(&format!("k{}", MAX_TRACKED + 9)));
        failures.clear("k2000");
        assert!(!failures.by_key.contains_key("k2000"));
    }

    #[test]
    fn loopback_garbage_and_trusted_networks_are_never_banned() {
        let trusted = vec![parse_network("192.168.10.0/24").unwrap(), parse_network("2001:db8::1").unwrap()];
        for ip in ["127.0.0.1", "127.8.0.1", "::1", "::ffff:127.0.0.1", "0.0.0.0", "not an ip", "", "192.168.10.77", "2001:db8::1"] {
            assert!(exempt(ip, &trusted), "{ip}");
        }
        for ip in ["192.168.11.1", "203.0.113.5", "2001:db8::2", "::ffff:203.0.113.5"] {
            assert!(!exempt(ip, &trusted), "{ip}");
        }
    }

    #[test]
    fn updates_are_validated_and_networks_normalised() {
        let current = LoginSettings::default();
        let body = |v: Value| v.as_object().unwrap().clone();
        let next = apply_update(&current, &body(json!({ "ban_after_failures": 5, "trusted_networks": ["10.1.2.3/8", " 192.168.1.4 ", "10.0.0.0/8"], "new_ip_alert_enabled": false }))).unwrap();
        assert_eq!(next.ban_after_failures, 5);
        assert_eq!(next.trusted_networks, ["10.0.0.0/8", "192.168.1.4/32"]);
        assert!(!next.new_ip_alert_enabled);
        assert_eq!(next.ban_minutes, current.ban_minutes, "keys not sent stay");
        for bad in [
            json!({ "ban_after_failures": 0 }),
            json!({ "ban_after_failures": 1001 }),
            json!({ "ban_window_minutes": 10_081 }),
            json!({ "ban_after_failures": "5" }),
            json!({ "ban_window_minutes": 0 }),
            json!({ "ban_minutes": 525_601 }),
            json!({ "ban_enabled": "yes" }),
            json!({ "trusted_networks": ["10.0.0.0/33"] }),
            json!({ "trusted_networks": "10.0.0.0/8" }),
            json!({ "trusted_networks": [1] }),
            json!({ "unknown": true }),
        ] {
            assert!(apply_update(&current, &body(bad.clone())).is_none(), "{bad}");
        }
        // the retired account-lock keys of an older page are ignored
        let old_page = apply_update(&current, &body(json!({ "account_lock_enabled": true, "account_lock_after": 10, "account_lock_minutes": 15 }))).unwrap();
        assert_eq!(old_page, current);
        let too_many: Vec<String> = (0..=MAX_TRUSTED_NETWORKS).map(|n| format!("10.0.{n}.0/24")).collect();
        assert!(apply_update(&current, &body(json!({ "trusted_networks": too_many }))).is_none());
    }

    #[test]
    fn a_stored_value_edited_by_hand_is_brought_into_range() {
        let stored = LoginSettings { ban_after_failures: 0, ban_minutes: 10_000_000, trusted_networks: vec!["junk".into(), "10.0.0.1".into()], ..Default::default() };
        let clean = stored.sanitized();
        assert_eq!((clean.ban_after_failures, clean.ban_minutes), (1, 525_600));
        assert_eq!(clean.trusted_networks, ["10.0.0.1/32"]);
        let defaults = serde_json::to_value(LoginSettings::default()).unwrap();
        assert_eq!(
            defaults,
            json!({ "ban_enabled": true, "ban_after_failures": 20, "ban_window_minutes": 60, "ban_minutes": 1440, "trusted_networks": [],
                    "new_ip_alert_enabled": true })
        );
    }

    #[test]
    fn a_new_admin_address_is_high_only_from_outside() {
        let known = vec!["2a02:8108:8e98:1100:1111:2222:3333:4444".to_string(), "203.0.113.5".to_string()];
        assert_eq!(new_ip_severity("192.168.50.23", &known), "LOW", "home LAN");
        assert_eq!(new_ip_severity("127.0.0.1", &known), "LOW");
        assert_eq!(new_ip_severity("100.70.1.2", &known), "LOW", "carrier-grade NAT");
        assert_eq!(new_ip_severity("fd00::5", &known), "LOW");
        assert_eq!(new_ip_severity("2a02:8108:8e98:1100:e964:e095:371d:feb9", &known), "LOW", "same home line, rotated address");
        assert_eq!(new_ip_severity("2a02:8108:8e98:1200::1", &known), "HIGH", "another /64");
        assert_eq!(new_ip_severity("198.51.100.7", &known), "HIGH");
        assert_eq!(new_ip_severity("not an ip", &known), "HIGH");
    }
}
