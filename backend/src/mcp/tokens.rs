// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part A: the tokens of the external agents: creation, hash, lookup, revocation and the
//! per-token call rate.
//!
//! A token is `omnia_mcp_` followed by 64 hex characters (32 bytes from the OS). Only its SHA-256
//! is stored (`mcp_tokens.token_hash`); the token itself is shown once, in the answer that creates
//! it, and never written to the database, a log or the call log.

use super::db;
use crate::access_control::KNOWN_ROLES;
use chrono::{DateTime, NaiveDate, SecondsFormat, Utc};
use ipnet::IpNet;
use rand::RngCore;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const TOKEN_PREFIX: &str = "omnia_mcp_";
/// Random bytes behind a token.
const TOKEN_BYTES: usize = 32;
/// A presented token longer than this is not looked up.
const TOKEN_MAX_CHARS: usize = 128;
pub const MAX_LIVE_TOKENS: i64 = 32;
pub const NAME_MAX_CHARS: usize = 64;
pub const RATE_DEFAULT: i64 = 60;
pub const RATE_MIN: i64 = 10;
pub const RATE_MAX: i64 = 600;
const MAX_ALLOWED_IPS: usize = 32;
/// A new token expires after this many days unless the admin chooses a date (or clears it).
pub const DEFAULT_EXPIRY_DAYS: i64 = 90;
/// What an explicit "any address" choice is stored as: both families, every address. An empty
/// list is the legacy form of the same thing and is only kept for tokens made before 0.3.0.
pub const ANY_ADDRESS: [&str; 2] = ["0.0.0.0/0", "::/0"];
const MAX_TOOLS: usize = 128;
const RATE_WINDOW: Duration = Duration::from_secs(60);

/// Now as stored in the MCP tables: RFC 3339, UTC, whole seconds (text order is time order).
pub fn now_text() -> String {
    stamp(Utc::now())
}

pub fn stamp(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Secs, true)
}

pub fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// A new token from the OS random source.
pub fn new_token() -> String {
    let mut bytes = [0u8; TOKEN_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("{TOKEN_PREFIX}{}", hex::encode(bytes))
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Replaces every token-looking run (`omnia_mcp_` and what follows) by `omnia_mcp_[redacted]`,
/// so a token an agent pastes into its arguments never reaches the call log.
pub fn redact(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(TOKEN_PREFIX) {
        out.push_str(&rest[..at]);
        out.push_str(TOKEN_PREFIX);
        out.push_str("[redacted]");
        let after = &rest[at + TOKEN_PREFIX.len()..];
        let skip = after.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-')).unwrap_or(after.len());
        rest = &after[skip..];
    }
    out.push_str(rest);
    out
}

/// A refused settings request: the code part D translates and an English detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub code: &'static str,
    pub detail: String,
}

fn refusal(code: &'static str, detail: impl Into<String>) -> Refusal {
    Refusal { code, detail: detail.into() }
}

/// Validated fields of a POST (all, defaults filled) or a PUT (only those given).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TokenInput {
    pub name: Option<String>,
    pub role: Option<String>,
    pub tools: Option<Vec<String>>,
    pub allowed_ips: Option<Vec<String>>,
    pub rate_per_minute: Option<i64>,
    /// `Some(None)` clears the date.
    pub expires_at: Option<Option<String>>,
}

fn parse_name(value: &Value) -> Result<String, Refusal> {
    let name = value.as_str().map(str::trim).unwrap_or_default();
    let count = name.chars().count();
    if count == 0 || count > NAME_MAX_CHARS || name.chars().any(char::is_control) {
        return Err(refusal("invalid_name", format!("the name must have 1 to {NAME_MAX_CHARS} characters")));
    }
    Ok(name.to_string())
}

fn parse_role(value: &Value) -> Result<String, Refusal> {
    value
        .as_str()
        .and_then(|r| KNOWN_ROLES.iter().find(|known| **known == r.trim()))
        .map(|r| r.to_string())
        .ok_or_else(|| refusal("invalid_role", format!("role must be one of {}", KNOWN_ROLES.join(", "))))
}

/// Tool names, each known to `known`, duplicates dropped (order kept).
fn parse_tools(value: &Value, known: &dyn Fn(&str) -> bool) -> Result<Vec<String>, Refusal> {
    let items = value.as_array().ok_or_else(|| refusal("invalid_input", "tools must be a list of tool names"))?;
    if items.len() > MAX_TOOLS {
        return Err(refusal("invalid_input", "too many tools"));
    }
    let mut out: Vec<String> = Vec::new();
    for item in items {
        let name = item.as_str().ok_or_else(|| refusal("invalid_input", "tools must be a list of tool names"))?;
        if !known(name) {
            return Err(refusal("unknown_tool", "a listed tool does not exist"));
        }
        if !out.iter().any(|n| n == name) {
            out.push(name.to_string());
        }
    }
    Ok(out)
}

/// An IP address or a CIDR (IPv4 or IPv6), in canonical form (host bits of a CIDR cleared).
pub fn parse_address(raw: &str) -> Result<String, Refusal> {
    let raw = raw.trim();
    let bad = || refusal("invalid_cidr", "every allowed address must be an IP address or a CIDR");
    if raw.contains('/') {
        let net: IpNet = raw.parse().map_err(|_| bad())?;
        return Ok(net.trunc().to_string());
    }
    let ip: IpAddr = raw.parse().map_err(|_| bad())?;
    Ok(ip.to_canonical().to_string())
}

fn parse_addresses(value: &Value) -> Result<Vec<String>, Refusal> {
    if value.is_null() {
        return Ok(Vec::new());
    }
    let items = value.as_array().ok_or_else(|| refusal("invalid_cidr", "allowed_ips must be a list of addresses"))?;
    if items.len() > MAX_ALLOWED_IPS {
        return Err(refusal("invalid_cidr", format!("at most {MAX_ALLOWED_IPS} allowed addresses")));
    }
    let mut out: Vec<String> = Vec::new();
    for item in items {
        let entry = parse_address(item.as_str().ok_or_else(|| refusal("invalid_cidr", "allowed_ips must be a list of addresses"))?)?;
        if !out.contains(&entry) {
            out.push(entry);
        }
    }
    Ok(out)
}

fn parse_rate(value: &Value) -> Result<i64, Refusal> {
    if value.is_null() {
        return Ok(RATE_DEFAULT);
    }
    value
        .as_i64()
        .filter(|r| (RATE_MIN..=RATE_MAX).contains(r))
        .ok_or_else(|| refusal("invalid_rate", format!("calls per minute must be from {RATE_MIN} to {RATE_MAX}")))
}

/// An RFC 3339 time or a date (`YYYY-MM-DD`, the token then ends at the end of that day, UTC), in
/// the future. Answers the stored form.
pub fn parse_expiry(value: &Value, now: DateTime<Utc>) -> Result<Option<String>, Refusal> {
    let bad = || refusal("invalid_expiry", "the expiry must be a future date (YYYY-MM-DD) or an RFC 3339 time");
    let raw = match value {
        Value::Null => return Ok(None),
        Value::String(s) if s.trim().is_empty() => return Ok(None),
        Value::String(s) => s.trim(),
        _ => return Err(bad()),
    };
    let at = match DateTime::parse_from_rfc3339(raw) {
        Ok(at) => at.with_timezone(&Utc),
        Err(_) => {
            let day = NaiveDate::parse_from_str(raw, "%Y-%m-%d").map_err(|_| bad())?;
            day.and_hms_opt(23, 59, 59).ok_or_else(bad)?.and_utc()
        }
    };
    if at <= now {
        return Err(bad());
    }
    Ok(Some(stamp(at)))
}

/// Validates a body. `creating`: name and role are required, the rest gets defaults.
pub fn parse_input(body: &Value, creating: bool, known_tool: &dyn Fn(&str) -> bool) -> Result<TokenInput, Refusal> {
    let map: &Map<String, Value> = body.as_object().ok_or_else(|| refusal("invalid_input", "the body must be a JSON object"))?;
    let mut input = TokenInput::default();
    match map.get("name") {
        Some(v) => input.name = Some(parse_name(v)?),
        None if creating => return Err(refusal("invalid_name", "a name is required")),
        None => {}
    }
    match map.get("role") {
        Some(v) => input.role = Some(parse_role(v)?),
        None if creating => return Err(refusal("invalid_role", "a role is required")),
        None => {}
    }
    if let Some(v) = map.get("tools") {
        input.tools = Some(if v.is_null() { Vec::new() } else { parse_tools(v, known_tool)? });
    }
    if let Some(v) = map.get("allowed_ips") {
        input.allowed_ips = Some(parse_addresses(v)?);
    }
    if let Some(v) = map.get("rate_per_minute") {
        input.rate_per_minute = Some(parse_rate(v)?);
    }
    if let Some(v) = map.get("expires_at") {
        input.expires_at = Some(parse_expiry(v, Utc::now())?);
    }
    // an empty address list used to mean "any address" by accident: now it must be chosen
    let any_chosen = map.get("any_address").and_then(Value::as_bool) == Some(true);
    let list_given_empty = input.allowed_ips.as_ref().is_some_and(Vec::is_empty);
    if (creating && input.allowed_ips.is_none()) || list_given_empty {
        if !any_chosen {
            return Err(refusal("addresses_required", "list the addresses allowed to use this token, or choose \"any address\" explicitly"));
        }
        input.allowed_ips = Some(ANY_ADDRESS.iter().map(|a| a.to_string()).collect());
    }
    if creating {
        input.tools.get_or_insert_with(Vec::new);
        input.rate_per_minute.get_or_insert(RATE_DEFAULT);
        // no date given: the default lifetime (an explicit empty date still means "never")
        input.expires_at.get_or_insert_with(|| Some(stamp(Utc::now() + chrono::Duration::days(DEFAULT_EXPIRY_DAYS))));
    }
    Ok(input)
}

/// Whether `ip` may use a token restricted to `allowed` (empty = any address).
pub fn address_allowed(allowed: &[String], ip: &str) -> bool {
    if allowed.is_empty() {
        return true;
    }
    let Ok(ip) = ip.parse::<IpAddr>().map(|ip| ip.to_canonical()) else { return false };
    allowed.iter().any(|entry| match entry.parse::<IpNet>() {
        Ok(net) => net.contains(&ip),
        Err(_) => entry.parse::<IpAddr>().is_ok_and(|e| e.to_canonical() == ip),
    })
}

fn list_of(stored: &str) -> Vec<String> {
    serde_json::from_str(stored).unwrap_or_default()
}

fn to_json_list(items: &[String]) -> String {
    serde_json::to_string(items).unwrap_or_else(|_| "[]".into())
}

/// One token row, never the hash.
#[derive(Debug, Clone, PartialEq)]
pub struct TokenRow {
    pub id: i64,
    pub name: String,
    pub role: String,
    pub tools: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub rate_per_minute: i64,
    pub expires_at: Option<String>,
    pub created_at: String,
    pub created_by: String,
    pub last_used_at: Option<String>,
    pub last_ip: Option<String>,
    pub revoked_at: Option<String>,
    pub revoked_by: Option<String>,
}

const COLUMNS: &str = "id, name, role, tools_json, allowed_ips_json, rate_per_minute, expires_at, created_at, created_by, \
     last_used_at, last_ip, revoked_at, revoked_by";

fn row_of(r: &sqlx::sqlite::SqliteRow) -> TokenRow {
    TokenRow {
        id: r.get("id"),
        name: r.get("name"),
        role: r.get("role"),
        tools: list_of(&r.get::<String, _>("tools_json")),
        allowed_ips: list_of(&r.get::<String, _>("allowed_ips_json")),
        rate_per_minute: r.get("rate_per_minute"),
        expires_at: r.get("expires_at"),
        created_at: r.get("created_at"),
        created_by: r.get("created_by"),
        last_used_at: r.get("last_used_at"),
        last_ip: r.get("last_ip"),
        revoked_at: r.get("revoked_at"),
        revoked_by: r.get("revoked_by"),
    }
}

impl TokenRow {
    pub fn expired(&self, now: &str) -> bool {
        self.expires_at.as_deref().is_some_and(|at| at <= now)
    }

    pub fn to_json(&self, calls_24h: i64) -> Value {
        json!({
            "id": self.id, "name": self.name, "role": self.role, "tools": self.tools, "allowed_ips": self.allowed_ips,
            "rate_per_minute": self.rate_per_minute, "expires_at": self.expires_at, "created_at": self.created_at,
            "created_by": self.created_by, "last_used_at": self.last_used_at, "last_ip": self.last_ip,
            "revoked_at": self.revoked_at, "revoked_by": self.revoked_by, "calls_24h": calls_24h,
            "legacy_open": self.allowed_ips.is_empty(),
        })
    }
}

/// Every token, newest first (empty while the schema does not exist).
pub async fn list(pool: &SqlitePool) -> Result<Vec<TokenRow>, sqlx::Error> {
    if !db::schema_present(pool).await? {
        return Ok(Vec::new());
    }
    let rows = sqlx::query(&format!("SELECT {COLUMNS} FROM mcp_tokens ORDER BY id DESC")).fetch_all(pool).await?;
    Ok(rows.iter().map(row_of).collect())
}

pub async fn load(pool: &SqlitePool, id: i64) -> Result<Option<TokenRow>, sqlx::Error> {
    if !db::schema_present(pool).await? {
        return Ok(None);
    }
    let row = sqlx::query(&format!("SELECT {COLUMNS} FROM mcp_tokens WHERE id = ?")).bind(id).fetch_optional(pool).await?;
    Ok(row.as_ref().map(row_of))
}

/// Tokens neither revoked nor expired.
pub async fn live_count(pool: &SqlitePool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT COUNT(*) FROM mcp_tokens WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)")
        .bind(now_text())
        .fetch_one(pool)
        .await
}

async fn name_taken(pool: &SqlitePool, name: &str, except: Option<i64>) -> Result<bool, sqlx::Error> {
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_tokens WHERE name = ? AND revoked_at IS NULL AND id != ?")
        .bind(name)
        .bind(except.unwrap_or(-1))
        .fetch_one(pool)
        .await?;
    Ok(n > 0)
}

/// What a write of the settings routes can answer besides success.
#[derive(Debug)]
pub enum WriteError {
    Refused(Refusal),
    NotFound,
    Storage(sqlx::Error),
}

impl From<sqlx::Error> for WriteError {
    fn from(e: sqlx::Error) -> Self {
        WriteError::Storage(e)
    }
}

fn duplicate_name() -> WriteError {
    WriteError::Refused(refusal("duplicate_name", "another active token has this name"))
}

/// Creates a token from a validated POST body. Answers the row and the token, which the caller
/// sends once and never keeps.
pub async fn create(pool: &SqlitePool, input: &TokenInput, created_by: &str) -> Result<(TokenRow, String), WriteError> {
    db::ensure_schema(pool).await?;
    let name = input.name.clone().unwrap_or_default();
    if live_count(pool).await? >= MAX_LIVE_TOKENS {
        return Err(WriteError::Refused(refusal("too_many", format!("at most {MAX_LIVE_TOKENS} active tokens"))));
    }
    if name_taken(pool, &name, None).await? {
        return Err(duplicate_name());
    }
    let token = new_token();
    let inserted = sqlx::query(
        "INSERT INTO mcp_tokens (name, token_hash, role, tools_json, allowed_ips_json, rate_per_minute, expires_at, created_at, created_by) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&name)
    .bind(hash_token(&token))
    .bind(input.role.clone().unwrap_or_default())
    .bind(to_json_list(input.tools.as_deref().unwrap_or_default()))
    .bind(to_json_list(input.allowed_ips.as_deref().unwrap_or_default()))
    .bind(input.rate_per_minute.unwrap_or(RATE_DEFAULT))
    .bind(input.expires_at.clone().flatten())
    .bind(now_text())
    .bind(created_by)
    .execute(pool)
    .await;
    let id = match inserted {
        Ok(done) => done.last_insert_rowid(),
        // a concurrent create took the name between the check and the insert
        Err(e) if e.to_string().contains("UNIQUE") => return Err(duplicate_name()),
        Err(e) => return Err(e.into()),
    };
    let row = load(pool, id).await?.ok_or(WriteError::NotFound)?;
    Ok((row, token))
}

/// Changes the given fields of a token that is not revoked.
pub async fn update(pool: &SqlitePool, id: i64, input: &TokenInput) -> Result<TokenRow, WriteError> {
    let Some(current) = load(pool, id).await? else { return Err(WriteError::NotFound) };
    if current.revoked_at.is_some() {
        return Err(WriteError::Refused(refusal("already_revoked", "this token is revoked")));
    }
    if let Some(name) = &input.name {
        if name_taken(pool, name, Some(id)).await? {
            return Err(duplicate_name());
        }
    }
    let updated = sqlx::query(
        "UPDATE mcp_tokens SET name = ?, role = ?, tools_json = ?, allowed_ips_json = ?, rate_per_minute = ?, expires_at = ? \
         WHERE id = ? AND revoked_at IS NULL",
    )
    .bind(input.name.as_ref().unwrap_or(&current.name))
    .bind(input.role.as_ref().unwrap_or(&current.role))
    .bind(to_json_list(input.tools.as_ref().unwrap_or(&current.tools)))
    .bind(to_json_list(input.allowed_ips.as_ref().unwrap_or(&current.allowed_ips)))
    .bind(input.rate_per_minute.unwrap_or(current.rate_per_minute))
    .bind(input.expires_at.clone().unwrap_or(current.expires_at.clone()))
    .bind(id)
    .execute(pool)
    .await;
    match updated {
        Ok(done) if done.rows_affected() == 0 => Err(WriteError::Refused(refusal("already_revoked", "this token is revoked"))),
        Ok(_) => load(pool, id).await?.ok_or(WriteError::NotFound),
        Err(e) if e.to_string().contains("UNIQUE") => Err(duplicate_name()),
        Err(e) => Err(e.into()),
    }
}

pub async fn revoke(pool: &SqlitePool, id: i64, by: &str) -> Result<TokenRow, WriteError> {
    let Some(current) = load(pool, id).await? else { return Err(WriteError::NotFound) };
    if current.revoked_at.is_some() {
        return Err(WriteError::Refused(refusal("already_revoked", "this token is already revoked")));
    }
    let done = sqlx::query("UPDATE mcp_tokens SET revoked_at = ?, revoked_by = ? WHERE id = ? AND revoked_at IS NULL")
        .bind(now_text())
        .bind(by)
        .bind(id)
        .execute(pool)
        .await?;
    if done.rows_affected() == 0 {
        return Err(WriteError::Refused(refusal("already_revoked", "this token is already revoked")));
    }
    let hash: String = sqlx::query_scalar("SELECT token_hash FROM mcp_tokens WHERE id = ?").bind(id).fetch_one(pool).await?;
    forget_rate(&hash);
    load(pool, id).await?.ok_or(WriteError::NotFound)
}

/// A token that authenticated: its row and its hash (the key of the per-token rate).
#[derive(Debug, Clone)]
pub struct Authenticated {
    pub row: TokenRow,
    pub hash: String,
}

/// Why a presented token was not accepted. The agent sees 401 for all but `Storage`.
#[derive(Debug, PartialEq, Eq)]
pub enum AuthFailure {
    Missing,
    Unknown,
    Revoked,
    Expired,
    Storage,
}

/// The bearer token of an `Authorization` value, if any (scheme case-insensitive).
pub fn bearer(header: Option<&str>) -> Option<&str> {
    let (scheme, token) = header?.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    Some(token.trim()).filter(|t| !t.is_empty())
}

fn storage_failure(e: sqlx::Error) -> AuthFailure {
    tracing::error!("MCP token lookup failed: {e}");
    AuthFailure::Storage
}

/// Looks up a presented token by its hash, compares the hash in constant time and refuses
/// revoked and expired tokens.
pub async fn authenticate(pool: &SqlitePool, presented: Option<&str>) -> Result<Authenticated, AuthFailure> {
    let Some(token) = presented.filter(|t| t.len() <= TOKEN_MAX_CHARS && t.starts_with(TOKEN_PREFIX)) else {
        return Err(if presented.is_some() { AuthFailure::Unknown } else { AuthFailure::Missing });
    };
    if !db::schema_present(pool).await.map_err(storage_failure)? {
        return Err(AuthFailure::Unknown);
    }
    let hash = hash_token(token);
    let row = sqlx::query(&format!("SELECT {COLUMNS}, token_hash FROM mcp_tokens WHERE token_hash = ?"))
        .bind(&hash)
        .fetch_optional(pool)
        .await
        .map_err(storage_failure)?;
    let Some(row) = row else { return Err(AuthFailure::Unknown) };
    let stored: String = row.get("token_hash");
    if !constant_time_eq(stored.as_bytes(), hash.as_bytes()) {
        return Err(AuthFailure::Unknown);
    }
    let token_row = row_of(&row);
    if token_row.revoked_at.is_some() {
        return Err(AuthFailure::Revoked);
    }
    if token_row.expired(&now_text()) {
        return Err(AuthFailure::Expired);
    }
    Ok(Authenticated { row: token_row, hash })
}

/// Records the last use of a token (time and client address).
pub async fn touch(pool: &SqlitePool, id: i64, ip: &str) {
    if let Err(e) = sqlx::query("UPDATE mcp_tokens SET last_used_at = ?, last_ip = ? WHERE id = ?").bind(now_text()).bind(ip).bind(id).execute(pool).await {
        tracing::warn!("MCP token {id}: last use not recorded: {e}");
    }
}

/// Fixed one-minute windows per token hash: (window start, calls in it). Live tokens are at most
/// 32, revoked ones are forgotten, and stale windows are dropped when the map grows.
static RATES: Mutex<Option<HashMap<String, (Instant, i64)>>> = Mutex::new(None);
const RATES_MAX_KEYS: usize = 256;

/// Takes `calls` from the token's minute. `Err(seconds)` when the minute is used up: the time
/// until the window ends.
pub fn take_rate(hash: &str, per_minute: i64, calls: i64) -> Result<(), u64> {
    let now = Instant::now();
    let mut guard = RATES.lock().unwrap_or_else(|e| e.into_inner());
    let map = guard.get_or_insert_with(HashMap::new);
    if map.len() >= RATES_MAX_KEYS && !map.contains_key(hash) {
        map.retain(|_, (start, _)| now.duration_since(*start) < RATE_WINDOW);
    }
    let window = map.entry(hash.to_string()).or_insert((now, 0));
    if now.duration_since(window.0) >= RATE_WINDOW {
        *window = (now, 0);
    }
    if window.1 + calls > per_minute {
        let left = RATE_WINDOW.saturating_sub(now.duration_since(window.0));
        return Err(left.as_secs().max(1));
    }
    window.1 += calls;
    Ok(())
}

fn forget_rate(hash: &str) {
    if let Some(map) = RATES.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        map.remove(hash);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn memory() -> SqlitePool {
        sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap()
    }

    fn any_tool(name: &str) -> bool {
        ["list_devices", "omnia_overview"].contains(&name)
    }

    #[test]
    fn tokens_are_random_prefixed_and_hashed() {
        let (a, b) = (new_token(), new_token());
        assert_ne!(a, b);
        assert!(a.starts_with(TOKEN_PREFIX));
        assert_eq!(a.len(), TOKEN_PREFIX.len() + 2 * TOKEN_BYTES);
        assert_eq!(hash_token("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert!(constant_time_eq(b"same", b"same"));
        assert!(!constant_time_eq(b"same", b"sama"));
        assert!(!constant_time_eq(b"same", b"same!"));
    }

    #[test]
    fn redaction_hides_every_token() {
        let token = new_token();
        let text = format!(r#"{{"note":"use {token} please","b":"x{token}"}}"#);
        let clean = redact(&text);
        assert!(!clean.contains(&token[TOKEN_PREFIX.len()..]), "{clean}");
        assert_eq!(clean.matches("omnia_mcp_[redacted]").count(), 2);
        assert_eq!(redact("nothing here"), "nothing here");
    }

    #[test]
    fn bearer_is_read_case_insensitively() {
        assert_eq!(bearer(Some("Bearer abc")), Some("abc"));
        assert_eq!(bearer(Some("bearer  abc ")), Some("abc"));
        assert_eq!(bearer(Some("Basic abc")), None);
        assert_eq!(bearer(Some("Bearer ")), None);
        assert_eq!(bearer(None), None);
    }

    #[test]
    fn create_body_is_validated_with_codes() {
        assert_eq!(parse_input(&json!({"name": "agent", "role": "Viewer"}), true, &any_tool).unwrap_err().code, "addresses_required");
        let ok = parse_input(&json!({"name": " agent ", "role": "Viewer", "any_address": true}), true, &any_tool).unwrap();
        assert_eq!(ok.name.as_deref(), Some("agent"));
        assert_eq!(ok.allowed_ips, Some(ANY_ADDRESS.iter().map(|a| a.to_string()).collect::<Vec<_>>()));
        assert!(ok.expires_at.clone().flatten().is_some(), "a new token gets the default expiry");
        assert_eq!(ok.rate_per_minute, Some(RATE_DEFAULT));
        assert_eq!(ok.tools, Some(Vec::new()));
        let code = |body: Value| parse_input(&body, true, &any_tool).unwrap_err().code;
        assert_eq!(code(json!([])), "invalid_input");
        assert_eq!(code(json!({"role": "Viewer"})), "invalid_name");
        assert_eq!(code(json!({"name": "x".repeat(65), "role": "Viewer"})), "invalid_name");
        assert_eq!(code(json!({"name": "a\u{7}b", "role": "Viewer"})), "invalid_name");
        assert_eq!(code(json!({"name": "a", "role": "Root"})), "invalid_role");
        assert_eq!(code(json!({"name": "a", "role": "Viewer", "tools": ["nope"]})), "unknown_tool");
        assert_eq!(code(json!({"name": "a", "role": "Viewer", "tools": "list_devices"})), "invalid_input");
        assert_eq!(code(json!({"name": "a", "role": "Viewer", "allowed_ips": ["10.0.0.0/33"]})), "invalid_cidr");
        assert_eq!(code(json!({"name": "a", "role": "Viewer", "rate_per_minute": 9})), "invalid_rate");
        assert_eq!(code(json!({"name": "a", "role": "Viewer", "rate_per_minute": 601})), "invalid_rate");
        assert_eq!(code(json!({"name": "a", "role": "Viewer", "expires_at": "2001-01-01"})), "invalid_expiry");
        assert_eq!(code(json!({"name": "a", "role": "Viewer", "expires_at": "tomorrow"})), "invalid_expiry");
        let full = parse_input(
            &json!({"name": "a", "role": "Administrator", "tools": ["list_devices", "list_devices"], "allowed_ips": ["10.1.2.3/24", "::ffff:10.0.0.9"], "rate_per_minute": 600, "expires_at": "2999-01-01"}),
            true,
            &any_tool,
        )
        .unwrap();
        assert_eq!(full.tools, Some(vec!["list_devices".to_string()]));
        assert_eq!(full.allowed_ips, Some(vec!["10.1.2.0/24".to_string(), "10.0.0.9".to_string()]));
        assert_eq!(full.expires_at, Some(Some("2999-01-01T23:59:59Z".to_string())));
        // a PUT changes only what it names; null clears the expiry
        let partial = parse_input(&json!({"expires_at": null}), false, &any_tool).unwrap();
        assert_eq!(partial, TokenInput { expires_at: Some(None), ..Default::default() });
    }

    #[test]
    fn addresses_restrict_the_client() {
        let allowed = vec!["10.1.2.0/24".to_string(), "192.168.5.9".to_string(), "fd00::/8".to_string()];
        assert!(address_allowed(&[], "8.8.8.8"));
        assert!(address_allowed(&allowed, "10.1.2.200"));
        assert!(address_allowed(&allowed, "192.168.5.9"));
        assert!(address_allowed(&allowed, "::ffff:192.168.5.9"));
        assert!(address_allowed(&allowed, "fd12::1"));
        assert!(!address_allowed(&allowed, "10.1.3.1"));
        assert!(!address_allowed(&allowed, "127.0.0.1"));
        assert!(!address_allowed(&allowed, "not-an-ip"));
    }

    #[test]
    fn rate_counts_per_token_minute() {
        let hash = hash_token(&new_token());
        for _ in 0..10 {
            assert!(take_rate(&hash, 10, 1).is_ok());
        }
        let wait = take_rate(&hash, 10, 1).unwrap_err();
        assert!((1..=60).contains(&wait));
        // another token has its own minute
        assert!(take_rate(&hash_token(&new_token()), 10, 1).is_ok());
        forget_rate(&hash);
        assert!(take_rate(&hash, 10, 1).is_ok());
    }

    #[tokio::test]
    async fn create_update_revoke_and_authenticate() {
        let pool = memory().await;
        let input = parse_input(&json!({"name": "agent", "role": "Viewer", "tools": ["list_devices"], "any_address": true}), true, &any_tool).unwrap();
        let (row, token) = create(&pool, &input, "admin").await.unwrap();
        assert_eq!(row.tools, vec!["list_devices"]);
        let stored: String = sqlx::query_scalar("SELECT token_hash FROM mcp_tokens").fetch_one(&pool).await.unwrap();
        assert_eq!(stored, hash_token(&token));
        assert!(!stored.contains(&token[TOKEN_PREFIX.len()..]));
        let auth = authenticate(&pool, Some(&token)).await.unwrap();
        assert_eq!(auth.row.id, row.id);
        assert_eq!(authenticate(&pool, None).await.unwrap_err(), AuthFailure::Missing);
        assert_eq!(authenticate(&pool, Some("omnia_mcp_wrong")).await.unwrap_err(), AuthFailure::Unknown);
        assert_eq!(authenticate(&pool, Some("not-a-token")).await.unwrap_err(), AuthFailure::Unknown);
        // the same name is refused while the first is live
        assert!(matches!(create(&pool, &input, "admin").await, Err(WriteError::Refused(r)) if r.code == "duplicate_name"));
        let edit = parse_input(&json!({"role": "Administrator", "rate_per_minute": 100}), false, &any_tool).unwrap();
        let edited = update(&pool, row.id, &edit).await.unwrap();
        assert_eq!((edited.role.as_str(), edited.rate_per_minute, edited.name.as_str()), ("Administrator", 100, "agent"));
        // an expired token no longer authenticates
        sqlx::query("UPDATE mcp_tokens SET expires_at = '2001-01-01T00:00:00Z'").execute(&pool).await.unwrap();
        assert_eq!(authenticate(&pool, Some(&token)).await.unwrap_err(), AuthFailure::Expired);
        let revoked = revoke(&pool, row.id, "admin").await.unwrap();
        assert_eq!(revoked.revoked_by.as_deref(), Some("admin"));
        assert_eq!(authenticate(&pool, Some(&token)).await.unwrap_err(), AuthFailure::Revoked);
        assert!(matches!(revoke(&pool, row.id, "admin").await, Err(WriteError::Refused(r)) if r.code == "already_revoked"));
        assert!(matches!(update(&pool, row.id, &edit).await, Err(WriteError::Refused(r)) if r.code == "already_revoked"));
        assert!(matches!(revoke(&pool, 999, "admin").await, Err(WriteError::NotFound)));
        // the revoked name is free again
        assert!(create(&pool, &input, "admin").await.is_ok());
    }

    #[tokio::test]
    async fn at_most_32_live_tokens() {
        let pool = memory().await;
        for n in 0..MAX_LIVE_TOKENS {
            let input = parse_input(&json!({"name": format!("a{n}"), "role": "Viewer", "any_address": true}), true, &any_tool).unwrap();
            create(&pool, &input, "admin").await.unwrap();
        }
        let input = parse_input(&json!({"name": "one more", "role": "Viewer", "any_address": true}), true, &any_tool).unwrap();
        assert!(matches!(create(&pool, &input, "admin").await, Err(WriteError::Refused(r)) if r.code == "too_many"));
    }
}
