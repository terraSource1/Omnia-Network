// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Strong passwords (session 19k, self-defence section "passwords"). One check for every path that
//! sets a password: first-run setup, the rescue reset, user create/edit by an Admin
//! and the `reset-admin` CLI. Existing passwords keep working; the rule applies when one is set.
//!
//! Default rule: at least 12 characters, at least 3 of 4 classes (lower, upper, digit, symbol), not
//! a common password (`password_policy_common.txt`, compared case-insensitively), not containing
//! the username (usernames of 3+ characters), at most 128 characters (Argon2 cost). With the switch
//! off only the field checks each route had before apply.
//!
//! Stored with `self_defense_store` under `self_defense.passwords`. Routes:
//! `GET/PUT /api/security/self-defense/passwords` (Admin) and `GET /api/security/password-policy`
//! (public: the setup page has no session; it answers the rule, never anything about an account).

use crate::context::AppContext;
use crate::firewall::client_ip;
use crate::self_defense_store;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::net::SocketAddr;

pub const SECTION: &str = "passwords";
/// Longer passwords only cost Argon2 time; nobody types more.
pub const MAX_LENGTH: usize = 128;
const MIN_LENGTH_RANGE: (u32, u32) = (8, 64);
const MIN_CLASSES_RANGE: (u32, u32) = (1, 4);
/// Shorter usernames ("ab") would refuse half of all passwords.
const MIN_USERNAME_LEN: usize = 3;
/// Embedded once; scanned in place, so nothing is copied into memory.
const COMMON: &str = include_str!("password_policy_common.txt");
const CONSOLE_ACTOR: &str = "local console";

pub const TOO_SHORT: &str = "too_short";
pub const FEW_CLASSES: &str = "few_classes";
pub const COMMON_PASSWORD: &str = "common";
pub const CONTAINS_USERNAME: &str = "contains_username";
pub const TOO_LONG: &str = "too_long";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PasswordPolicy {
    pub enabled: bool,
    pub min_length: u32,
    pub min_classes: u32,
    pub block_common: bool,
    pub block_username: bool,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self { enabled: true, min_length: 12, min_classes: 3, block_common: true, block_username: true }
    }
}

impl PasswordPolicy {
    /// A stored value out of range (edited by hand) falls back into range, never below the floor.
    fn clamped(self) -> Self {
        Self {
            min_length: self.min_length.clamp(MIN_LENGTH_RANGE.0, MIN_LENGTH_RANGE.1),
            min_classes: self.min_classes.clamp(MIN_CLASSES_RANGE.0, MIN_CLASSES_RANGE.1),
            ..self
        }
    }
}

pub async fn load(pool: &SqlitePool) -> PasswordPolicy {
    self_defense_store::load::<PasswordPolicy>(pool, SECTION).await.clamped()
}

fn classes(password: &str) -> u32 {
    let has = |test: fn(char) -> bool| u32::from(password.chars().any(test));
    has(char::is_lowercase) + has(char::is_uppercase) + has(|c| c.is_ascii_digit()) + has(|c| !c.is_alphanumeric())
}

/// Common as it is, or once the digits and symbols around it are taken off
/// ("Password12345!" is "password" with a counter and a symbol added).
pub fn is_common(password: &str) -> bool {
    let lowered = password.to_lowercase();
    let core = lowered.trim_matches(|c: char| !c.is_alphabetic());
    COMMON.lines().any(|line| !line.starts_with('#') && (line == lowered || (core.chars().count() >= 4 && line == core)))
}

/// The reasons `password` breaks `policy` (empty: it passes), in a fixed order.
pub fn check_with(policy: &PasswordPolicy, password: &str, username: &str) -> Result<(), Vec<&'static str>> {
    if !policy.enabled {
        return Ok(());
    }
    let length = password.chars().count();
    let mut reasons = Vec::new();
    if length < policy.min_length as usize {
        reasons.push(TOO_SHORT);
    }
    if classes(password) < policy.min_classes {
        reasons.push(FEW_CLASSES);
    }
    if policy.block_common && is_common(password) {
        reasons.push(COMMON_PASSWORD);
    }
    let username = username.trim().to_lowercase();
    if policy.block_username && username.chars().count() >= MIN_USERNAME_LEN && password.to_lowercase().contains(&username) {
        reasons.push(CONTAINS_USERNAME);
    }
    if length > MAX_LENGTH {
        reasons.push(TOO_LONG);
    }
    if reasons.is_empty() {
        Ok(())
    } else {
        Err(reasons)
    }
}

/// The stored rule applied to `password` of `username`.
pub async fn check(pool: &SqlitePool, password: &str, username: &str) -> Result<(), Vec<&'static str>> {
    check_with(&load(pool).await, password, username)
}

/// 400 `weak_password` with the reasons.
pub fn weak_password(reasons: &[&str]) -> Response {
    let body = json!({ "detail": "weak_password", "code": "weak_password", "error": "weak_password", "reasons": reasons });
    (StatusCode::BAD_REQUEST, Json(body)).into_response()
}

/// For the routes: `Err` carries the refusal to send back.
pub async fn ensure_strong(pool: &SqlitePool, password: &str, username: &str) -> Result<(), Response> {
    check(pool, password, username).await.map_err(|reasons| weak_password(&reasons))
}

fn invalid_request() -> Response {
    let body = json!({ "detail": "invalid_request", "code": "invalid_request", "error": "invalid_request" });
    (StatusCode::BAD_REQUEST, Json(body)).into_response()
}

/// The fields sent replace the current ones; a wrong type or a value out of range refuses all.
fn updated(current: PasswordPolicy, body: &Value) -> Option<PasswordPolicy> {
    let object = body.as_object()?;
    let flag = |name: &str, current: bool| match object.get(name) {
        None => Some(current),
        Some(value) => value.as_bool(),
    };
    let number = |name: &str, current: u32, (low, high): (u32, u32)| match object.get(name) {
        None => Some(current),
        Some(value) => value.as_u64().filter(|n| (u64::from(low)..=u64::from(high)).contains(n)).map(|n| n as u32),
    };
    Some(PasswordPolicy {
        enabled: flag("enabled", current.enabled)?,
        min_length: number("min_length", current.min_length, MIN_LENGTH_RANGE)?,
        min_classes: number("min_classes", current.min_classes, MIN_CLASSES_RANGE)?,
        block_common: flag("block_common", current.block_common)?,
        block_username: flag("block_username", current.block_username)?,
    })
}

async fn get_policy(State(ctx): State<AppContext>) -> Response {
    Json(load(&ctx.pool).await).into_response()
}

/// Who changed a self-defence section: the session's user, or the local console (no session).
pub(crate) async fn actor(ctx: &AppContext, headers: &HeaderMap) -> String {
    let Some(token) = crate::access_control::session_token(headers) else {
        return CONSOLE_ACTOR.to_string();
    };
    match crate::sessions::validate(&ctx.pool, &token, false).await {
        Ok(crate::sessions::Validation::Active(session)) => session.username,
        _ => CONSOLE_ACTOR.to_string(),
    }
}

async fn put_policy(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let current = load(&ctx.pool).await;
    let Some(policy) = serde_json::from_slice::<Value>(&body).ok().and_then(|body| updated(current, &body)) else {
        return invalid_request();
    };
    if let Err(e) = self_defense_store::save(&ctx.pool, SECTION, &policy).await {
        tracing::error!("could not save the password policy: {e}");
        return crate::py_compat::internal_server_error();
    }
    let details = serde_json::to_string(&policy).unwrap_or_default();
    let ip = client_ip(peer.ip(), &headers);
    crate::audit_chain::record(&ctx.pool, &actor(&ctx, &headers).await, &ip, "settings_changed:passwords", &details).await;
    Json(policy).into_response()
}

pub fn routes() -> Router<AppContext> {
    Router::new()
        .route("/api/security/self-defense/passwords", get(get_policy).put(put_policy))
        .route("/api/security/password-policy", get(get_policy))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reasons(password: &str, username: &str) -> Vec<&'static str> {
        check_with(&PasswordPolicy::default(), password, username).err().unwrap_or_default()
    }

    #[test]
    fn the_default_rule_refuses_each_weakness_with_its_reason() {
        assert_eq!(reasons("Short-1a", "anna"), vec![TOO_SHORT]);
        assert_eq!(reasons("alllowercaseletters", "anna"), vec![FEW_CLASSES]);
        assert_eq!(reasons("Password2025!", "anna"), vec![COMMON_PASSWORD]);
        assert_eq!(reasons("PASSWORD2025!", "anna"), vec![COMMON_PASSWORD], "compared case-insensitively");
        assert_eq!(reasons("Marco-Rossi-2026", "rossi"), vec![CONTAINS_USERNAME]);
        assert_eq!(reasons("Marco-ROSSI-2026", " Rossi "), vec![CONTAINS_USERNAME]);
        let long = format!("Aa1-{}", "x".repeat(MAX_LENGTH));
        assert_eq!(reasons(&long, "anna"), vec![TOO_LONG]);
        assert_eq!(reasons("abc", "abc"), vec![TOO_SHORT, FEW_CLASSES, CONTAINS_USERNAME]);
    }

    #[test]
    fn a_strong_password_passes_and_short_usernames_are_not_matched() {
        assert_eq!(check_with(&PasswordPolicy::default(), "Tram-Verde-Lago-42", "anna"), Ok(()));
        assert_eq!(check_with(&PasswordPolicy::default(), "Ab-Tram-Verde-42", "ab"), Ok(()));
        // three classes are enough: no symbol
        assert_eq!(check_with(&PasswordPolicy::default(), "TramVerdeLago42", "anna"), Ok(()));
        // a symbol counts as a class, letters of any alphabet too
        assert_eq!(check_with(&PasswordPolicy::default(), "Übergrößenträger ß 9", "anna"), Ok(()));
        let exactly_max = format!("Aa1-{}", "x".repeat(MAX_LENGTH - 4));
        assert_eq!(check_with(&PasswordPolicy::default(), &exactly_max, "anna"), Ok(()));
    }

    #[test]
    fn every_switch_turns_its_rule_off() {
        let off = PasswordPolicy { enabled: false, ..PasswordPolicy::default() };
        assert_eq!(check_with(&off, "a", "a"), Ok(()));
        let relaxed = PasswordPolicy { min_length: 8, min_classes: 1, block_common: false, block_username: false, ..PasswordPolicy::default() };
        assert_eq!(check_with(&relaxed, "password123", "password"), Ok(()));
        assert_eq!(check_with(&relaxed, "short", "x"), Err(vec![TOO_SHORT]));
    }

    #[test]
    fn the_common_list_is_lower_case_and_about_a_thousand_entries() {
        let entries: Vec<&str> = COMMON.lines().filter(|l| !l.starts_with('#') && !l.is_empty()).collect();
        assert!((900..=2500).contains(&entries.len()), "{} entries", entries.len());
        assert!(entries.iter().all(|e| *e == e.to_lowercase() && e.trim() == *e));
        assert!(is_common("123456") && is_common("Qwerty123") && !is_common("Tram-Verde-Lago-42"));
        assert!(!is_common("# common passwords"), "comment lines are not entries");
        assert!(is_common("Password12345!") && is_common("2024!Qwerty#") && !is_common("Lantern-Quiet-77"));
    }

    #[test]
    fn a_put_changes_only_the_fields_sent_and_refuses_bad_values() {
        let current = PasswordPolicy::default();
        let changed = updated(current.clone(), &json!({ "min_length": 16, "block_common": false })).unwrap();
        assert_eq!(changed, PasswordPolicy { min_length: 16, block_common: false, ..current.clone() });
        for bad in [json!({ "min_length": 7 }), json!({ "min_length": 65 }), json!({ "min_classes": 0 }), json!({ "min_classes": 5 }),
                    json!({ "enabled": "yes" }), json!({ "min_length": 12.5 }), json!({ "min_length": -1 }), json!([1])] {
            assert_eq!(updated(current.clone(), &bad), None, "{bad}");
        }
    }

    #[test]
    fn a_stored_value_out_of_range_is_brought_back_into_range() {
        let stored = PasswordPolicy { min_length: 2, min_classes: 9, ..PasswordPolicy::default() };
        assert_eq!(stored.clamped(), PasswordPolicy { min_length: 8, min_classes: 4, ..PasswordPolicy::default() });
    }
}
