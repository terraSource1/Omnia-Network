// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Outbound consent (release 0.3.0, ADR 0001 section 1): Omnia makes no connection to a public
//! service until an admin granted `egress_consent`, and then only for the groups that are on.
//!
//! Settings (`system_settings`): `egress_consent` = `unset` | `granted` | `denied`, and one switch
//! per group (`egress_threat_feeds`, `egress_threat_news`, `egress_vuln_lists`,
//! `egress_update_check`, `egress_rules_auto`) = `true` | `false`. Missing means passive: consent
//! `unset`, every group off.
//!
//! The policy is kept in memory (loaded at start, replaced by the PUT) so every downloader asks
//! [`allowed`] without a database round trip. Until it is loaded, test runs allow everything (their
//! downloaders are mocks) and any other process allows nothing.
//!
//! - `GET /api/egress/consent` (Admin) -> `{consent, groups: [{id, enabled, hosts}]}`
//! - `PUT /api/egress/consent` (Admin) with the same shape (every key optional)

use crate::context::AppContext;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::net::SocketAddr;
use std::sync::RwLock;

pub const KEY_CONSENT: &str = "egress_consent";
const PATH: &str = "/api/egress/consent";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Consent {
    Unset,
    Granted,
    Denied,
}

impl Consent {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unset => "unset",
            Self::Granted => "granted",
            Self::Denied => "denied",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "unset" => Some(Self::Unset),
            "granted" => Some(Self::Granted),
            "denied" => Some(Self::Denied),
            _ => None,
        }
    }
}

/// One kind of outbound traffic, with its own switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    ThreatFeeds,
    ThreatNews,
    VulnLists,
    UpdateCheck,
    RulesAuto,
}

impl Group {
    pub const ALL: [Group; 5] = [Self::ThreatFeeds, Self::ThreatNews, Self::VulnLists, Self::UpdateCheck, Self::RulesAuto];

    pub fn id(self) -> &'static str {
        match self {
            Self::ThreatFeeds => "threat_feeds",
            Self::ThreatNews => "threat_news",
            Self::VulnLists => "vuln_lists",
            Self::UpdateCheck => "update_check",
            Self::RulesAuto => "rules_auto",
        }
    }

    /// The `system_settings` key of the group's switch.
    pub fn key(self) -> String {
        format!("egress_{}", self.id())
    }

    fn index(self) -> usize {
        Self::ALL.iter().position(|g| *g == self).unwrap_or(0)
    }

    /// The hosts the group contacts, from the constants of the code that contacts them.
    pub fn hosts(self) -> Vec<String> {
        let mut hosts: Vec<String> = match self {
            Self::ThreatFeeds => crate::threat_feeds::SOURCES.iter().map(|s| s.url).chain([crate::malware_feed::MALWAREBAZAAR_URL]).filter_map(host_of).collect(),
            Self::ThreatNews => crate::threat_news::sources::SOURCES
                .iter()
                .filter(|s| s.format != crate::threat_news::sources::Format::Kev)
                .filter_map(|s| host_of(s.url))
                .collect(),
            Self::VulnLists => crate::vuln::feeds::ALLOWED_HOSTS.iter().map(|h| h.to_string()).collect(),
            Self::UpdateCheck | Self::RulesAuto => crate::updates::http::ALLOWED_HOSTS.iter().map(|h| h.to_string()).collect(),
        };
        hosts.sort();
        hosts.dedup();
        hosts
    }
}

fn host_of(url: &str) -> Option<String> {
    reqwest::Url::parse(url).ok()?.host_str().map(str::to_string)
}

/// The consent and the group switches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub consent: Consent,
    on: [bool; 5],
}

impl Policy {
    /// What a fresh install has: nothing asked, nothing on.
    pub const PASSIVE: Policy = Policy { consent: Consent::Unset, on: [false; 5] };
    /// What every version before 0.3.0 did: everything allowed (a run whose migration failed on
    /// an existing install, `good_neighbour::run_at_startup`).
    pub const LEGACY: Policy = Policy { consent: Consent::Granted, on: [true; 5] };

    pub fn allows(&self, group: Group) -> bool {
        self.consent == Consent::Granted && self.on[group.index()]
    }

    pub fn group_on(&self, group: Group) -> bool {
        self.on[group.index()]
    }

    pub fn with_group(mut self, group: Group, on: bool) -> Self {
        self.on[group.index()] = on;
        self
    }

    pub fn with_consent(mut self, consent: Consent) -> Self {
        self.consent = consent;
        self
    }
}

static POLICY: RwLock<Option<Policy>> = RwLock::new(None);

/// Whether `group` may contact its hosts now.
pub fn allowed(group: Group) -> bool {
    match *POLICY.read().unwrap_or_else(|e| e.into_inner()) {
        Some(policy) => policy.allows(group),
        None => cfg!(test) || crate::threats::is_test_env(),
    }
}

/// Replaces the policy every downloader sees.
pub fn set_policy(policy: Policy) {
    *POLICY.write().unwrap_or_else(|e| e.into_inner()) = Some(policy);
}

async fn get_setting(pool: &SqlitePool, key: &str) -> Option<String> {
    sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(key).fetch_optional(pool).await.ok().flatten()
}

async fn put_setting(pool: &SqlitePool, key: &str, value: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(key)
        .bind(value)
        .execute(pool)
        .await
        .map(|_| ())
}

/// The stored policy; anything missing or unreadable is the passive value.
pub async fn load_policy(pool: &SqlitePool) -> Policy {
    load_policy_over(pool, Policy::PASSIVE).await
}

/// The stored policy; anything missing or unreadable takes its value from `base`.
pub async fn load_policy_over(pool: &SqlitePool, base: Policy) -> Policy {
    let consent = get_setting(pool, KEY_CONSENT).await.and_then(|v| Consent::parse(&v)).unwrap_or(base.consent);
    let mut policy = base.with_consent(consent);
    for group in Group::ALL {
        let on = get_setting(pool, &group.key()).await.map_or(base.group_on(group), |v| v.trim().eq_ignore_ascii_case("true"));
        policy = policy.with_group(group, on);
    }
    policy
}

/// Reads the stored policy and makes it the one in force (start of the server).
pub async fn load_into_memory(pool: &SqlitePool) -> Policy {
    let policy = load_policy(pool).await;
    set_policy(policy);
    policy
}

async fn save_policy(pool: &SqlitePool, policy: Policy) -> Result<(), sqlx::Error> {
    put_setting(pool, KEY_CONSENT, policy.consent.as_str()).await?;
    for group in Group::ALL {
        put_setting(pool, &group.key(), if policy.group_on(group) { "true" } else { "false" }).await?;
    }
    Ok(())
}

/// The answer of both routes.
pub fn describe(policy: Policy) -> Value {
    let groups: Vec<Value> = Group::ALL.iter().map(|g| json!({ "id": g.id(), "enabled": policy.group_on(*g), "hosts": g.hosts() })).collect();
    json!({ "consent": policy.consent.as_str(), "groups": groups })
}

/// Applies a PUT body to `current`: `{consent?, groups?: [{id, enabled}]}`. Unknown ids or values
/// are refused.
pub fn parse_update(current: Policy, body: &[u8]) -> Option<Policy> {
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) else { return None };
    let mut policy = current;
    for (key, value) in &map {
        match key.as_str() {
            "consent" => policy = policy.with_consent(Consent::parse(value.as_str()?)?),
            "groups" => {
                for entry in value.as_array()? {
                    let id = entry.get("id").and_then(Value::as_str)?;
                    let enabled = entry.get("enabled").and_then(Value::as_bool)?;
                    let group = Group::ALL.iter().find(|g| g.id() == id)?;
                    policy = policy.with_group(*group, enabled);
                }
            }
            _ => return None,
        }
    }
    Some(policy)
}

fn changes(before: Policy, after: Policy) -> String {
    let mut parts = Vec::new();
    if before.consent != after.consent {
        parts.push(format!("consent: {} -> {}", before.consent.as_str(), after.consent.as_str()));
    }
    for group in Group::ALL {
        if before.group_on(group) != after.group_on(group) {
            parts.push(format!("{}: {} -> {}", group.id(), before.group_on(group), after.group_on(group)));
        }
    }
    parts.join(", ")
}

fn refused(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({ "detail": code, "code": code, "error": code }))).into_response()
}

/// `GET /api/egress/consent`
pub async fn get_consent(State(ctx): State<AppContext>) -> Response {
    Json(describe(load_policy(&ctx.pool).await)).into_response()
}

/// `PUT /api/egress/consent`
pub async fn put_consent(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let before = load_policy(&ctx.pool).await;
    let Some(after) = parse_update(before, &body) else { return refused(StatusCode::BAD_REQUEST, "invalid_request") };
    if let Err(e) = save_policy(&ctx.pool, after).await {
        tracing::warn!("Could not save the outbound consent: {e}");
        return refused(StatusCode::INTERNAL_SERVER_ERROR, "storage_failed");
    }
    set_policy(after);
    let user = crate::security_routes::current_user(&ctx, peer, &headers, PATH).await;
    let ip = crate::firewall::client_ip(peer.ip(), &headers);
    crate::audit_chain::record(&ctx.pool, &user, &ip, "settings_changed:egress", &changes(before, after)).await;
    Json(describe(after)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_is_allowed_before_consent_even_with_every_group_on() {
        let mut policy = Policy::PASSIVE;
        for group in Group::ALL {
            policy = policy.with_group(group, true);
        }
        for consent in [Consent::Unset, Consent::Denied] {
            assert!(Group::ALL.iter().all(|g| !policy.with_consent(consent).allows(*g)), "{consent:?}");
        }
        assert!(Group::ALL.iter().all(|g| policy.with_consent(Consent::Granted).allows(*g)));
    }

    #[test]
    fn granted_consent_opens_only_the_groups_that_are_on() {
        let policy = Policy::PASSIVE.with_consent(Consent::Granted).with_group(Group::UpdateCheck, true);
        assert!(policy.allows(Group::UpdateCheck));
        assert!(!policy.allows(Group::ThreatFeeds) && !policy.allows(Group::RulesAuto));
    }

    #[tokio::test]
    async fn the_legacy_base_fills_only_what_is_missing() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::query("CREATE TABLE system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)").execute(&pool).await.unwrap();
        assert_eq!(load_policy(&pool).await, Policy::PASSIVE);
        assert_eq!(load_policy_over(&pool, Policy::LEGACY).await, Policy::LEGACY);
        put_setting(&pool, &Group::ThreatNews.key(), "false").await.unwrap();
        let policy = load_policy_over(&pool, Policy::LEGACY).await;
        assert!(policy.allows(Group::ThreatFeeds) && !policy.allows(Group::ThreatNews), "a stored switch is kept");
    }

    #[test]
    fn every_group_names_its_hosts_from_the_code() {
        for group in Group::ALL {
            assert!(!group.hosts().is_empty(), "{}", group.id());
        }
        assert!(Group::ThreatFeeds.hosts().contains(&"feodotracker.abuse.ch".to_string()));
        assert!(Group::VulnLists.hosts().contains(&"nvd.nist.gov".to_string()));
        assert!(Group::UpdateCheck.hosts().contains(&"api.github.com".to_string()));
    }

    #[test]
    fn an_update_changes_only_what_it_names_and_refuses_the_rest() {
        let body = br#"{"consent":"granted","groups":[{"id":"threat_news","enabled":true}]}"#;
        let policy = parse_update(Policy::PASSIVE, body).unwrap();
        assert!(policy.allows(Group::ThreatNews) && !policy.allows(Group::ThreatFeeds));
        assert_eq!(changes(Policy::PASSIVE, policy), "consent: unset -> granted, threat_news: false -> true");
        for bad in [&b"[]"[..], br#"{"consent":"yes"}"#, br#"{"groups":[{"id":"nope","enabled":true}]}"#, br#"{"groups":[{"id":"threat_news","enabled":1}]}"#, br#"{"other":1}"#] {
            assert!(parse_update(Policy::PASSIVE, bad).is_none(), "{}", String::from_utf8_lossy(bad));
        }
    }

    #[tokio::test]
    async fn a_database_without_the_keys_is_passive_and_saved_values_come_back() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::query("CREATE TABLE system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)").execute(&pool).await.unwrap();
        assert_eq!(load_policy(&pool).await, Policy::PASSIVE);
        let policy = Policy::PASSIVE.with_consent(Consent::Granted).with_group(Group::VulnLists, true);
        save_policy(&pool, policy).await.unwrap();
        assert_eq!(load_policy(&pool).await, policy);
    }
}
