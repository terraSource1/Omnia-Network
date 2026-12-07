// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part C: the sync job (every 6 hours, one account at a time) and the store of resources, findings and
//! not-checked APIs.
//!
//! One sync of an account: open its credentials (`secret_box`), read everything (`provider_collect`),
//! upsert the resources (first/last seen), delete the ones gone from a complete read of their API,
//! store what could not be read, evaluate the rules over the stored resources, upsert the findings
//! (resolve the ones gone, reopen the ones back) and raise one threat per new HIGH/CRITICAL finding.
//! Nothing is kept in memory between syncs.

use super::db;
use super::http::Client;
use super::link::{self, LinkIndex};
use super::model::{clean, Caps, CollectError, Credentials, KINDS};
use super::rules::{self, Stored};
use crate::context::AppContext;
use crate::server_msg::Msg;
use crate::threats::NewThreat;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

/// An account is synced again after this long.
pub const SYNC_EVERY: Duration = Duration::from_secs(6 * 3600);
/// How often the job looks for an account due (one SQLite read while no account exists).
const TICK: Duration = Duration::from_secs(10 * 60);
/// Environment switch: `OMNIA_CLOUD=off` stops the job.
pub const ENV: &str = "OMNIA_CLOUD";
/// `cloud_not_checked.code` of a rule that could not be decided because the provider does not
/// report a value (e.g. Hetzner volume encryption); the api is `rule:<rule_id>`.
pub const NOT_REPORTED: &str = "not_reported";
/// `cloud_not_checked` entry of a read cut at `Caps.max_resources`: api `limit:max_resources`, code `too_many`.
pub const CAP_API: &str = "limit:max_resources";
pub const TOO_MANY: &str = "too_many";

static RUNNING: AtomicBool = AtomicBool::new(false);
static TEST_BASE: Mutex<Option<String>> = Mutex::new(None);

/// Held while a sync runs: one at a time in the whole process.
pub struct RunGuard(());

impl Drop for RunGuard {
    fn drop(&mut self) {
        RUNNING.store(false, Ordering::SeqCst);
    }
}

/// The guard, unless a sync is already running.
pub fn try_begin() -> Option<RunGuard> {
    (!RUNNING.swap(true, Ordering::SeqCst)).then_some(RunGuard(()))
}

/// Points every cloud call of this process at a loopback mock (integration tests only; there is no
/// route, setting or environment variable for it, and it is ignored outside the test environment).
#[doc(hidden)]
pub fn use_loopback_mock(base: &str) {
    drop(Client::for_tests(base)); // panics unless the base is loopback
    *TEST_BASE.lock().unwrap_or_else(|e| e.into_inner()) = Some(base.to_string());
}

/// The HTTP client of the routes and the job.
pub fn client() -> Client {
    let base = TEST_BASE.lock().unwrap_or_else(|e| e.into_inner()).clone();
    match base {
        Some(base) if crate::threats::is_test_env() => Client::for_tests(&base),
        _ => Client::new(),
    }
}

/// The schema plus the column this part owns (`threat_at`: when the finding raised its threat).
pub async fn ensure_store(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    db::ensure_schema(pool).await?;
    let has: Option<i64> = sqlx::query_scalar("SELECT 1 FROM pragma_table_info('cloud_findings') WHERE name = 'threat_at'").fetch_optional(pool).await?;
    if has.is_none() {
        sqlx::query("ALTER TABLE cloud_findings ADD COLUMN threat_at TEXT").execute(pool).await?;
    }
    Ok(())
}

/// The resource kinds an API name covers, for "complete read" decisions. An API that is not
/// recognised covers every kind (nothing is deleted or resolved on its account then).
pub fn kinds_of_api(api: &str) -> Vec<&'static str> {
    let a: String = api.chars().filter(char::is_ascii_alphanumeric).collect::<String>().to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| a.contains(w));
    if has(&["region", "callerid", "sts", "token", "identity", "subscription", "project", "location"]) {
        return KINDS.to_vec();
    }
    if has(&["dbinstance", "rds", "sql", "database"]) {
        return vec!["database"];
    }
    if has(&["snapshot"]) {
        return vec!["snapshot"];
    }
    if has(&["securitygroup", "firewall", "nsg", "networksecurity"]) {
        return vec!["firewall"];
    }
    if has(&["volume", "disk"]) {
        return vec!["disk"];
    }
    if has(&["address", "publicip", "primaryip", "floatingip"]) {
        return vec!["public_ip"];
    }
    if has(&["instance", "server", "virtualmachine", "vm", "networkinterface", "nic"]) {
        return vec!["vm"];
    }
    if has(&["bucket", "s3", "storage", "publicaccessblock"]) {
        return vec!["bucket"];
    }
    if has(&["accountsummary", "mfa", "root"]) {
        return vec!["account"];
    }
    if has(&["accesskey", "user", "credentialreport"]) {
        return vec!["key"];
    }
    if has(&["trail", "audit", "diagnostic", "activitylog", "logging", "monitor"]) {
        return vec!["audit_log"];
    }
    if has(&["iam"]) {
        return vec!["key", "account"];
    }
    KINDS.to_vec()
}

/// What one sync did.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SyncReport {
    /// `ok`, `partial` (some APIs not checked), `error` (nothing read), stored in
    /// `cloud_accounts.last_status` (`running` while it runs); `skipped` (no such account) is not stored.
    pub status: String,
    pub error: String,
    pub resources: usize,
    pub deleted: usize,
    pub findings_open: usize,
    pub resolved: usize,
    pub threats: usize,
}

struct Account {
    provider: String,
    name: String,
    sealed: String,
    config: Value,
}

async fn load_account(pool: &SqlitePool, id: i64) -> Result<Option<Account>, sqlx::Error> {
    let row: Option<(String, String, String, String)> = sqlx::query_as("SELECT provider, name, credentials_sealed, config_json FROM cloud_accounts WHERE id = ?")
        .bind(id)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|(provider, name, sealed, config)| Account { provider, name, sealed, config: serde_json::from_str(&config).unwrap_or_else(|_| json!({})) }))
}

/// The credentials of an account, opened. The error never carries their content.
pub fn open_credentials(sealed: &str) -> Result<Credentials, CollectError> {
    let plain = crate::secret_box::open(sealed).map_err(|_| CollectError::AuthFailed)?;
    match serde_json::from_str::<Value>(&plain) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(CollectError::AuthFailed),
    }
}

async fn set_status(pool: &SqlitePool, id: i64, now: &str, status: &str, error: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE cloud_accounts SET last_sync_at = ?, last_status = ?, last_error = ? WHERE id = ?")
        .bind(now)
        .bind(status)
        .bind(error)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

type ResourceRow = (i64, String, String, String, String);
const RESOURCE_COLUMNS: &str = "SELECT id, kind, provider_id, name, data_json FROM cloud_resources WHERE account_id = ? ORDER BY id";

fn stored(rows: Vec<ResourceRow>) -> Vec<Stored> {
    rows.into_iter().map(|(rid, kind, provider_id, name, data)| Stored { id: rid, kind, provider_id, name, data: serde_json::from_str(&data).unwrap_or(Value::Null) }).collect()
}

/// The stored resources of an account (the rules read only these).
pub async fn stored_resources(pool: &SqlitePool, account_id: i64) -> Result<Vec<Stored>, sqlx::Error> {
    Ok(stored(sqlx::query_as(RESOURCE_COLUMNS).bind(account_id).fetch_all(pool).await?))
}

/// KEV CVEs per VM resource id, through the agent each VM is linked to.
fn kev_by_vm(index: &LinkIndex, per_agent: &HashMap<i64, Vec<String>>, resources: &[Stored]) -> HashMap<i64, Vec<String>> {
    resources
        .iter()
        .filter(|r| r.kind == "vm")
        .filter_map(|vm| {
            let agent = index.link(&vm.provider_id, &vm.name, &vm.data)?.agent_id?;
            Some((vm.id, per_agent.get(&agent)?.clone()))
        })
        .collect()
}

/// Syncs one account now (callers hold `try_begin`'s guard). Storage errors are returned (the account
/// shows `error` / `storage_error`); provider errors become the account status and its "not checked" list.
pub async fn sync_account(ctx: &AppContext, id: i64) -> Result<SyncReport, sqlx::Error> {
    sync_account_with_caps(ctx, id, Caps::for_profile(ctx.settings.lite)).await
}

/// `sync_account` with explicit size limits (tests use a small cap).
#[doc(hidden)]
pub async fn sync_account_with_caps(ctx: &AppContext, id: i64, caps: Caps) -> Result<SyncReport, sqlx::Error> {
    let result = sync_inner(ctx, id, caps).await;
    if result.is_err() {
        let _ = sqlx::query("UPDATE cloud_accounts SET last_status = 'error', last_error = 'storage_error' WHERE id = ? AND last_status = 'running'").bind(id).execute(&ctx.pool).await;
    }
    result
}

async fn sync_inner(ctx: &AppContext, id: i64, caps: Caps) -> Result<SyncReport, sqlx::Error> {
    let pool = &ctx.pool;
    ensure_store(pool).await?;
    let Some(account) = load_account(pool, id).await? else {
        return Ok(SyncReport { status: "skipped".into(), ..Default::default() });
    };
    let creds = match open_credentials(&account.sealed) {
        Ok(creds) => creds,
        Err(e) => {
            tracing::warn!("Cloud account #{id}: credentials could not be opened");
            set_status(pool, id, &crate::util_time::now_iso(), "error", e.code()).await?;
            return Ok(SyncReport { status: "error".into(), error: e.code().into(), ..Default::default() });
        }
    };
    // shown as "running" until the read ends (`ok`, `partial` or `error`)
    sqlx::query("UPDATE cloud_accounts SET last_status = 'running' WHERE id = ?").bind(id).execute(pool).await?;
    let mut collection = super::provider_collect(&account.provider, &client(), &creds, &account.config, &caps).await;
    drop(creds);
    let truncated = collection.resources.len() >= caps.max_resources;
    collection.resources.truncate(caps.max_resources);
    let now = crate::util_time::now_iso();

    // kinds whose API was read completely: only their missing resources are deleted; a read cut at
    // the cap is incomplete everywhere (nothing deleted, nothing resolved)
    let mut incomplete: HashSet<&'static str> = collection.not_checked.iter().flat_map(|(api, _)| kinds_of_api(api)).collect();
    if truncated {
        incomplete.extend(KINDS);
    }

    // read before the write transaction: the devices and agents a VM can be linked to
    let index = LinkIndex::load(pool).await;
    let kev_per_agent = link::kev_by_agent(pool).await;
    let mut tx = pool.begin().await?;
    let mut seen: HashSet<i64> = HashSet::new();
    for r in &collection.resources {
        if !KINDS.contains(&r.kind.as_str()) || r.provider_id.is_empty() {
            continue;
        }
        let rid: i64 = sqlx::query_scalar(
            "INSERT INTO cloud_resources (account_id, kind, provider_id, region, name, data_json, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(account_id, kind, provider_id) DO UPDATE SET region = excluded.region, name = excluded.name, data_json = excluded.data_json, last_seen = excluded.last_seen \
             RETURNING id",
        )
        .bind(id)
        .bind(&r.kind)
        .bind(clean(&r.provider_id))
        .bind(clean(&r.region))
        .bind(clean(&r.name))
        .bind(r.data.to_string())
        .bind(&now)
        .bind(&now)
        .fetch_one(&mut *tx)
        .await?;
        seen.insert(rid);
    }
    let read = collection.resources.len();
    drop(collection.resources);

    let existing: Vec<(i64, String)> = sqlx::query_as("SELECT id, kind FROM cloud_resources WHERE account_id = ?").bind(id).fetch_all(&mut *tx).await?;
    let mut deleted = 0;
    for (rid, kind) in existing {
        if seen.contains(&rid) || incomplete.contains(kind.as_str()) {
            continue;
        }
        sqlx::query("DELETE FROM cloud_resources WHERE id = ?").bind(rid).execute(&mut *tx).await?;
        deleted += 1;
    }

    // what this read could not check, and the rules it could not decide
    let resources = stored(sqlx::query_as(RESOURCE_COLUMNS).bind(id).fetch_all(&mut *tx).await?);
    let kev = kev_by_vm(&index, &kev_per_agent, &resources);
    let evaluation = rules::evaluate(&resources, &kev);
    let names: HashMap<i64, String> = resources.iter().map(|r| (r.id, if r.name.is_empty() { r.provider_id.clone() } else { r.name.clone() })).collect();
    drop(resources);

    sqlx::query("DELETE FROM cloud_not_checked WHERE account_id = ?").bind(id).execute(&mut *tx).await?;
    let mut not_checked: Vec<(String, &str)> = collection.not_checked.iter().map(|(api, e)| (clean(api), e.code())).collect();
    let undecided: HashSet<&str> = evaluation.unknown.iter().map(|(_, rule)| *rule).collect();
    not_checked.extend(undecided.iter().map(|rule| (format!("rule:{rule}"), NOT_REPORTED)));
    if truncated {
        not_checked.push((CAP_API.to_string(), TOO_MANY));
    }
    for (api, code) in &not_checked {
        sqlx::query("INSERT OR REPLACE INTO cloud_not_checked (account_id, api, code, at) VALUES (?, ?, ?, ?)").bind(id).bind(api).bind(code).bind(&now).execute(&mut *tx).await?;
    }

    // findings: upsert the current ones (a resolved one reopens and may raise its threat again)
    let mut current: HashSet<(i64, &str)> = HashSet::new();
    for f in &evaluation.findings {
        let mut detail = f.detail.clone();
        if let Some(map) = detail.as_object_mut() {
            map.insert("resource_name".into(), json!(names.get(&f.resource_id).cloned().unwrap_or_default()));
        }
        sqlx::query(
            "INSERT INTO cloud_findings (account_id, resource_id, rule_id, severity, detail_json, first_seen, last_seen, resolved_at) VALUES (?, ?, ?, ?, ?, ?, ?, NULL) \
             ON CONFLICT(account_id, resource_id, rule_id) DO UPDATE SET severity = excluded.severity, detail_json = excluded.detail_json, \
             last_seen = excluded.last_seen, threat_at = CASE WHEN cloud_findings.resolved_at IS NULL THEN cloud_findings.threat_at ELSE NULL END, resolved_at = NULL",
        )
        .bind(id)
        .bind(f.resource_id)
        .bind(f.rule_id)
        .bind(f.severity)
        .bind(detail.to_string())
        .bind(&now)
        .bind(&now)
        .execute(&mut *tx)
        .await?;
        current.insert((f.resource_id, f.rule_id));
    }
    // open findings no longer found are resolved, unless the rule could not be decided this time
    let undecided_pairs: HashSet<(i64, &str)> = evaluation.unknown.iter().copied().collect();
    let open: Vec<(i64, i64, String)> = sqlx::query_as("SELECT id, resource_id, rule_id FROM cloud_findings WHERE account_id = ? AND resolved_at IS NULL").bind(id).fetch_all(&mut *tx).await?;
    let mut resolved = 0;
    for (fid, rid, rule) in &open {
        let key = (*rid, rule.as_str());
        if truncated || current.contains(&key) || undecided_pairs.contains(&key) {
            continue;
        }
        sqlx::query("UPDATE cloud_findings SET resolved_at = ? WHERE id = ?").bind(&now).bind(fid).execute(&mut *tx).await?;
        resolved += 1;
    }

    let (status, error) = match (read, collection.not_checked.first()) {
        (_, None) if truncated => ("partial", TOO_MANY),
        (_, None) => ("ok", ""),
        (0, Some((_, e))) => ("error", e.code()),
        (_, Some((_, e))) => ("partial", e.code()),
    };
    let still_there = sqlx::query("UPDATE cloud_accounts SET last_sync_at = ?, last_status = ?, last_error = ? WHERE id = ?")
        .bind(&now)
        .bind(status)
        .bind(error)
        .bind(id)
        .execute(&mut *tx)
        .await?
        .rows_affected()
        > 0;
    if !still_there {
        // deleted while it was being read: nothing of it is kept
        tx.rollback().await?;
        return Ok(SyncReport { status: "skipped".into(), ..Default::default() });
    }
    tx.commit().await?;

    let threats = raise_threats(ctx, id, &account.name).await?;
    let findings_open: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM cloud_findings WHERE account_id = ? AND resolved_at IS NULL").bind(id).fetch_one(pool).await?;
    tracing::info!("Cloud account #{id} synced: {status}, {read} resources read, {deleted} removed, {findings_open} open findings, {resolved} resolved, {threats} alerts");
    Ok(SyncReport { status: status.into(), error: error.into(), resources: read, deleted, findings_open: findings_open as usize, resolved, threats })
}

/// The translatable text of a cloud threat (one literal code per rule, `server_msg.cloud.threat.<id>`).
pub fn threat_msg(rule_id: &str) -> Option<Msg> {
    Some(match rule_id {
        "mgmt_port_open" => Msg::new("cloud.threat.mgmt_port_open"),
        "no_firewall" => Msg::new("cloud.threat.no_firewall"),
        "bucket_public" => Msg::new("cloud.threat.bucket_public"),
        "snapshot_public" => Msg::new("cloud.threat.snapshot_public"),
        "database_public" => Msg::new("cloud.threat.database_public"),
        "root_no_mfa" => Msg::new("cloud.threat.root_no_mfa"),
        "root_access_keys" => Msg::new("cloud.threat.root_access_keys"),
        "key_old" => Msg::new("cloud.threat.key_old"),
        "key_unused" => Msg::new("cloud.threat.key_unused"),
        "disk_unencrypted" => Msg::new("cloud.threat.disk_unencrypted"),
        "database_unencrypted" => Msg::new("cloud.threat.database_unencrypted"),
        "audit_log_off" => Msg::new("cloud.threat.audit_log_off"),
        "vm_exploited_vuln" => Msg::new("cloud.threat.vm_exploited_vuln"),
        _ => return None,
    })
}

/// Threat type of a cloud rule in `Network_Threats`.
pub fn threat_type(rule_id: &str) -> String {
    format!("CLOUD_{}", rule_id.to_ascii_uppercase())
}

/// One threat per open HIGH/CRITICAL finding that has not raised one yet (new, or reopened).
async fn raise_threats(ctx: &AppContext, account_id: i64, account_name: &str) -> Result<usize, sqlx::Error> {
    let due: Vec<(i64, i64, String, String, String)> = sqlx::query_as(
        "SELECT id, resource_id, rule_id, severity, detail_json FROM cloud_findings \
         WHERE account_id = ? AND resolved_at IS NULL AND threat_at IS NULL AND severity IN ('HIGH', 'CRITICAL') ORDER BY id",
    )
    .bind(account_id)
    .fetch_all(&ctx.pool)
    .await?;
    let mut raised = 0;
    for (fid, resource_id, rule_id, severity, detail) in due {
        let Some(msg) = threat_msg(&rule_id) else { continue };
        let detail: Value = serde_json::from_str(&detail).unwrap_or(Value::Null);
        let resource = match detail["resource_name"].as_str().filter(|n| !n.is_empty()) {
            Some(name) if resource_id != 0 => name.to_string(),
            _ => account_name.to_string(),
        };
        let threat = NewThreat {
            threat_type: threat_type(&rule_id),
            // a cloud resource is not a LAN host: no address, so nothing merges it with a LAN threat
            source_ip: String::new(),
            details: format!("Cloud account {account_name}: rule {rule_id} on {resource}."),
            details_msg: Some(msg.with("account", account_name).with("resource", resource.as_str())),
            severity,
            hostname: Some(format!("Cloud: {account_name}")),
            scan_finding: true,
            ..Default::default()
        };
        match ctx.threats.record_threat(threat).await {
            Ok(_) => {
                sqlx::query("UPDATE cloud_findings SET threat_at = ? WHERE id = ?").bind(crate::util_time::now_iso()).bind(fid).execute(&ctx.pool).await?;
                raised += 1;
            }
            Err(e) => tracing::warn!("Cloud finding #{fid}: threat not recorded: {e}"),
        }
    }
    Ok(raised)
}

/// Whether the periodic job may run in this process.
pub fn job_enabled() -> bool {
    !crate::threats::is_test_env() && !std::env::var(ENV).is_ok_and(|v| v.trim().eq_ignore_ascii_case("off"))
}

/// The enabled accounts due for a sync, oldest first.
pub async fn due_accounts(pool: &SqlitePool) -> Result<Vec<i64>, sqlx::Error> {
    if !db::schema_present(pool).await? {
        return Ok(Vec::new());
    }
    let cutoff = (chrono::Utc::now() - chrono::Duration::from_std(SYNC_EVERY).unwrap_or_default()).format("%Y-%m-%dT%H:%M:%SZ").to_string();
    sqlx::query_scalar("SELECT id FROM cloud_accounts WHERE enabled = 1 AND (last_sync_at IS NULL OR last_sync_at <= ?) ORDER BY COALESCE(last_sync_at, ''), id")
        .bind(cutoff)
        .fetch_all(pool)
        .await
}

async fn tick(ctx: &AppContext) {
    let due = match due_accounts(&ctx.pool).await {
        Ok(due) => due,
        Err(e) => {
            tracing::warn!("Cloud sync: accounts not read: {e}");
            return;
        }
    };
    for id in due {
        // a "sync now" is running: the rest waits for the next tick
        let Some(_guard) = try_begin() else { return };
        if let Err(e) = sync_account(ctx, id).await {
            tracing::warn!("Cloud account #{id}: sync failed: {e}");
        }
    }
}

/// Starts the periodic job (server start). Does nothing until an account exists; `OMNIA_CLOUD=off` stops it.
pub fn spawn(ctx: AppContext) {
    if !job_enabled() {
        return;
    }
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(TICK).await;
            tick(&ctx).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_names_map_to_kinds() {
        assert_eq!(kinds_of_api("ec2:DescribeInstances"), vec!["vm"]);
        assert_eq!(kinds_of_api("rds:DescribeDBInstances"), vec!["database"]);
        assert_eq!(kinds_of_api("ec2:DescribeSecurityGroups"), vec!["firewall"]);
        assert_eq!(kinds_of_api("ec2:DescribeSnapshots"), vec!["snapshot"]);
        assert_eq!(kinds_of_api("ec2:DescribeVolumes"), vec!["disk"]);
        assert_eq!(kinds_of_api("ec2:DescribeAddresses"), vec!["public_ip"]);
        assert_eq!(kinds_of_api("s3:GetBucketEncryption"), vec!["bucket"]);
        assert_eq!(kinds_of_api("iam:GetAccountSummary"), vec!["account"]);
        assert_eq!(kinds_of_api("iam:ListAccessKeys"), vec!["key"]);
        assert_eq!(kinds_of_api("cloudtrail:DescribeTrails"), vec!["audit_log"]);
        assert_eq!(kinds_of_api("ec2:DescribeRegions").len(), KINDS.len());
        assert_eq!(kinds_of_api("servers"), vec!["vm"]);
        assert_eq!(kinds_of_api("primary_ips"), vec!["public_ip"]);
        assert_eq!(kinds_of_api("floating_ips"), vec!["public_ip"]);
        assert_eq!(kinds_of_api("firewalls"), vec!["firewall"]);
        assert_eq!(kinds_of_api("volumes"), vec!["disk"]);
        assert_eq!(kinds_of_api("compute/virtualMachines"), vec!["vm"]);
        // part A names carry the region
        assert_eq!(kinds_of_api("ec2:DescribeVolumes@eu-west-1"), vec!["disk"]);
        assert_eq!(kinds_of_api("ec2:DescribeInstances@us-east-1"), vec!["vm"]);
        assert_eq!(kinds_of_api("ec2:DescribeSecurityGroups@ap-southeast-2"), vec!["firewall"]);
        assert_eq!(kinds_of_api("cloudtrail:GetTrailStatus@sa-east-1"), vec!["audit_log"]);
        assert_eq!(kinds_of_api("s3:ListBuckets"), vec!["bucket"]);
        assert_eq!(kinds_of_api("iam:ListUsers"), vec!["key"]);
        assert_eq!(kinds_of_api("sts:GetCallerIdentity").len(), KINDS.len());
        assert_eq!(kinds_of_api(CAP_API).len(), KINDS.len());
        assert_eq!(kinds_of_api("something new").len(), KINDS.len(), "unknown: nothing is deleted");
    }

    #[test]
    fn every_rule_has_a_threat_text() {
        for rule in crate::cloud::model::RULE_IDS {
            assert_eq!(threat_msg(rule).unwrap().code, format!("cloud.threat.{rule}"));
        }
        assert!(threat_msg("nope").is_none());
    }

    #[test]
    fn one_sync_at_a_time() {
        let guard = try_begin().unwrap();
        assert!(try_begin().is_none());
        drop(guard);
        assert!(try_begin().is_some());
    }
}
