// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! One person's data (session 20a, GDPR art. 15, 17 and 20): everything Omnia holds about a user,
//! exported as JSON, and its erasure.
//!
//! The account row is exported whole (no password hash), so it carries the first and last name the
//! setup stores (`users.first_name`, `users.last_name`, session 20a); erasing the account deletes them.
//!
//! Erasure deletes the account and the rows that are only about the person (sessions, second
//! factor, login addresses, account lock, menu choices), and replaces the name by a pseudonym
//! (`erased-xxxxxxxx`) where deleting would lose a record of the organisation (`REFERENCES`: who
//! created a calendar item, signed an evaluation, isolated a device...) or break the security audit
//! chain. Audit rows are rewritten with `audit_chain::rewrite`, which checks the chain while
//! reading it and recomputes the hashes, so `verify` still passes; the route then records the
//! erasure itself in the chain, with the head hashes before and after. Free-text notes typed by
//! people (NIS2 notes, evaluation and maintenance-check remarks) are exported but not rewritten.
//!
//! Matching ignores ASCII case, like the login. Never erased: the last active Administrator (the
//! same guard as deleting a user, `last_admin`), the names Omnia itself writes as actor (`system`,
//! `anonymous`, `local console`, `omnia_autopilot`, `agent:<id>`) and pseudonyms. Backups are not
//! changed (see `docs/PRIVACY_BY_DESIGN.md`).

use super::names::replace_name;
use super::{columns, table_exists};
use crate::context::AppContext;
use serde_json::{json, Map, Value};
use sqlx::SqlitePool;

/// Rows exported per table or log (a bigger source is marked `truncated`).
pub const EXPORT_ROWS: i64 = 5_000;
/// Every pseudonym starts with this.
pub const PSEUDONYM_PREFIX: &str = "erased-";
/// Actor names Omnia writes itself: never a person to erase.
const RESERVED: [&str; 4] = [crate::audit_chain::SYSTEM_ACTOR, "anonymous", "local console", crate::quarantine_proposal::ISOLATED_BY];

/// Records of the organisation that name a user: the name becomes the pseudonym on erasure.
pub const REFERENCES: &[(&str, &[&str])] = &[
    ("automation_log", &["actor", "decided_by", "undone_by"]),
    ("automation_policies", &["updated_by"]),
    ("device_assignment_rules", &["created_by"]),
    ("endpoint_agents", &["enrolled_by", "revoked_by"]),
    ("endpoint_enrol_codes", &["created_by"]),
    ("hardware_triage", &["decided_by"]),
    ("lan_scan_history", &["triggered_by"]),
    ("log_events", &["user_name"]),
    // who carried out, recorded and last edited a maintenance check (session 20a-man)
    ("maintenance_checks", &["operator", "created_by", "updated_by"]),
    // who created a maintenance plan (session 20a-man)
    ("maintenance_plans", &["created_by"]),
    ("mcp_tokens", &["created_by", "revoked_by"]),
    ("metric_triggers", &["created_by"]),
    ("nis2_incidents", &["created_by"]),
    ("nis2_incident_events", &["username"]),
    ("ot_assets", &["edited_by"]),
    ("Quarantined_Devices", &["isolated_by"]),
    ("quarantined_files", &["quarantined_by"]),
    ("restore_tests", &["run_by"]),
    ("rogue_devices", &["ignored_by"]),
    ("scheduled_scans", &["created_by"]),
    ("service_checks", &["created_by"]),
    ("shield_agents", &["created_by", "owner"]),
    ("shield_egress", &["created_by"]),
    ("shield_guard_requests", &["decided_by"]),
    ("shield_protections", &["created_by", "applied_by"]),
    ("shield_runs", &["started_by"]),
    ("shield_tool_rules", &["created_by"]),
    ("shield_upstreams", &["created_by"]),
    ("shield_versions", &["created_by"]),
    ("ssh_hosts", &["created_by"]),
    ("structure_buildings", &["updated_by"]),
    ("structure_device_zones", &["assigned_by"]),
    ("structure_floors", &["updated_by"]),
    ("structure_sites", &["updated_by"]),
    ("structure_zones", &["updated_by"]),
    ("suppliers", &["updated_by", "override_by"]),
    ("Valutazioni_Operative_Hardware", &["Operatore"]),
    ("winrm_hosts", &["created_by"]),
];

/// The "My menu" choices (`user_menu.rs`), keyed by the account id: exported and deleted.
const MENU_TABLES: [&str; 2] = ["user_menu_prefs", "user_menu_prefs_private"];

/// Rows that are only about the person: deleted on erasure (table, column with the name).
pub const PRIVATE: &[(&str, &str)] = &[
    ("user_sessions", "username"),
    ("user_totp", "username"),
    ("user_totp_recovery", "username"),
    ("login_known_ips", "username"),
    ("login_account_locks", "username"),
];

/// Why a person's data cannot be exported or erased; each one is a refusal code of the routes.
#[derive(Debug)]
pub enum Refusal {
    NotFound,
    Reserved,
    Ambiguous,
    LastAdmin,
    ChainBroken,
    Storage(String),
}

impl From<sqlx::Error> for Refusal {
    fn from(e: sqlx::Error) -> Self {
        Self::Storage(e.to_string())
    }
}

impl Refusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotFound => "person_not_found",
            Self::Reserved => "reserved_name",
            Self::Ambiguous => "ambiguous_name",
            Self::LastAdmin => "last_admin",
            Self::ChainBroken => "audit_chain_broken",
            Self::Storage(_) => "storage_error",
        }
    }
}

/// The person a request names: the account's own spelling when there is one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    pub name: String,
    pub has_account: bool,
}

pub fn is_reserved(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    RESERVED.iter().any(|r| *r == lower) || lower.starts_with("agent:") || lower.starts_with(PSEUDONYM_PREFIX)
}

/// The account matching `input` in any ASCII case, or a former user with no account left.
pub async fn resolve(pool: &SqlitePool, input: &str) -> Result<Person, Refusal> {
    let name = input.trim();
    if name.is_empty() {
        return Err(Refusal::NotFound);
    }
    if is_reserved(name) {
        return Err(Refusal::Reserved);
    }
    let accounts: Vec<String> = sqlx::query_scalar("SELECT username FROM users WHERE LOWER(username) = LOWER(?)").bind(name).fetch_all(pool).await?;
    match accounts.as_slice() {
        [] => Ok(Person { name: name.to_string(), has_account: false }),
        [one] => Ok(Person { name: one.clone(), has_account: true }),
        _ => Err(Refusal::Ambiguous),
    }
}

/// Column names that hold secrets: never exported (hashes, sealed credentials).
fn is_secret_column(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["password", "secret", "sealed", "token_hash", "code_hash"].iter().any(|s| n.contains(s)) || n.ends_with("_enc")
}

fn without_secrets(mut row: Map<String, Value>) -> Value {
    row.retain(|k, _| !is_secret_column(k));
    Value::Object(row)
}

/// `{"rows", "truncated"}` from `rows` fetched with a limit of `EXPORT_ROWS + 1`.
fn page(mut rows: Vec<Value>) -> Value {
    let truncated = rows.len() as i64 > EXPORT_ROWS;
    rows.truncate(EXPORT_ROWS as usize);
    json!({ "rows": rows, "truncated": truncated })
}

async fn select_rows(pool: &SqlitePool, sql: &str, binds: &[&str]) -> Result<Vec<Value>, sqlx::Error> {
    let mut query = sqlx::query(sql);
    for b in binds {
        query = query.bind(*b);
    }
    Ok(query.bind(EXPORT_ROWS + 1).fetch_all(pool).await?.iter().map(|r| without_secrets(crate::db_json::row_to_object(r))).collect())
}

/// The existing columns of `wanted` in `table`.
async fn present(pool: &SqlitePool, table: &str, wanted: &[&str]) -> Result<Vec<String>, sqlx::Error> {
    let have = columns(pool, table).await?;
    Ok(wanted.iter().filter(|w| have.iter().any(|h| h == *w)).map(|w| w.to_string()).collect())
}

fn quoted_forms(name: &str) -> (String, String) {
    (format!("'{}'", name.to_lowercase()), format!("\"{}\"", name.to_lowercase()))
}

/// Everything Omnia holds about `person` (the export document) and how many items were found.
pub async fn collect(ctx: &AppContext, person: &Person) -> Result<(Value, usize), sqlx::Error> {
    let pool = &ctx.pool;
    let name = person.name.as_str();
    let mut found = 0usize;
    let account = if person.has_account {
        let row = select_rows(pool, "SELECT * FROM users WHERE username = ? LIMIT ?", &[name]).await?.into_iter().next();
        // whether the account can log in, never the hash
        let password: Option<String> = sqlx::query_scalar("SELECT password FROM users WHERE username = ?").bind(name).fetch_optional(pool).await?;
        row.map(|mut a| {
            a["has_password"] = json!(password.is_some_and(|p| !p.is_empty()));
            a
        })
    } else {
        None
    };
    found += usize::from(account.is_some());
    let mut private = Map::new();
    for (table, column) in PRIVATE {
        if !table_exists(pool, table).await? {
            continue;
        }
        let rows = select_rows(pool, &format!("SELECT * FROM {table} WHERE LOWER({column}) = LOWER(?) LIMIT ?"), &[name]).await?;
        found += rows.len();
        private.insert(table.to_string(), page(rows));
    }
    // the menu choices (company and private installation), keyed by account id
    for table in MENU_TABLES {
        if person.has_account && table_exists(pool, table).await? {
            let rows = select_rows(pool, &format!("SELECT * FROM {table} WHERE user_id IN (SELECT id FROM users WHERE username = ?) LIMIT ?"), &[name]).await?;
            private.insert(table.to_string(), page(rows));
        }
    }
    let mut records = Vec::new();
    for (table, wanted) in REFERENCES {
        let cols = present(pool, table, wanted).await?;
        if cols.is_empty() {
            continue;
        }
        let filter = cols.iter().map(|c| format!("LOWER({c}) = LOWER(?)")).collect::<Vec<_>>().join(" OR ");
        let binds = vec![name; cols.len()];
        let rows = select_rows(pool, &format!("SELECT * FROM {table} WHERE {filter} LIMIT ?"), &binds).await?;
        if !rows.is_empty() {
            found += rows.len();
            records.push(json!({ "table": table, "columns": cols, "rows": page(rows) }));
        }
    }
    let (single, double) = quoted_forms(name);
    let audit = if table_exists(pool, "security_audit_chain").await? {
        let rows = select_rows(
            pool,
            "SELECT id, at, actor, ip, event, details FROM security_audit_chain WHERE LOWER(actor) = LOWER(?) \
             OR instr(LOWER(details), ?) > 0 OR instr(LOWER(details), ?) > 0 ORDER BY id LIMIT ?",
            &[name, &single, &double],
        )
        .await?;
        found += rows.len();
        page(rows)
    } else {
        page(Vec::new())
    };
    let shield_audit = if table_exists(pool, "shield_audit").await? {
        let rows = select_rows(
            pool,
            "SELECT id, at, agent_id, kind, actor, detail_json FROM shield_audit WHERE LOWER(actor) = LOWER(?) OR instr(LOWER(detail_json), ?) > 0 ORDER BY id LIMIT ?",
            &[name, &double],
        )
        .await?;
        found += rows.len();
        page(rows)
    } else {
        page(Vec::new())
    };
    let text_lines = text_log_lines(ctx, name).await;
    found += text_lines["rows"].as_array().map_or(0, Vec::len);
    let notice = super::notice::mentions(pool, name).await;
    found += usize::from(!notice.is_null());
    let doc = json!({
        "format": "omnia-personal-data/1",
        "generated_at": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "username": name,
        "account": account,
        "private": private,
        "records": records,
        "security_audit": audit,
        "security_audit_text_log": text_lines,
        "agent_shield_audit": shield_audit,
        "employee_monitoring_notice": notice,
        "not_included": ["backups", "free_text_notes_by_other_people", "secrets_and_password_hashes"],
    });
    Ok((doc, found))
}

/// Lines of the text audit log that name the person between quotes (at most `EXPORT_ROWS`).
async fn text_log_lines(ctx: &AppContext, name: &str) -> Value {
    let path = crate::audit::AuditLog::new(&ctx.settings.project_root).path().to_path_buf();
    let name = name.to_string();
    let rows = tokio::task::spawn_blocking(move || {
        use std::io::BufRead;
        let Ok(file) = std::fs::File::open(path) else { return Vec::new() };
        std::io::BufReader::new(file)
            .lines()
            .map_while(Result::ok)
            .filter(|line| replace_name(line, &name, "", true).is_some())
            .take(EXPORT_ROWS as usize + 1)
            .map(Value::String)
            .collect::<Vec<_>>()
    })
    .await
    .unwrap_or_default();
    page(rows)
}

/// A fresh pseudonym no account uses.
async fn new_pseudonym(pool: &SqlitePool) -> Result<String, sqlx::Error> {
    loop {
        let candidate = format!("{PSEUDONYM_PREFIX}{:08x}", rand::random::<u32>());
        let taken: Option<i64> = sqlx::query_scalar("SELECT 1 FROM users WHERE LOWER(username) = ?").bind(&candidate).fetch_optional(pool).await?;
        if taken.is_none() {
            return Ok(candidate);
        }
    }
}

async fn chains_intact(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    if table_exists(pool, "security_audit_chain").await? && !crate::audit_chain::verify(pool).await?.ok {
        return Ok(false);
    }
    if table_exists(pool, "shield_audit").await? && crate::agent_shield::audit_chain::verify(pool).await?.is_some() {
        return Ok(false);
    }
    Ok(true)
}

/// Deletes the account and the private rows, and puts the pseudonym in the records, in one
/// transaction (refused as a whole when the account is the last active Administrator).
async fn erase_rows(pool: &SqlitePool, person: &Person, pseudonym: &str) -> Result<(u64, u64), Refusal> {
    let name = person.name.as_str();
    let mut statements: Vec<(String, Vec<String>)> = Vec::new();
    for table in MENU_TABLES {
        if table_exists(pool, table).await? {
            statements.push((format!("DELETE FROM {table} WHERE user_id IN (SELECT id FROM users WHERE username = ?)"), vec![name.into()]));
        }
    }
    for (table, column) in PRIVATE {
        if table_exists(pool, table).await? {
            statements.push((format!("DELETE FROM {table} WHERE LOWER({column}) = LOWER(?)"), vec![name.into()]));
        }
    }
    let private_count = statements.len();
    for (table, wanted) in REFERENCES {
        for column in present(pool, table, wanted).await? {
            statements.push((format!("UPDATE {table} SET {column} = ? WHERE LOWER({column}) = LOWER(?)"), vec![pseudonym.into(), name.into()]));
        }
    }
    let mut tx = pool.begin().await?;
    let (mut deleted, mut renamed) = (u64::from(person.has_account), 0u64);
    for (i, (sql, binds)) in statements.iter().enumerate() {
        let mut query = sqlx::query(sql);
        for b in binds {
            query = query.bind(b);
        }
        let n = query.execute(&mut *tx).await?.rows_affected();
        if i < private_count {
            deleted += n;
        } else {
            renamed += n;
        }
    }
    // the account goes last: the menu rows above find it by name through `users`
    if person.has_account {
        let guard = crate::settings_routes::LAST_ADMIN_GUARD;
        let gone = sqlx::query(&format!("DELETE FROM users WHERE username = ? AND {guard}")).bind(name).execute(&mut *tx).await?.rows_affected();
        if gone == 0 {
            // the account is there (resolved a moment ago) and the guard kept it
            tx.rollback().await?;
            return Err(Refusal::LastAdmin);
        }
    }
    tx.commit().await?;
    Ok((deleted, renamed))
}

/// The erasure (the route checks the confirmation and that nobody erases themselves). The
/// returned report never contains the name.
pub async fn erase(ctx: &AppContext, person: &Person) -> Result<Value, Refusal> {
    let pool = &ctx.pool;
    if !person.has_account && collect(ctx, person).await?.1 == 0 {
        return Err(Refusal::NotFound);
    }
    // a chain already broken is never rewritten: that would hide the break
    if !chains_intact(pool).await? {
        return Err(Refusal::ChainBroken);
    }
    let pseudonym = new_pseudonym(pool).await?;
    let (deleted, renamed) = erase_rows(pool, person, &pseudonym).await?;
    let name = person.name.clone();
    let mut audit = crate::audit_chain::Rewrite::default();
    if table_exists(pool, "security_audit_chain").await? {
        let mut edit = |actor: &str, ip: &str, details: &str| -> Option<(String, String, String)> {
            let own = actor.eq_ignore_ascii_case(&name);
            let new_details = replace_name(details, &name, &pseudonym, !own);
            (own || new_details.is_some()).then(|| {
                (if own { pseudonym.clone() } else { actor.to_string() }, ip.to_string(), new_details.unwrap_or_else(|| details.to_string()))
            })
        };
        audit = match crate::audit_chain::rewrite(pool, &mut edit).await {
            Ok(done) => done,
            Err(crate::audit_chain::RewriteError::Broken(_)) => return Err(Refusal::ChainBroken),
            Err(crate::audit_chain::RewriteError::Db(e)) => return Err(e.into()),
        };
    }
    let mut shield_rows = 0;
    if table_exists(pool, "shield_audit").await? {
        let mut edit = |actor: &str, detail: &str| -> Option<(String, String)> {
            let own = actor.eq_ignore_ascii_case(&name);
            let new_detail = replace_name(detail, &name, &pseudonym, true);
            (own || new_detail.is_some())
                .then(|| (if own { pseudonym.clone() } else { actor.to_string() }, new_detail.unwrap_or_else(|| detail.to_string())))
        };
        shield_rows = match crate::agent_shield::audit_chain::rewrite(pool, &mut edit).await? {
            Ok(n) => n,
            Err(_) => return Err(Refusal::ChainBroken),
        };
    }
    let notice = super::notice::pseudonymise(pool, &name, &pseudonym).await? as u64;
    let log = crate::audit::AuditLog::new(&ctx.settings.project_root);
    let (log_name, log_pseudonym) = (name.clone(), pseudonym.clone());
    let text_lines = tokio::task::spawn_blocking(move || log.rewrite_lines(&mut |line| Some(replace_name(line, &log_name, &log_pseudonym, true).unwrap_or_else(|| line.to_string()))))
        .await
        .map_err(|e| Refusal::Storage(e.to_string()))?
        .map_err(|e| Refusal::Storage(e.to_string()))?
        .0;
    Ok(json!({
        "pseudonym": pseudonym,
        "account_deleted": person.has_account,
        "rows_deleted": deleted,
        "rows_pseudonymised": renamed + notice,
        "audit_rows_pseudonymised": audit.changed,
        "audit_rows_rehashed": audit.rehashed,
        "audit_head_before": audit.head_before,
        "audit_head_after": audit.head_after,
        "agent_shield_audit_rows_pseudonymised": shield_rows,
        "text_log_lines_pseudonymised": text_lines,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn omnia_own_actors_and_pseudonyms_are_reserved() {
        for name in ["system", "SYSTEM", "anonymous", "local console", "omnia_autopilot", "agent:7", "erased-0011aabb"] {
            assert!(is_reserved(name), "{name}");
        }
        for name in ["admin", "bob", "systems", "agent"] {
            assert!(!is_reserved(name), "{name}");
        }
    }

    #[test]
    fn secret_columns_are_never_exported() {
        for c in ["password", "password_sealed", "secret_enc", "token_hash", "code_hash", "credentials_sealed", "v3_auth_enc"] {
            assert!(is_secret_column(c), "{c}");
        }
        for c in ["username", "created_by", "ip", "last_active"] {
            assert!(!is_secret_column(c), "{c}");
        }
    }

    #[test]
    fn every_reference_names_existing_columns_in_the_schema_sources() {
        let sources = [
            include_str!("../schema.rs"),
            include_str!("../automation_log.rs"),
            include_str!("../automation.rs"),
            include_str!("../device_assignment.rs"),
            include_str!("../endpoint_agents.rs"),
            include_str!("../hardware_triage/mod.rs"),
            include_str!("../log_collector/store.rs"),
            include_str!("../mcp/db.rs"),
            include_str!("../triggers.rs"),
            include_str!("../nis2/store.rs"),
            include_str!("../ot_assets.rs"),
            include_str!("../file_quarantine.rs"),
            include_str!("../restore_test/store.rs"),
            include_str!("../rogue_watch.rs"),
            include_str!("../service_checks.rs"),
            include_str!("../agent_shield/db.rs"),
            include_str!("../shield/protections.rs"),
            include_str!("../host_inventory/db.rs"),
            include_str!("../structure/store.rs"),
            include_str!("../suppliers/store.rs"),
            include_str!("../winrm/mod.rs"),
            include_str!("../maintenance/plans_store.rs"),
            include_str!("../maintenance/checks.rs"),
        ]
        .concat();
        for (table, cols) in REFERENCES {
            assert!(sources.contains(&format!("CREATE TABLE IF NOT EXISTS {table} (")), "{table}");
            for c in *cols {
                assert!(sources.contains(&format!("{c} TEXT")), "{table}.{c}");
            }
        }
    }
}
