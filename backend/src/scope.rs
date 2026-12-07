// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Server-side scope (session 10): what part of the data a session may see.
//!
//! A user with `scope = 'Local'` (or any value other than Global) sees only the rows of their site (`users.assigned_location`)
//! and, where the data has one, of their department (`users.assigned_department`; "Tutti"
//! or empty means every department). `Global` users (and a NULL or empty scope, the column's
//! default) and Admin-level roles see everything: an Admin-level role can download the whole
//! database anyway (`/api/system/backup/download`), so limiting its lists would hide nothing.
//!
//! The firewall middleware (`firewall::require_access`) resolves the scope once per request
//! (`gate`), refuses the routes `scope_rules` does not list as filtered or free of site data
//! with 403 `scope_not_allowed`, and leaves the scope in the request extensions; the
//! handlers of the filtered routes take it as an extractor and narrow their SQL with the
//! fragments below. The frontend only hides: the server decides.

use crate::access_control::{role_level, Level};
use crate::context::AppContext;
use crate::sessions::Session;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

/// Department values that mean "every department" (the user form stores "Tutti").
const ALL_DEPARTMENTS: [&str; 4] = ["", "tutti", "tutte", "all"];

/// What a session reaches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reach {
    /// Every site and department.
    All,
    /// One site (the user's `assigned_location`), optionally one department.
    Site { location: String, department: Option<String> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    pub username: String,
    pub role: String,
    pub reach: Reach,
}

/// A SQL condition to append to a WHERE clause (it starts with " AND ", empty when the scope
/// reaches everything) and the values of its `?` placeholders, in order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    pub sql: String,
    pub binds: Vec<String>,
}

impl Filter {
    fn new(sql: String, binds: Vec<String>) -> Self {
        Self { sql, binds }
    }

    /// Binds the values to a query built with `self.sql` (in the same position).
    pub fn bind<'q>(
        &'q self,
        mut query: sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments<'q>>,
    ) -> sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments<'q>> {
        for value in &self.binds {
            query = query.bind(value.as_str());
        }
        query
    }

    /// The values as JSON, for the handlers that collect their binds as `serde_json::Value`.
    pub fn json_binds(&self) -> impl Iterator<Item = serde_json::Value> + '_ {
        self.binds.iter().map(|v| json!(v))
    }
}

impl Scope {
    /// The scope of the local console, public paths and agent-token calls.
    pub fn unrestricted() -> Self {
        Self { username: String::new(), role: String::new(), reach: Reach::All }
    }

    pub fn is_restricted(&self) -> bool {
        self.reach != Reach::All
    }

    /// The scope of a session: Admin-level roles and Global users reach everything; a Local
    /// user their site and department; a user row that is gone reaches nothing.
    pub async fn of_session(pool: &sqlx::SqlitePool, session: &Session) -> Result<Self, sqlx::Error> {
        let base = |reach| Self { username: session.username.clone(), role: session.role.clone(), reach };
        if role_level(&session.role) >= Level::Admin {
            return Ok(base(Reach::All));
        }
        let row: Option<(Option<String>, Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT scope, assigned_location, assigned_department FROM users WHERE LOWER(username) = LOWER(?) LIMIT 1",
        )
        .bind(&session.username)
        .fetch_optional(pool)
        .await?;
        // a session whose user row is gone reaches nothing (fail closed), as structure::Scope::nobody
        let Some((scope, location, department)) = row else {
            return Ok(base(Reach::Site { location: String::new(), department: None }));
        };
        let reach = reach_of(scope.as_deref(), location.as_deref(), department.as_deref());
        if reach != Reach::All {
            // the site filters read the hierarchy, whose tables are created on first use
            crate::structure::store::ensure_tables(pool).await?;
        }
        Ok(base(reach))
    }

    fn site(&self) -> Option<(&str, Option<&str>)> {
        match &self.reach {
            Reach::All => None,
            Reach::Site { location, department } => Some((location.as_str(), department.as_deref())),
        }
    }

    /// The same reach as agent A's hierarchy type, for `structure::tree` and `device_filter`.
    pub fn structure(&self) -> crate::structure::Scope {
        use crate::structure::{Scope as Structure, ScopeKind};
        match &self.reach {
            Reach::All if self.role.is_empty() => Structure::admin(),
            Reach::All => Structure { role: self.role.clone(), scope: ScopeKind::Global, location: String::new(), department: String::new() },
            Reach::Site { location, department } => Structure {
                role: self.role.clone(),
                scope: ScopeKind::Local,
                location: location.clone(),
                department: department.clone().unwrap_or_default(),
            },
        }
    }

    /// Devices of `kind` whose id is `id_expr`, placed in the user's site (and department zone).
    fn placed(&self, kind: crate::structure::DeviceKind, id_expr: &str) -> Filter {
        match crate::structure::device_filter(&self.structure(), kind, id_expr) {
            Some((sql, binds)) => Filter::new(format!(" AND {sql}"), binds),
            None => Filter::default(),
        }
    }

    /// The user's site name, None when the scope reaches every site.
    pub fn location(&self) -> Option<&str> {
        self.site().map(|(location, _)| location)
    }

    /// Rows of `Asset_Hardware` aliased `alias`: the device is placed in the user's site
    /// (`crate::structure`) and, with a department, belongs to it (`Reparto`).
    pub fn hardware(&self, alias: &str) -> Filter {
        let Some((_, department)) = self.site() else { return Filter::default() };
        let Filter { mut sql, mut binds } = self.placed(crate::structure::DeviceKind::Hardware, &format!("{alias}.ID"));
        if let Some(department) = department {
            // a device without a department is not about one department
            sql.push_str(&format!(" AND (TRIM(COALESCE({alias}.Reparto, '')) = '' OR LOWER(TRIM({alias}.Reparto)) = LOWER(TRIM(?)))"));
            binds.push(department.to_string());
        }
        Filter::new(sql, binds)
    }

    /// Rows whose `column` holds the MAC address of a device the scope reaches.
    pub fn by_mac(&self, column: &str) -> Filter {
        self.via_hardware(&format!("UPPER({column})"), "UPPER(scope_hw.MAC_Address)")
    }

    /// Rows whose `column` holds the IP address of a device the scope reaches.
    pub fn by_ip(&self, column: &str) -> Filter {
        self.via_hardware(column, "scope_hw.IP_Address")
    }

    /// Rows that name a reached device by MAC or by IP.
    pub fn by_mac_or_ip(&self, mac_column: &str, ip_column: &str) -> Filter {
        if !self.is_restricted() {
            return Filter::default();
        }
        let (mac, ip) = (self.by_mac(mac_column), self.by_ip(ip_column));
        let sql = format!(" AND ({} OR {})", &mac.sql[5..], &ip.sql[5..]);
        Filter::new(sql, mac.binds.into_iter().chain(ip.binds).collect())
    }

    fn via_hardware(&self, left: &str, right: &str) -> Filter {
        if !self.is_restricted() {
            return Filter::default();
        }
        let inner = self.hardware("scope_hw");
        let sql = format!(" AND {left} IN (SELECT {right} FROM Asset_Hardware scope_hw WHERE 1=1{})", inner.sql);
        Filter::new(sql, inner.binds)
    }

    /// Rows carrying a site name in `location_column` (exactly the user's site: a row for
    /// "every site" covers other sites too) and, when given, the user's department (or none)
    /// in `department_column`.
    pub fn by_location(&self, location_column: &str, department_column: Option<&str>) -> Filter {
        let Some((location, department)) = self.site() else { return Filter::default() };
        let mut sql = format!(" AND LOWER(TRIM({location_column})) = LOWER(TRIM(?)) AND TRIM(?) != ''");
        let mut binds = vec![location.to_string(), location.to_string()];
        if let (Some(column), Some(department)) = (department_column, department) {
            // a row without a department is not about one department
            sql.push_str(&format!(" AND (TRIM(COALESCE({column}, '')) = '' OR LOWER(TRIM({column})) = LOWER(TRIM(?)))"));
            binds.push(department.to_string());
        }
        Filter::new(sql, binds)
    }

    /// Rows of `ot_assets` aliased `alias` placed in the user's site.
    pub fn ot(&self, alias: &str) -> Filter {
        self.placed(crate::structure::DeviceKind::Ot, &format!("{alias}.id"))
    }

    /// Whether the hardware row with this ID or MAC address is reached (for detail and write routes).
    pub async fn reaches_hardware(&self, pool: &sqlx::SqlitePool, id_or_mac: &str) -> Result<bool, sqlx::Error> {
        if !self.is_restricted() {
            return Ok(true);
        }
        let filter = self.hardware("a");
        let sql = format!("SELECT COUNT(*) FROM Asset_Hardware a WHERE (a.MAC_Address = ? OR CAST(a.ID AS TEXT) = ?){}", filter.sql);
        let count: i64 = filter.bind(sqlx::query(&sql).bind(id_or_mac).bind(id_or_mac)).fetch_one(pool).await.map(|row| {
            sqlx::Row::get::<i64, _>(&row, 0)
        })?;
        Ok(count > 0)
    }

    /// The MAC addresses (upper case) and IP addresses of the devices the scope reaches.
    pub async fn device_keys(&self, pool: &sqlx::SqlitePool) -> Result<std::collections::HashSet<String>, sqlx::Error> {
        let filter = self.hardware("a");
        let sql = format!("SELECT UPPER(REPLACE(COALESCE(a.MAC_Address, ''), '-', ':')), COALESCE(a.IP_Address, '') FROM Asset_Hardware a WHERE 1=1{}", filter.sql);
        let rows: Vec<(String, String)> = {
            let mut query = sqlx::query_as(&sql);
            for value in &filter.binds {
                query = query.bind(value);
            }
            query.fetch_all(pool).await?
        };
        Ok(rows.into_iter().flat_map(|(mac, ip)| [mac, ip]).filter(|k| !k.is_empty()).collect())
    }
}

fn reach_of(scope: Option<&str>, location: Option<&str>, department: Option<&str>) -> Reach {
    // as structure::ScopeKind::parse: NULL, empty or Global open everything; any other value
    // (Local, or something unexpected) limits instead of opening
    let scope = scope.map(str::trim).unwrap_or("");
    if scope.is_empty() || scope.eq_ignore_ascii_case("Global") {
        return Reach::All;
    }
    let department = department.map(str::trim).filter(|d| !ALL_DEPARTMENTS.contains(&d.to_lowercase().as_str()));
    Reach::Site { location: location.unwrap_or("").trim().to_string(), department: department.map(str::to_string) }
}

/// The 403 answer of a route a restricted scope may not open.
pub fn not_allowed() -> Response {
    (StatusCode::FORBIDDEN, Json(json!({ "detail": "scope_not_allowed" }))).into_response()
}

/// Run by the access middleware for an allowed request: the scope of its session (none:
/// public path, local console, agent token), or the refusal when a restricted scope asks
/// for a route that is not filtered by scope (`scope_rules`).
pub async fn gate(ctx: &AppContext, method: &Method, path: &str, session: Option<&Session>) -> Result<Scope, Response> {
    let Some(session) = session else { return Ok(Scope::unrestricted()) };
    let scope = match Scope::of_session(&ctx.pool, session).await {
        Ok(scope) => scope,
        Err(e) => {
            tracing::error!("scope lookup failed: {e}");
            return Err(not_allowed());
        }
    };
    if scope.is_restricted() && !crate::scope_rules::open_to_restricted(method, path) {
        return Err(not_allowed());
    }
    Ok(scope)
}

/// The handlers' extractor: the scope `gate` left in the request. A route reached without
/// the access middleware has none and is refused (fail closed).
#[axum::async_trait]
impl<S: Send + Sync> FromRequestParts<S> for Scope {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts.extensions.get::<Scope>().cloned().ok_or_else(not_allowed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local(location: &str, department: Option<&str>) -> Scope {
        Scope {
            username: "u".into(),
            role: "Worker".into(),
            reach: Reach::Site { location: location.into(), department: department.map(str::to_string) },
        }
    }

    #[test]
    fn only_global_or_an_empty_scope_opens_everything() {
        assert_eq!(reach_of(None, Some("Hannover"), None), Reach::All);
        assert_eq!(reach_of(Some(""), Some("Hannover"), None), Reach::All);
        assert_eq!(reach_of(Some("Global"), Some("Hannover"), Some("IT")), Reach::All);
        assert_eq!(reach_of(Some(" local "), Some(" Hannover "), Some("Tutti")), Reach::Site { location: "Hannover".into(), department: None });
        assert_eq!(reach_of(Some("Local"), None, Some("IT")), Reach::Site { location: String::new(), department: Some("IT".into()) });
        assert!(matches!(reach_of(Some("Regional"), Some("X"), None), Reach::Site { .. }), "an unexpected value limits");
    }

    #[test]
    fn tutti_means_the_whole_site_in_the_hierarchy_too() {
        let structure = crate::structure::Scope::from_user("Worker", Some("Local"), Some("X"), Some(" Tutti "));
        assert!(structure.department.is_empty() && structure.sees_department("Logistica"));
        assert_eq!(local("X", None).structure().department, "");
        let it = crate::structure::Scope::from_user("Worker", Some("Local"), Some("X"), Some("IT"));
        assert!(!it.sees_department("Logistica") && it.sees_department(""));
    }

    #[test]
    fn unrestricted_scopes_add_no_sql() {
        let all = Scope::unrestricted();
        assert_eq!(all.hardware("a"), Filter::default());
        assert_eq!(all.by_mac("x"), Filter::default());
        assert_eq!(all.by_mac_or_ip("m", "i"), Filter::default());
        assert_eq!(all.by_location("l", Some("d")), Filter::default());
        assert_eq!(all.ot("o"), Filter::default());
    }

    #[test]
    fn local_filters_bind_every_placeholder() {
        let scope = local("Hannover", Some("IT"));
        for filter in [scope.hardware("a"), scope.by_mac("m"), scope.by_ip("i"), scope.by_mac_or_ip("m", "i"), scope.by_location("l", Some("d")), scope.ot("o")] {
            assert!(filter.sql.starts_with(" AND "), "{}", filter.sql);
            assert_eq!(filter.sql.matches('?').count(), filter.binds.len(), "{}", filter.sql);
        }
        assert!(local("Hannover", None).hardware("a").binds.len() < scope.hardware("a").binds.len(), "no department, no department clause");
    }
}
