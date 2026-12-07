// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! What part of the structure a user may see: their role, `users.scope` (Local or Global), the
//! assigned location and department. Administrators (every Admin-level role) and Global users see
//! everything; a Local user sees the sites mapped to their location and, inside them, the zones
//! and devices of their department (data without a department stays visible to the whole site).
//!
//! Locations and departments compare trimmed and ASCII case-insensitively, like the SQL side
//! (`COLLATE NOCASE`), so a Rust check and a SQL filter never disagree.

use crate::access_control::{role_level, Level};
use serde::Serialize;
use sqlx::{Row, SqlitePool};

/// The value of `users.scope`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ScopeKind {
    /// Only the assigned location (and department).
    Local,
    /// Every location.
    Global,
}

impl ScopeKind {
    /// NULL or empty is the column default (`Global`); any other text than `Global` is `Local`,
    /// so an unexpected value limits instead of opening.
    pub fn parse(raw: Option<&str>) -> ScopeKind {
        match raw.map(str::trim) {
            None | Some("") => ScopeKind::Global,
            Some(s) if s.eq_ignore_ascii_case("global") => ScopeKind::Global,
            Some(_) => ScopeKind::Local,
        }
    }
}

/// The reach of one request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Scope {
    pub role: String,
    pub scope: ScopeKind,
    /// `users.assigned_location`, trimmed ("" when none).
    pub location: String,
    /// `users.assigned_department`, trimmed ("" when none: the whole site).
    pub department: String,
}

fn clean(raw: Option<&str>) -> String {
    raw.map(str::trim).unwrap_or_default().to_string()
}

/// "Tutti" (what the user form stores by default) and its variants mean the whole site, as
/// in `crate::scope` (session 10 B): stored as "" here.
fn whole_site_as_empty(department: String) -> String {
    if ["tutti", "tutte", "all"].contains(&department.to_lowercase().as_str()) {
        String::new()
    } else {
        department
    }
}

/// Equal after trimming, ASCII case-insensitively (the SQL side uses `COLLATE NOCASE`).
pub fn same_text(a: &str, b: &str) -> bool {
    a.trim().eq_ignore_ascii_case(b.trim())
}

impl Scope {
    /// Everything: the local console and Administrators.
    pub fn admin() -> Scope {
        Scope { role: "Administrator".into(), scope: ScopeKind::Global, location: String::new(), department: String::new() }
    }

    /// Nothing at all (a request without a usable user): Local with no location.
    pub fn nobody() -> Scope {
        Scope { role: "Viewer".into(), scope: ScopeKind::Local, location: String::new(), department: String::new() }
    }

    /// From the stored user fields.
    pub fn from_user(role: &str, scope: Option<&str>, location: Option<&str>, department: Option<&str>) -> Scope {
        Scope { role: role.trim().to_string(), scope: ScopeKind::parse(scope), location: clean(location), department: whole_site_as_empty(clean(department)) }
    }

    /// Reads `users` for `username`; `role` is the session's. A user missing from the table gets
    /// only what an Admin-level role grants (nothing otherwise).
    pub async fn of_user(pool: &SqlitePool, username: &str, role: &str) -> Result<Scope, sqlx::Error> {
        let row = sqlx::query("SELECT scope, assigned_location, assigned_department FROM users WHERE username = ?").bind(username).fetch_optional(pool).await?;
        Ok(match row {
            Some(r) => Scope::from_user(
                role,
                r.try_get::<Option<String>, _>(0)?.as_deref(),
                r.try_get::<Option<String>, _>(1)?.as_deref(),
                r.try_get::<Option<String>, _>(2)?.as_deref(),
            ),
            None => Scope { role: role.trim().to_string(), ..Scope::nobody() },
        })
    }

    /// Administrators and Global users see every site, zone and device.
    pub fn sees_everything(&self) -> bool {
        role_level(&self.role) == Level::Admin || self.scope == ScopeKind::Global
    }

    /// Whether a site (its name or the legacy location string mapped to it) is the user's location.
    pub fn sees_site(&self, site_name: &str, legacy_location: &str) -> bool {
        if self.sees_everything() {
            return true;
        }
        !self.location.is_empty() && (same_text(&self.location, legacy_location) || same_text(&self.location, site_name))
    }

    /// Whether data of `department` is visible; data without a department always is (within a
    /// visible site), and so is everything for a user without a department.
    pub fn sees_department(&self, department: &str) -> bool {
        self.sees_everything() || self.department.is_empty() || department.trim().is_empty() || same_text(&self.department, department)
    }
}
