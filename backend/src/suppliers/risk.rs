// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The supplier risk level, by fixed rules (no model, no guess). The same rules are written in
//! `docs/S8B_NIS2.md` and shown in the UI; change them only together.
//!
//! Points:
//! - access level to systems: none 0, read 1, user 2, admin (privileged) 3
//! - access type: none 0, on-site 1, remote 1, remote and on-site 2
//! - data the supplier can reach: none 0, internal 1, personal 2, sensitive 3
//! - each missing contract clause (security, incident notification, audit right, data location,
//!   subcontractors): 1, counted only when the supplier has some access (the three above > 0)
//! - assessment out of date: 1 when there is no last assessment, it is older than 365 days, or
//!   the next review date has passed
//!
//! Level from the total: 0–3 low, 4–6 medium, 7–9 high, 10 or more critical.
//! An Admin may override the level with a reason; the computed level stays visible beside it.

use chrono::NaiveDate;
use serde::Serialize;

pub const ACCESS_TYPES: [&str; 4] = ["none", "onsite", "remote", "both"];
pub const ACCESS_LEVELS: [&str; 4] = ["none", "read", "user", "admin"];
pub const DATA_ACCESS: [&str; 4] = ["none", "internal", "personal", "sensitive"];
pub const CLAUSES: [&str; 5] = ["security", "incident_notification", "audit_right", "data_location", "subcontractors"];
pub const LEVELS: [&str; 4] = ["low", "medium", "high", "critical"];

/// An assessment older than this is out of date.
pub const ASSESSMENT_MAX_AGE_DAYS: i64 = 365;
/// Lowest score of medium, high and critical.
pub const MEDIUM_FROM: u32 = 4;
pub const HIGH_FROM: u32 = 7;
pub const CRITICAL_FROM: u32 = 10;

/// What the rules read of a supplier.
#[derive(Debug, Clone, Default)]
pub struct Inputs<'a> {
    pub access_type: &'a str,
    pub access_level: &'a str,
    pub data_access: &'a str,
    /// One flag per `CLAUSES`, in that order.
    pub clauses: [bool; 5],
    pub last_assessment: Option<NaiveDate>,
    pub next_review: Option<NaiveDate>,
}

/// The points of each rule, the total and the level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Risk {
    pub access_level: u32,
    pub access_type: u32,
    pub data_access: u32,
    pub missing_clauses: u32,
    pub assessment: u32,
    pub score: u32,
    pub level: &'static str,
}

fn points(list: &[&str], value: &str, table: &[u32]) -> u32 {
    list.iter().position(|v| *v == value).map_or(0, |i| table[i])
}

pub fn level_of(score: u32) -> &'static str {
    match score {
        s if s >= CRITICAL_FROM => "critical",
        s if s >= HIGH_FROM => "high",
        s if s >= MEDIUM_FROM => "medium",
        _ => "low",
    }
}

/// True when the assessment is out of date on `today`.
pub fn assessment_stale(last: Option<NaiveDate>, next: Option<NaiveDate>, today: NaiveDate) -> bool {
    let old = last.is_none_or(|d| (today - d).num_days() > ASSESSMENT_MAX_AGE_DAYS);
    old || next.is_some_and(|d| d < today)
}

pub fn compute(s: &Inputs, today: NaiveDate) -> Risk {
    let access_level = points(&ACCESS_LEVELS, s.access_level, &[0, 1, 2, 3]);
    let access_type = points(&ACCESS_TYPES, s.access_type, &[0, 1, 1, 2]);
    let data_access = points(&DATA_ACCESS, s.data_access, &[0, 1, 2, 3]);
    let exposed = access_level + access_type + data_access > 0;
    let missing_clauses = if exposed { s.clauses.iter().filter(|c| !**c).count() as u32 } else { 0 };
    let assessment = u32::from(assessment_stale(s.last_assessment, s.next_review, today));
    let score = access_level + access_type + data_access + missing_clauses + assessment;
    Risk { access_level, access_type, data_access, missing_clauses, assessment, score, level: level_of(score) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn day(s: &str) -> NaiveDate {
        NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
    }

    #[test]
    fn a_supplier_without_access_is_low_whatever_its_clauses() {
        let today = day("2026-11-05");
        let r = compute(&Inputs { access_type: "none", access_level: "none", data_access: "none", ..Default::default() }, today);
        assert_eq!((r.missing_clauses, r.assessment, r.score, r.level), (0, 1, 1, "low"));
    }

    #[test]
    fn privileged_remote_access_to_sensitive_data_without_clauses_is_critical() {
        let today = day("2026-11-05");
        let r = compute(&Inputs { access_type: "both", access_level: "admin", data_access: "sensitive", ..Default::default() }, today);
        assert_eq!(r, Risk { access_level: 3, access_type: 2, data_access: 3, missing_clauses: 5, assessment: 1, score: 14, level: "critical" });
    }

    #[test]
    fn clauses_and_a_fresh_assessment_lower_the_level() {
        let today = day("2026-11-05");
        let mut s = Inputs { access_type: "remote", access_level: "admin", data_access: "personal", clauses: [true; 5], ..Default::default() };
        s.last_assessment = Some(day("2026-06-01"));
        s.next_review = Some(day("2027-06-01"));
        let r = compute(&s, today);
        assert_eq!((r.score, r.level), (6, "medium"));
        s.clauses[0] = false;
        assert_eq!(compute(&s, today).level, "high");
    }

    #[test]
    fn assessment_out_of_date_rules() {
        let today = day("2026-11-05");
        assert!(assessment_stale(None, None, today));
        assert!(assessment_stale(Some(day("2025-11-04")), None, today));
        assert!(!assessment_stale(Some(day("2025-11-05")), None, today));
        assert!(assessment_stale(Some(day("2026-10-01")), Some(day("2026-11-04")), today));
        assert!(!assessment_stale(Some(day("2026-10-01")), Some(day("2026-11-05")), today));
    }

    #[test]
    fn level_thresholds() {
        assert_eq!([0, 3, 4, 6, 7, 9, 10, 14].map(level_of), ["low", "low", "medium", "medium", "high", "high", "critical", "critical"]);
    }

    #[test]
    fn unknown_values_score_nothing() {
        let r = compute(&Inputs { access_type: "x", access_level: "y", data_access: "z", last_assessment: Some(day("2026-11-01")), ..Default::default() }, day("2026-11-05"));
        assert_eq!(r.score, 0);
    }
}
