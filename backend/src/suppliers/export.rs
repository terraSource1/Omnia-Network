// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! CSV export of the register. A cell that a spreadsheet would read as a formula gets a leading
//! `'` (`py_compat::safe_cell`, applied by `csv_row` to every CSV export), so a supplier name
//! typed as `=HYPERLINK(...)` stays text.

use super::store::Supplier;
use chrono::NaiveDate;

pub const HEADER: [&str; 24] = [
    "id", "name", "service", "contact", "access_type", "access_level", "data_access",
    "clause_security", "clause_incident_notification", "clause_audit_right", "clause_data_location", "clause_subcontractors",
    "last_assessment", "next_review", "review_overdue", "risk_score", "risk_computed", "risk_level",
    "override_level", "override_reason", "override_by", "notes", "updated_at", "updated_by",
];

fn yes(b: bool) -> String {
    if b { "yes" } else { "no" }.into()
}

fn date(d: Option<NaiveDate>) -> String {
    d.map(|d| d.format("%Y-%m-%d").to_string()).unwrap_or_default()
}

fn time(secs: f64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp(secs as i64, 0).map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string()).unwrap_or_default()
}

fn row(s: &Supplier, today: NaiveDate) -> Vec<String> {
    let d = &s.draft;
    let risk = s.risk(today);
    let mut cells = vec![s.id.to_string(), d.name.clone(), d.service.clone(), d.contact.clone(), d.access_type.clone(), d.access_level.clone(), d.data_access.clone()];
    cells.extend(d.clauses.iter().map(|c| yes(*c)));
    cells.extend([
        date(d.last_assessment),
        date(d.next_review),
        yes(d.next_review.is_some_and(|n| n < today)),
        risk.score.to_string(),
        risk.level.to_string(),
        s.level(today),
        s.risk_override.clone().unwrap_or_default(),
        s.override_reason.clone(),
        s.override_by.clone(),
        d.notes.clone(),
        time(s.updated_at),
        s.updated_by.clone(),
    ]);
    cells
}

/// The whole file: UTF-8 with a byte order mark (spreadsheets read accents right), CRLF rows.
pub fn csv(suppliers: &[Supplier], today: NaiveDate) -> String {
    let mut out = String::from("\u{feff}");
    out.push_str(&crate::py_compat::csv_row(&HEADER.map(String::from), ','));
    for s in suppliers {
        out.push_str(&crate::py_compat::csv_row(&row(s, today), ','));
    }
    out
}

#[cfg(test)]
mod tests {
    use crate::py_compat::safe_cell;

    #[test]
    fn formula_cells_become_text() {
        for bad in ["=1+1", "+1+1", "-2+3", "@SUM(A1)", "\tx", "\r=x"] {
            assert!(safe_cell(bad).starts_with('\''), "{bad:?}");
        }
        assert_eq!(safe_cell("ACME s.r.l."), "ACME s.r.l.");
        assert_eq!(safe_cell(""), "");
        assert_eq!(safe_cell("2026-11-05"), "2026-11-05");
        // a risk score or any plain number stays a number
        assert_eq!(safe_cell("-2"), "-2");
    }
}
