// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Which evidence backs each clause. A clause shows "evidence found" only when every item it
//! lists was found; otherwise it is "evidence missing" (or "not verified" when a check could
//! not run). The references are the legal or standard texts; the measure names are translated
//! (`report::measure`, and `compliance.measure.<key>` in the UI).

use super::evidence::{Evidence, State, ADMIN_2FA, BACKUP, INCIDENT_PLAN, INVENTORY, OPERATIONS_LOG, RESTORE_TEST, SUPPLIERS, VULNERABILITIES};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct Clause {
    pub reference: &'static str,
    /// Key of the measure name.
    pub measure: &'static str,
    pub evidence: &'static [&'static str],
}

#[derive(Debug, Serialize)]
pub struct Framework {
    pub id: &'static str,
    pub clauses: &'static [Clause],
}

const fn c(reference: &'static str, measure: &'static str, evidence: &'static [&'static str]) -> Clause {
    Clause { reference, measure, evidence }
}

pub const NIS2: Framework = Framework {
    id: "nis2",
    clauses: &[
        c("D.Lgs. 138/2024 art. 24 — Dir. (UE) 2022/2555 art. 21(2)(b)", "incident_handling", &[INCIDENT_PLAN, OPERATIONS_LOG]),
        c("D.Lgs. 138/2024 art. 24 — Dir. (UE) 2022/2555 art. 21(2)(c)", "continuity_backup", &[BACKUP, RESTORE_TEST]),
        c("D.Lgs. 138/2024 art. 24 — Dir. (UE) 2022/2555 art. 21(2)(d)", "supply_chain", &[SUPPLIERS]),
        c("D.Lgs. 138/2024 art. 24 — Dir. (UE) 2022/2555 art. 21(2)(e)", "vulnerability_handling", &[VULNERABILITIES]),
        c("D.Lgs. 138/2024 art. 24 — Dir. (UE) 2022/2555 art. 21(2)(i)", "asset_management", &[INVENTORY]),
        c("D.Lgs. 138/2024 art. 24 — Dir. (UE) 2022/2555 art. 21(2)(j)", "mfa", &[ADMIN_2FA]),
    ],
};

pub const GDPR: Framework = Framework {
    id: "gdpr",
    clauses: &[
        c("Reg. (UE) 2016/679 art. 32(1)(b)", "confidentiality_integrity", &[ADMIN_2FA, VULNERABILITIES]),
        c("Reg. (UE) 2016/679 art. 32(1)(c)", "restore_availability", &[BACKUP, RESTORE_TEST]),
        c("Reg. (UE) 2016/679 art. 32(1)(d)", "regular_testing", &[RESTORE_TEST, VULNERABILITIES]),
        c("Reg. (UE) 2016/679 art. 33", "breach_notification", &[INCIDENT_PLAN, OPERATIONS_LOG]),
    ],
};

pub const ISO27001: Framework = Framework {
    id: "iso27001",
    clauses: &[
        c("ISO/IEC 27001:2022 A.5.9", "asset_management", &[INVENTORY]),
        c("ISO/IEC 27001:2022 A.5.24", "incident_handling", &[INCIDENT_PLAN]),
        c("ISO/IEC 27001:2022 A.5.19", "supply_chain", &[SUPPLIERS]),
        c("ISO/IEC 27001:2022 A.8.5", "mfa", &[ADMIN_2FA]),
        c("ISO/IEC 27001:2022 A.8.8", "vulnerability_handling", &[VULNERABILITIES]),
        c("ISO/IEC 27001:2022 A.8.13", "continuity_backup", &[BACKUP, RESTORE_TEST]),
        c("ISO/IEC 27001:2022 A.8.15", "logging", &[OPERATIONS_LOG]),
    ],
};

/// The ACN inspection pack: one section per basic measure.
pub const ACN: Framework = Framework {
    id: "acn",
    clauses: &[
        c("ACN — misure di base", "mfa", &[ADMIN_2FA]),
        c("ACN — misure di base", "continuity_backup", &[BACKUP, RESTORE_TEST]),
        c("ACN — misure di base", "asset_management", &[INVENTORY]),
        c("ACN — misure di base", "vulnerability_handling", &[VULNERABILITIES]),
        c("ACN — misure di base", "logging", &[OPERATIONS_LOG]),
        c("ACN — misure di base", "incident_handling", &[INCIDENT_PLAN]),
        c("ACN — misure di base", "supply_chain", &[SUPPLIERS]),
    ],
};

pub const ALL: [&Framework; 4] = [&NIS2, &GDPR, &ISO27001, &ACN];

pub fn by_id(id: &str) -> Option<&'static Framework> {
    ALL.into_iter().find(|f| f.id == id)
}

/// The state of a clause from the gathered evidence: any item not verified makes the clause
/// not verified; otherwise any item missing makes it missing.
pub fn clause_state(clause: &Clause, evidence: &[Evidence]) -> State {
    let states: Vec<State> = clause.evidence.iter().map(|id| evidence.iter().find(|e| e.id == *id).map_or(State::NotVerified, |e| e.state)).collect();
    if states.contains(&State::NotVerified) {
        State::NotVerified
    } else if states.contains(&State::Missing) {
        State::Missing
    } else {
        State::Found
    }
}
