// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Hospital structure and biomedical inventory (session 19b).
//!
//! Contract: `omnia-agent-notes/session19b-spec.md`. Parts:
//! - A: hospital template (areas -> departments -> rooms), the sector rooms, the template wizard,
//!   the Monitor Struttura grouped by area, room proposal after a scan, gentle scan of medical
//!   networks (`presets_routes`, `fleet_routes`, `backend/rules/hospital_template.json`)
//! - B: the biomedical card (`routes`): products with and without a network connection, their
//!   network cards, maintenance, the "connected through" link, the biomedical PDF report
//! - C: vulnerabilities of the biomedical products (`vulns`), medical vendors for the matcher,
//!   one Threat centre notice per CVE and product; Store (MSIX) apps in the Windows agent
//! - D: "agenti" renamed to automations with a real count, one spelling for the endpoint agent,
//!   the per-user left menu (`/api/auth/me/menu`), the SNMP menu entry
//!
//! Shared (skeleton, owned by the integrator): `db`. A product with `hardware_id` NULL is a manual
//! inventory item: Omnia never monitors it on the network (no ping, no status, no network alarm).

pub mod db;
pub mod routes;
pub mod vulns;

/// Every biomedical route: B's card and C's vulnerability routes.
pub fn routes() -> axum::Router<crate::context::AppContext> {
    routes::routes().merge(vulns::routes())
}
