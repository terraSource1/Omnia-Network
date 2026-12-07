// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! NIS2 incident notification assistant (session 8b). Omnia never sends anything to an
//! authority: it records the incident, counts down the deadlines of the country profile
//! (`backend/rules/nis2_countries/*.json`), reminds people through the existing alert channels
//! and keeps the history as evidence. A person presses "sent" for each stage.
//!
//! - `store`: the `nis2_incidents`, `nis2_incident_events`, `nis2_reminders_sent` tables, `Incident`, `incident()`
//! - `countries`: the country profiles (data, with the official sources checked)
//! - `deadlines`: deadline computation and countdown
//! - `input`: validation of the request bodies
//! - `reminders`: the background job (`OMNIA_NIS2_REMINDERS=off`)
//! - `routes`: `/api/nis2/incidents*`, `/api/nis2/countries` (Admin only)

pub mod countries;
pub mod deadlines;
pub mod input;
pub mod reminders;
pub mod routes;
pub mod store;

pub use reminders::spawn;
pub use store::{ensure_tables, incident, Incident};

#[cfg(test)]
mod tests;
