// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Compliance evidence (session 8): NIS2 (D.Lgs. 138/2024), GDPR and ISO/IEC 27001 checklists
//! and the ACN inspection pack, built only from evidence Omnia holds. Omnia never says
//! "compliant": each measure shows "evidence found" or "evidence missing" (in red), and a check
//! that could not run is "not verified", never a pass.
//!
//! - `evidence`: the fixed evidence items and how each is gathered
//! - `frameworks`: which items back each clause
//! - `report`: the PDF (pdf_render) in the five languages
//! - `routes`: `/api/compliance/*`

pub mod evidence;
pub mod frameworks;
pub mod report;
pub mod routes;

#[cfg(test)]
mod tests;
