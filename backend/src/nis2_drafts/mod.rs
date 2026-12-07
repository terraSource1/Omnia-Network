// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! NIS2 report drafts (session 8b): for each stage of an incident (`crate::nis2`: early warning,
//! incident notification, final report) a draft prefilled from Omnia's data (devices involved,
//! times, threats, actions of the operations log) with the fields art. 23(4) of Directive (EU)
//! 2022/2555 asks for, which a person edits and exports as PDF or plain text in the five
//! languages. Omnia never sends a draft: the company submits it through the authority's channel.
//!
//! - `template`: the fields of each stage and their texts
//! - `gather`: the facts read from Omnia (attacker data: cleaned and capped)
//! - `store`: the edited fields (`nis2_drafts`, created on first use)
//! - `source`: the incident and its country profile, from `crate::nis2`
//! - `draft`: the draft and its plain-text export
//! - `pdf`: the PDF (`pdf_render`)
//! - `routes`: `/api/nis2/drafts/*`

pub mod draft;
pub mod gather;
pub mod pdf;
pub mod routes;
pub mod source;
pub mod store;
pub mod template;

#[cfg(test)]
mod tests;
