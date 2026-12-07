// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Automatic maintenance (session 20a-man): one list of every registered device, signals computed
//! from data Omnia already has, maintenance plans with due dates, and manual checks with history.
//! The contract is `omnia-agent-notes/session20a-man-spec.md`.

pub mod assets;
pub mod checks;
pub mod codes;
pub mod plans;
pub mod signals;

use crate::context::AppContext;
use axum::Router;

pub fn router() -> Router<AppContext> {
    Router::new().merge(assets::routes()).merge(signals::routes()).merge(plans::routes()).merge(checks::routes())
}
