// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The fixed codes shared by the maintenance parts; the UI shows them through
//! `maintenance.category.<code>`, `maintenance.state.<code>` and `maintenance.plan_kind.<code>`.
//! Mirrored in `frontend/js/views/maintenance_codes.js`.

pub const CATEGORIES: [&str; 11] = ["computer", "server", "laptop", "printer", "network", "mobile", "camera", "iot", "medical", "ot", "other"];
pub const CHECK_STATES: [&str; 3] = ["ok", "check_recommended", "out_of_service"];
pub const PLAN_KINDS: [&str; 6] = ["preventive", "inspection", "cleaning", "calibration", "safety", "replacement"];
pub const DUE_STATES: [&str; 3] = ["overdue", "due_soon", "scheduled"];
/// Days before the due date when an item becomes `due_soon`, unless the plan says otherwise.
pub const DEFAULT_NOTICE_DAYS: i64 = 14;
