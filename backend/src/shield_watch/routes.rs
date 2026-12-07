// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `GET /api/shield/attempts` (`limit`, default 100, at most 500): the exploitation attempts
//! seen on watched services, newest first, narrowed to the devices of the caller's scope
//! (FILTERED in `scope_rules.rs`), with what is being watched right now.

use super::store::{self, LIST_DEFAULT};
use crate::context::AppContext;
use crate::scope::Scope;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use std::collections::HashMap;
use std::sync::atomic::Ordering;

pub async fn attempts(State(ctx): State<AppContext>, scope: Scope, Query(params): Query<HashMap<String, String>>) -> Response {
    let limit = params.get("limit").and_then(|v| v.trim().parse::<i64>().ok()).unwrap_or(LIST_DEFAULT);
    match store::list(&ctx.pool, &scope, limit).await {
        Ok(rows) => {
            let watch = super::watch();
            Json(json!({
                "attempts": rows,
                // counts of the whole network: shown only to an unrestricted scope
                "watching": if scope.is_restricted() { None } else { Some(watch.key_count()) },
                "dropped": if scope.is_restricted() { None } else { Some(watch.dropped.load(Ordering::Relaxed)) },
                "max_alerts_per_hour": super::MAX_ALERTS_PER_HOUR,
                "realert_after_hours": super::REALERT_AFTER_SECS / 3600.0,
                "enabled": crate::util_parse::switch_is_on(std::env::var(super::ENV).ok().as_deref()),
            }))
            .into_response()
        }
        Err(e) => {
            tracing::warn!("shield attempts storage error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "detail": "Storage error", "code": "storage" }))).into_response()
        }
    }
}
