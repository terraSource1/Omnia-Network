// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Read routes of the Shield catalogue and the "da proteggere" list (session 12, VP1/VP2):
//! - `GET /api/shield/catalogue`: the built-in catalogue (no site data, FREE in `scope_rules`);
//! - `GET /api/shield/candidates` (`limit`/`offset`): the open findings of the caller's scope,
//!   highest priority first, with reachability and measures (FILTERED by scope).
//!
//! Refusals are `{"detail": <English text>, "code": <fixed code>}`. Device names are attacker
//! data: the UI escapes them.

use crate::context::AppContext;
use crate::scope::Scope;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::collections::HashMap;

const PAGE_DEFAULT: i64 = 200;
const PAGE_MAX: i64 = 1_000;

fn refused(status: StatusCode, text: &str, code: &str) -> Response {
    (status, Json(json!({ "detail": text, "code": code }))).into_response()
}

/// `GET /api/shield/catalogue`
pub async fn catalogue() -> Response {
    match super::catalogue::builtin() {
        Ok(c) => Json(json!({ "measures": c.measures, "entries": c.entries, "text_parts": super::catalogue::TEXT_PARTS })).into_response(),
        Err(_) => refused(StatusCode::INTERNAL_SERVER_ERROR, "Shield catalogue refused", "catalogue_refused"),
    }
}

/// `GET /api/shield/candidates`
pub async fn candidates(State(ctx): State<AppContext>, scope: Scope, Query(params): Query<HashMap<String, String>>) -> Response {
    let page = match crate::paging::from_params(&params, PAGE_DEFAULT, PAGE_MAX) {
        Ok(page) => page,
        Err(response) => return response,
    };
    let (limit, offset) = page.map_or((PAGE_DEFAULT, 0), |p| (p.limit, p.offset));
    if super::catalogue::builtin().is_err() {
        return refused(StatusCode::INTERNAL_SERVER_ERROR, "Shield catalogue refused", "catalogue_refused");
    }
    let result = async {
        let all = super::candidates(&ctx.pool, &scope, ctx.settings.lite).await?;
        let names: Vec<(String, i64, String)> = sqlx::query_as("SELECT asset_kind, asset_id, name FROM vuln_assets").fetch_all(&ctx.pool).await?;
        Ok::<_, sqlx::Error>((all, names))
    }
    .await;
    let (all, names) = match result {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!("shield candidates storage error: {e}");
            return refused(StatusCode::INTERNAL_SERVER_ERROR, "Storage error", "storage");
        }
    };
    let names: HashMap<(String, i64), String> = names.into_iter().map(|(k, i, n)| ((k, i), n)).collect();
    let total = all.len();
    let list: Vec<Value> = all
        .into_iter()
        .skip(usize::try_from(offset).unwrap_or(usize::MAX))
        .take(usize::try_from(limit).unwrap_or(0))
        .filter_map(|c| {
            let name = names.get(&(c.asset_kind.clone(), c.asset_id)).cloned().unwrap_or_default();
            let mut value = serde_json::to_value(c).ok()?;
            value["name"] = json!(name);
            Some(value)
        })
        .collect();
    Json(json!({ "candidates": list, "total": total, "limit": limit, "offset": offset })).into_response()
}
