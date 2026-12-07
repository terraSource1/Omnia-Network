// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Routes of "Riguarda i miei dispositivi" and "Attacchi in corso" (session 11, part B).
//!
//! - `GET /api/threat-news/relevant` (`limit`/`offset`): items touching a device of the
//!   caller's scope, newest first, with the device count and how they match
//! - `GET /api/threat-news/:id/devices`: the devices of the caller's scope one item touches
//! - `GET /api/threat-news/attacks`: Omnia's own detections of the last 24 h / 7 days
//!
//! All three read device data and are FILTERED by scope (`scope_rules.rs`). Refusals are
//! `{"detail": <English text>, "code": <fixed code>}`.

use super::{attacks, relevance, NewsItem};
use crate::context::AppContext;
use crate::scope::Scope;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::collections::HashMap;

const PAGE_DEFAULT: i64 = 50;
const PAGE_MAX: i64 = 200;

fn refused(status: StatusCode, text: &str, code: &str) -> Response {
    (status, Json(json!({ "detail": text, "code": code }))).into_response()
}

fn storage_error(e: sqlx::Error) -> Response {
    tracing::warn!("threat news matching storage error: {e}");
    refused(StatusCode::INTERNAL_SERVER_ERROR, "Storage error", "storage")
}

/// The stored items with these ids (one page, at most `PAGE_MAX`).
async fn items_by_ids(ctx: &AppContext, ids: &[i64]) -> Result<HashMap<i64, NewsItem>, sqlx::Error> {
    let mut out = HashMap::new();
    for id in ids {
        if let Some(item) = super::get(&ctx.pool, *id).await? {
            out.insert(item.id, item);
        }
    }
    Ok(out)
}

/// `GET /api/threat-news/relevant`
pub async fn relevant(State(ctx): State<AppContext>, scope: Scope, Query(params): Query<HashMap<String, String>>) -> Response {
    let page = match crate::paging::from_params(&params, PAGE_DEFAULT, PAGE_MAX) {
        Ok(page) => page,
        Err(response) => return response,
    };
    let (limit, offset) = page.map_or((PAGE_DEFAULT, 0), |p| (p.limit, p.offset));
    let result = async {
        relevance::ensure_fresh(&ctx.pool, ctx.settings.lite).await?;
        let (rows, total) = relevance::relevant(&ctx.pool, &scope, limit, offset).await?;
        let ids: Vec<i64> = rows.iter().map(|r| r.item_id).collect();
        let items = items_by_ids(&ctx, &ids).await?;
        let state = relevance::state(&ctx.pool).await?;
        Ok::<_, sqlx::Error>((rows, total, items, state))
    }
    .await;
    let (rows, total, items, state) = match result {
        Ok(v) => v,
        Err(e) => return storage_error(e),
    };
    let list: Vec<Value> = rows
        .into_iter()
        .filter_map(|r| {
            let item = items.get(&r.item_id)?;
            let mut value = serde_json::to_value(item).ok()?;
            // `exploited`: a cited CVE is in KEV (agent A) or a matched finding is
            value["exploited"] = json!(item.exploited || r.kev);
            value["devices"] = json!(r.devices);
            value["match"] = json!({ "cve": r.by_cve, "product": r.by_product });
            Some(value)
        })
        .collect();
    let (computed_at, truncated) = state.map_or((None, false), |(at, _, t)| (Some(at), t));
    Json(json!({ "items": list, "total": total, "limit": limit, "offset": offset, "computed_at": computed_at, "truncated": truncated })).into_response()
}

/// `GET /api/threat-news/:id/devices`
pub async fn item_devices(State(ctx): State<AppContext>, scope: Scope, Path(raw_id): Path<String>) -> Response {
    let id = match crate::util_parse::int_path("id", raw_id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    match super::get(&ctx.pool, id).await {
        Ok(Some(_)) => {}
        Ok(None) => return refused(StatusCode::NOT_FOUND, "Unknown item", "not_found"),
        Err(e) => return storage_error(e),
    }
    let result = async {
        relevance::ensure_fresh(&ctx.pool, ctx.settings.lite).await?;
        relevance::devices(&ctx.pool, &scope, id).await
    }
    .await;
    match result {
        Ok(devices) => Json(json!({ "id": id, "devices": devices, "max": relevance::MAX_DEVICES_PER_ITEM })).into_response(),
        Err(e) => storage_error(e),
    }
}

/// `GET /api/threat-news/attacks`
pub async fn attacks_summary(State(ctx): State<AppContext>, scope: Scope) -> Response {
    let result = async {
        ctx.threats.ensure_msg_column().await?;
        attacks::summary(&ctx.pool, &scope).await
    }
    .await;
    match result {
        Ok(body) => Json(body).into_response(),
        Err(e) => storage_error(e),
    }
}
