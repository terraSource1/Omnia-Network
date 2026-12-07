// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Routes of the sorting of new hardware (session 19h, part A).
//! - `GET /api/hardware/new?page=&per_page=&mac=` (Operational): `{items, total}`, network-wide data
//!   like `/api/it-assets/unregistered-devices`;
//! - `POST /api/hardware/new/:mac/assign` (Management, plus the level and area of the target area's
//!   own create route, see `assign`): `{status: "assigned", area, id, prefill}`;
//! - `GET /api/hardware/types` (Read): `{types: [{key, area, label_key}]}`.
//!
//! Refusals: 4xx `{"detail": code, "code": code, "error": code}`.

use super::assign::{self, refuse, storage_error};
use super::{catalogue, listing};
use crate::context::AppContext;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;
use std::collections::HashMap;
use std::net::SocketAddr;

const DEFAULT_PER_PAGE: usize = 100;
const MAX_PER_PAGE: usize = 500;

pub fn routes() -> Router<AppContext> {
    Router::new()
        .route("/api/hardware/new", get(list_new))
        .route("/api/hardware/new/:mac/assign", post(assign_device))
        .route("/api/hardware/types", get(types))
}

/// `page` (from 1) and `per_page` (1..=500); `None` for a bad value.
fn page_of(params: &HashMap<String, String>) -> Option<(usize, usize)> {
    let number = |key: &str, default: usize| params.get(key).map_or(Some(default), |v| v.trim().parse::<usize>().ok());
    let page = number("page", 1).filter(|p| (1..=listing::MAX_ITEMS).contains(p))?;
    let per_page = number("per_page", DEFAULT_PER_PAGE).filter(|n| (1..=MAX_PER_PAGE).contains(n))?;
    Some((page, per_page))
}

/// `GET /api/hardware/new`
async fn list_new(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>) -> Response {
    let Some((page, per_page)) = page_of(&params) else { return refuse(StatusCode::BAD_REQUEST, "invalid_input") };
    let mac = match params.get("mac").filter(|m| !m.trim().is_empty()) {
        Some(raw) => match crate::device_triage::normalize_mac(raw) {
            Some(mac) => Some(mac),
            None => return refuse(StatusCode::BAD_REQUEST, "invalid_mac"),
        },
        None => None,
    };
    match listing::new_devices(&ctx, mac.as_deref()).await {
        Ok(items) => {
            let total = items.len();
            let shown: Vec<_> = items.into_iter().skip((page - 1) * per_page).take(per_page).collect();
            Json(json!({ "items": shown, "total": total })).into_response()
        }
        Err(e) => storage_error(e),
    }
}

/// `POST /api/hardware/new/:mac/assign`
async fn assign_device(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(mac): Path<String>, body: Bytes) -> Response {
    assign::assign(&ctx, peer, &headers, &mac, &body).await
}

/// `GET /api/hardware/types`
async fn types() -> Response {
    Json(catalogue::catalogue_json()).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pages_are_bounded() {
        let p = |pairs: &[(&str, &str)]| page_of(&pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect());
        assert_eq!(p(&[]), Some((1, DEFAULT_PER_PAGE)));
        assert_eq!(p(&[("page", "2"), ("per_page", "50")]), Some((2, 50)));
        assert_eq!(p(&[("page", "0")]), None);
        assert_eq!(p(&[("per_page", "501")]), None);
        assert_eq!(p(&[("page", "x")]), None);
    }
}
