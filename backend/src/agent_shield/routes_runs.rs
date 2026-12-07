// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part B routes under `/api/agent-shield/` (Admin only, `access_control`). Contract: spec §API B.
//! Errors are `{ "detail": "<code>" }` with the stable codes of `sandbox::RunError`.

use super::sandbox::{self, logs, RunError};
use crate::context::AppContext;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;
use std::collections::HashMap;
use std::net::SocketAddr;

const BASE: &str = "/api/agent-shield";
const RUNS_LISTED: i64 = 50;

pub fn routes() -> Router<AppContext> {
    Router::new()
        .route("/api/agent-shield/host-support", get(host_support))
        .route("/api/agent-shield/kill-all", post(kill_all))
        .route("/api/agent-shield/agents/:id/start", post(start))
        .route("/api/agent-shield/agents/:id/stop", post(stop))
        .route("/api/agent-shield/agents/:id/kill", post(kill))
        .route("/api/agent-shield/agents/:id/reenable", post(reenable))
        .route("/api/agent-shield/agents/:id/runs", get(runs))
        .route("/api/agent-shield/agents/:id/runs/:rid/log", get(run_log))
}

fn refused(error: RunError) -> Response {
    let status = StatusCode::from_u16(error.status()).unwrap_or(StatusCode::CONFLICT);
    (status, Json(json!({ "detail": error.code() }))).into_response()
}

async fn actor(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap, path: &str) -> String {
    crate::security_routes::current_user(ctx, peer, headers, path).await
}

async fn host_support(State(ctx): State<AppContext>) -> Response {
    Json(sandbox::host_support(&ctx).await).into_response()
}

async fn start(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<i64>) -> Response {
    let user = actor(&ctx, peer, &headers, &format!("{BASE}/agents/{id}/start")).await;
    match sandbox::start(&ctx, id, &user).await {
        Ok(run_id) => Json(json!({ "run_id": run_id })).into_response(),
        Err(error) => refused(error),
    }
}

async fn stop(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<i64>) -> Response {
    let user = actor(&ctx, peer, &headers, &format!("{BASE}/agents/{id}/stop")).await;
    match sandbox::stop(&ctx, id, &user).await {
        Ok(run_id) => Json(json!({ "run_id": run_id, "status": "stopping" })).into_response(),
        Err(error) => refused(error),
    }
}

async fn kill(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<i64>) -> Response {
    let user = actor(&ctx, peer, &headers, &format!("{BASE}/agents/{id}/kill")).await;
    match sandbox::kill_agent_as(&ctx, id, "kill_switch", &user).await {
        Ok(()) => Json(json!({ "status": "killed" })).into_response(),
        Err(error) => refused(error),
    }
}

async fn reenable(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<i64>) -> Response {
    let user = actor(&ctx, peer, &headers, &format!("{BASE}/agents/{id}/reenable")).await;
    match sandbox::reenable(&ctx, id, &user).await {
        Ok(()) => Json(json!({ "status": "stopped" })).into_response(),
        Err(error) => refused(error),
    }
}

async fn kill_all(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    let user = actor(&ctx, peer, &headers, &format!("{BASE}/kill-all")).await;
    match sandbox::kill_all(&ctx, &user).await {
        Ok(agents) => Json(json!({ "killed": agents })).into_response(),
        Err(error) => refused(error),
    }
}

async fn runs(State(ctx): State<AppContext>, Path(id): Path<i64>) -> Response {
    match sandbox::runs(&ctx, id, RUNS_LISTED).await {
        Ok(items) => Json(json!({ "items": items })).into_response(),
        Err(error) => refused(error),
    }
}

/// `?tail=` lines (default 200, at most 1000; each cut to 2000 characters). The lines are the
/// agent's own output: the UI shows them pre-formatted and escaped.
async fn run_log(State(ctx): State<AppContext>, Path((id, rid)): Path<(i64, i64)>, Query(params): Query<HashMap<String, String>>) -> Response {
    let wanted = params.get("tail").and_then(|v| v.parse::<usize>().ok()).unwrap_or(logs::DEFAULT_TAIL_LINES).clamp(1, logs::MAX_TAIL_LINES);
    match sandbox::run_belongs(&ctx, id, rid).await {
        Ok(true) => {}
        Ok(false) => return (StatusCode::NOT_FOUND, Json(json!({ "detail": "run_not_found" }))).into_response(),
        Err(error) => return refused(error),
    }
    let dir = sandbox::run_dir(&ctx, id, rid);
    let lines = tokio::task::spawn_blocking(move || logs::tail(&dir, wanted)).await.unwrap_or_default();
    Json(json!({ "run_id": rid, "active": sandbox::current_run(id) == Some(rid), "lines": lines })).into_response()
}
