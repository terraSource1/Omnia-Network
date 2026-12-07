// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 19g: `POST /api/updates/rules/import` (Admin, `access_control`): the body is the raw
//! `omnia-rules-<YYYY.MM>.tar` (`application/octet-stream`), streamed to disk with a cap.
//!
//! 200 `{"status": "installed", "version": "YYYY.MM"}`; refusals 4xx/5xx
//! `{"detail": code, "code": code, "error": code}` with `busy`, `too_large`, `disk_full`,
//! `bad_bundle`, `bad_signature`, `not_newer`, `upload_failed`.

use super::import::{self, ImportError};
use crate::context::AppContext;
use crate::updates::UpdateError;
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::json;
use std::net::SocketAddr;

pub fn routes() -> Router<AppContext> {
    Router::new().route("/api/updates/rules/import", post(import_rules))
}

/// The refusal body of the offline imports.
pub fn refusal(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({ "detail": code, "code": code, "error": code }))).into_response()
}

fn status_of(e: ImportError) -> StatusCode {
    match e {
        ImportError::Update(UpdateError::Busy) | ImportError::NotNewer => StatusCode::CONFLICT,
        ImportError::Update(UpdateError::TooLarge) => StatusCode::PAYLOAD_TOO_LARGE,
        ImportError::Update(UpdateError::DiskFull) => StatusCode::INSUFFICIENT_STORAGE,
        _ => StatusCode::UNPROCESSABLE_ENTITY,
    }
}

async fn import_rules(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Body) -> Response {
    let path = "/api/updates/rules/import";
    match import::import_upload(&ctx, &headers, body).await {
        Ok(version) => {
            crate::vuln::routes::audit(&ctx, peer, &headers, path, "RULES_IMPORTED", &format!("Malware rules {version} imported from a file")).await;
            Json(json!({ "status": "installed", "version": version })).into_response()
        }
        Err(e) => {
            if e != ImportError::Update(UpdateError::Busy) {
                crate::vuln::routes::audit(&ctx, peer, &headers, path, "RULES_IMPORT_REFUSED", &format!("Malware rules file refused: {}", e.code())).await;
            }
            refusal(status_of(e), e.code())
        }
    }
}
