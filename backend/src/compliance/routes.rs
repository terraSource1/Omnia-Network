// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `/api/compliance/*`
//!
//! - `GET /api/compliance/evidence`: every evidence item and, per framework, each clause with its
//!   state (`found` / `missing` / `not_verified`)
//! - `GET /api/compliance/report/:framework/pdf?lang=it`: the PDF (`nis2`, `gdpr`, `iso27001`, `acn`)
//! - `GET`/`PUT /api/compliance/incident-plan` (PUT Admin): the incident response plan text

use super::evidence::{self, PLAN_MAX_CHARS};
use super::frameworks::{self, clause_state};
use super::report;
use crate::context::AppContext;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;

fn refused(status: StatusCode, text: &str, code: &str) -> Response {
    (status, Json(json!({ "detail": text, "code": code }))).into_response()
}

/// `GET /api/compliance/evidence`
pub async fn evidence(State(ctx): State<AppContext>) -> Response {
    let items = evidence::gather(&ctx).await;
    let frameworks: Vec<Value> = frameworks::ALL
        .iter()
        .map(|f| {
            let clauses: Vec<Value> = f
                .clauses
                .iter()
                .map(|c| json!({ "reference": c.reference, "measure": c.measure, "evidence": c.evidence, "state": clause_state(c, &items) }))
                .collect();
            json!({ "id": f.id, "clauses": clauses })
        })
        .collect();
    Json(json!({ "evidence": items, "frameworks": frameworks })).into_response()
}

async fn acn_extras(ctx: &AppContext) -> report::AcnExtras {
    let plan_text = evidence::plan(&ctx.pool).await.ok().and_then(|p| p["text"].as_str().map(str::to_string)).unwrap_or_default();
    let _ = crate::vuln::store::ensure_tables(&ctx.pool).await;
    let findings: Vec<(String, String, String, bool, String)> = sqlx::query_as(
        "SELECT a.name, f.cve_id, f.severity, f.kev, f.fixed FROM vuln_findings f JOIN vuln_assets a ON a.asset_kind = f.asset_kind AND a.asset_id = f.asset_id \
         ORDER BY f.kev DESC, CASE f.severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 1 ELSE 0 END DESC, f.cvss DESC LIMIT ?",
    )
    .bind(report::ACN_FINDINGS as i64)
    .fetch_all(&ctx.pool)
    .await
    .unwrap_or_default();
    let shield = crate::shield::verify::evidence_rows(&ctx.pool).await;
    report::AcnExtras { plan_text, findings, shield }
}

/// `GET /api/compliance/report/:framework/pdf?lang=`
pub async fn report_pdf(State(ctx): State<AppContext>, Path(framework): Path<String>, Query(params): Query<HashMap<String, String>>) -> Response {
    let Some(framework) = frameworks::by_id(&framework) else { return refused(StatusCode::NOT_FOUND, "Unknown framework", "bad_framework") };
    let lang = params.get("lang").map(String::as_str).filter(|l| report::LANGS.contains(l)).unwrap_or("it");
    let items = evidence::gather(&ctx).await;
    let extras = if framework.id == "acn" { Some(acn_extras(&ctx).await) } else { None };
    let company = crate::py_compat::py_str(&ctx.branding.get(&ctx.pool).await["company_name"]);
    let built = report::build(&company, lang, framework, &items, extras.as_ref());
    match crate::pdf_render::render_async(built).await {
        Ok(pdf) => {
            let name = format!("attachment; filename=\"omnia_{}_{}.pdf\"", framework.id, chrono::Local::now().format("%Y-%m-%d"));
            let disposition = HeaderValue::from_str(&name).unwrap_or(HeaderValue::from_static("attachment"));
            ([(header::CONTENT_TYPE, HeaderValue::from_static("application/pdf")), (header::CONTENT_DISPOSITION, disposition)], pdf).into_response()
        }
        Err(e) => {
            tracing::error!("compliance PDF not rendered: {e}");
            refused(StatusCode::INTERNAL_SERVER_ERROR, "PDF generation failed", "pdf")
        }
    }
}

/// `GET /api/compliance/incident-plan`
pub async fn get_plan(State(ctx): State<AppContext>) -> Response {
    match evidence::plan(&ctx.pool).await {
        Ok(plan) => Json(plan).into_response(),
        Err(e) => {
            tracing::warn!("incident plan not read: {e}");
            refused(StatusCode::INTERNAL_SERVER_ERROR, "Storage error", "storage")
        }
    }
}

/// Validates `{text}`: a string of at most `PLAN_MAX_CHARS`, no control characters but line breaks and tabs.
pub fn parse_plan(body: &[u8]) -> Result<String, &'static str> {
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) else { return Err("bad_json") };
    let Some(text) = map.get("text").and_then(Value::as_str) else { return Err("bad_text") };
    if text.chars().count() > PLAN_MAX_CHARS {
        return Err("too_long");
    }
    if text.chars().any(|c| c.is_control() && c != '\n' && c != '\r' && c != '\t') {
        return Err("bad_text");
    }
    Ok(text.replace("\r\n", "\n"))
}

/// `PUT /api/compliance/incident-plan` (Admin)
pub async fn put_plan(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let text = match parse_plan(&body) {
        Ok(text) => text,
        Err(code) => return refused(StatusCode::BAD_REQUEST, "Expected {text} (at most 20000 characters)", code),
    };
    let user = crate::security_routes::current_user(&ctx, peer, &headers, "/api/compliance/incident-plan").await;
    match evidence::save_plan(&ctx.pool, &text, &user).await {
        Ok(plan) => {
            let note = format!("Incident response plan saved ({} characters)", text.chars().count());
            crate::vuln::routes::audit(&ctx, peer, &headers, "/api/compliance/incident-plan", "INCIDENT_PLAN_CHANGED", &note).await;
            Json(plan).into_response()
        }
        Err(e) => {
            tracing::warn!("incident plan not saved: {e}");
            refused(StatusCode::INTERNAL_SERVER_ERROR, "Storage error", "storage")
        }
    }
}
