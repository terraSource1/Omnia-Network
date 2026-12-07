// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `/api/privacy/...` (session 20a), Admin only, reads included (`access_control::ANY_METHOD`).
//! Literal paths are in `app.rs`.
//!
//! - `GET /api/privacy/retention`: `{enabled, max_days, kinds: [{id, days, default_days, min_days}], last_run}`
//! - `PUT /api/privacy/retention`: `{enabled?, days?: {<kind>: days}}` (0 = keep; else min..=3650) → the GET answer
//! - `POST /api/privacy/person/export`: `{username}` → the JSON document (a download); audited
//! - `POST /api/privacy/person/erase`: `{username, confirm}` (`confirm` repeats the name) → the
//!   report with the pseudonym and `audit_chain_verified`; audited after the rewrite
//! - `GET /api/privacy/monitoring-notice`: `{endpoint: {confirmed, at, by}, server: {...}}`
//! - `POST /api/privacy/monitoring-notice`: `{kind: "endpoint"|"server"}` → the GET answer; audited
//!
//! Refusals are `{"detail": <code>}`: `invalid_input`, `confirm_mismatch` (400), `person_not_found`
//! (404), `reserved_name`, `ambiguous_name`, `last_admin`, `cannot_erase_self`,
//! `audit_chain_broken` (409), `storage_error` (500). Names are sent in the body, never in the URL.

use super::person::{self, Person, Refusal};
use super::{notice, retention};
use crate::context::AppContext;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};

/// Longest user name accepted in a request.
const MAX_NAME: usize = 256;

fn refuse(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({ "detail": code }))).into_response()
}

fn refusal(r: Refusal) -> Response {
    let status = match r {
        Refusal::NotFound => StatusCode::NOT_FOUND,
        Refusal::Storage(ref e) => {
            tracing::error!("Privacy: storage error: {e}");
            StatusCode::INTERNAL_SERVER_ERROR
        }
        _ => StatusCode::CONFLICT,
    };
    refuse(status, r.code())
}

/// The object body with exactly `keys`, each a non-empty string of at most `MAX_NAME` characters.
fn strings(body: &[u8], keys: &[&str]) -> Option<Vec<String>> {
    let Value::Object(map) = serde_json::from_slice::<Value>(body).ok()? else { return None };
    if map.len() != keys.len() {
        return None;
    }
    keys.iter()
        .map(|k| map.get(*k).and_then(Value::as_str).map(str::trim).filter(|v| !v.is_empty() && v.chars().count() <= MAX_NAME).map(str::to_string))
        .collect()
}

pub async fn get_retention(State(ctx): State<AppContext>) -> Response {
    Json(retention::summary(&ctx.pool).await).into_response()
}

pub async fn put_retention(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let current = retention::Settings::load(&ctx.pool).await;
    let Some(next) = retention::parse_update(&body, &current) else { return refuse(StatusCode::BAD_REQUEST, "invalid_input") };
    if let Err(e) = next.save(&ctx.pool).await {
        tracing::error!("Privacy retention not saved: {e}");
        return refuse(StatusCode::INTERNAL_SERVER_ERROR, "storage_error");
    }
    let days: Vec<String> = next.days.iter().map(|(k, d)| format!("{k}={d}")).collect();
    let details = format!("Privacy retention: enabled={}, {}", next.enabled, days.join(", "));
    crate::audit_chain::record_here(&ctx.pool, "privacy_retention_changed", &details).await;
    Json(retention::summary(&ctx.pool).await).into_response()
}

/// The file name of an export: the user name reduced to safe characters.
fn export_file_name(name: &str) -> String {
    let safe: String = name.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')).take(64).collect();
    if safe.is_empty() {
        "omnia-personal-data.json".into()
    } else {
        format!("omnia-personal-data-{safe}.json")
    }
}

pub async fn export_person(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let Some(values) = strings(&body, &["username"]) else { return refuse(StatusCode::BAD_REQUEST, "invalid_input") };
    let person = match person::resolve(&ctx.pool, &values[0]).await {
        Ok(p) => p,
        Err(r) => return refusal(r),
    };
    let (doc, found) = match person::collect(&ctx, &person).await {
        Ok(result) => result,
        Err(e) => return refusal(e.into()),
    };
    if found == 0 {
        return refusal(Refusal::NotFound);
    }
    crate::audit_chain::record_here(&ctx.pool, "personal_data_exported", &format!("Personal data of user '{}' exported", person.name)).await;
    let disposition = format!("attachment; filename=\"{}\"", export_file_name(&person.name));
    ([(header::CONTENT_DISPOSITION, disposition), (header::CACHE_CONTROL, "no-store".to_string())], Json(doc)).into_response()
}

pub async fn erase_person(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let Some(values) = strings(&body, &["username", "confirm"]) else { return refuse(StatusCode::BAD_REQUEST, "invalid_input") };
    if values[0] != values[1] {
        return refuse(StatusCode::BAD_REQUEST, "confirm_mismatch");
    }
    let person: Person = match person::resolve(&ctx.pool, &values[0]).await {
        Ok(p) => p,
        Err(r) => return refusal(r),
    };
    if crate::audit_chain::current_actor().eq_ignore_ascii_case(&person.name) {
        return refuse(StatusCode::CONFLICT, "cannot_erase_self");
    }
    let mut report = match person::erase(&ctx, &person).await {
        Ok(report) => report,
        Err(r) => return refusal(r),
    };
    let details = format!(
        "Personal data of a user erased, now '{}': account deleted={}, rows deleted={}, rows pseudonymised={}, audit rows pseudonymised={} \
         (hashes recomputed for {} rows; chain head before {} after {}), Agent Shield audit rows={}, text log lines={}",
        report["pseudonym"].as_str().unwrap_or_default(),
        report["account_deleted"],
        report["rows_deleted"],
        report["rows_pseudonymised"],
        report["audit_rows_pseudonymised"],
        report["audit_rows_rehashed"],
        report["audit_head_before"].as_str().unwrap_or_default(),
        report["audit_head_after"].as_str().unwrap_or_default(),
        report["agent_shield_audit_rows_pseudonymised"],
        report["text_log_lines_pseudonymised"],
    );
    crate::audit_chain::record_here(&ctx.pool, "personal_data_erased", &details).await;
    let verified = crate::audit_chain::verify(&ctx.pool).await.map(|v| v.ok).unwrap_or(false);
    report["audit_chain_verified"] = json!(verified);
    report["status"] = json!("erased");
    Json(report).into_response()
}

pub async fn get_notice(State(ctx): State<AppContext>) -> Response {
    match notice::state(&ctx.pool).await {
        Ok(state) => Json(state).into_response(),
        Err(e) => refusal(e.into()),
    }
}

pub async fn confirm_notice(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let kind = match serde_json::from_slice::<Value>(&body) {
        Ok(Value::Object(map)) if map.len() == 1 => map.get("kind").and_then(Value::as_str).filter(|k| notice::KINDS.contains(k)).map(str::to_string),
        _ => None,
    };
    let Some(kind) = kind else { return refuse(StatusCode::BAD_REQUEST, "invalid_input") };
    let by = crate::audit_chain::current_actor();
    if let Err(e) = notice::confirm(&ctx.pool, &kind, &by).await {
        return refusal(e.into());
    }
    crate::audit_chain::record_here(&ctx.pool, "employee_monitoring_notice_confirmed", &format!("Employee-monitoring notice confirmed before installing the {kind} agent"))
        .await;
    get_notice(State(ctx)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bodies_need_exactly_their_string_keys() {
        assert_eq!(strings(br#"{"username":" bob "}"#, &["username"]), Some(vec!["bob".to_string()]));
        for bad in [r#"{"username":""}"#, r#"{"username":1}"#, r#"{"username":"a","x":1}"#, r#"{}"#, "[]", "no"] {
            assert_eq!(strings(bad.as_bytes(), &["username"]), None, "{bad}");
        }
        assert_eq!(strings(format!(r#"{{"username":"{}"}}"#, "a".repeat(MAX_NAME + 1)).as_bytes(), &["username"]), None);
    }

    #[test]
    fn export_file_names_keep_only_safe_characters() {
        assert_eq!(export_file_name("mario.rossi"), "omnia-personal-data-mario.rossi.json");
        assert_eq!(export_file_name("a\"b\r\nc/d"), "omnia-personal-data-abcd.json");
        assert_eq!(export_file_name("Jürgen"), "omnia-personal-data-Jrgen.json");
        assert_eq!(export_file_name("ü"), "omnia-personal-data.json");
    }
}
