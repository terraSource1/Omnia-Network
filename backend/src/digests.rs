// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Stored morning summaries and weekly reports (`/api/digests*`), their settings and their
//! e-mail. Rust-only table `ai_digests`, created lazily (not in schema.rs). One row per kind and
//! period: writing a period again replaces its row and keeps its id.

use crate::ai_writer::{self, DigestKind, Written};
use crate::auth_routes::detail;
use crate::automation::{self, AutomationLevel};
use crate::context::AppContext;
use crate::db_json::row_to_object;
use crate::notifier::{self, Attachment};
use crate::py_compat::internal_server_error;
use crate::validation::{optional, parse_params, Field};
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use crate::util_time::now_iso;
use serde_json::{json, Map, Value};
use sqlx::SqlitePool;
use std::collections::HashMap;

const MORNING_KEEP: i64 = 120;
const WEEKLY_KEEP: i64 = 104;
const DIGEST_COLUMNS: &str = "id, kind, period_start, period_end, created_at, language, source, model, text, pdf IS NOT NULL AS has_pdf";
const LIST_FIELDS: [Field; 2] = [Field::int("limit").or("20").ge(1).le(50), optional("kind")];

pub const LANGUAGE_KEY: &str = "digest_language";
pub const MORNING_HOUR_KEY: &str = "morning_summary_hour";
pub const WEEKLY_DAY_KEY: &str = "weekly_report_day";
pub const WEEKLY_HOUR_KEY: &str = "weekly_report_hour";

/// One digest to store. `facts` is what Omnia shows beside the text (numbers and its own tables).
pub struct NewDigest {
    pub kind: DigestKind,
    pub period_start: String,
    pub period_end: String,
    pub language: String,
    pub written: Written,
    pub facts: Value,
    pub pdf: Option<Vec<u8>>,
}

/// The four digest settings, each falling back to its default when missing or invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestSettings {
    pub language: String,
    /// 0-23, server local time.
    pub morning_summary_hour: u32,
    /// 1-7, ISO weekday (1 = Monday).
    pub weekly_report_day: u32,
    /// 0-23, server local time.
    pub weekly_report_hour: u32,
}

impl Default for DigestSettings {
    fn default() -> Self {
        Self { language: ai_writer::DEFAULT_LANGUAGE.into(), morning_summary_hour: 7, weekly_report_day: 1, weekly_report_hour: 8 }
    }
}

impl DigestSettings {
    fn to_json(&self) -> Value {
        json!({
            LANGUAGE_KEY: self.language,
            MORNING_HOUR_KEY: self.morning_summary_hour,
            WEEKLY_DAY_KEY: self.weekly_report_day,
            WEEKLY_HOUR_KEY: self.weekly_report_hour,
        })
    }
}

/// The valid range of a numeric setting.
fn number_range(key: &str) -> Option<(u32, u32)> {
    match key {
        MORNING_HOUR_KEY | WEEKLY_HOUR_KEY => Some((0, 23)),
        WEEKLY_DAY_KEY => Some((1, 7)),
        _ => None,
    }
}

/// A setting value as stored (text), if valid: a language code, or an integer in range given
/// as a JSON number or a string of digits (what a `<select>` sends).
fn setting_value(key: &str, value: &Value) -> Option<String> {
    if key == LANGUAGE_KEY {
        return value.as_str().filter(|l| ai_writer::LANGUAGES.contains(l)).map(str::to_string);
    }
    let (low, high) = number_range(key)?;
    let n = value.as_u64().or_else(|| value.as_str().filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).and_then(|s| s.parse().ok()))?;
    (low as u64..=high as u64).contains(&n).then(|| n.to_string())
}

async fn ensure_table(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS ai_digests (id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, period_start TEXT NOT NULL, \
         period_end TEXT NOT NULL, created_at TEXT NOT NULL, language TEXT NOT NULL, source TEXT NOT NULL, model TEXT, text TEXT NOT NULL, \
         facts_json TEXT NOT NULL, pdf BLOB, UNIQUE (kind, period_start));",
    )
    .execute(pool)
    .await?;
    Ok(())
}

async fn stored_settings(pool: &SqlitePool) -> HashMap<String, String> {
    sqlx::query_as::<_, (String, String)>("SELECT key, value FROM system_settings WHERE key IN (?, ?, ?, ?)")
        .bind(LANGUAGE_KEY)
        .bind(MORNING_HOUR_KEY)
        .bind(WEEKLY_DAY_KEY)
        .bind(WEEKLY_HOUR_KEY)
        .fetch_all(pool)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!("digest settings unreadable, defaults used: {e}");
            Vec::new()
        })
        .into_iter()
        .collect()
}

/// The digest settings; a missing, invalid or unreadable value gives its default.
pub async fn settings(ctx: &AppContext) -> DigestSettings {
    let stored = stored_settings(&ctx.pool).await;
    let defaults = DigestSettings::default();
    let number = |key: &str, default: u32| {
        stored.get(key).and_then(|v| setting_value(key, &json!(v))).and_then(|v| v.parse().ok()).unwrap_or(default)
    };
    DigestSettings {
        language: stored.get(LANGUAGE_KEY).and_then(|v| setting_value(LANGUAGE_KEY, &json!(v))).unwrap_or(defaults.language),
        morning_summary_hour: number(MORNING_HOUR_KEY, defaults.morning_summary_hour),
        weekly_report_day: number(WEEKLY_DAY_KEY, defaults.weekly_report_day),
        weekly_report_hour: number(WEEKLY_HOUR_KEY, defaults.weekly_report_hour),
    }
}

/// The language digests are written in (`digest_language`, default `it`).
pub async fn language(ctx: &AppContext) -> String {
    pool_language(&ctx.pool).await
}

/// `language` for callers that hold only the pool (alert e-mails, threat news summaries).
pub async fn pool_language(pool: &SqlitePool) -> String {
    stored_settings(pool)
        .await
        .get(LANGUAGE_KEY)
        .and_then(|v| setting_value(LANGUAGE_KEY, &json!(v)))
        .unwrap_or_else(|| DigestSettings::default().language)
}

/// The installation's language as the `Lang` of the notification texts.
pub async fn notification_lang(pool: &SqlitePool) -> crate::iot::advice::Lang {
    crate::iot::advice::Lang::parse(&pool_language(pool).await)
}

/// Stores a digest, replacing the one of the same kind and period (same id), then keeps the
/// newest 120 morning / 104 weekly rows. Returns the row id.
pub async fn store(ctx: &AppContext, d: NewDigest) -> Result<i64, sqlx::Error> {
    if !matches!(d.written.source, "ai" | "template") {
        return Err(sqlx::Error::Protocol(format!("ai_digests: unknown source {:?}", d.written.source)));
    }
    ensure_table(&ctx.pool).await?;
    let kind = d.kind.as_str();
    let keep = match d.kind {
        DigestKind::Morning => MORNING_KEEP,
        DigestKind::Weekly => WEEKLY_KEEP,
    };
    let mut tx = ctx.pool.begin().await?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO ai_digests (kind, period_start, period_end, created_at, language, source, model, text, facts_json, pdf) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(kind, period_start) DO UPDATE SET period_end = excluded.period_end, \
         created_at = excluded.created_at, language = excluded.language, source = excluded.source, model = excluded.model, \
         text = excluded.text, facts_json = excluded.facts_json, pdf = excluded.pdf RETURNING id;",
    )
    .bind(kind)
    .bind(&d.period_start)
    .bind(&d.period_end)
    .bind(now_iso())
    .bind(ai_writer::normalize_language(&d.language))
    .bind(d.written.source)
    .bind(&d.written.model)
    .bind(&d.written.text)
    .bind(d.facts.to_string())
    .bind(d.pdf)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query(
        "DELETE FROM ai_digests WHERE kind = ?1 AND id NOT IN (SELECT id FROM ai_digests WHERE kind = ?1 ORDER BY period_start DESC, id DESC LIMIT ?2);",
    )
    .bind(kind)
    .bind(keep)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(id)
}

const SUBJECTS: [[&str; 5]; 2] = [
    ["Riepilogo del mattino", "Morgenübersicht", "Morning summary", "Résumé du matin", "Resumen matutino"],
    ["Rapporto settimanale", "Wochenbericht", "Weekly report", "Rapport hebdomadaire", "Informe semanal"],
];

/// The date part of a stored period (`YYYY-MM-DD`), digits and dashes only.
fn period_date(period_start: &str) -> String {
    period_start.chars().take(10).filter(|c| c.is_ascii_digit() || *c == '-').collect()
}

fn email_html(title: &str, period: &str, text: &str) -> String {
    let body = notifier::escape(text).replace('\n', "<br>");
    format!(
        r#"<html><body style="font-family: Arial, sans-serif; color: #1e293b; background: #f8fafc; padding: 20px;">
<div style="max-width: 600px; margin: auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 24px;">
<h2 style="color: #0284c7; margin-top: 0;">Omnia-Network: {title}</h2>
<p style="font-size: 12px; color: #64748b;">{period}</p>
<p style="font-size: 14px; line-height: 1.5;">{body}</p>
</div></body></html>"#,
        title = notifier::escape(title),
        period = notifier::escape(period),
    )
}

/// E-mails a stored digest to the notifier's recipients (alerts enabled, SMTP configured);
/// a weekly digest carries its PDF. The error may hold SMTP details: callers log it and show a
/// fixed reason.
pub async fn send_email(ctx: &AppContext, digest_id: i64) -> Result<(), String> {
    ensure_table(&ctx.pool).await.map_err(|e| e.to_string())?;
    let row: Option<(String, String, String, String, Option<Vec<u8>>)> =
        sqlx::query_as("SELECT kind, period_start, language, text, pdf FROM ai_digests WHERE id = ?;")
            .bind(digest_id)
            .fetch_optional(&ctx.pool)
            .await
            .map_err(|e| e.to_string())?;
    let Some((kind, period_start, language, text, pdf)) = row else {
        return Err(format!("digest {digest_id} not found"));
    };
    let kind = DigestKind::parse(&kind).ok_or_else(|| format!("digest {digest_id} has an unknown kind"))?;
    let lang = ai_writer::LANGUAGES.iter().position(|l| *l == ai_writer::normalize_language(&language)).unwrap_or(0);
    let title = SUBJECTS[match kind {
        DigestKind::Morning => 0,
        DigestKind::Weekly => 1,
    }][lang];
    let date = period_date(&period_start);
    let attachment = match (kind, pdf) {
        (DigestKind::Weekly, Some(bytes)) => {
            Some(Attachment { filename: format!("omnia-weekly-report-{date}.pdf"), content_type: "application/pdf".into(), bytes })
        }
        _ => None,
    };
    let subject = format!("Omnia-Network: {title} {date}");
    notifier::send_report(&ctx.pool, &subject, email_html(title, &date, &text), attachment).await.map(|_| ())
}

fn unprocessable(loc: Value, msg: &str, input: &str) -> Response {
    let error = json!([{ "type": "value_error", "loc": loc, "msg": msg, "input": input }]);
    (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "detail": error }))).into_response()
}

fn digest_json(mut row: Map<String, Value>) -> Value {
    let has_pdf = row.get("has_pdf").and_then(Value::as_i64) == Some(1);
    row.insert("has_pdf".into(), json!(has_pdf));
    if let Some(raw) = row.remove("facts_json") {
        let facts = raw.as_str().and_then(|s| serde_json::from_str::<Value>(s).ok()).unwrap_or_else(|| json!({}));
        row.insert("facts".into(), facts);
    }
    Value::Object(row)
}

async fn fetch_digest(pool: &SqlitePool, id: i64) -> Result<Option<Value>, sqlx::Error> {
    ensure_table(pool).await?;
    let row = sqlx::query(&format!("SELECT {DIGEST_COLUMNS}, facts_json FROM ai_digests WHERE id = ?;")).bind(id).fetch_optional(pool).await?;
    Ok(row.map(|r| digest_json(row_to_object(&r))))
}

fn digest_id(raw: &str) -> Result<i64, Response> {
    raw.parse().map_err(|_| unprocessable(json!(["path", "id"]), "Input should be a valid integer", raw))
}

fn db_error(e: sqlx::Error) -> Response {
    tracing::warn!("digests not readable: {e}");
    internal_server_error()
}

/// `GET /api/digests?kind=morning|weekly&limit=1..50`, newest period first, without facts.
pub async fn list(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>) -> Response {
    let query = match parse_params(&params, &LIST_FIELDS, "query") {
        Ok(q) => q,
        Err(response) => return response,
    };
    let kind = query["kind"].as_str().filter(|k| !k.is_empty());
    if let Some(k) = kind.filter(|k| DigestKind::parse(k).is_none()) {
        return unprocessable(json!(["query", "kind"]), "Unknown kind", k);
    }
    let limit = query["limit"].as_i64().unwrap_or(20);
    let rows = async {
        ensure_table(&ctx.pool).await?;
        sqlx::query(&format!("SELECT {DIGEST_COLUMNS} FROM ai_digests WHERE (?1 IS NULL OR kind = ?1) ORDER BY period_start DESC, id DESC LIMIT ?2;"))
            .bind(kind)
            .bind(limit)
            .fetch_all(&ctx.pool)
            .await
    }
    .await;
    match rows {
        Ok(rows) => Json(json!({ "digests": rows.iter().map(|r| digest_json(row_to_object(r))).collect::<Vec<_>>() })).into_response(),
        Err(e) => db_error(e),
    }
}

/// `GET /api/digests/{id}`: the digest with its facts.
pub async fn get_one(State(ctx): State<AppContext>, Path(raw): Path<String>) -> Response {
    let id = match digest_id(&raw) {
        Ok(id) => id,
        Err(response) => return response,
    };
    match fetch_digest(&ctx.pool, id).await {
        Ok(Some(digest)) => Json(digest).into_response(),
        Ok(None) => detail(StatusCode::NOT_FOUND, "Digest not found"),
        Err(e) => db_error(e),
    }
}

/// `GET /api/digests/{id}/pdf`: 404 when the digest has no PDF.
pub async fn pdf(State(ctx): State<AppContext>, Path(raw): Path<String>) -> Response {
    let id = match digest_id(&raw) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let row = async {
        ensure_table(&ctx.pool).await?;
        sqlx::query_as::<_, (String, Option<Vec<u8>>)>("SELECT period_start, pdf FROM ai_digests WHERE id = ?;").bind(id).fetch_optional(&ctx.pool).await
    }
    .await;
    match row {
        Ok(Some((period_start, Some(bytes)))) => {
            let disposition = format!("attachment; filename=\"omnia-weekly-report-{}.pdf\"", period_date(&period_start));
            let disposition = HeaderValue::from_str(&disposition).unwrap_or_else(|_| HeaderValue::from_static("attachment"));
            ([(header::CONTENT_TYPE, HeaderValue::from_static("application/pdf")), (header::CONTENT_DISPOSITION, disposition)], bytes).into_response()
        }
        Ok(_) => detail(StatusCode::NOT_FOUND, "PDF not found"),
        Err(e) => db_error(e),
    }
}

pub async fn get_settings(State(ctx): State<AppContext>) -> Response {
    Json(settings(&ctx).await.to_json()).into_response()
}

/// `PUT /api/digests/settings`: any of the four keys; an unknown key or a bad value is a 400
/// and nothing is saved.
pub async fn put_settings(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let Ok(Value::Object(body)) = serde_json::from_slice::<Value>(&body) else {
        return detail(StatusCode::BAD_REQUEST, "body must be a JSON object");
    };
    let mut values = Vec::new();
    for (key, value) in &body {
        if key != LANGUAGE_KEY && number_range(key).is_none() {
            return detail(StatusCode::BAD_REQUEST, format!("unknown setting {key:?}"));
        }
        let Some(stored) = setting_value(key, value) else {
            return detail(StatusCode::BAD_REQUEST, format!("invalid value for {key}"));
        };
        values.push((key.clone(), stored));
    }
    let saved = async {
        let mut tx = ctx.pool.begin().await?;
        for (key, value) in &values {
            sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
                .bind(key)
                .bind(value)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await
    }
    .await;
    if let Err(e) = saved {
        tracing::error!("digest settings not saved: {e}");
        return internal_server_error();
    }
    Json(settings(&ctx).await.to_json()).into_response()
}

use crate::{morning_summary, weekly_report};

/// `POST /api/digests/{kind}/run`: writes the current period now, whatever the hour, still at
/// the activity's level (`off` is a 409). Answers `{"digest": <digest or null>}`.
async fn run_now(ctx: AppContext, kind: DigestKind) -> Response {
    let activity = match kind {
        DigestKind::Morning => "morning_summary",
        DigestKind::Weekly => "weekly_report",
    };
    if automation::level(&ctx, activity).await == AutomationLevel::Off {
        return detail(StatusCode::CONFLICT, "activity is off");
    }
    let outcome = match kind {
        DigestKind::Morning => morning_summary::run(&ctx).await,
        DigestKind::Weekly => weekly_report::run(&ctx).await,
    };
    match outcome {
        Ok(None) => Json(json!({ "digest": null })).into_response(),
        Ok(Some(id)) => match fetch_digest(&ctx.pool, id).await {
            Ok(digest) => Json(json!({ "digest": digest })).into_response(),
            Err(e) => db_error(e),
        },
        Err(e) => {
            tracing::warn!("{activity}: run on request failed: {e}");
            detail(StatusCode::INTERNAL_SERVER_ERROR, "Digest generation failed")
        }
    }
}

pub async fn run_morning(State(ctx): State<AppContext>) -> Response {
    run_now(ctx, DigestKind::Morning).await
}

pub async fn run_weekly(State(ctx): State<AppContext>) -> Response {
    run_now(ctx, DigestKind::Weekly).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setting_values_are_checked() {
        assert_eq!(setting_value(LANGUAGE_KEY, &json!("de")).as_deref(), Some("de"));
        for bad in [json!("DE"), json!("xx"), json!(1), json!(null)] {
            assert_eq!(setting_value(LANGUAGE_KEY, &bad), None, "{bad}");
        }
        assert_eq!(setting_value(MORNING_HOUR_KEY, &json!(0)).as_deref(), Some("0"));
        assert_eq!(setting_value(WEEKLY_HOUR_KEY, &json!("23")).as_deref(), Some("23"));
        assert_eq!(setting_value(WEEKLY_DAY_KEY, &json!(7)).as_deref(), Some("7"));
        for (key, bad) in [(MORNING_HOUR_KEY, json!(24)), (MORNING_HOUR_KEY, json!(-1)), (MORNING_HOUR_KEY, json!("7 ")), (MORNING_HOUR_KEY, json!(7.5)),
                           (WEEKLY_DAY_KEY, json!(0)), (WEEKLY_DAY_KEY, json!(8)), ("other", json!(1))] {
            assert_eq!(setting_value(key, &bad), None, "{key} {bad}");
        }
    }

    #[test]
    fn email_body_escapes_the_text() {
        let html = email_html("Weekly report", "2026-11-02", "<b>3</b> new & 0 offline\nsecond line");
        assert!(html.contains("&lt;b&gt;3&lt;/b&gt; new &amp; 0 offline<br>second line"), "{html}");
        assert_eq!(period_date("2026-11-02T00:00:00Z\"<x>"), "2026-11-02");
        assert_eq!(period_date("\"><script>"), "");
    }
}
