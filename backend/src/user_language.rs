// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The interface language of each user, kept on the server (`GET/PUT /api/auth/me/language`)
//! so the app opens in it on any browser. The `users.language` column is Rust-only: it is added
//! on first use, so the schema created at startup stays the one Python had.

use crate::access_control;
use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::sessions::{self, Validation};
use crate::validation::{parse_body, required, text};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use sqlx::SqlitePool;

/// The locales the frontend ships (`frontend/js/locales/`).
pub const LANGUAGES: [&str; 5] = ["it", "de", "en", "fr", "es"];
pub const DEFAULT_LANGUAGE: &str = "it";

async fn has_column(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM pragma_table_info('users') WHERE name = 'language'").fetch_optional(pool).await?;
    Ok(found.is_some())
}

/// Adds `users.language` (default `it`) when it is missing. Two requests racing here are fine:
/// the loser's ALTER fails and the column is there.
pub async fn ensure_column(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    if has_column(pool).await? {
        return Ok(());
    }
    if let Err(e) = sqlx::query("ALTER TABLE users ADD COLUMN language TEXT DEFAULT 'it'").execute(pool).await {
        if !has_column(pool).await? {
            return Err(e);
        }
    }
    Ok(())
}

fn normalised(stored: Option<String>) -> &'static str {
    let stored = stored.unwrap_or_default();
    LANGUAGES.iter().find(|l| **l == stored.trim().to_lowercase()).copied().unwrap_or(DEFAULT_LANGUAGE)
}

/// The username of the request's session; the local console passes the access check without
/// one and has no language of its own.
pub(crate) async fn session_user(ctx: &AppContext, headers: &HeaderMap) -> Result<String, Response> {
    let token = access_control::session_token(headers).unwrap_or_default();
    match sessions::validate(&ctx.pool, &token, false).await {
        Ok(Validation::Active(session)) => Ok(session.username),
        Ok(_) => Err(detail(StatusCode::UNAUTHORIZED, "Not authenticated")),
        Err(e) => {
            tracing::error!("language: session lookup failed: {e}");
            Err(crate::py_compat::internal_server_error())
        }
    }
}

async fn stored_language(pool: &SqlitePool, username: &str) -> Result<Option<Option<String>>, sqlx::Error> {
    ensure_column(pool).await?;
    sqlx::query_scalar("SELECT language FROM users WHERE LOWER(username) = LOWER(?) LIMIT 1").bind(username).fetch_optional(pool).await
}

pub async fn get_language(State(ctx): State<AppContext>, headers: HeaderMap) -> Response {
    let username = match session_user(&ctx, &headers).await {
        Ok(username) => username,
        Err(response) => return response,
    };
    match stored_language(&ctx.pool, &username).await {
        Ok(Some(stored)) => Json(json!({ "language": normalised(stored) })).into_response(),
        Ok(None) => detail(StatusCode::NOT_FOUND, "user_not_found"),
        Err(e) => {
            tracing::error!("language: read failed: {e}");
            crate::py_compat::internal_server_error()
        }
    }
}

pub async fn put_language(State(ctx): State<AppContext>, headers: HeaderMap, body: Bytes) -> Response {
    let username = match session_user(&ctx, &headers).await {
        Ok(username) => username,
        Err(response) => return response,
    };
    let body = match parse_body(&body, &[required("language")]) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let wanted = text(&body, "language").trim().to_lowercase();
    let Some(language) = LANGUAGES.iter().find(|l| **l == wanted) else {
        return detail(StatusCode::BAD_REQUEST, "unsupported_language");
    };
    let updated = match ensure_column(&ctx.pool).await {
        Ok(()) => sqlx::query("UPDATE users SET language = ? WHERE LOWER(username) = LOWER(?)").bind(language).bind(&username).execute(&ctx.pool).await,
        Err(e) => Err(e),
    };
    match updated {
        Ok(done) if done.rows_affected() == 0 => detail(StatusCode::NOT_FOUND, "user_not_found"),
        Ok(_) => Json(json!({ "language": language })).into_response(),
        Err(e) => {
            tracing::error!("language: write failed: {e}");
            crate::py_compat::internal_server_error()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_or_missing_values_read_as_italian() {
        assert_eq!(normalised(Some("DE".into())), "de");
        assert_eq!(normalised(Some("klingon".into())), "it");
        assert_eq!(normalised(None), "it");
    }
}
