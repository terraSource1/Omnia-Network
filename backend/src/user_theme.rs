// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The colour theme of each user, kept on the server (`GET/PUT /api/auth/me/theme`)
//! so the app opens in it on any browser. The `users.theme` column is Rust-only: it is added
//! on first use, like `users.theme`.

use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::user_language::session_user;
use crate::validation::{parse_body, required, text};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use sqlx::SqlitePool;

/// The choices of the Appearance section; `system` follows the device.
pub const THEMES: [&str; 3] = ["light", "dark", "system"];
pub const DEFAULT_THEME: &str = "system";

async fn has_column(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM pragma_table_info('users') WHERE name = 'theme'").fetch_optional(pool).await?;
    Ok(found.is_some())
}

/// Adds `users.theme` (default `it`) when it is missing. Two requests racing here are fine:
/// the loser's ALTER fails and the column is there.
pub async fn ensure_column(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    if has_column(pool).await? {
        return Ok(());
    }
    if let Err(e) = sqlx::query("ALTER TABLE users ADD COLUMN theme TEXT DEFAULT 'system'").execute(pool).await {
        if !has_column(pool).await? {
            return Err(e);
        }
    }
    Ok(())
}

fn normalised(stored: Option<String>) -> &'static str {
    let stored = stored.unwrap_or_default();
    THEMES.iter().find(|t| **t == stored.trim().to_lowercase()).copied().unwrap_or(DEFAULT_THEME)
}

async fn stored_theme(pool: &SqlitePool, username: &str) -> Result<Option<Option<String>>, sqlx::Error> {
    ensure_column(pool).await?;
    sqlx::query_scalar("SELECT theme FROM users WHERE LOWER(username) = LOWER(?) LIMIT 1").bind(username).fetch_optional(pool).await
}

pub async fn get_theme(State(ctx): State<AppContext>, headers: HeaderMap) -> Response {
    let username = match session_user(&ctx, &headers).await {
        Ok(username) => username,
        Err(response) => return response,
    };
    match stored_theme(&ctx.pool, &username).await {
        Ok(Some(stored)) => Json(json!({ "theme": normalised(stored) })).into_response(),
        Ok(None) => detail(StatusCode::NOT_FOUND, "user_not_found"),
        Err(e) => {
            tracing::error!("theme: read failed: {e}");
            crate::py_compat::internal_server_error()
        }
    }
}

pub async fn put_theme(State(ctx): State<AppContext>, headers: HeaderMap, body: Bytes) -> Response {
    let username = match session_user(&ctx, &headers).await {
        Ok(username) => username,
        Err(response) => return response,
    };
    let body = match parse_body(&body, &[required("theme")]) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let wanted = text(&body, "theme").trim().to_lowercase();
    let Some(theme) = THEMES.iter().find(|t| **t == wanted) else {
        return detail(StatusCode::UNPROCESSABLE_ENTITY, "unsupported_theme");
    };
    let updated = match ensure_column(&ctx.pool).await {
        Ok(()) => sqlx::query("UPDATE users SET theme = ? WHERE LOWER(username) = LOWER(?)").bind(theme).bind(&username).execute(&ctx.pool).await,
        Err(e) => Err(e),
    };
    match updated {
        Ok(done) if done.rows_affected() == 0 => detail(StatusCode::NOT_FOUND, "user_not_found"),
        Ok(_) => Json(json!({ "theme": theme })).into_response(),
        Err(e) => {
            tracing::error!("theme: write failed: {e}");
            crate::py_compat::internal_server_error()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_or_missing_values_read_as_system() {
        assert_eq!(normalised(Some("DARK".into())), "dark");
        assert_eq!(normalised(Some("blue".into())), "system");
        assert_eq!(normalised(None), "system");
    }
}
