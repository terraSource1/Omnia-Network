// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The administrator's answer to "this host already has these security tools" (ADR 0001, sections
//! 4 and 10), kept in the setting `security_stack_ack`.
//!
//! - `GET /api/security/stack-ack` (Admin): `{acknowledged, tools, at}`; `acknowledged` is false
//!   until the first answer.
//! - `PUT /api/security/stack-ack {tools: [id]}` (Admin): the ids of the tools the admin confirms
//!   (an empty list is a valid answer: "none of these"). The detection itself is
//!   `GET /api/security/stack`; this only records what the person said.

use crate::context::AppContext;
use crate::validation::dict_body;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};

pub const KEY: &str = "security_stack_ack";
const MAX_TOOLS: usize = 32;
const ID_MAX_CHARS: usize = 32;

fn refusal(code: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "detail": code, "code": code }))).into_response()
}

/// Tool ids as the detection names them: short, lower case, no spaces.
fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.chars().count() <= ID_MAX_CHARS && id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

async fn stored(ctx: &AppContext) -> Result<Option<Value>, sqlx::Error> {
    let raw: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ? LIMIT 1").bind(KEY).fetch_optional(&ctx.pool).await?;
    Ok(raw.and_then(|r| serde_json::from_str(&r).ok()))
}

fn answer(value: Option<Value>) -> Value {
    match value {
        Some(v) => json!({ "acknowledged": true, "tools": v.get("tools").cloned().unwrap_or(json!([])), "at": v.get("at").cloned().unwrap_or(Value::Null) }),
        None => json!({ "acknowledged": false, "tools": [], "at": null }),
    }
}

pub async fn get_ack(State(ctx): State<AppContext>) -> Response {
    match stored(&ctx).await {
        Ok(value) => Json(answer(value)).into_response(),
        Err(e) => {
            tracing::error!("security stack answer: database error: {e}");
            crate::py_compat::internal_server_error()
        }
    }
}

pub async fn put_ack(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let body = match dict_body(&body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let Some(items) = body.get("tools").and_then(Value::as_array) else {
        return refusal("tools_required");
    };
    if items.len() > MAX_TOOLS {
        return refusal("tools_invalid");
    }
    let mut tools: Vec<String> = Vec::new();
    for item in items {
        match item.as_str() {
            Some(id) if valid_id(id) => {
                if !tools.iter().any(|t| t == id) {
                    tools.push(id.to_string());
                }
            }
            _ => return refusal("tools_invalid"),
        }
    }
    let value = json!({ "tools": tools, "at": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true) });
    let saved = sqlx::query("INSERT OR REPLACE INTO system_settings (key, value) VALUES (?, ?)").bind(KEY).bind(value.to_string()).execute(&ctx.pool).await;
    match saved {
        Ok(_) => Json(answer(Some(value))).into_response(),
        Err(e) => {
            tracing::error!("security stack answer: database error: {e}");
            crate::py_compat::internal_server_error()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_ids_are_short_lowercase_words() {
        for ok in ["crowdsec", "fail2ban", "wazuh", "ufw", "my-tool_2"] {
            assert!(valid_id(ok), "{ok}");
        }
        for bad in ["", "CrowdSec", "a b", "x;y", "<script>", &"a".repeat(33)] {
            assert!(!valid_id(bad), "{bad}");
        }
    }
}
