// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! "About Omnia" (session 20a): licence, copyright and where the source code is, for every
//! logged-in user. AGPL-3.0 section 13 asks that users who reach the program over a network are
//! offered its source; the link comes from `OMNIA_SOURCE_URL` or the Admin field in
//! Settings → System (`system_settings.source_code_url`). The environment wins when both are set.
//! Empty: the page says the operator must provide the source on request.
//!
//! `GET /api/system/about` answers the facts, `GET /api/system/about/license` the full licence
//! text (`LICENSE` at the repository root) and `GET /api/system/about/notices` the third-party
//! notices (`THIRD_PARTY_NOTICES.md` at the repository root), both built into the binary so an
//! installation updated through a release package has the texts of the build it runs, and both
//! answered as plain text: the page shows them escaped.
//!
//! Session 20b-lic: `GET /api/system/about/terms` answers `docs/TERMS_OF_USE.md` the same way, and
//! `/api/system/about` adds `program_sha256`, the SHA-256 of the running program, computed once on
//! first request (streamed, off the async threads) and cached, so a user can compare it with the
//! signed official release. Nothing here changes the licence: it is compiled in, read-only.

use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::validation::dict_body;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use sqlx::SqlitePool;

pub const LICENSE_ID: &str = "AGPL-3.0-only";
pub const LICENSE_NAME: &str = "GNU Affero General Public License v3.0 only";
pub const COPYRIGHT: &str = "Copyright (C) 2026 Salvatore Lombardo (TerraSource)";
/// Environment variable with the source code link; it wins over the Admin field.
pub const SOURCE_URL_ENV: &str = "OMNIA_SOURCE_URL";
/// `system_settings` key of the Admin field.
pub const SOURCE_URL_KEY: &str = "source_code_url";
/// Longest accepted link.
pub const MAX_SOURCE_URL_CHARS: usize = 500;
/// The licence text, `LICENSE` at the repository root.
pub const LICENSE_TEXT: &str = include_str!("../../LICENSE");
/// The third-party notices, `THIRD_PARTY_NOTICES.md` at the repository root.
pub const NOTICES_TEXT: &str = include_str!("../../THIRD_PARTY_NOTICES.md");
/// The Terms of Use, `docs/TERMS_OF_USE.md`.
pub const TERMS_TEXT: &str = include_str!("../../docs/TERMS_OF_USE.md");
/// Read buffer of the program hash: the binary is streamed, never loaded whole.
const HASH_BUFFER_BYTES: usize = 64 * 1024;

static PROGRAM_SHA256: tokio::sync::OnceCell<Option<String>> = tokio::sync::OnceCell::const_new();

fn hash_file(path: &std::path::Path) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; HASH_BUFFER_BYTES];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// The SHA-256 (hex) of the running program, `None` when it cannot be read. Computed once.
pub async fn program_sha256() -> Option<String> {
    PROGRAM_SHA256
        .get_or_init(|| async {
            let computed = tokio::task::spawn_blocking(|| std::env::current_exe().and_then(|exe| hash_file(&exe))).await;
            match computed {
                Ok(Ok(hash)) => Some(hash),
                Ok(Err(e)) => {
                    tracing::warn!("program hash not available: {e}");
                    None
                }
                Err(_) => None,
            }
        })
        .await
        .clone()
}

/// A link Omnia may show as the source: `http://` or `https://`, no spaces or control
/// characters, at most `MAX_SOURCE_URL_CHARS`. Empty is valid (no link).
pub fn valid_source_url(raw: &str) -> Option<String> {
    let url = raw.trim();
    if url.is_empty() {
        return Some(String::new());
    }
    let lower = url.to_ascii_lowercase();
    let scheme_ok = lower.starts_with("https://") || lower.starts_with("http://");
    let host_part = url.split_once("://").map(|(_, rest)| rest).unwrap_or("");
    let clean = !url.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '<' | '>' | '\\' | '`'));
    (scheme_ok && !host_part.is_empty() && clean && url.chars().count() <= MAX_SOURCE_URL_CHARS).then(|| url.to_string())
}

fn env_source_url() -> Option<String> {
    std::env::var(SOURCE_URL_ENV).ok().and_then(|v| valid_source_url(&v)).filter(|v| !v.is_empty())
}

async fn stored_source_url(pool: &SqlitePool) -> Result<String, sqlx::Error> {
    let value: Option<String> =
        sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(SOURCE_URL_KEY).fetch_optional(pool).await?;
    Ok(value.and_then(|v| valid_source_url(&v)).unwrap_or_default())
}

/// The link shown and whether it comes from the environment (the Admin field is then read-only).
pub async fn source_url(pool: &SqlitePool) -> Result<(String, bool), sqlx::Error> {
    match env_source_url() {
        Some(url) => Ok((url, true)),
        None => Ok((stored_source_url(pool).await?, false)),
    }
}

/// `GET /api/system/about`
pub async fn about(State(ctx): State<AppContext>) -> Response {
    let Ok((url, from_env)) = source_url(&ctx.pool).await else {
        return crate::py_compat::internal_server_error();
    };
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "license": LICENSE_ID,
        "license_name": LICENSE_NAME,
        "copyright": COPYRIGHT,
        "source_url": url,
        "source_url_from_env": from_env,
        "program_sha256": program_sha256().await,
    }))
    .into_response()
}

fn plain_text(text: String) -> Response {
    ([(header::CONTENT_TYPE, "text/plain; charset=utf-8"), (header::CACHE_CONTROL, "no-cache")], text).into_response()
}

/// `GET /api/system/about/license`: the licence text.
pub async fn license() -> Response {
    plain_text(LICENSE_TEXT.to_string())
}

/// `GET /api/system/about/notices`: the third-party notices.
pub async fn notices() -> Response {
    plain_text(NOTICES_TEXT.to_string())
}

/// `GET /api/system/about/terms`: the Terms of Use.
pub async fn terms() -> Response {
    plain_text(TERMS_TEXT.to_string())
}

/// `PUT /api/settings/source-url` `{source_url}` (Admin): the link shown on the About page.
pub async fn put_source_url(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let map = match dict_body(&body) {
        Ok(map) => map,
        Err(response) => return response,
    };
    let Some(url) = map.get("source_url").and_then(Value::as_str).and_then(valid_source_url) else {
        return detail(StatusCode::BAD_REQUEST, "invalid_source_url");
    };
    if env_source_url().is_some() {
        return detail(StatusCode::CONFLICT, "source_url_set_by_environment");
    }
    let saved = sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(SOURCE_URL_KEY)
        .bind(&url)
        .execute(&ctx.pool)
        .await;
    if saved.is_err() {
        return crate::py_compat::internal_server_error();
    }
    crate::audit_chain::record_here(&ctx.pool, "settings_changed:source_url", &format!("source_url={url}")).await;
    Json(json!({ "source_url": url, "source_url_from_env": false })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_http_links_are_accepted() {
        assert_eq!(valid_source_url("").as_deref(), Some(""));
        assert_eq!(valid_source_url("  https://example.org/omnia  ").as_deref(), Some("https://example.org/omnia"));
        assert_eq!(valid_source_url("http://10.0.0.5/src.tar.gz").as_deref(), Some("http://10.0.0.5/src.tar.gz"));
        for bad in ["javascript:alert(1)", "ftp://x", "https://", "https://a b", "https://x/\"><img>", "data:text/html,x", "//example.org"] {
            assert_eq!(valid_source_url(bad), None, "{bad}");
        }
        assert_eq!(valid_source_url(&format!("https://e.org/{}", "a".repeat(MAX_SOURCE_URL_CHARS))), None);
    }

    #[test]
    fn the_built_in_licence_is_the_agpl_text() {
        assert!(LICENSE_TEXT.contains("GNU AFFERO GENERAL PUBLIC LICENSE"));
        assert!(LICENSE_TEXT.contains("Version 3, 19 November 2007"));
        assert!(LICENSE_TEXT.len() > 30_000);
    }

    #[test]
    fn a_file_hash_is_the_sha256_hex_of_its_bytes() {
        let path = std::env::temp_dir().join(format!("omnia-about-hash-{}", std::process::id()));
        std::fs::write(&path, b"abc").unwrap();
        // FIPS 180-2 test vector
        assert_eq!(hash_file(&path).unwrap(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        std::fs::write(&path, vec![7u8; HASH_BUFFER_BYTES * 2 + 5]).unwrap();
        use sha2::{Digest, Sha256};
        assert_eq!(hash_file(&path).unwrap(), hex::encode(Sha256::digest(vec![7u8; HASH_BUFFER_BYTES * 2 + 5])));
        std::fs::remove_file(&path).unwrap();
        assert!(hash_file(&path).is_err());
    }
}
