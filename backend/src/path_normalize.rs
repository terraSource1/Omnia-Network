// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! One path for both backends. axum routes on the raw path, while Starlette routes on the
//! percent-decoded one, so `/api/security/scan%2Durl` used to miss the Rust route, reach
//! Python and run the unhardened original. Percent-encoded unreserved characters and
//! slashes are decoded before routing; whatever Python receives is then the same path
//! Rust already declined.

use axum::extract::Request;
use axum::http::Uri;

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// The path with `%XX` decoded where XX is an unreserved character (RFC 3986) or `/`;
/// `None` when nothing changes. Other escapes stay as they are.
pub fn normalize(path: &str) -> Option<String> {
    let bytes = path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut changed = false;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                let decoded = h * 16 + l;
                if decoded.is_ascii_alphanumeric() || b"-._~/".contains(&decoded) {
                    out.push(decoded);
                    changed = true;
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    changed.then(|| String::from_utf8_lossy(&out).into_owned())
}

/// Rewrites the request URI before the router matches it.
pub async fn normalize_request(mut request: Request) -> Request {
    if let Some(path) = normalize(request.uri().path()) {
        let rebuilt = match request.uri().query() {
            Some(query) => format!("{path}?{query}"),
            None => path,
        };
        let mut parts = request.uri().clone().into_parts();
        if let Ok(path_and_query) = rebuilt.parse() {
            parts.path_and_query = Some(path_and_query);
            if let Ok(uri) = Uri::from_parts(parts) {
                *request.uri_mut() = uri;
            }
        }
    }
    request
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_only_what_changes_routing() {
        assert_eq!(normalize("/api/security/scan%2Durl").as_deref(), Some("/api/security/scan-url"));
        assert_eq!(normalize("/api/%73ecurity%2fscan-url").as_deref(), Some("/api/security/scan-url"));
        assert_eq!(normalize("/api/system/backup/my%20file.db"), None);
        assert_eq!(normalize("/api/status"), None);
        assert_eq!(normalize("/api/x%2"), None);
        assert_eq!(normalize("/api/x%"), None);
        assert_eq!(normalize("/api/x%41").as_deref(), Some("/api/xA"));
    }
}
