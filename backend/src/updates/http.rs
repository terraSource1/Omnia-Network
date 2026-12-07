// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The only HTTP client of the update channel. It reaches only GitHub (the releases API and the
//! release download hosts), over HTTPS, sends no identifying data (no cookies, no install id, a
//! generic User-Agent), follows redirects itself and only to allowed hosts, and caps every answer.
//! Tests point it at a loopback mock with `Client::for_tests` (never reachable from routes).

use super::UpdateError;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

/// Hosts an update call may reach (exact names).
pub const ALLOWED_HOSTS: [&str; 4] = ["api.github.com", "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"];
/// Largest JSON or signature answer read into memory.
pub const MAX_SMALL_ANSWER_BYTES: usize = 2 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;
const TIMEOUT_SMALL: Duration = Duration::from_secs(30);
const TIMEOUT_DOWNLOAD: Duration = Duration::from_secs(30 * 60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Header carrying the real host to the loopback mock in tests.
pub const TEST_HOST_HEADER: &str = "x-omnia-test-host";

pub fn host_allowed(host: &str) -> bool {
    ALLOWED_HOSTS.contains(&host.to_ascii_lowercase().as_str())
}

pub struct Client {
    inner: reqwest::Client,
    test_base: Option<String>,
}

/// A small answer read whole (status 2xx only; other statuses become errors).
#[derive(Debug, Clone, PartialEq)]
pub struct Small {
    pub body: Vec<u8>,
}

/// A finished download: bytes written and their SHA-256 (lower-case hex).
#[derive(Debug, Clone, PartialEq)]
pub struct Downloaded {
    pub size: u64,
    pub sha256: String,
}

fn build(https_only: bool) -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .https_only(https_only)
        .connect_timeout(CONNECT_TIMEOUT)
        .pool_max_idle_per_host(0)
        .user_agent(concat!("Omnia-Network/", env!("CARGO_PKG_VERSION"), " update-check"))
        .build()
        .expect("reqwest client")
}

fn status_error(status: u16, headers: &reqwest::header::HeaderMap) -> UpdateError {
    let limited = headers.get("x-ratelimit-remaining").and_then(|v| v.to_str().ok()) == Some("0");
    match status {
        404 => UpdateError::NotFound,
        403 if limited => UpdateError::RateLimited,
        429 => UpdateError::RateLimited,
        _ => UpdateError::BadAnswer,
    }
}

impl Client {
    pub fn new() -> Self {
        Self { inner: build(true), test_base: None }
    }

    /// Calls go to a loopback mock (`http://127.0.0.1:<port>`); the real host travels in
    /// `TEST_HOST_HEADER`. The allow list still applies to every real URL, redirects included.
    #[doc(hidden)]
    pub fn for_tests(base: &str) -> Self {
        assert!(base.starts_with("http://127.0.0.1:") || base.starts_with("http://[::1]:"), "test base must be loopback");
        Self { inner: build(false), test_base: Some(base.trim_end_matches('/').to_string()) }
    }

    /// Checks a real URL and returns (the URL actually called, the real host).
    fn target(&self, url: &str) -> Result<(String, String), UpdateError> {
        let parsed = reqwest::Url::parse(url).map_err(|_| UpdateError::NotAllowedHost)?;
        let host = parsed.host_str().ok_or(UpdateError::NotAllowedHost)?.to_string();
        if parsed.scheme() != "https" || !host_allowed(&host) || parsed.port().is_some() || !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(UpdateError::NotAllowedHost);
        }
        let called = match &self.test_base {
            Some(base) => format!("{base}{}{}", parsed.path(), parsed.query().map(|q| format!("?{q}")).unwrap_or_default()),
            None => url.to_string(),
        };
        Ok((called, host))
    }

    /// GET with redirects followed by hand (each hop checked against the allow list).
    async fn get_following(&self, url: &str, accept: &str, timeout: Duration) -> Result<reqwest::Response, UpdateError> {
        let mut current = url.to_string();
        for _ in 0..=MAX_REDIRECTS {
            let (called, host) = self.target(&current)?;
            let mut request = self.inner.get(called).header("accept", accept).timeout(timeout);
            if self.test_base.is_some() {
                request = request.header(TEST_HOST_HEADER, host);
            }
            let response = request.send().await.map_err(|_| UpdateError::Network)?;
            let status = response.status();
            if status.is_redirection() {
                let location = response.headers().get("location").and_then(|v| v.to_str().ok()).ok_or(UpdateError::BadAnswer)?;
                current = reqwest::Url::parse(&current).and_then(|base| base.join(location)).map_err(|_| UpdateError::BadAnswer)?.to_string();
                continue;
            }
            if !status.is_success() {
                return Err(status_error(status.as_u16(), response.headers()));
            }
            return Ok(response);
        }
        Err(UpdateError::BadAnswer)
    }

    /// A JSON or signature file, read whole (capped at `MAX_SMALL_ANSWER_BYTES` or `max`).
    pub async fn get_small(&self, url: &str, accept: &str, max: usize) -> Result<Small, UpdateError> {
        let max = max.min(MAX_SMALL_ANSWER_BYTES);
        let mut response = self.get_following(url, accept, TIMEOUT_SMALL).await?;
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| UpdateError::Network)? {
            if body.len() + chunk.len() > max {
                return Err(UpdateError::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Small { body })
    }

    /// Streams a release asset to `dest` (created or truncated), hashing it on the way; stops with
    /// `TooLarge` past `max_bytes` and removes the partial file on any error.
    pub async fn download(&self, url: &str, dest: &Path, max_bytes: u64) -> Result<Downloaded, UpdateError> {
        let result = self.download_inner(url, dest, max_bytes).await;
        if result.is_err() {
            let _ = tokio::fs::remove_file(dest).await;
        }
        result
    }

    async fn download_inner(&self, url: &str, dest: &Path, max_bytes: u64) -> Result<Downloaded, UpdateError> {
        let mut response = self.get_following(url, "application/octet-stream", TIMEOUT_DOWNLOAD).await?;
        if response.content_length().is_some_and(|len| len > max_bytes) {
            return Err(UpdateError::TooLarge);
        }
        let mut file = tokio::fs::File::create(dest).await.map_err(|_| UpdateError::DiskFull)?;
        let mut hasher = Sha256::new();
        let mut size: u64 = 0;
        while let Some(chunk) = response.chunk().await.map_err(|_| UpdateError::Network)? {
            size += chunk.len() as u64;
            if size > max_bytes {
                return Err(UpdateError::TooLarge);
            }
            hasher.update(&chunk);
            file.write_all(&chunk).await.map_err(|_| UpdateError::DiskFull)?;
        }
        file.sync_all().await.map_err(|_| UpdateError::DiskFull)?;
        Ok(Downloaded { size, sha256: hex::encode(hasher.finalize()) })
    }
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_github_hosts() {
        assert!(host_allowed("api.github.com") && host_allowed("objects.githubusercontent.com"));
        assert!(!host_allowed("api.github.com.evil.example") && !host_allowed("evilgithub.com") && !host_allowed("gist.github.com"));
    }

    #[tokio::test]
    async fn refuses_before_connecting() {
        let c = Client::new();
        for url in ["https://example.org/x", "http://api.github.com/x", "https://api.github.com:8443/x", "https://user@api.github.com/x", "file:///etc/passwd"] {
            assert_eq!(c.get_small(url, "application/json", 10).await.unwrap_err(), UpdateError::NotAllowedHost, "{url}");
        }
    }
}
