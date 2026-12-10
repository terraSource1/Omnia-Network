// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The one place that builds an outbound HTTP client for an internet host (ADR 0001, section 6).
//!
//! - It honours `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` (also in lower case). Loopback targets
//!   and the hosts listed in `NO_PROXY` are reached directly.
//! - HTTPS only (a caller that talks to a local test server turns it off on its own builder).
//! - A redirect is followed only to the same host over HTTPS, at most [`MAX_REDIRECTS`] times;
//!   anything else is returned to the caller as the 3xx answer.
//! - A connect timeout and a read (silence) timeout are always set; callers add a total one.
//!
//! Clients for the operator's own network (devices, scans, admin-defined LAN endpoints) are not
//! built here: they must not use a proxy, and they say so with `.no_proxy()` at their call site.
//! `docs/OUTBOUND.md` lists every destination.

use reqwest::redirect::Policy;
use reqwest::{ClientBuilder, Proxy};
use std::net::IpAddr;
use std::time::Duration;
use url::Url;

pub const MAX_REDIRECTS: usize = 3;
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest silence while a body is read; callers add their own total `.timeout()`.
pub const READ_TIMEOUT: Duration = Duration::from_secs(60);

/// The proxy variables of the environment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyEnv {
    https: Option<Url>,
    http: Option<Url>,
    no_proxy: Vec<String>,
}

impl ProxyEnv {
    pub fn from_env() -> Self {
        let get = |upper: &str, lower: &str| std::env::var(upper).ok().filter(|v| !v.trim().is_empty()).or_else(|| std::env::var(lower).ok());
        Self::from_values(
            get("HTTPS_PROXY", "https_proxy").as_deref(),
            get("HTTP_PROXY", "http_proxy").as_deref(),
            get("NO_PROXY", "no_proxy").as_deref(),
        )
    }

    /// A value that is not a URL is ignored with a warning (a typo must not stop the server).
    pub fn from_values(https: Option<&str>, http: Option<&str>, no_proxy: Option<&str>) -> Self {
        let parse = |name: &str, value: Option<&str>| {
            let value = value.map(str::trim).filter(|v| !v.is_empty())?;
            let with_scheme = if value.contains("://") { value.to_string() } else { format!("http://{value}") };
            match Url::parse(&with_scheme) {
                Ok(url) if url.host_str().is_some() => Some(url),
                _ => {
                    tracing::warn!("{name} is not a proxy URL: ignored");
                    None
                }
            }
        };
        Self {
            https: parse("HTTPS_PROXY", https),
            http: parse("HTTP_PROXY", http),
            no_proxy: no_proxy.unwrap_or_default().split(',').map(|e| e.trim().trim_start_matches('.').to_lowercase()).filter(|e| !e.is_empty()).collect(),
        }
    }

    /// The proxy to use for `target`, or None to connect directly.
    pub fn proxy_for(&self, target: &Url) -> Option<Url> {
        let host = target.host_str()?.trim_matches(['[', ']']).to_lowercase();
        if host == "localhost" || host.ends_with(".localhost") || host.parse::<IpAddr>().is_ok_and(|ip| ip.to_canonical().is_loopback()) {
            return None;
        }
        let excluded = self.no_proxy.iter().any(|entry| entry == "*" || host == *entry || host.ends_with(&format!(".{entry}")));
        if excluded {
            return None;
        }
        match target.scheme() {
            "https" => self.https.clone().or_else(|| self.http.clone()),
            "http" => self.http.clone(),
            _ => None,
        }
    }
}

/// Whether a redirect from `from` to `to` may be followed after `hops` earlier ones.
pub fn follow_redirect(from: &Url, to: &Url, hops: usize) -> bool {
    hops < MAX_REDIRECTS && to.scheme() == "https" && from.host_str().is_some() && from.host_str() == to.host_str() && from.port_or_known_default() == to.port_or_known_default()
}

fn redirect_policy() -> Policy {
    Policy::custom(|attempt| {
        let allowed = attempt.previous().last().is_some_and(|from| follow_redirect(from, attempt.url(), attempt.previous().len()));
        if allowed {
            attempt.follow()
        } else {
            attempt.stop()
        }
    })
}

/// The builder for a client that talks to an internet host, with the proxy of the environment.
pub fn internet() -> ClientBuilder {
    internet_with(ProxyEnv::from_env())
}

pub fn internet_with(env: ProxyEnv) -> ClientBuilder {
    let mut builder = ClientBuilder::new()
        .https_only(true)
        .redirect(redirect_policy())
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .no_proxy();
    if env.https.is_some() || env.http.is_some() {
        builder = builder.proxy(Proxy::custom(move |url| env.proxy_for(url)));
    }
    builder
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn url(text: &str) -> Url {
        Url::parse(text).unwrap()
    }

    fn env(https: Option<&str>, http: Option<&str>, no_proxy: Option<&str>) -> ProxyEnv {
        ProxyEnv::from_values(https, http, no_proxy)
    }

    #[test]
    fn https_targets_use_https_proxy_then_http_proxy() {
        let both = env(Some("http://p1:3128"), Some("http://p2:3128"), None);
        assert_eq!(both.proxy_for(&url("https://api.github.com/x")), Some(url("http://p1:3128")));
        assert_eq!(both.proxy_for(&url("http://example.org/")), Some(url("http://p2:3128")));
        let only_http = env(None, Some("p2:3128"), None);
        assert_eq!(only_http.proxy_for(&url("https://api.github.com/")), Some(url("http://p2:3128")));
        assert_eq!(env(None, None, None).proxy_for(&url("https://api.github.com/")), None);
    }

    #[test]
    fn no_proxy_and_loopback_go_direct() {
        let e = env(Some("http://p1:3128"), None, Some("internal.example, .corp.example ,10.1.2.3"));
        assert_eq!(e.proxy_for(&url("https://internal.example/")), None);
        assert_eq!(e.proxy_for(&url("https://a.corp.example/")), None);
        assert_eq!(e.proxy_for(&url("https://10.1.2.3/")), None);
        assert!(e.proxy_for(&url("https://notcorp.example/")).is_some());
        for direct in ["https://127.0.0.1/", "https://localhost/", "https://[::1]/"] {
            assert_eq!(e.proxy_for(&url(direct)), None, "{direct}");
        }
        assert_eq!(env(Some("http://p1:3128"), None, Some("*")).proxy_for(&url("https://api.github.com/")), None);
    }

    #[test]
    fn a_bad_proxy_value_is_ignored() {
        assert_eq!(env(Some("http://"), Some("::::"), None), ProxyEnv::default());
    }

    #[test]
    fn redirects_stay_on_the_same_host_over_https() {
        let from = url("https://example.org/a");
        assert!(follow_redirect(&from, &url("https://example.org/b"), 0));
        assert!(!follow_redirect(&from, &url("https://other.example/b"), 0), "cross host");
        assert!(!follow_redirect(&from, &url("http://example.org/b"), 0), "downgrade");
        assert!(!follow_redirect(&from, &url("https://example.org:8443/b"), 0), "other port");
        assert!(!follow_redirect(&from, &url("https://example.org/b"), MAX_REDIRECTS), "too many");
    }

    #[tokio::test]
    async fn a_client_with_a_proxy_connects_through_it() {
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = proxy.local_addr().unwrap().port();
        let seen = tokio::spawn(async move {
            let (mut socket, _) = proxy.accept().await.unwrap();
            let mut buf = vec![0u8; 512];
            let n = socket.read(&mut buf).await.unwrap();
            let _ = socket.write_all(b"HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\n\r\n").await;
            String::from_utf8_lossy(&buf[..n]).to_string()
        });
        let client = internet_with(env(Some(&format!("http://127.0.0.1:{port}")), None, None)).build().unwrap();
        let _ = client.get("https://updates.example.invalid/x").send().await;
        let first_line = seen.await.unwrap();
        assert!(first_line.starts_with("CONNECT updates.example.invalid:443"), "{first_line}");
    }

    #[tokio::test]
    async fn a_cross_host_redirect_is_returned_not_followed() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = server.accept().await.unwrap();
                let mut buf = vec![0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let _ = socket.write_all(b"HTTP/1.1 302 Found\r\nlocation: https://elsewhere.example.invalid/x\r\ncontent-length: 0\r\n\r\n").await;
            }
        });
        let client = internet_with(ProxyEnv::default()).https_only(false).build().unwrap();
        let response = client.get(format!("http://127.0.0.1:{port}/")).send().await.unwrap();
        assert_eq!(response.status().as_u16(), 302);
    }

    #[test]
    fn the_internet_builder_is_https_only() {
        let client = internet_with(ProxyEnv::default()).build().unwrap();
        let err = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(client.get("http://example.org/").send()).unwrap_err();
        assert!(err.is_builder() || err.to_string().to_lowercase().contains("scheme"), "{err}");
    }
}
