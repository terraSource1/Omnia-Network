// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Plain-http forwarding (absolute-URI requests) and the secrets broker
//! (`/_omnia/u/<name>/<rest>`): the agent names an upstream, Omnia removes whatever credential
//! the agent sent, adds the upstream's sealed secret (unsealed only for the call) and streams the
//! answer back. The secret never reaches the agent, a log or the audit.

use super::egress::{self, Host};
use super::{detail, Pinned, Shared, Traffic};
use crate::agent_shield::{audit_chain, tokens};
use crate::secret_box;
use axum::body::{Body, Bytes};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use http_body::Frame;
use hyper::body::Incoming;
use serde_json::json;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::mpsc;

pub const MAX_REQUEST_BODY: usize = 10 * 1024 * 1024;
pub const MAX_RESPONSE_BODY: u64 = 50 * 1024 * 1024;
pub const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(120);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BROKER_PATH: usize = 2048;
const AUDIT_PATH_MAX: usize = 512;
pub const MAX_UPSTREAM_NAME: usize = 64;

/// Never forwarded in either direction.
const HOP_BY_HOP: [&str; 9] = ["connection", "keep-alive", "proxy-connection", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade"];
/// Credentials the agent may have sent: removed before the broker adds the upstream's own.
const AGENT_CREDENTIALS: [&str; 4] = ["authorization", "proxy-authorization", "x-api-key", "cookie"];
/// Header names an upstream secret may not use.
const RESERVED_HEADERS: [&str; 5] = ["host", "content-length", "content-type", "expect", super::TOKEN_HEADER];

/// `[A-Za-z0-9_.-]{1,64}`: the `<name>` of `/_omnia/u/<name>/...`.
pub fn valid_upstream_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_UPSTREAM_NAME && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')) && name != "." && name != ".."
}

/// A header name an upstream secret can be sent in.
pub fn valid_secret_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    HeaderName::from_bytes(lower.as_bytes()).is_ok() && !HOP_BY_HOP.contains(&lower.as_str()) && !RESERVED_HEADERS.contains(&lower.as_str()) && lower.len() <= 128
}

/// The agent's path below the upstream: no dot segments (also percent-encoded) and no
/// backslashes, so it stays below the upstream's base path.
fn valid_tail(tail: &str) -> bool {
    tail.len() <= MAX_BROKER_PATH
        && !tail.contains('\\')
        && tail.split('/').all(|segment| {
            let decoded = percent_encoding::percent_decode_str(segment).decode_utf8_lossy();
            decoded != "." && decoded != ".." && !decoded.contains('\\') && !decoded.contains('/')
        })
}

/// The request headers without hop-by-hop ones, those the `Connection` header names, the run
/// token, `Host`, `Content-Length` and `extra`.
fn strip_headers(headers: &HeaderMap, extra: &[&str]) -> HeaderMap {
    let named: Vec<String> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|n| n.trim().to_ascii_lowercase())
        .collect();
    let mut out = HeaderMap::new();
    for (name, value) in headers {
        let n = name.as_str();
        if HOP_BY_HOP.contains(&n) || n == "host" || n == "content-length" || n == super::TOKEN_HEADER || named.iter().any(|x| x == n) || extra.contains(&n) {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    out
}

async fn read_body(request: Request<Incoming>) -> Result<Bytes, Response<Body>> {
    axum::body::to_bytes(Body::new(request.into_body()), MAX_REQUEST_BODY).await.map_err(|_| detail(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large"))
}

/// A client that dials only the pinned addresses: no proxy, no redirects, no second lookup.
/// Under a test redirect (`egress::TestHooks`) the URL is pointed at the redirected socket in
/// plain http instead.
fn client_for(pinned: &Pinned, url: &mut url::Url) -> Result<reqwest::Client, Response<Body>> {
    let mut builder = reqwest::Client::builder().timeout(UPSTREAM_TIMEOUT).connect_timeout(CONNECT_TIMEOUT).redirect(reqwest::redirect::Policy::none()).no_proxy();
    let first = SocketAddr::new(pinned.addrs[0], pinned.port);
    let dial = egress::dial_address(first);
    if dial != first {
        let moved = url.set_scheme("http").is_ok() && url.set_host(Some(&dial.ip().to_string())).is_ok() && url.set_port(Some(dial.port())).is_ok();
        if !moved {
            return Err(detail(StatusCode::BAD_GATEWAY, "upstream_unreachable"));
        }
    } else if let Host::Name(name) = &pinned.host {
        let addrs: Vec<SocketAddr> = pinned.addrs.iter().map(|ip| SocketAddr::new(*ip, pinned.port)).collect();
        builder = builder.resolve_to_addrs(name, &addrs);
    }
    builder.build().map_err(|_| detail(StatusCode::BAD_GATEWAY, "upstream_unreachable"))
}

/// What the broker writes into the audit once the answer has been streamed.
struct UpstreamAudit {
    shared: Arc<Shared>,
    run: tokens::RunToken,
    name: String,
    method: String,
    path: String,
}

impl UpstreamAudit {
    async fn write(self, status: Option<u16>, bytes: u64, error: Option<&str>) {
        let detail = json!({
            "run_id": self.run.run_id,
            "name": self.name,
            "method": self.method,
            "path": self.path,
            "status": status,
            "bytes": bytes,
            "error": error,
        });
        let actor = format!("agent:{}", self.run.agent_id);
        if let Err(e) = audit_chain::record(&self.shared.ctx.pool, Some(self.run.agent_id), "upstream_call", &actor, &detail).await {
            tracing::warn!("agent shield: upstream_call row not written: {e}");
        }
    }
}

/// The answer body, fed by the task that reads the upstream.
struct ChannelBody {
    rx: mpsc::Receiver<Result<Bytes, std::io::Error>>,
}

impl http_body::Body for ChannelBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        self.rx.poll_recv(cx).map(|item| item.map(|r| r.map(Frame::data)))
    }
}

/// Streams the upstream's answer back, at most 50 MB (then the stream is cut with an error).
fn stream_back(mut upstream: reqwest::Response, traffic: Arc<Traffic>, audit: Option<UpstreamAudit>) -> Response<Body> {
    let status = upstream.status();
    if upstream.content_length().is_some_and(|n| n > MAX_RESPONSE_BODY) {
        tokio::spawn(async move {
            if let Some(audit) = audit {
                audit.write(Some(status.as_u16()), 0, Some("response_too_large")).await;
            }
        });
        return detail(StatusCode::BAD_GATEWAY, "response_too_large");
    }
    let headers = strip_headers(upstream.headers(), &[]);
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    tokio::spawn(async move {
        let mut total: u64 = 0;
        let mut error = None;
        loop {
            match upstream.chunk().await {
                Ok(Some(chunk)) => {
                    total += chunk.len() as u64;
                    if total > MAX_RESPONSE_BODY {
                        error = Some("response_too_large");
                        let _ = tx.send(Err(std::io::Error::other("response too large"))).await;
                        break;
                    }
                    traffic.received.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                    if tx.send(Ok(chunk)).await.is_err() {
                        error = Some("client_gone");
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    error = Some(if e.is_timeout() { "upstream_timeout" } else { "upstream_failed" });
                    let _ = tx.send(Err(std::io::Error::other("upstream failed"))).await;
                    break;
                }
            }
        }
        if let Some(audit) = audit {
            audit.write(Some(status.as_u16()), total, error).await;
        }
    });
    let mut response = Response::new(Body::new(ChannelBody { rx }));
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    response
}

async fn send(client: reqwest::Client, method: Method, url: url::Url, headers: HeaderMap, body: Bytes) -> Result<reqwest::Response, &'static str> {
    client.request(method, url).headers(headers).body(body).send().await.map_err(|e| if e.is_timeout() { "upstream_timeout" } else { "upstream_unreachable" })
}

// ---------- plain-http forward proxy ----------

/// An absolute-URI request (`GET http://host/...`): the forward proxy for plain http. https
/// goes through CONNECT.
pub(crate) async fn forward(shared: Arc<Shared>, run: tokens::RunToken, request: Request<Incoming>) -> Response<Body> {
    let uri = request.uri().clone();
    if uri.scheme_str() != Some("http") {
        return detail(StatusCode::BAD_REQUEST, "use_connect");
    }
    let Some(authority) = uri.authority().cloned() else {
        return detail(StatusCode::BAD_REQUEST, "bad_target");
    };
    let Some(host) = Host::parse(authority.host()) else {
        return detail(StatusCode::BAD_REQUEST, "bad_target");
    };
    let port = authority.port_u16().unwrap_or(80);
    let Ok(mut url) = url::Url::parse(&uri.to_string()) else {
        return detail(StatusCode::BAD_REQUEST, "bad_target");
    };
    let pinned = match shared.authorize(run, &host, port).await {
        Ok(pinned) => pinned,
        Err(response) => return response,
    };
    let method = request.method().clone();
    let mut headers = strip_headers(request.headers(), &[]);
    if let Ok(value) = HeaderValue::from_str(authority.as_str()) {
        headers.insert(header::HOST, value);
    }
    let body = match read_body(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    let client = match client_for(&pinned, &mut url) {
        Ok(client) => client,
        Err(response) => return response,
    };
    let traffic = shared.traffic(run, &host.key(), port);
    traffic.sent.fetch_add(body.len() as u64, Ordering::Relaxed);
    match send(client, method, url, headers, body).await {
        Ok(upstream) => stream_back(upstream, traffic, None),
        Err(code) => detail(StatusCode::BAD_GATEWAY, code),
    }
}

// ---------- secrets broker ----------

struct Upstream {
    base_url: String,
    header_name: String,
    secret_sealed: String,
}

async fn load_upstream(shared: &Shared, agent_id: i64, name: &str) -> Option<Upstream> {
    let row: Option<(String, String, String)> = sqlx::query_as("SELECT base_url, header_name, secret_sealed FROM shield_upstreams WHERE agent_id = ? AND name = ?")
        .bind(agent_id)
        .bind(name)
        .fetch_optional(&shared.ctx.pool)
        .await
        .ok()
        .flatten();
    row.map(|(base_url, header_name, secret_sealed)| Upstream { base_url, header_name, secret_sealed })
}

/// `/_omnia/u/<name>/<rest>`: calls the agent's upstream `<name>` with its secret.
pub(crate) async fn broker(shared: Arc<Shared>, run: tokens::RunToken, request: Request<Incoming>, rest: &str) -> Response<Body> {
    let method = request.method().clone();
    if ![Method::GET, Method::POST, Method::PUT, Method::PATCH, Method::DELETE].contains(&method) {
        return detail(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed");
    }
    let (name, tail) = rest.split_once('/').unwrap_or((rest, ""));
    if !valid_upstream_name(name) {
        return detail(StatusCode::NOT_FOUND, "upstream_not_found");
    }
    if !valid_tail(tail) {
        return detail(StatusCode::BAD_REQUEST, "bad_path");
    }
    let Some(upstream) = load_upstream(&shared, run.agent_id, name).await else {
        return detail(StatusCode::NOT_FOUND, "upstream_not_found");
    };
    let Ok(mut url) = url::Url::parse(&upstream.base_url) else {
        return detail(StatusCode::BAD_GATEWAY, "bad_upstream");
    };
    let (Some(host), Some(port)) = (url.host_str().and_then(Host::parse), url.port_or_known_default()) else {
        return detail(StatusCode::BAD_GATEWAY, "bad_upstream");
    };
    if url.scheme() != "https" || !valid_secret_header(&upstream.header_name) {
        return detail(StatusCode::BAD_GATEWAY, "bad_upstream");
    }
    // private addresses only when an `internal` egress entry covers the upstream host
    let internal = egress::allowance(&super::egress_entries(&shared.ctx, run.agent_id).await, &host, port).unwrap_or(false);
    let pinned = match shared.resolve_checked(run, &host, port, internal).await {
        Ok(pinned) => pinned,
        Err(response) => return response,
    };
    let path = format!("{}/{}", url.path().trim_end_matches('/'), tail);
    url.set_path(&path);
    url.set_query(request.uri().query());
    url.set_fragment(None);

    let header_name = upstream.header_name.to_ascii_lowercase();
    let mut strip: Vec<&str> = AGENT_CREDENTIALS.to_vec();
    strip.push(&header_name);
    let mut headers = strip_headers(request.headers(), &strip);
    let Ok(header) = HeaderName::from_bytes(header_name.as_bytes()) else {
        return detail(StatusCode::BAD_GATEWAY, "bad_upstream");
    };
    let mut value = match secret_box::open(&upstream.secret_sealed).ok().and_then(|secret| HeaderValue::from_str(&secret).ok()) {
        Some(value) => value,
        None => return detail(StatusCode::BAD_GATEWAY, "secret_unavailable"),
    };
    value.set_sensitive(true);
    headers.insert(header, value);

    let audit = UpstreamAudit {
        shared: shared.clone(),
        run,
        name: name.to_string(),
        method: method.to_string(),
        path: format!("/{tail}").chars().take(AUDIT_PATH_MAX).collect(),
    };
    let body = match read_body(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    let client = match client_for(&pinned, &mut url) {
        Ok(client) => client,
        Err(response) => return response,
    };
    let traffic = shared.traffic(run, &host.key(), port);
    traffic.sent.fetch_add(body.len() as u64, Ordering::Relaxed);
    match send(client, method, url, headers, body).await {
        Ok(answer) => stream_back(answer, traffic, Some(audit)),
        Err(code) => {
            audit.write(None, 0, Some(code)).await;
            detail(StatusCode::BAD_GATEWAY, code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_names_and_paths() {
        assert!(valid_upstream_name("openai"));
        assert!(valid_upstream_name("crm_v2.eu-1"));
        for bad in ["", "..", ".", "a/b", "a b", &"x".repeat(65)] {
            assert!(!valid_upstream_name(bad), "{bad}");
        }
        assert!(valid_tail("v1/chat/completions"));
        assert!(valid_tail(""));
        for bad in ["../admin", "v1/%2e%2e/x", "v1/%2E./x", "a\\b", "a/%2fb", "a/%5cb"] {
            assert!(!valid_tail(bad), "{bad}");
        }
    }

    #[test]
    fn secret_headers() {
        assert!(valid_secret_header("Authorization"));
        assert!(valid_secret_header("x-api-key"));
        for bad in ["Host", "content-length", "connection", "transfer-encoding", "x-omnia-shield-token", "bad header", ""] {
            assert!(!valid_secret_header(bad), "{bad}");
        }
    }

    #[test]
    fn agent_credentials_and_hop_by_hop_headers_are_removed() {
        let mut headers = HeaderMap::new();
        for (k, v) in [
            ("authorization", "Bearer agent"),
            ("x-api-key", "agent"),
            ("cookie", "a=b"),
            ("proxy-authorization", "Basic x"),
            ("x-omnia-shield-token", "t"),
            ("connection", "keep-alive, x-private"),
            ("x-private", "1"),
            ("host", "h"),
            ("content-type", "application/json"),
            ("x-secret-header", "agent"),
        ] {
            headers.append(HeaderName::from_static(k), HeaderValue::from_static(v));
        }
        let mut extra = AGENT_CREDENTIALS.to_vec();
        extra.push("x-secret-header");
        let out = strip_headers(&headers, &extra);
        let names: Vec<&str> = out.keys().map(|k| k.as_str()).collect();
        assert_eq!(names, vec!["content-type"]);
    }
}
