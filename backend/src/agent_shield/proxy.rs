// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part C: the loopback egress proxy and secrets broker the sandboxed agents talk through.
//! Started on the first run and stopped when no run is left. Contract: spec §Proxy.
//!
//! One HTTP/1 listener on `127.0.0.1:<port>` serves:
//! - `CONNECT host:port` tunnels and absolute-URI plain-http requests (the agent's
//!   `HTTP(S)_PROXY`), limited to the agent's egress list and its upstream hosts;
//! - `/_omnia/u/<name>/<rest>`: the secrets broker (`broker`);
//! - `/_omnia/guard/check` and `/_omnia/guard/decision/<id>`: the tool-call guard.
//!
//! Every request is attacker input: it needs a live run token, the head is capped, targets are
//! resolved once and the checked address is the one dialed (`egress`). Nothing here logs a
//! token, a secret, a body or a query string.

pub mod broker;
pub mod egress;

use super::{audit_chain, guard, tokens};
use crate::context::AppContext;
use crate::threats::NewThreat;
use axum::body::Body;
use axum::http::{header, HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use egress::{EgressEntry, Host};
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};

pub const DEFAULT_PORT: u16 = 8790;
pub const PORT_ENV: &str = "OMNIA_SHIELD_PROXY_PORT";
/// Header carrying the run token on `/_omnia/...` calls (the proxy form uses Basic auth).
pub const TOKEN_HEADER: &str = "x-omnia-shield-token";
/// Basic-auth user name of the proxy URL (`http://omnia:<token>@127.0.0.1:<port>`).
pub const PROXY_USER: &str = "omnia";
pub const MAX_TUNNELS_PER_RUN: usize = 16;
pub const TUNNEL_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// Open connections to the proxy in total (all runs together).
const MAX_CONNECTIONS: usize = 128;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(20);
/// Request line plus headers (hyper's minimum is 8 KiB).
const MAX_HEAD_BYTES: usize = 64 * 1024;
/// Largest guard request body; the fields are checked again after parsing.
const MAX_GUARD_BODY: usize = 512 * 1024;
/// How often finished runs are noticed (their tunnels closed, their traffic written).
const SWEEP_EVERY: Duration = Duration::from_secs(2);
/// `AGENT_EGRESS_BLOCKED`: at most one per agent in this time.
const EGRESS_THREAT_EVERY: Duration = Duration::from_secs(3600);
/// `egress_denied` rows per run; the same refusal is written at most once a minute.
const MAX_DENIED_ROWS_PER_RUN: u32 = 500;
const DENIED_REPEAT_PAUSE: Duration = Duration::from_secs(60);
const TUNNEL_BUFFER: usize = 16 * 1024;

pub const THREAT_EGRESS_BLOCKED: &str = "AGENT_EGRESS_BLOCKED";

// ---------- state ----------

/// Bytes moved for one (host, port) of a run.
#[derive(Debug, Default)]
pub(crate) struct Traffic {
    pub connections: AtomicU64,
    pub sent: AtomicU64,
    pub received: AtomicU64,
}

struct RunState {
    agent_id: i64,
    token: String,
    tunnels: usize,
    hosts: BTreeMap<(String, u16), Arc<Traffic>>,
    denied_rows: u32,
    denied_recent: HashMap<(String, u16, &'static str), Instant>,
    /// Set to true when the run's token is gone: its tunnels close.
    closed: watch::Sender<bool>,
}

pub(crate) struct Shared {
    pub ctx: AppContext,
    pub port: u16,
    runs: Mutex<HashMap<i64, RunState>>,
    egress_threat_at: Mutex<HashMap<i64, Instant>>,
    shutdown: watch::Receiver<bool>,
}

struct Running {
    port: u16,
    shutdown: watch::Sender<bool>,
    shared: Arc<Shared>,
}

static RUNNING: tokio::sync::Mutex<Option<Running>> = tokio::sync::Mutex::const_new(None);

pub(crate) fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Starts the proxy if it is not running and returns its loopback port.
pub async fn ensure_running(ctx: &AppContext) -> Result<u16, String> {
    let mut slot = RUNNING.lock().await;
    if let Some(running) = slot.as_ref() {
        return Ok(running.port);
    }
    super::db::ensure_schema(&ctx.pool).await.map_err(|e| format!("agent shield schema: {e}"))?;
    let listener = bind().await?;
    let port = listener.local_addr().map_err(|e| format!("proxy address: {e}"))?.port();
    let (shutdown, shutdown_rx) = watch::channel(false);
    let shared = Arc::new(Shared {
        ctx: ctx.clone(),
        port,
        runs: Mutex::new(HashMap::new()),
        egress_threat_at: Mutex::new(HashMap::new()),
        shutdown: shutdown_rx,
    });
    tokio::spawn(accept_loop(listener, shared.clone()));
    tokio::spawn(sweep_loop(shared.clone()));
    tracing::info!("agent shield: proxy listening on 127.0.0.1:{port}");
    *slot = Some(Running { port, shutdown, shared });
    Ok(port)
}

/// Stops the proxy when no run holds a token any more (`tokens::active_count() == 0`).
pub async fn stop_if_idle() {
    let mut slot = RUNNING.lock().await;
    if tokens::active_count() > 0 {
        return;
    }
    if let Some(running) = slot.take() {
        let _ = running.shutdown.send(true);
        running.shared.finish_runs(true).await;
        tracing::info!("agent shield: proxy on 127.0.0.1:{} stopped (no run left)", running.port);
    }
}

/// The port while the proxy runs.
pub async fn running_port() -> Option<u16> {
    RUNNING.lock().await.as_ref().map(|r| r.port)
}

async fn bind() -> Result<TcpListener, String> {
    let wanted = std::env::var(PORT_ENV).ok().and_then(|p| p.trim().parse::<u16>().ok()).filter(|p| *p != 0).unwrap_or(DEFAULT_PORT);
    match TcpListener::bind((Ipv4Addr::LOCALHOST, wanted)).await {
        Ok(listener) => Ok(listener),
        // busy: any free loopback port (the run gets it through its environment)
        Err(_) => TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.map_err(|e| format!("proxy bind on 127.0.0.1: {e}")),
    }
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

async fn accept_loop(listener: TcpListener, shared: Arc<Shared>) {
    let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut shutdown = shared.shutdown.clone();
    loop {
        let accepted = tokio::select! {
            _ = wait_shutdown(&mut shutdown) => break,
            accepted = listener.accept() => accepted,
        };
        let (stream, peer) = match accepted {
            Ok(pair) => pair,
            Err(_) => {
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        // the listener is bound to 127.0.0.1; anything else is dropped unread
        if !peer.ip().is_loopback() {
            continue;
        }
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            continue;
        };
        let shared = shared.clone();
        tokio::spawn(async move {
            serve_connection(stream, shared).await;
            drop(permit);
        });
    }
}

async fn serve_connection(stream: TcpStream, shared: Arc<Shared>) {
    let mut shutdown = shared.shutdown.clone();
    let service_shared = shared.clone();
    let service = hyper::service::service_fn(move |request: Request<Incoming>| {
        let shared = service_shared.clone();
        async move { Ok::<_, Infallible>(handle(shared, request).await) }
    });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder.timer(TokioTimer::new()).header_read_timeout(HEADER_READ_TIMEOUT).max_buf_size(MAX_HEAD_BYTES);
    let connection = builder.serve_connection(TokioIo::new(stream), service).with_upgrades();
    tokio::pin!(connection);
    tokio::select! {
        _ = connection.as_mut() => {}
        _ = wait_shutdown(&mut shutdown) => {}
    }
}

/// Every 2 s: runs whose token was revoked (stop, kill, kill switch) lose their tunnels and
/// get their `egress_allowed` rows.
async fn sweep_loop(shared: Arc<Shared>) {
    let mut shutdown = shared.shutdown.clone();
    loop {
        tokio::select! {
            _ = wait_shutdown(&mut shutdown) => return,
            _ = tokio::time::sleep(SWEEP_EVERY) => shared.finish_runs(false).await,
        }
    }
}

// ---------- responses ----------

pub(crate) fn json_response(status: StatusCode, body: Value) -> Response<Body> {
    let mut response = Response::new(Body::from(body.to_string()));
    *response.status_mut() = status;
    response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

pub(crate) fn detail(status: StatusCode, code: &str) -> Response<Body> {
    json_response(status, json!({ "detail": code }))
}

/// 407 (proxy form) or 401, with no detail.
fn unauthorized(proxy_form: bool) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    if proxy_form {
        *response.status_mut() = StatusCode::PROXY_AUTHENTICATION_REQUIRED;
        response.headers_mut().insert(header::PROXY_AUTHENTICATE, HeaderValue::from_static("Basic realm=\"omnia\""));
    } else {
        *response.status_mut() = StatusCode::UNAUTHORIZED;
    }
    response
}

// ---------- authentication ----------

/// The run token of a request: `X-Omnia-Shield-Token`, or `Proxy-Authorization: Basic
/// base64(omnia:<token>)`.
pub fn request_token(headers: &HeaderMap) -> Option<String> {
    if let Some(value) = headers.get(TOKEN_HEADER) {
        return value.to_str().ok().map(|t| t.trim().to_string());
    }
    let value = headers.get(header::PROXY_AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, encoded) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") || encoded.len() > 256 {
        return None;
    }
    let decoded = String::from_utf8(B64.decode(encoded.trim()).ok()?).ok()?;
    let (user, token) = decoded.split_once(':')?;
    (user == PROXY_USER).then(|| token.to_string())
}

impl Shared {
    /// The live run behind the request's token, if its agent exists and is not killed.
    async fn authenticate(&self, headers: &HeaderMap) -> Option<(tokens::RunToken, String)> {
        let token = request_token(headers)?;
        let run = tokens::lookup(&token)?;
        let killed: Option<(i64,)> = sqlx::query_as("SELECT killed FROM shield_agents WHERE id = ?").bind(run.agent_id).fetch_optional(&self.ctx.pool).await.ok()?;
        if killed.is_none_or(|(k,)| k != 0) {
            return None;
        }
        Some((run, token))
    }

    /// Registers the run (first request) and returns a receiver that turns true when it ends.
    fn track(&self, run: tokens::RunToken, token: &str) -> watch::Receiver<bool> {
        let mut runs = lock(&self.runs);
        runs.entry(run.run_id)
            .or_insert_with(|| RunState {
                agent_id: run.agent_id,
                token: token.to_string(),
                tunnels: 0,
                hosts: BTreeMap::new(),
                denied_rows: 0,
                denied_recent: HashMap::new(),
                closed: watch::channel(false).0,
            })
            .closed
            .subscribe()
    }

    /// Writes the `egress_allowed` rows of every finished run (all runs when `all`).
    async fn finish_runs(&self, all: bool) {
        let finished: Vec<(i64, RunState)> = {
            let mut runs = lock(&self.runs);
            let ids: Vec<i64> = runs.iter().filter(|(_, r)| all || tokens::lookup(&r.token).is_none()).map(|(id, _)| *id).collect();
            ids.into_iter().filter_map(|id| runs.remove(&id).map(|r| (id, r))).collect()
        };
        for (run_id, state) in finished {
            let _ = state.closed.send(true);
            for ((host, port), traffic) in &state.hosts {
                let detail = json!({
                    "run_id": run_id,
                    "host": host,
                    "port": port,
                    "connections": traffic.connections.load(Ordering::Relaxed),
                    "bytes_sent": traffic.sent.load(Ordering::Relaxed),
                    "bytes_received": traffic.received.load(Ordering::Relaxed),
                });
                if let Err(e) = audit_chain::record(&self.ctx.pool, Some(state.agent_id), "egress_allowed", &format!("agent:{}", state.agent_id), &detail).await {
                    tracing::warn!("agent shield: egress_allowed row not written: {e}");
                }
            }
        }
    }

    /// The counters of (host, port) for a run, counting one more connection.
    pub(crate) fn traffic(&self, run: tokens::RunToken, host: &str, port: u16) -> Arc<Traffic> {
        let mut runs = lock(&self.runs);
        let Some(state) = runs.get_mut(&run.run_id) else {
            return Arc::new(Traffic::default());
        };
        let traffic = state.hosts.entry((host.to_string(), port)).or_default().clone();
        traffic.connections.fetch_add(1, Ordering::Relaxed);
        traffic
    }

    fn take_tunnel(self: &Arc<Self>, run: tokens::RunToken) -> Option<TunnelSlot> {
        let mut runs = lock(&self.runs);
        let state = runs.get_mut(&run.run_id)?;
        if state.tunnels >= MAX_TUNNELS_PER_RUN {
            return None;
        }
        state.tunnels += 1;
        Some(TunnelSlot { shared: self.clone(), run_id: run.run_id })
    }

    /// Records a refusal (`egress_denied`, capped and de-duplicated per run) and raises
    /// `AGENT_EGRESS_BLOCKED` at most once an hour per agent. Returns the 403 for the agent.
    pub(crate) async fn deny(&self, run: tokens::RunToken, host: &str, port: u16, reason: &'static str) -> Response<Body> {
        let write_row = {
            let mut runs = lock(&self.runs);
            match runs.get_mut(&run.run_id) {
                Some(state) => {
                    let key = (host.to_string(), port, reason);
                    let repeated = state.denied_recent.get(&key).is_some_and(|at| at.elapsed() < DENIED_REPEAT_PAUSE);
                    let write = !repeated && state.denied_rows < MAX_DENIED_ROWS_PER_RUN;
                    if write {
                        state.denied_rows += 1;
                        if state.denied_recent.len() > 256 {
                            state.denied_recent.retain(|_, at| at.elapsed() < DENIED_REPEAT_PAUSE);
                        }
                        state.denied_recent.insert(key, Instant::now());
                    }
                    write
                }
                None => true,
            }
        };
        if write_row {
            let detail = json!({ "run_id": run.run_id, "host": host, "port": port, "reason": reason });
            if let Err(e) = audit_chain::record(&self.ctx.pool, Some(run.agent_id), "egress_denied", &format!("agent:{}", run.agent_id), &detail).await {
                tracing::warn!("agent shield: egress_denied row not written: {e}");
            }
        }
        let raise = {
            let mut at = lock(&self.egress_threat_at);
            let due = at.get(&run.agent_id).is_none_or(|last| last.elapsed() >= EGRESS_THREAT_EVERY);
            if due {
                at.insert(run.agent_id, Instant::now());
            }
            due
        };
        if raise {
            let name = agent_name(&self.ctx, run.agent_id).await;
            let details = format!("Agent Shield blocked a connection of the agent \"{name}\" to {host}:{port} ({reason}).");
            raise_threat(&self.ctx, THREAT_EGRESS_BLOCKED, "LOW", &name, details).await;
        }
        json_response(StatusCode::FORBIDDEN, json!({ "detail": "egress_denied", "reason": reason }))
    }
}

/// Frees a tunnel place of its run when dropped.
struct TunnelSlot {
    shared: Arc<Shared>,
    run_id: i64,
}

impl Drop for TunnelSlot {
    fn drop(&mut self) {
        if let Some(state) = lock(&self.shared.runs).get_mut(&self.run_id) {
            state.tunnels = state.tunnels.saturating_sub(1);
        }
    }
}

pub(crate) async fn agent_name(ctx: &AppContext, agent_id: i64) -> String {
    sqlx::query_scalar::<_, String>("SELECT name FROM shield_agents WHERE id = ?")
        .bind(agent_id)
        .fetch_optional(&ctx.pool)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| format!("#{agent_id}"))
}

/// An Agent Shield threat. No source address: the agent runs on this server, and the server's
/// own address must never become the target of a defence action.
pub(crate) async fn raise_threat(ctx: &AppContext, threat_type: &str, severity: &str, agent_name: &str, details: String) {
    let threat = NewThreat {
        threat_type: threat_type.into(),
        source_ip: String::new(),
        hostname: Some(format!("Agent Shield: {agent_name}")),
        details,
        severity: severity.into(),
        skip_safe_list: true,
        no_cti_escalation: true,
        ..NewThreat::default()
    };
    if let Err(e) = ctx.threats.record_threat(threat).await {
        tracing::warn!("agent shield: {threat_type} threat not recorded: {e}");
    }
}

// ---------- the policy of a target ----------

/// A target that passed the policy: its addresses were resolved once and all of them checked.
#[derive(Debug, Clone)]
pub(crate) struct Pinned {
    pub host: Host,
    pub port: u16,
    pub addrs: Vec<std::net::IpAddr>,
}

pub(crate) async fn egress_entries(ctx: &AppContext, agent_id: i64) -> Vec<EgressEntry> {
    let rows: Vec<(String, i64, i64)> = sqlx::query_as("SELECT host, port, internal FROM shield_egress WHERE agent_id = ?")
        .bind(agent_id)
        .fetch_all(&ctx.pool)
        .await
        .unwrap_or_default();
    rows.into_iter()
        .filter_map(|(host, port, internal)| u16::try_from(port).ok().map(|port| EgressEntry { host, port, internal: internal != 0 }))
        .collect()
}

/// (host, port) of each upstream `base_url` of the agent.
pub(crate) async fn upstream_targets(ctx: &AppContext, agent_id: i64) -> Vec<(Host, u16)> {
    let urls: Vec<String> = sqlx::query_scalar("SELECT base_url FROM shield_upstreams WHERE agent_id = ?").bind(agent_id).fetch_all(&ctx.pool).await.unwrap_or_default();
    urls.iter()
        .filter_map(|u| url::Url::parse(u).ok())
        .filter_map(|u| Some((Host::parse(u.host_str()?)?, u.port_or_known_default()?)))
        .collect()
}

impl Shared {
    /// Policy for a target the agent names (CONNECT or plain http): it must be on the egress
    /// list or be an upstream host, and every resolved address must pass.
    pub(crate) async fn authorize(&self, run: tokens::RunToken, host: &Host, port: u16) -> Result<Pinned, Response<Body>> {
        let entries = egress_entries(&self.ctx, run.agent_id).await;
        let listed = egress::allowance(&entries, host, port);
        let upstream = upstream_targets(&self.ctx, run.agent_id).await.iter().any(|(h, p)| h == host && *p == port);
        let internal = match (listed, upstream) {
            (Some(internal), _) => internal,
            (None, true) => false,
            (None, false) => return Err(self.deny(run, &host.key(), port, "not_allowed").await),
        };
        self.resolve_checked(run, host, port, internal).await
    }

    /// Resolves once and checks every address (`internal` opens private ranges).
    pub(crate) async fn resolve_checked(&self, run: tokens::RunToken, host: &Host, port: u16, internal: bool) -> Result<Pinned, Response<Body>> {
        if host.is_localhost_name() {
            return Err(self.deny(run, &host.key(), port, "loopback").await);
        }
        let addrs = match egress::resolve(host, port).await {
            Ok(addrs) => addrs,
            Err(reason) => return Err(self.deny(run, &host.key(), port, reason).await),
        };
        if let Err(reason) = egress::check_addresses(&addrs, internal) {
            return Err(self.deny(run, &host.key(), port, reason).await);
        }
        Ok(Pinned { host: host.clone(), port, addrs })
    }
}

// ---------- dispatch ----------

async fn handle(shared: Arc<Shared>, request: Request<Incoming>) -> Response<Body> {
    let connect = request.method() == Method::CONNECT;
    let absolute = request.uri().scheme().is_some();
    let Some((run, token)) = shared.authenticate(request.headers()).await else {
        return unauthorized(connect || absolute);
    };
    let closed = shared.track(run, &token);
    if connect {
        return connect_tunnel(shared, run, closed, request).await;
    }
    if absolute && !is_self(&request, shared.port) {
        return broker::forward(shared, run, request).await;
    }
    let path = request.uri().path().to_string();
    if path == "/_omnia/guard/check" {
        if request.method() != Method::POST {
            return detail(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed");
        }
        let body = match axum::body::to_bytes(Body::new(request.into_body()), MAX_GUARD_BODY).await {
            Ok(body) => body,
            Err(_) => return detail(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large"),
        };
        return match guard::check(&shared.ctx, run, &body).await {
            Ok(answer) => json_response(StatusCode::OK, answer.to_json()),
            Err((status, code)) => detail(status, code),
        };
    }
    if let Some(id) = path.strip_prefix("/_omnia/guard/decision/") {
        if request.method() != Method::GET {
            return detail(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed");
        }
        let Ok(id) = id.parse::<i64>() else {
            return detail(StatusCode::NOT_FOUND, "request_not_found");
        };
        return match guard::decision_for_run(&shared.ctx, run, id).await {
            Some(answer) => json_response(StatusCode::OK, answer.to_json()),
            None => detail(StatusCode::NOT_FOUND, "request_not_found"),
        };
    }
    if let Some(rest) = path.strip_prefix("/_omnia/u/") {
        let rest = rest.to_string();
        return broker::broker(shared, run, request, &rest).await;
    }
    detail(StatusCode::NOT_FOUND, "not_found")
}

/// An absolute-URI request naming the proxy itself (a client that ignores `NO_PROXY`): served
/// as if it had come in origin form.
fn is_self<B>(request: &Request<B>, port: u16) -> bool {
    let uri = request.uri();
    uri.scheme_str() == Some("http")
        && uri.port_u16() == Some(port)
        && uri.host().is_some_and(|h| h == "127.0.0.1" || h.eq_ignore_ascii_case("localhost"))
        && uri.path().starts_with("/_omnia/")
}

// ---------- CONNECT tunnels ----------

async fn connect_tunnel(shared: Arc<Shared>, run: tokens::RunToken, closed: watch::Receiver<bool>, request: Request<Incoming>) -> Response<Body> {
    let Some(authority) = request.uri().authority().cloned() else {
        return detail(StatusCode::BAD_REQUEST, "bad_target");
    };
    let (Some(host), Some(port)) = (Host::parse(authority.host()), authority.port_u16()) else {
        return detail(StatusCode::BAD_REQUEST, "bad_target");
    };
    let pinned = match shared.authorize(run, &host, port).await {
        Ok(pinned) => pinned,
        Err(response) => return response,
    };
    let Some(slot) = shared.take_tunnel(run) else {
        return shared.deny(run, &host.key(), port, "too_many_tunnels").await;
    };
    let upstream = match egress::dial(&pinned.addrs, port).await {
        Ok(stream) => stream,
        Err(_) => return detail(StatusCode::BAD_GATEWAY, "upstream_unreachable"),
    };
    let traffic = shared.traffic(run, &host.key(), port);
    let shutdown = shared.shutdown.clone();
    tokio::spawn(async move {
        if let Ok(upgraded) = hyper::upgrade::on(request).await {
            tunnel(TokioIo::new(upgraded), upstream, traffic, closed, shutdown).await;
        }
        drop(slot);
    });
    Response::new(Body::empty())
}

/// Copies both ways until either side ends, nothing moves for 5 minutes, the run ends or the
/// proxy stops.
async fn tunnel<C>(client: C, upstream: TcpStream, traffic: Arc<Traffic>, mut closed: watch::Receiver<bool>, mut shutdown: watch::Receiver<bool>)
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let last = Mutex::new(Instant::now());
    let (client_read, client_write) = tokio::io::split(client);
    let (upstream_read, upstream_write) = upstream.into_split();
    let up = pump(client_read, upstream_write, &traffic.sent, &last);
    let down = pump(upstream_read, client_write, &traffic.received, &last);
    let idle = async {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            if lock(&last).elapsed() >= TUNNEL_IDLE_TIMEOUT {
                return;
            }
        }
    };
    tokio::select! {
        _ = async { tokio::join!(up, down) } => {}
        _ = idle => {}
        _ = wait_shutdown(&mut closed) => {}
        _ = wait_shutdown(&mut shutdown) => {}
    }
}

async fn pump<R, W>(mut from: R, mut to: W, counter: &AtomicU64, last: &Mutex<Instant>)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0u8; TUNNEL_BUFFER];
    loop {
        let read = match from.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if to.write_all(&buffer[..read]).await.is_err() {
            break;
        }
        counter.fetch_add(read as u64, Ordering::Relaxed);
        *lock(last) = Instant::now();
    }
    let _ = to.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_read_from_either_header() {
        let mut headers = HeaderMap::new();
        assert_eq!(request_token(&headers), None);
        headers.insert(header::PROXY_AUTHORIZATION, HeaderValue::from_str(&format!("Basic {}", B64.encode("omnia:abc"))).unwrap());
        assert_eq!(request_token(&headers).as_deref(), Some("abc"));
        headers.insert(header::PROXY_AUTHORIZATION, HeaderValue::from_str(&format!("Basic {}", B64.encode("other:abc"))).unwrap());
        assert_eq!(request_token(&headers), None);
        headers.insert(header::PROXY_AUTHORIZATION, HeaderValue::from_static("Bearer abc"));
        assert_eq!(request_token(&headers), None);
        headers.insert(TOKEN_HEADER, HeaderValue::from_static("def"));
        assert_eq!(request_token(&headers).as_deref(), Some("def"));
    }
}
