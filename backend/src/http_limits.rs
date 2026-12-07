// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Slow-request and size limits of the HTTP server (session 9, anti-Slowloris).
//!
//! `axum::serve` sets no timer, so a client could hold a connection open forever by
//! trickling its headers or its body. This module runs the same Router on its own HTTP/1
//! accept loop with: a header-read timeout, an idle timeout between body chunks plus a total
//! body deadline, and connection caps (per client IP and in total). Upload routes get an
//! explicit size cap checked on `Content-Length` before any byte is read. Every rejection is
//! written to the security audit log (rate-limited per IP, never with the request body).
//!
//! HTTP/1 only: hyper's protocol auto-detection reads the first bytes without any timeout, so
//! an h2c client could stall it. Browsers, the Python agents and the probes all speak HTTP/1.

use crate::audit::AuditLog;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use axum::body::Bytes;
use http_body::{Body, Frame, SizeHint};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::time::Sleep;
use tower::ServiceExt;

/// A complete request head must arrive within this time; also closes keep-alive connections
/// idle for longer (browsers and agents simply open a new one).
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(20);
/// Longest pause between two chunks of a request body.
pub const BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Whole body of an ordinary request (JSON, forms, agent pushes: all well under 2 MB).
pub const BODY_DEADLINE: Duration = Duration::from_secs(120);
/// Whole body of an upload route: 1 GiB at ~0.3 MB/s still fits in an hour.
pub const UPLOAD_BODY_DEADLINE: Duration = Duration::from_secs(3600);
/// Open connections from one client IP (a browser uses ~6, plus event streams and the
/// WebSocket). Loopback is exempt: a local reverse proxy carries every client.
pub const MAX_CONNECTIONS_PER_IP: usize = 64;
/// Open connections in total: each costs a few KB, far from the RAM budget.
pub const MAX_CONNECTIONS: usize = 1024;
/// Backup upload: largest file accepted (Admin env `OMNIA_BACKUP_UPLOAD_MAX_MB`, 64..=4096).
/// A real database is a few MB today and stays well under 1 GiB with thousands of devices;
/// the file streams to disk, so the cap protects the disk, not the RAM.
pub const BACKUP_UPLOAD_DEFAULT_MB: u64 = 1024;
const BACKUP_UPLOAD_MB_RANGE: (u64, u64) = (64, 4096);
/// Room for the multipart boundaries and part headers around the file.
pub const MULTIPART_OVERHEAD: u64 = 1024 * 1024;
/// Routes whose body is a file: they get `UPLOAD_BODY_DEADLINE`.
const UPLOAD_PATHS: [&str; 6] = [
    "/api/system/backup/upload",
    "/api/security/scan-uploaded-files",
    "/api/fleet/assets/import-csv",
    "/api/updates/import",
    "/api/updates/rules/import",
    "/api/updates/packs/import",
];
/// Upload routes with a parameter (session 19g: the vulnerability lists imported by hand).
const UPLOAD_PREFIXES: [&str; 1] = ["/api/vuln/import/"];
/// One audit line per IP and kind of rejection per minute: an attack must not flood the log.
const AUDIT_INTERVAL: Duration = Duration::from_secs(60);
const AUDIT_MEMORY: usize = 1024;
/// Pause after an accept error (e.g. out of file descriptors), as `axum::serve` does.
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_secs(1);

/// Timeouts and connection caps of the server.
#[derive(Debug, Clone)]
pub struct Limits {
    pub header_read_timeout: Duration,
    pub body_idle_timeout: Duration,
    pub body_deadline: Duration,
    pub upload_body_deadline: Duration,
    pub max_connections_per_ip: usize,
    pub max_connections: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            header_read_timeout: HEADER_READ_TIMEOUT,
            body_idle_timeout: BODY_IDLE_TIMEOUT,
            body_deadline: BODY_DEADLINE,
            upload_body_deadline: UPLOAD_BODY_DEADLINE,
            max_connections_per_ip: MAX_CONNECTIONS_PER_IP,
            max_connections: MAX_CONNECTIONS,
        }
    }
}

impl Limits {
    /// Defaults, adjusted by the Admin's environment within hard caps:
    /// `OMNIA_HTTP_HEADER_TIMEOUT_SECS` (5..=120), `OMNIA_HTTP_BODY_IDLE_SECS` (5..=300),
    /// `OMNIA_HTTP_MAX_CONNS_PER_IP` (8..=1024).
    pub fn from_env() -> Self {
        let mut limits = Self::default();
        if let Some(secs) = env_in("OMNIA_HTTP_HEADER_TIMEOUT_SECS", 5, 120) {
            limits.header_read_timeout = Duration::from_secs(secs);
        }
        if let Some(secs) = env_in("OMNIA_HTTP_BODY_IDLE_SECS", 5, 300) {
            limits.body_idle_timeout = Duration::from_secs(secs);
        }
        if let Some(n) = env_in("OMNIA_HTTP_MAX_CONNS_PER_IP", 8, 1024) {
            limits.max_connections_per_ip = n as usize;
        }
        limits
    }
}

fn env_in(name: &str, min: u64, max: u64) -> Option<u64> {
    let value = std::env::var(name).ok()?.trim().parse::<u64>().ok()?;
    Some(value.clamp(min, max))
}

/// Largest backup upload in bytes, multipart overhead included.
pub fn backup_upload_limit() -> u64 {
    let (min, max) = BACKUP_UPLOAD_MB_RANGE;
    let mb = env_in("OMNIA_BACKUP_UPLOAD_MAX_MB", min, max).unwrap_or(BACKUP_UPLOAD_DEFAULT_MB);
    mb * 1024 * 1024 + MULTIPART_OVERHEAD
}

fn is_upload_path(path: &str) -> bool {
    let path = path.trim_end_matches('/');
    UPLOAD_PATHS.contains(&path) || UPLOAD_PREFIXES.iter().any(|prefix| path.starts_with(prefix))
}

/// Audit trail of the rejections, at most one line per IP and kind per `AUDIT_INTERVAL`.
#[derive(Clone)]
pub struct Reporter {
    audit: AuditLog,
    last: Arc<Mutex<HashMap<(IpAddr, &'static str), Instant>>>,
}

impl Reporter {
    pub fn new(audit: AuditLog) -> Self {
        Self { audit, last: Arc::default() }
    }

    pub fn record(&self, ip: &str, kind: &'static str, details: &str) {
        tracing::warn!("{kind} from {ip}: {details}");
        let key = (ip.parse().unwrap_or(IpAddr::from([0, 0, 0, 0])), kind);
        let now = Instant::now();
        {
            let Ok(mut last) = self.last.lock() else { return };
            if last.get(&key).is_some_and(|at| now.duration_since(*at) < AUDIT_INTERVAL) {
                return;
            }
            if last.len() >= AUDIT_MEMORY {
                last.clear();
            }
            last.insert(key, now);
        }
        self.audit.record(kind, details, ip);
    }
}

/// Open connections per IP and in total; a `Slot` gives its place back when dropped.
struct ConnectionTracker {
    per_ip: Mutex<HashMap<IpAddr, usize>>,
    total: Mutex<usize>,
    max_per_ip: usize,
    max_total: usize,
}

struct Slot {
    tracker: Arc<ConnectionTracker>,
    ip: Option<IpAddr>,
}

impl ConnectionTracker {
    fn acquire(self: &Arc<Self>, ip: IpAddr) -> Option<Slot> {
        let ip = ip.to_canonical();
        let mut total = self.total.lock().ok()?;
        if *total >= self.max_total {
            return None;
        }
        let counted = if ip.is_loopback() {
            None
        } else {
            let mut per_ip = self.per_ip.lock().ok()?;
            let open = per_ip.entry(ip).or_insert(0);
            if *open >= self.max_per_ip {
                return None;
            }
            *open += 1;
            Some(ip)
        };
        *total += 1;
        Some(Slot { tracker: self.clone(), ip: counted })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Ok(mut total) = self.tracker.total.lock() {
            *total = total.saturating_sub(1);
        }
        let Some(ip) = self.ip else { return };
        if let Ok(mut per_ip) = self.tracker.per_ip.lock() {
            if let Some(open) = per_ip.get_mut(&ip) {
                *open -= 1;
                if *open == 0 {
                    per_ip.remove(&ip);
                }
            }
        }
    }
}

/// HTTPS on the listening port (session 4n B): the rustls acceptor and the port the redirects of
/// plain HTTP point to.
#[derive(Clone)]
pub struct Tls {
    pub acceptor: tokio_rustls::TlsAcceptor,
    pub port: u16,
}

/// Serves `app` on `listener` until `shutdown` completes, then waits for the open
/// connections to finish (graceful, like `axum::serve(..).with_graceful_shutdown`).
pub async fn serve<F>(listener: TcpListener, app: Router, limits: Limits, reporter: Reporter, shutdown: F) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_with_tls(listener, app, limits, reporter, None, shutdown).await
}

/// [`serve`], with TLS on the same port when `tls` is given: a connection whose first byte is a
/// TLS handshake record is decrypted first; plain HTTP from another machine goes through
/// `https::guard` (pages redirected, password routes refused), loopback stays as it is.
pub async fn serve_with_tls<F>(listener: TcpListener, app: Router, limits: Limits, reporter: Reporter, tls: Option<Tls>, shutdown: F) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let tracker = Arc::new(ConnectionTracker {
        per_ip: Mutex::default(),
        total: Mutex::new(0),
        max_per_ip: limits.max_connections_per_ip,
        max_total: limits.max_connections,
    });
    let (stop_tx, stop_rx) = watch::channel(false);
    let (close_tx, close_rx) = watch::channel(());
    tokio::pin!(shutdown);
    loop {
        let (stream, peer) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(pair) => pair,
                Err(e) => {
                    tracing::warn!("accept error: {e}");
                    tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
                    continue;
                }
            },
            _ = &mut shutdown => break,
        };
        let Some(slot) = tracker.acquire(peer.ip()) else {
            let ip = peer.ip().to_canonical().to_string();
            reporter.record(&ip, "CONNECTION_LIMIT", "Connection refused: too many open connections from this address");
            drop(stream);
            continue;
        };
        let _ = stream.set_nodelay(true);
        let connection = Connection { peer, app: app.clone(), limits: limits.clone(), reporter: reporter.clone(), tls: tls.clone() };
        tokio::spawn(connection.run(stream, slot, stop_rx.clone(), close_rx.clone()));
    }
    drop(listener);
    stop_tx.send_replace(true);
    drop(close_rx);
    close_tx.closed().await;
    Ok(())
}

struct Connection {
    peer: SocketAddr,
    app: Router,
    limits: Limits,
    reporter: Reporter,
    tls: Option<Tls>,
}

/// How the requests of one connection arrived.
#[derive(Clone, Copy)]
struct Transport {
    /// Decrypted by Omnia's own TLS.
    direct_tls: bool,
    /// Plain HTTP from another machine while HTTPS is on: the port the redirects point to.
    guard_port: Option<u16>,
}

const PLAIN: Transport = Transport { direct_tls: false, guard_port: None };

/// Plain HTTP while HTTPS is on: another machine goes through `https::guard` (the port its
/// redirects point to); this machine (loopback: the local console, a local proxy, the tests) does not.
fn plain_guard_port(peer: IpAddr, tls_port: u16) -> Option<u16> {
    (!peer.to_canonical().is_loopback()).then_some(tls_port)
}

impl Connection {
    async fn run(self, stream: tokio::net::TcpStream, _slot: Slot, mut stop: watch::Receiver<bool>, _close: watch::Receiver<()>) {
        let Some(tls) = self.tls.clone() else {
            return self.serve_io(stream, PLAIN, stop).await;
        };
        let ip = self.peer.ip().to_canonical();
        let timeout = self.limits.header_read_timeout;
        // the first byte decides; a client that sends nothing is closed after the header timeout
        let mut first = [0u8; 1];
        let peeked = tokio::select! {
            peeked = tokio::time::timeout(timeout, stream.peek(&mut first)) => peeked,
            _ = stop.changed() => return,
        };
        if !matches!(peeked, Ok(Ok(1))) {
            return;
        }
        if first[0] != crate::https::TLS_HANDSHAKE_BYTE {
            let guard_port = plain_guard_port(ip, tls.port);
            return self.serve_io(stream, Transport { direct_tls: false, guard_port }, stop).await;
        }
        let handshake = tokio::select! {
            handshake = tokio::time::timeout(timeout, tls.acceptor.accept(stream)) => handshake,
            _ = stop.changed() => return,
        };
        match handshake {
            Ok(Ok(stream)) => self.serve_io(stream, Transport { direct_tls: true, guard_port: None }, stop).await,
            // most often a browser that does not trust the certificate yet and hung up
            Ok(Err(e)) => tracing::debug!("TLS handshake with {ip} failed: {e}"),
            Err(_) => self.reporter.record(&ip.to_string(), "SLOW_REQUEST_HEADERS", "Connection closed: TLS handshake not completed in time"),
        }
    }

    async fn serve_io<S>(self, stream: S, transport: Transport, mut stop: watch::Receiver<bool>)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Connection { peer, app, limits, reporter, .. } = self;
        let ip = peer.ip().to_canonical().to_string();
        let body_reporter = reporter.clone();
        // bytes received in total, and when the last response was ready: hyper's header
        // timeout also closes idle keep-alive connections, which are not an attack
        let received = Arc::new(AtomicU64::new(0));
        let answered_at = Arc::new(AtomicU64::new(0));
        let (counter, mark) = (received.clone(), answered_at.clone());
        let service = hyper::service::service_fn(move |mut request: hyper::Request<hyper::body::Incoming>| {
            // plain HTTP from another machine while HTTPS is on: answered here, before the body is read
            let refused = transport.guard_port.and_then(|port| crate::https::guard::plain_http_answer(request.method(), request.uri(), request.headers(), port));
            if refused.as_ref().is_some_and(|r| r.status() == StatusCode::FORBIDDEN) {
                body_reporter.record(&peer.ip().to_canonical().to_string(), "HTTPS_REQUIRED", &format!("Plain HTTP refused on {}", request.uri().path()));
            }
            let deadline = if is_upload_path(request.uri().path()) { limits.upload_body_deadline } else { limits.body_deadline };
            request.extensions_mut().insert(ConnectInfo(peer));
            if transport.direct_tls {
                request.extensions_mut().insert(crate::https::DirectTls);
            }
            let watch = BodyWatch { reporter: body_reporter.clone(), ip: peer.ip().to_canonical().to_string() };
            let request = request.map(|body| TimedBody::new(body, limits.body_idle_timeout, deadline, Some(watch)));
            let (app, counter, mark) = (app.clone(), counter.clone(), mark.clone());
            async move {
                let response = match refused {
                    Some(answer) => Ok(answer),
                    None => crate::https::scope_direct_tls(transport.direct_tls, app.oneshot(request)).await,
                };
                mark.store(counter.load(Ordering::Relaxed), Ordering::Relaxed);
                response
            }
        });
        let mut builder = hyper::server::conn::http1::Builder::new();
        builder.timer(TokioTimer::new()).header_read_timeout(limits.header_read_timeout);
        let io = CountingIo { inner: stream, received: received.clone() };
        let connection = builder.serve_connection(TokioIo::new(io), service).with_upgrades();
        tokio::pin!(connection);
        let mut stopping = false;
        loop {
            tokio::select! {
                result = connection.as_mut() => {
                    if let Err(e) = result {
                        // a part of a request head arrived and never completed
                        if e.is_timeout() && received.load(Ordering::Relaxed) > answered_at.load(Ordering::Relaxed) {
                            reporter.record(&ip, "SLOW_REQUEST_HEADERS", "Connection closed: request headers not received in time");
                        } else {
                            tracing::debug!("connection from {ip} ended: {e}");
                        }
                    }
                    break;
                }
                _ = stop.changed(), if !stopping => {
                    stopping = true;
                    connection.as_mut().graceful_shutdown();
                }
            }
        }
    }
}

/// The client socket (or its TLS stream), counting the bytes received.
struct CountingIo<S> {
    inner: S,
    received: Arc<AtomicU64>,
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingIo<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        this.received.fetch_add((buf.filled().len() - before) as u64, Ordering::Relaxed);
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingIo<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, data)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
    fn poll_write_vectored(self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[std::io::IoSlice<'_>]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Who to blame when a body times out.
struct BodyWatch {
    reporter: Reporter,
    ip: String,
}

/// A request body that fails when the client pauses longer than `idle` between chunks or
/// takes longer than `deadline` overall. The idle clock starts when the handler first reads.
pub struct TimedBody<B> {
    inner: B,
    idle: Duration,
    idle_timer: Option<Pin<Box<Sleep>>>,
    deadline: Pin<Box<Sleep>>,
    watch: Option<BodyWatch>,
    failed: bool,
}

impl<B> TimedBody<B> {
    fn new(inner: B, idle: Duration, deadline: Duration, watch: Option<BodyWatch>) -> Self {
        Self { inner, idle, idle_timer: None, deadline: Box::pin(tokio::time::sleep(deadline)), watch, failed: false }
    }

    fn time_out(&mut self, what: &'static str) -> Poll<Option<Result<Frame<Bytes>, axum::BoxError>>> {
        self.failed = true;
        if let Some(watch) = self.watch.take() {
            watch.reporter.record(&watch.ip, "SLOW_REQUEST_BODY", &format!("Request body dropped: {what}"));
        }
        Poll::Ready(Some(Err(format!("request body timed out ({what})").into())))
    }
}

impl<B> Body for TimedBody<B>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<axum::BoxError>,
{
    type Data = Bytes;
    type Error = axum::BoxError;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        if this.failed {
            return Poll::Ready(None);
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                let next = tokio::time::Instant::now() + this.idle;
                if let Some(timer) = this.idle_timer.as_mut() {
                    timer.as_mut().reset(next);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(e.into()))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => {
                if this.deadline.as_mut().poll(cx).is_ready() {
                    return this.time_out("total time limit");
                }
                let idle = this.idle;
                let timer = this.idle_timer.get_or_insert_with(|| Box::pin(tokio::time::sleep(idle)));
                if timer.as_mut().poll(cx).is_ready() {
                    return this.time_out("client paused too long");
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.failed || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// State of `reject_oversize`: the cap of one upload route.
#[derive(Clone)]
pub struct UploadCap {
    pub audit: AuditLog,
    pub limit: u64,
}

/// Status of a failed multipart read: 413 when the route's body limit cut it, 400 otherwise
/// (a client that went away or timed out, a broken form).
pub fn multipart_error_status(error: &axum::extract::multipart::MultipartError) -> StatusCode {
    if error.status() == StatusCode::PAYLOAD_TOO_LARGE { StatusCode::PAYLOAD_TOO_LARGE } else { StatusCode::BAD_REQUEST }
}

fn declared_length(headers: &HeaderMap) -> Option<u64> {
    headers.get(header::CONTENT_LENGTH)?.to_str().ok()?.trim().parse().ok()
}

fn too_large(limit: u64) -> Response {
    let message = format!("Upload larger than the {} MB limit.", limit / (1024 * 1024));
    (StatusCode::PAYLOAD_TOO_LARGE, Json(serde_json::json!({ "detail": message, "code": "upload_too_large" }))).into_response()
}

/// Route layer of the upload routes: a declared `Content-Length` over the cap is refused
/// before a byte is read; a body that grows past it while streaming (chunked) is cut by the
/// `DefaultBodyLimit` of the same route. Both rejections go to the audit log.
pub async fn reject_oversize(State(cap): State<UploadCap>, ConnectInfo(peer): ConnectInfo<SocketAddr>, request: Request, next: Next) -> Response {
    let ip = crate::firewall::client_ip(peer.ip(), request.headers());
    let path = request.uri().path().to_string();
    if let Some(length) = declared_length(request.headers()).filter(|n| *n > cap.limit) {
        cap.audit.record("UPLOAD_TOO_LARGE", &format!("{path}: declared {length} bytes, limit {} bytes", cap.limit), &ip);
        return too_large(cap.limit);
    }
    let response = next.run(request).await;
    if response.status() == StatusCode::PAYLOAD_TOO_LARGE {
        cap.audit.record("UPLOAD_TOO_LARGE", &format!("{path}: body over the limit of {} bytes", cap.limit), &ip);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upload_paths_get_the_long_deadline() {
        assert!(is_upload_path("/api/system/backup/upload"));
        assert!(is_upload_path("/api/security/scan-uploaded-files/"));
        assert!(!is_upload_path("/api/login"));
        assert!(is_upload_path("/api/vuln/import/nvd_year") && is_upload_path("/api/updates/rules/import"));
    }

    #[test]
    fn connection_caps_count_per_ip_and_free_on_drop() {
        let tracker = Arc::new(ConnectionTracker { per_ip: Mutex::default(), total: Mutex::new(0), max_per_ip: 2, max_total: 3 });
        let lan: IpAddr = "10.0.0.5".parse().unwrap();
        let first = tracker.acquire(lan).unwrap();
        let _second = tracker.acquire(lan).unwrap();
        assert!(tracker.acquire(lan).is_none(), "third connection from one IP refused");
        let _local = tracker.acquire("127.0.0.1".parse().unwrap()).unwrap();
        assert!(tracker.acquire("10.0.0.6".parse().unwrap()).is_none(), "total cap reached");
        drop(first);
        assert!(tracker.acquire(lan).is_some(), "a closed connection frees its slot");
    }

    #[test]
    fn plain_http_is_guarded_only_from_other_machines() {
        assert_eq!(plain_guard_port("192.0.2.4".parse().unwrap(), 8000), Some(8000));
        assert_eq!(plain_guard_port("fd00::5".parse().unwrap(), 8443), Some(8443));
        assert_eq!(plain_guard_port("127.0.0.1".parse().unwrap(), 8000), None);
        assert_eq!(plain_guard_port("::1".parse().unwrap(), 8000), None);
        assert_eq!(plain_guard_port("::ffff:127.0.0.1".parse().unwrap(), 8000), None, "IPv4-mapped loopback");
    }

    #[test]
    fn backup_limit_defaults_to_one_gib_plus_overhead() {
        assert_eq!(backup_upload_limit(), 1024 * 1024 * 1024 + MULTIPART_OVERHEAD);
    }

    /// A body fed by a channel, one frame per message.
    struct ChannelBody(tokio::sync::mpsc::Receiver<Bytes>);

    impl Body for ChannelBody {
        type Data = Bytes;
        type Error = std::io::Error;
        fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
            self.0.poll_recv(cx).map(|chunk| chunk.map(|bytes| Ok(Frame::data(bytes))))
        }
    }

    /// Sends three 1-byte chunks 100 ms apart, then waits `final_pause` before ending.
    fn trickle(final_pause: Duration) -> TimedBody<ChannelBody> {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tokio::spawn(async move {
            for _ in 0..3 {
                let _ = tx.send(Bytes::from_static(b"x")).await;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            tokio::time::sleep(final_pause).await;
        });
        TimedBody::new(ChannelBody(rx), Duration::from_millis(400), Duration::from_secs(60), None)
    }

    #[tokio::test]
    async fn a_paused_body_times_out_and_a_steady_one_does_not() {
        let paused = axum::body::to_bytes(axum::body::Body::new(trickle(Duration::from_millis(1500))), usize::MAX).await;
        assert!(paused.is_err(), "a pause of 1.6 s over an idle limit of 0.4 s fails");
        let steady = axum::body::to_bytes(axum::body::Body::new(trickle(Duration::ZERO)), usize::MAX).await;
        assert_eq!(steady.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn the_total_deadline_cuts_a_body_that_never_pauses_long() {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tokio::spawn(async move {
            while tx.send(Bytes::from_static(b"x")).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        let body = TimedBody::new(ChannelBody(rx), Duration::from_millis(400), Duration::from_millis(600), None);
        assert!(axum::body::to_bytes(axum::body::Body::new(body), usize::MAX).await.is_err());
    }
}
